//! The forward proxy: a common I/O interface (`ProxyIo`) plus the relay core
//! written once against it. The two async runtimes bunker uses — tokio
//! (portable, incl. Windows) and monoio (Linux/io_uring) — unify only under a
//! **thread-per-core, `!Send`** model: monoio is inherently that, and tokio
//! matches it with a `current_thread` runtime + `LocalSet`. So the trait's
//! futures need not be `Send`, the proxy core is written exactly once, and
//! each runtime supplies a backend (a `ProxyIo` impl + a runner).
//!
//! This module holds the trait, the relay loop and both backends: tokio
//! everywhere, and monoio on Linux when the `engine-uring` feature is built.

use crate::config::{RateLimitConfig, SecurityConfig};
use crate::dns::log_throttle::LogThrottle;
use crate::proxy::forward::{
    parse_connect_target, rewrite_forward_with_metadata, ForwardError, Target,
};
use crate::proxy::framing::{
    head_may_be_complete, is_connection_auth, scan_response_head, BodyFraming, ChunkProgress,
    ChunkedTracker, MessageError, MessageMetadata, ResponseBody, ResponseHead,
};
use crate::proxy::welcome::{self, WelcomeConfig};
use crate::security::{
    is_blocked_target, is_private_ip, is_source_ip_allowed, resolved_addrs_blocked, RateLimiter,
};
use bytes::{Buf, Bytes, BytesMut};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};

/// Runtime + security knobs for the forward engine, wired from the YAML config.
/// Bundled so the runner/core signatures stay small.
pub struct EngineConfig {
    pub security: Arc<SecurityConfig>,
    /// Hostname-to-IPs resolver. Built once by main; shared across all
    /// engine workers. Variant chosen at startup based on `dns.enabled` +
    /// `upstreams`: `Upstream` (Mode 1) shares cache with the DNS server,
    /// `Os` (Modes 2 & 3) wraps `os_resolve` with an optional cache.
    pub dns_client: Arc<crate::dns::DnsClient>,
    pub rate_limit: RateLimitConfig,
    /// Idle-pool caps + TTLs (from proxy.connection_pool).
    pub pool_max_per_host: usize,
    pub pool_max_total: usize,
    pub pool_idle_timeout: Duration,
    pub pool_max_lifetime: Duration,
    /// Upstream connect timeout; zero = no timeout.
    pub connect_timeout: Duration,
    /// Parent proxy for every upstream connection (`proxy.upstream_proxy`):
    /// each one is a CONNECT tunnel through it. `None` = connect directly.
    pub upstream_proxy: Option<SocketAddr>,
    /// Time to receive a complete request head; zero = no limit (slowloris).
    pub header_read_timeout: Duration,
    /// Longest wait for the upstream to send more of a response (head or
    /// body); zero = no limit. An idle limit, not a total: a slow but steady
    /// download is never cut off.
    pub upstream_read_timeout: Duration,
    /// Longest wait for the client to send more of a request body or accept
    /// more of a response; zero = no limit. Idle limit, like the one above.
    pub client_idle_timeout: Duration,
    /// Close a CONNECT tunnel once nothing has moved either way for this
    /// long; zero = never. TCP keep-alive can't do this: a live but idle
    /// peer answers its probes forever.
    pub tunnel_idle_timeout: Duration,
    /// TCP keep-alive for client and upstream sockets. This is what notices a
    /// peer that vanished without closing on an idle CONNECT tunnel.
    pub tcp_keepalive: crate::config::TcpKeepaliveConfig,
    /// Add `X-Forwarded-For: <client address>` to forwarded requests.
    pub forwarded_for: bool,
    /// Max request body in bytes; 0 = unlimited.
    pub max_request_body_bytes: u64,
    /// Max requests per client connection; 0 = unlimited.
    pub max_requests_per_conn: u32,
    /// Max concurrent client connections across all workers; 0 = unlimited.
    pub max_connections: usize,
    /// Max concurrent connections from one client address; 0 = unlimited.
    pub max_connections_per_client: usize,
    /// Write a DEBUG line per HTTP forward and CONNECT tunnel.
    /// (`logging.log_requests`.)
    pub log_requests: bool,
    /// The welcome page for requests addressed to Bunker itself; `None` =
    /// off, and such requests are refused as before (`proxy.welcome_page`).
    pub welcome: Option<WelcomeConfig>,
}

/// A bidirectional byte stream the proxy relays over. Methods are `async fn`
/// (AFIT) and may return `!Send` futures — fine because the engine runs
/// thread-per-core. Both reads and writes are expressed in terms of a caller
/// accumulator so the same shape fits tokio (borrowed buffers) and monoio
/// (owned/completion buffers) without leaking either model into the core.
// The engine is thread-per-core, so trait-method futures need not be `Send`;
// the async_fn_in_trait lint's Send caveat doesn't apply here.
#[allow(async_fn_in_trait)]
pub trait ProxyIo {
    /// Read some bytes and append them to `acc`. Returns the count (0 = EOF).
    /// Uses `BytesMut` (not `Vec<u8>`) so the engine can extract messages as
    /// reference-counted `Bytes` slices via `acc.split_to(n).freeze()` — the
    /// foundation of the body-copy elimination in `relay_once` /
    /// `rewrite_forward`.
    async fn read_append(&mut self, acc: &mut BytesMut) -> std::io::Result<usize>;
    /// Write all of `data`.
    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()>;
    /// Write `head` then `body` in as few syscalls as possible. The default
    /// impl falls back to two sequential `write_all` calls; tokio's backend
    /// overrides with `writev(2)` so head+body usually go out in one syscall
    /// (the whole point of vectored I/O — saves the per-segment cost when
    /// proxying a rewritten head + an unmodified body slice).
    async fn write_all_vectored(&mut self, head: &[u8], body: &[u8]) -> std::io::Result<()> {
        self.write_all(head).await?;
        if !body.is_empty() {
            self.write_all(body).await?;
        }
        Ok(())
    }
    /// Run `fut`, giving up after `dur`; `None` means it timed out. This is
    /// the runtime's timer, exposed so the runtime-agnostic core can bound any
    /// operation (writes in particular). The default never times out.
    async fn timeout<F: std::future::Future>(_dur: Duration, fut: F) -> Option<F::Output> {
        Some(fut.await)
    }
    /// Like `read_append`, but fails with a TimedOut error if no read completes
    /// within `dur` (used to bound the header read — slowloris defense). The
    /// default ignores the timeout; runtime backends override it with their
    /// timer. `dur` is only ever a positive remaining-budget.
    async fn read_append_timeout(
        &mut self,
        acc: &mut BytesMut,
        _dur: Duration,
    ) -> std::io::Result<usize> {
        self.read_append(acc).await
    }
    /// Check, without waiting, whether an idle upstream connection has
    /// anything to read or has been closed. Either way it must not carry
    /// another request: bytes that arrived unasked (say, the answer to a
    /// request smuggled inside the previous one's body) would be taken as
    /// the next response, and could reach a different client. The default
    /// never finds anything.
    ///
    /// The check may consume what it finds, so call it once per decision and
    /// drop a connection it reports stale; a second call could find nothing.
    fn stale(&self) -> bool {
        false
    }
    /// The local address of the connection: for a client, the address it
    /// reached Bunker on. `None` if unknown, which turns the welcome page off
    /// for that connection.
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// Largest message head (request or response) accepted. A peer that never
/// finishes its head would otherwise be buffered without bound.
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Why reading one message stopped without yielding it.
#[derive(Debug)]
pub enum RelayErr {
    /// EOF, I/O error, malformed/smuggling head, or header-read timeout — in all
    /// cases the caller just drops the connection (no response, or already sent).
    Closed,
    /// A request whose declared Content-Length exceeds the limit (-> 413).
    TooLarge,
    /// A head or body framing the proxy refuses to interpret (-> 400). These
    /// are the shapes request smuggling is made of, so they are logged.
    Malformed,
    /// A TLS handshake on the plain-HTTP port: a client trying `https://`
    /// against it (iOS does, before it fetches a setup script over `http://`).
    /// Not HTTP and not an attack, so the connection is just closed, quietly.
    TlsHandshake,
}

#[cfg(test)]
thread_local! {
    /// Times `read_request` parsed a request head on this thread.
    static HEAD_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A request body at or under this size is read whole before the request is
/// forwarded: it goes upstream in one write, and can be sent again if a reused
/// connection turns out to be stale. A larger one is forwarded as it arrives.
const STREAM_BODY_ABOVE: usize = 64 * 1024;

/// What `read_request` returns: the request head plus as much of the body as
/// is in hand, and what (if anything) is still to come.
pub struct RequestRead {
    /// The head, followed by the part of the body already received.
    pub bytes: Bytes,
    /// Byte ranges of method, target and headers within `bytes`.
    pub meta: MessageMetadata,
    /// The rest of the body, still unread on the connection.
    pub rest: BodyRest,
}

/// The part of a request body that `read_request` left on the connection.
pub enum BodyRest {
    /// Nothing: `bytes` holds the whole message.
    Complete,
    /// This many more bytes.
    Length(u64),
    /// More chunks. `tracker` knows where in the chunk framing the stream is;
    /// `seen` is how many body bytes have been accounted for so far (for the
    /// size limit).
    Chunked { tracker: ChunkedTracker, seen: u64 },
}

/// Whether `buf` starts like a TLS record carrying a handshake: content type
/// 22 (handshake), then protocol version major 3 (SSL 3.0 through TLS 1.3 all
/// put 3 here). No HTTP method starts with byte 22, so this can't hide a
/// malformed HTTP request.
fn is_tls_handshake(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[0] == 0x16 && buf[1] == 0x03
}

/// How many bytes of a rejected request's first line are logged.
const REJECTED_LINE_BYTES: usize = 64;

/// The first line of a request Bunker could not parse, for the debug log:
/// at most `REJECTED_LINE_BYTES` bytes, every byte that is not printable
/// ASCII escaped (`\r`, `\x16`, ...), so the log line can't be forged or
/// garbled. Only the request line: headers can carry credentials and cookies,
/// and the log never shows header values.
fn rejected_request_line(buf: &[u8]) -> String {
    let line = &buf[..buf.len().min(REJECTED_LINE_BYTES)];
    let line = match line.iter().position(|&b| b == b'\n') {
        Some(nl) => &line[..nl],
        None => line,
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut out = line.escape_ascii().to_string();
    if line.len() == REJECTED_LINE_BYTES {
        out.push_str("...");
    }
    out
}

/// Read one request from `src`: all of its head, and its body up to the point
/// where it is either complete or larger than `stream_above` — in which case
/// the caller forwards the rest as it arrives (`BodyRest`).
///
/// Bytes after the returned part stay in `acc`: the rest of this body, or a
/// pipelined next request.
///
/// * `head_timeout` bounds the *total* time to receive the head (slowloris).
/// * `body_timeout` bounds the *total* time to receive the part of the body
///   read here (at most `stream_above` bytes), so a client can't hold the
///   connection by trickling a small body a byte at a time. Whatever is
///   streamed after it is bounded per wait instead (`pump_request_body`).
/// * `max_body` (> 0) rejects a larger body: up front when it is declared, and
///   as soon as it is exceeded when it is chunked.
///
/// A client that sent `Expect: 100-continue` is told to go ahead as soon as
/// its head has been accepted; without that it would sit waiting for the
/// origin's go-ahead while the proxy waited for its body.
///
/// The head is parsed once and the body followed incrementally, so the work
/// is proportional to the bytes received however many reads they arrive in.
pub async fn read_request<C: ProxyIo>(
    src: &mut C,
    acc: &mut BytesMut,
    head_timeout: Option<Duration>,
    body_timeout: Option<Duration>,
    max_body: u64,
    stream_above: usize,
) -> Result<RequestRead, RelayErr> {
    use crate::proxy::framing::{parse_request_head, RequestHead};

    // ---- head ----
    let start = std::time::Instant::now();
    // How much of `acc` has been looked at for the end of the head.
    let mut scanned = 0;
    let (meta, framing, expects_continue) = loop {
        // A TLS handshake shows in its first two bytes; don't wait for an
        // end of head that a ClientHello may never contain.
        if is_tls_handshake(acc) {
            return Err(RelayErr::TlsHandshake);
        }
        let state = if head_may_be_complete(acc, scanned) {
            #[cfg(test)]
            HEAD_PARSES.with(|n| n.set(n.get() + 1));
            parse_request_head(acc, max_body)
        } else {
            RequestHead::Incomplete
        };
        scanned = acc.len();
        match state {
            RequestHead::Complete {
                meta,
                framing,
                expects_continue,
            } => {
                // The size is checked while the head is incomplete, but a
                // read can bring both the bytes that cross the limit and the
                // end of the head: check the finished head too.
                if meta.head_end > MAX_HEAD_BYTES {
                    return Err(RelayErr::Closed);
                }
                break (meta, framing, expects_continue);
            }
            RequestHead::Error(MessageError::BodyTooLarge) => return Err(RelayErr::TooLarge),
            RequestHead::Error(e) => {
                debug!(
                    error = ?e,
                    bytes = acc.len(),
                    request_line = %rejected_request_line(acc),
                    "Rejected request head"
                );
                return Err(RelayErr::Malformed);
            }
            RequestHead::Incomplete => {
                if acc.len() > MAX_HEAD_BYTES {
                    return Err(RelayErr::Closed); // head never ends
                }
                let read = match head_timeout {
                    Some(t) => {
                        let elapsed = start.elapsed();
                        if elapsed >= t {
                            return Err(RelayErr::Closed); // slowloris: head too slow
                        }
                        src.read_append_timeout(acc, t - elapsed).await
                    }
                    None => src.read_append(acc).await,
                };
                match read {
                    Ok(n) if n > 0 => {}
                    _ => return Err(RelayErr::Closed), // EOF, error or timeout
                }
            }
        }
    };
    let head_end = meta.head_end;

    // ---- body ----
    let body_deadline = body_timeout.map(|t| std::time::Instant::now() + t);
    // One more read of the body, if the deadline hasn't passed.
    async fn more<C: ProxyIo>(
        src: &mut C,
        acc: &mut BytesMut,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), RelayErr> {
        let read = match deadline {
            Some(at) => match at.checked_duration_since(std::time::Instant::now()) {
                Some(left) if !left.is_zero() => src.read_append_timeout(acc, left).await,
                _ => return Err(RelayErr::Closed), // body too slow
            },
            None => src.read_append(acc).await,
        };
        match read {
            Ok(n) if n > 0 => Ok(()),
            _ => Err(RelayErr::Closed), // EOF, error or stalled upload
        }
    }
    let mut go_ahead_due = expects_continue && meta.version != 0;
    let whole = |acc: &mut BytesMut, total: usize, meta: MessageMetadata| RequestRead {
        // Zero-copy: split_to + freeze hands the caller a Bytes view sharing
        // the allocation; whatever follows the message stays in `acc`.
        bytes: acc.split_to(total).freeze(),
        meta,
        rest: BodyRest::Complete,
    };

    match framing {
        BodyFraming::None => Ok(whole(acc, head_end, meta)),
        BodyFraming::ContentLength(len) => {
            let Some(total) = usize::try_from(len)
                .ok()
                .and_then(|len| head_end.checked_add(len))
            else {
                return Err(RelayErr::Malformed);
            };
            if acc.len() < total && go_ahead_due {
                if write_client(src, CONTINUE_100, body_timeout).await.is_err() {
                    return Err(RelayErr::Closed);
                }
                go_ahead_due = false;
            }
            let _ = go_ahead_due;
            if total - head_end > stream_above {
                // Hand over what is here; the caller streams the rest.
                let have = acc.len().min(total);
                return Ok(RequestRead {
                    bytes: acc.split_to(have).freeze(),
                    meta,
                    rest: match (total - have) as u64 {
                        0 => BodyRest::Complete,
                        left => BodyRest::Length(left),
                    },
                });
            }
            while acc.len() < total {
                more(src, acc, body_deadline).await?;
            }
            Ok(whole(acc, total, meta))
        }
        BodyFraming::Chunked => {
            let mut tracker = ChunkedTracker::new();
            let mut scanned = head_end; // bytes of `acc` the tracker has accepted
            loop {
                match tracker.advance(&acc[scanned..]) {
                    ChunkProgress::Malformed => return Err(RelayErr::Malformed),
                    ChunkProgress::Done(n) => {
                        let total = scanned + n;
                        if max_body > 0 && (total - head_end) as u64 > max_body {
                            return Err(RelayErr::TooLarge);
                        }
                        return Ok(whole(acc, total, meta));
                    }
                    ChunkProgress::More(n) => scanned += n,
                }
                let seen = (scanned - head_end) as u64;
                // A chunked body declares no length, so the limit is applied
                // while it arrives.
                if max_body > 0 && seen > max_body {
                    return Err(RelayErr::TooLarge);
                }
                if scanned - head_end > stream_above {
                    return Ok(RequestRead {
                        bytes: acc.split_to(scanned).freeze(),
                        meta,
                        rest: BodyRest::Chunked { tracker, seen },
                    });
                }
                if go_ahead_due {
                    if write_client(src, CONTINUE_100, body_timeout).await.is_err() {
                        return Err(RelayErr::Closed);
                    }
                    go_ahead_due = false;
                }
                more(src, acc, body_deadline).await?;
            }
        }
    }
}

/// Opens upstream connections for the forward proxy, and pumps CONNECT tunnels.
/// Backend-specific (tokio vs monoio bidirectional copy), so the forward core is
/// generic over it.
///
/// Hostname resolution is NOT on this trait — it's delegated to `DnsClient`
/// (threaded through `EngineConfig`). That keeps the per-backend impl focused
/// on TCP I/O and lets bunker's resolver chain (Mode 1 upstream forwarder,
/// Mode 2/3 OS-resolver wrapper, all with shared cache) apply uniformly
/// regardless of which backend runtime is in use.
#[allow(async_fn_in_trait)]
pub trait Connect {
    type Conn: ProxyIo;
    /// Connect to an already-resolved, already-validated address (no second
    /// resolution — avoids a rebinding TOCTOU between validation and connect).
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Conn>;
    /// The time allowed for opening one upstream connection, all addresses
    /// tried included; `None` = no limit.
    fn connect_timeout(&self) -> Option<Duration> {
        None
    }
    /// The parent proxy every upstream connection goes through
    /// (`proxy.upstream_proxy`), or `None` to connect to targets directly.
    fn upstream_proxy(&self) -> Option<SocketAddr> {
        None
    }
    /// Pump bytes both ways between an established client and upstream until
    /// both sides have closed (the CONNECT tunnel), or until nothing has
    /// moved either way for `idle`. Consumes both connections.
    async fn tunnel(client: Self::Conn, upstream: Self::Conn, idle: Option<Duration>);
}

/// Buffer size for each direction of a CONNECT tunnel.
const TUNNEL_BUF_BYTES: usize = 16 * 1024;

/// How long a tunnel last active at `last` may still stay idle, or `None` if
/// its `idle` limit has passed. (The io_uring backend's tunnel; the tokio one
/// uses `TunnelWatch`.)
#[cfg(any(test, all(feature = "engine-uring", target_os = "linux")))]
fn tunnel_idle_left(last: std::time::Instant, idle: Duration) -> Option<Duration> {
    idle.checked_sub(last.elapsed())
        .filter(|left| !left.is_zero())
}

/// When a tunnel has been idle for its limit, decided from "something moved"
/// flags sampled now and then, instead of a clock read for every piece moved
/// (which, on a busy tunnel, cost as much as the rest of the relaying).
///
/// The flag is sampled every `idle / 16`. Activity a sample finds is counted
/// as happening at that sample, which is never before it really happened, so
/// a tunnel is never closed early; it is closed at most two samples (an
/// eighth of the limit) late.
struct TunnelWatch {
    idle: Duration,
    every: Duration,
    /// The latest sample that found activity (or the start).
    last: std::time::Instant,
}

impl TunnelWatch {
    fn new(idle: Duration, now: std::time::Instant) -> Self {
        TunnelWatch {
            idle,
            every: (idle / 16).max(Duration::from_millis(1)),
            last: now,
        }
    }

    /// How long to wait between samples.
    fn every(&self) -> Duration {
        self.every
    }

    /// Take a sample at `now`: `active` is whether anything moved since the
    /// previous one. True once the tunnel has been idle for its limit.
    fn idle_out(&mut self, active: bool, now: std::time::Instant) -> bool {
        if active {
            self.last = now;
            return false;
        }
        now.saturating_duration_since(self.last) >= self.idle
    }
}

/// Outcome of resolving + validating a target before connecting.
enum AcquireErr {
    /// Blocked by SSRF (resolved to a private/internal IP — rebinding), or
    /// refused by the parent proxy; the reason is logged.
    Blocked(&'static str),
    /// DNS failure or connect failure (which one, for the log).
    Failed(&'static str),
}

/// At most this many resolved addresses are tried for one connection, so a
/// host with many dead addresses cannot multiply the connect timeout without
/// bound.
const MAX_CONNECT_ATTEMPTS: usize = 3;

/// Resolve a target to its connectable addresses, applying DNS-rebinding
/// validation to ALL resolved IPs (one private address blocks the lot). Literal-IP targets skip the resolver (and
/// were already vetted by `is_blocked_target` upstream); hostnames go through
/// the shared `DnsClient` (Mode 1 upstream forwarder or Mode 2/3 OS-resolver
/// wrapper) and every returned IP is checked.
async fn resolve_target(
    host: &str,
    port: u16,
    security: &SecurityConfig,
    dns_client: &Arc<crate::dns::DnsClient>,
) -> Result<Vec<SocketAddr>, AcquireErr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        // Defense in depth: run the literal IP through the same SSRF gate as
        // resolved hostnames. Callers do gate via `is_blocked_target` first,
        // but that invariant is implicit — if a future caller wires into
        // resolve_target directly, this keeps literal-IP SSRF (including the
        // ::ffff:x.x.x.x mapped form) from slipping through.
        let addr = SocketAddr::new(ip, port);
        if resolved_addrs_blocked(&[addr], security).is_some() {
            return Err(AcquireErr::Blocked(REBINDING));
        }
        return Ok(vec![addr]);
    }
    // `resolve_anywhere`, not `resolve`: io_uring workers are not tokio threads.
    // Separate "the name has no address" (NXDOMAIN/NODATA — the client asked
    // for a name that doesn't resolve) from "the resolver failed" (timeout /
    // SERVFAIL — a DNS problem), so the log tells an operator which it was.
    let ips = dns_client.resolve_anywhere(host).await.map_err(|e| {
        AcquireErr::Failed(match e {
            crate::error::DnsError::NoAddress => "DNS name not found (NXDOMAIN)",
            _ => "DNS lookup failed",
        })
    })?;
    if ips.is_empty() {
        return Err(AcquireErr::Failed("DNS lookup returned no addresses"));
    }
    let addrs: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if resolved_addrs_blocked(&addrs, security).is_some() {
        return Err(AcquireErr::Blocked(REBINDING));
    }
    Ok(addrs)
}

/// Resolve + validate + connect a fresh upstream for a target. The returned
/// `Instant` is the connection's creation time (for pool lifetime tracking).
async fn connect_fresh<K: Connect>(
    connector: &K,
    target: &Target,
    security: &SecurityConfig,
    dns_client: &Arc<crate::dns::DnsClient>,
) -> Result<(K::Conn, std::time::Instant), AcquireErr> {
    let (conn, created_at, early) = open_upstream(connector, target, security, dns_client).await?;
    // Only a CONNECT tunnel can pass on bytes the far end sent unasked;
    // before an HTTP request they could only be mistaken for its response.
    if !early.is_empty() {
        return Err(AcquireErr::Failed(
            "parent proxy sent data before the request",
        ));
    }
    Ok((conn, created_at))
}

/// Open a connection to `target`: directly, or through the parent proxy when
/// `proxy.upstream_proxy` is set. Also returns the bytes that arrived with
/// the parent's reply (an SSH server's banner can come in the same read).
async fn open_upstream<K: Connect>(
    connector: &K,
    target: &Target,
    security: &SecurityConfig,
    dns_client: &Arc<crate::dns::DnsClient>,
) -> Result<(K::Conn, std::time::Instant, BytesMut), AcquireErr> {
    // Private addresses (loopback, the LAN) are reached directly even with a
    // parent proxy, as the welcome page's PAC file does: the parent could not
    // reach this host's loopback, and is not the way to the local network.
    // Only literal IPs: a hostname is resolved by the parent.
    let private_literal = target
        .host
        .parse::<IpAddr>()
        .is_ok_and(|ip| is_private_ip(&ip));
    let parent = connector.upstream_proxy().filter(|_| !private_literal);
    let Some(parent) = parent else {
        // The addresses were validated as a set, and it is these addresses
        // that are connected to — no second resolution a rebinding answer
        // could exploit. If the first is unreachable the next is tried: a
        // host that publishes several addresses stays reachable when one of
        // them is down.
        let addrs = resolve_target(&target.host, target.port, security, dns_client).await?;
        let (conn, created_at) = connect_first_reachable(connector, addrs).await?;
        return Ok((conn, created_at, BytesMut::new()));
    };
    // Through a parent the hostname is resolved there, not here (this host
    // may have no DNS of its own), so the rebinding check on resolved
    // addresses is the parent's. A literal IP is still checked here.
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        if resolved_addrs_blocked(&[SocketAddr::new(ip, target.port)], security).is_some() {
            return Err(AcquireErr::Blocked(REBINDING));
        }
    }
    let (mut conn, created_at) = connect_first_reachable(connector, vec![parent]).await?;
    // The parent opens its own connection to the target before it answers,
    // within its own connect timeout: allow for that and a little more.
    let wait = connector.connect_timeout().map(|t| t * 2);
    let early = parent_connect(&mut conn, target, wait).await?;
    Ok((conn, created_at, early))
}

/// Largest reply head accepted from a parent proxy.
const PARENT_REPLY_MAX: usize = 16 * 1024;

/// Ask the parent proxy on `conn` for a tunnel to `target` and wait for its
/// reply, within `wait`. Returns the bytes after the reply head. A 403 from
/// the parent is a block (the client gets a 403 too); anything else but a
/// 2xx is a failed connection.
async fn parent_connect<C: ProxyIo>(
    conn: &mut C,
    target: &Target,
    wait: Option<Duration>,
) -> Result<BytesMut, AcquireErr> {
    let authority = if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let exchange = async {
        conn.write_all(request.as_bytes()).await.ok()?;
        let mut acc = BytesMut::with_capacity(1024);
        loop {
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut reply = httparse::Response::new(&mut headers);
            match reply.parse(&acc) {
                Ok(httparse::Status::Complete(head_len)) => {
                    let code = reply.code?;
                    return Some((code, acc.split_off(head_len)));
                }
                Ok(httparse::Status::Partial) if acc.len() < PARENT_REPLY_MAX => {}
                _ => return None,
            }
            if conn.read_append(&mut acc).await.ok()? == 0 {
                return None;
            }
        }
    };
    let answered = match wait {
        Some(wait) => C::timeout(wait, exchange).await.flatten(),
        None => exchange.await,
    };
    match answered {
        Some((200..=299, early)) => Ok(early),
        Some((403, _)) => Err(AcquireErr::Blocked(PARENT_REFUSED)),
        Some(_) => Err(AcquireErr::Failed("parent proxy refused the tunnel")),
        None => Err(AcquireErr::Failed("no reply from the parent proxy")),
    }
}

/// Connect to the first of `addrs` that accepts, trying at most
/// `MAX_CONNECT_ATTEMPTS` of them, all within the connector's
/// `connect_timeout` in total.
///
/// Each address used to get the whole timeout, so a host with three dead
/// addresses held the request for three times the configured limit. Now
/// every attempt but the last gets half of what is left (as curl does): a
/// dead first address can't use up the budget, and the last one tried gets
/// all that remains.
async fn connect_first_reachable<K: Connect>(
    connector: &K,
    addrs: Vec<SocketAddr>,
) -> Result<(K::Conn, std::time::Instant), AcquireErr> {
    let deadline = connector
        .connect_timeout()
        .map(|budget| std::time::Instant::now() + budget);
    let tries = addrs.len().min(MAX_CONNECT_ATTEMPTS);
    for (i, addr) in addrs.into_iter().take(tries).enumerate() {
        let attempt = connector.connect(addr);
        let connected = match deadline {
            None => attempt.await.ok(),
            Some(at) => {
                let left = at.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let slice = if i + 1 < tries { left / 2 } else { left };
                <K::Conn as ProxyIo>::timeout(slice, attempt)
                    .await
                    .and_then(Result::ok)
            }
        };
        if let Some(conn) = connected {
            crate::platform::outbound_block::upstream_succeeded();
            return Ok((conn, std::time::Instant::now()));
        }
    }
    crate::platform::outbound_block::upstream_failed();
    Err(AcquireErr::Failed("connect failed"))
}

// Minimal fixed error responses (the proxy never builds arbitrary responses).
const RESP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_504: &[u8] =
    b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// The reply that opens a CONNECT tunnel. HTTP/1.0 on purpose: Apple's
/// `nc -X connect` (the welcome page's SSH instruction on macOS) accepts only
/// an `HTTP/1.0 200` status line and refuses every `HTTP/1.1 200` with "Proxy
/// error". curl, browsers and OpenBSD netcat take either version, and the
/// reply has no headers or body for the version to change.
const CONNECT_OK: &[u8] = b"HTTP/1.0 200 Connection established\r\n\r\n";
const CONTINUE_100: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const RESP_413: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Per-worker idle-connection pool keyed by (host, port). Lock-free: the engine
/// is thread-per-core, so a worker's tasks never run truly concurrently — an
/// `Rc<RefCell<_>>` is sufficient (no Mutex like the tokio/work-stealing pool).
/// Holds only *idle* connections; in-use ones are checked out by their task.
/// Bounded per-host and in total; over-cap check-ins are dropped (closed).
struct Pooled<C> {
    conn: C,
    created_at: std::time::Instant,
    idle_since: std::time::Instant,
}

pub struct ConnPool<C> {
    idle: HashMap<(String, u16), Vec<Pooled<C>>>,
    max_per_host: usize,
    max_total: usize,
    total: usize,
    /// Max time a connection may sit idle in the pool; zero = unlimited.
    idle_timeout: Duration,
    /// Max total age of a connection since creation; zero = unlimited.
    max_lifetime: Duration,
}

impl<C> ConnPool<C> {
    pub fn new(
        max_per_host: usize,
        max_total: usize,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Self {
        ConnPool {
            idle: HashMap::new(),
            max_per_host,
            max_total,
            total: 0,
            idle_timeout,
            max_lifetime,
        }
    }

    /// Take a live idle connection for the target, returning it with its
    /// original `created_at` (so lifetime keeps counting). Expired entries are
    /// dropped (closed) while searching.
    fn checkout(&mut self, host: &str, port: u16) -> Option<(C, std::time::Instant)> {
        let now = std::time::Instant::now();
        let (idle_to, life) = (self.idle_timeout, self.max_lifetime);
        let mut removed = 0usize;
        let mut found = None;
        if let Some(bucket) = self.idle.get_mut(&(host.to_string(), port)) {
            while let Some(p) = bucket.pop() {
                removed += 1;
                let expired = (!idle_to.is_zero() && now.duration_since(p.idle_since) > idle_to)
                    || (!life.is_zero() && now.duration_since(p.created_at) > life);
                if !expired {
                    found = Some((p.conn, p.created_at));
                    break;
                }
                // else: expired — dropped (closed)
            }
        }
        self.total -= removed;
        found
    }

    /// Return a (healthy) connection to the pool with its `created_at`, honoring
    /// the caps. Resets the idle clock.
    fn checkin(&mut self, host: String, port: u16, conn: C, created_at: std::time::Instant) {
        if self.total >= self.max_total {
            return; // global cap: drop (close)
        }
        // Don't pool a connection already past its lifetime.
        if !self.max_lifetime.is_zero()
            && std::time::Instant::now().duration_since(created_at) > self.max_lifetime
        {
            return;
        }
        let bucket = self.idle.entry((host, port)).or_default();
        if bucket.len() < self.max_per_host {
            bucket.push(Pooled {
                conn,
                created_at,
                idle_since: std::time::Instant::now(),
            });
            self.total += 1;
        }
        // else per-host cap: drop (close)
    }

    /// Drop (close) every idle connection that is past its idle timeout or
    /// lifetime, and forget hosts left with none. `checkout` only expires
    /// entries for the host being asked for, so without this a connection to
    /// a host that is never visited again would stay open and keep counting
    /// against `max_total`. Returns how many were closed.
    fn sweep(&mut self, now: std::time::Instant) -> usize {
        let (idle_to, life) = (self.idle_timeout, self.max_lifetime);
        let mut removed = 0usize;
        self.idle.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|p| {
                let expired = (!idle_to.is_zero() && now.duration_since(p.idle_since) > idle_to)
                    || (!life.is_zero() && now.duration_since(p.created_at) > life);
                !expired
            });
            removed += before - bucket.len();
            !bucket.is_empty()
        });
        self.total -= removed;
        removed
    }
}

/// How often a worker sweeps its pool: half the shortest configured expiry,
/// kept between 1 and 30 seconds. `None` when connections never expire.
fn pool_sweep_interval(idle_timeout: Duration, max_lifetime: Duration) -> Option<Duration> {
    let shortest = [idle_timeout, max_lifetime]
        .into_iter()
        .filter(|d| !d.is_zero())
        .min()?;
    Some((shortest / 2).clamp(Duration::from_secs(1), Duration::from_secs(30)))
}

/// One worker's share of the configured pool-wide connection cap. Each worker
/// owns its own pool, so handing every worker the full cap would let the
/// process hold `workers` times the configured total.
fn per_worker_pool_cap(max_total: usize, workers: usize) -> usize {
    (max_total / workers.max(1)).max(1)
}

/// Shared per-worker pool handle.
pub type SharedPool<C> = Rc<RefCell<ConnPool<C>>>;

/// Build a fresh per-worker pool handle with the configured caps + TTLs.
fn new_pool<C>(
    max_per_host: usize,
    max_total: usize,
    idle_timeout: Duration,
    max_lifetime: Duration,
) -> SharedPool<C> {
    Rc::new(RefCell::new(ConnPool::new(
        max_per_host,
        max_total,
        idle_timeout,
        max_lifetime,
    )))
}

/// Longest spent writing a refusal or error response (403, 429, 502, ...)
/// to a client.
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Sent when a client already holds `max_connections_per_client` connections.
const RESP_429_CLIENT_CONNS: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\
Connection: close\r\nRetry-After: 1\r\n\r\n";

/// Admission state shared by every worker: the per-IP rate limiter, the
/// connection counts (in total and per client), and the throttles for the
/// "not in the allowlist" and "connection refused" log lines.
pub struct Admission {
    limiter: Mutex<RateLimiter>,
    conns: AtomicUsize,
    per_client: Mutex<HashMap<IpAddr, usize>>,
    dropped: DropLog,
    /// A client at its limit retries at once, and every refusal wrote its
    /// own WARN line: one line per minute per client and kind of refusal.
    refused: LogThrottle,
}

impl Admission {
    pub fn new(rate_limit: RateLimitConfig) -> Arc<Self> {
        Arc::new(Admission {
            limiter: Mutex::new(RateLimiter::new(rate_limit)),
            conns: AtomicUsize::new(0),
            per_client: Mutex::new(HashMap::new()),
            dropped: DropLog::default(),
            refused: LogThrottle::new(crate::dns::log_throttle::INTERVAL),
        })
    }

    /// Whether to log a refusal of this kind for `peer` now; if so, how many
    /// were refused without a line since the last one.
    fn refusal_to_log(
        &self,
        kind: &'static str,
        peer: IpAddr,
        now: std::time::Instant,
    ) -> Option<u64> {
        self.refused.allow_at(kind, peer, now)
    }

    /// Connections currently admitted (and not yet finished).
    #[cfg(test)]
    fn open(&self) -> usize {
        self.conns.load(Ordering::Acquire)
    }
}

/// Outcome of admission control. `Reject(_)` carries the response bytes the
/// caller should write to the socket before closing it — distinguishing
/// rate-limit (429 + Retry-After) and capacity (503 + Retry-After) so the
/// client knows what to do. Allowlist rejections are silent on purpose:
/// unauthorized sources get no protocol-level signal back.
pub enum AdmitDecision {
    /// Accept the connection. The guard holds its slots (in total and for
    /// its client); keep it until the connection is finished.
    Allowed(ConnGuard),
    /// Reject without sending anything (allowlist).
    SilentDrop,
    /// Reject and send these bytes to the socket before closing.
    Reject(&'static [u8]),
}

/// Admission control for a new client connection, shared by both runners:
/// source-IP allowlist, global connection cap, per-client connection cap,
/// per-IP rate limit (checked once per connection, not per request).
fn admit(cfg: &EngineConfig, adm: &Arc<Admission>, peer: IpAddr) -> AdmitDecision {
    admit_at(cfg, adm, peer, std::time::Instant::now())
}

/// Log a refused connection; `suppressed` is how many such refusals of
/// this client were not logged since the previous line.
fn warn_refused(setting: &'static str, peer: IpAddr, limit: usize, held: usize, suppressed: u64) {
    if suppressed > 0 {
        warn!(client = %peer, limit, held, suppressed, "Connection refused: {setting} reached");
    } else {
        warn!(client = %peer, limit, held, "Connection refused: {setting} reached");
    }
}

fn admit_at(
    cfg: &EngineConfig,
    adm: &Arc<Admission>,
    peer: IpAddr,
    now: std::time::Instant,
) -> AdmitDecision {
    let allow = &cfg.security.allowed_source_ips;
    if !allow.is_empty() && !is_source_ip_allowed(&peer, allow) {
        // Anyone who can reach the port can trigger this, as fast as they
        // can connect, so it is logged once a minute per address at most.
        if let Some(suppressed) = adm.dropped.should_log(peer, now) {
            if suppressed > 0 {
                // `suppressed`: drops from this address not logged since
                // the previous line.
                info!(client = %peer, suppressed, "Connection dropped: source address not in allowed_source_ips");
            } else {
                info!(client = %peer, "Connection dropped: source address not in allowed_source_ips");
            }
        }
        return AdmitDecision::SilentDrop;
    }
    // The same client spelled as an IPv4-mapped IPv6 address counts as one.
    let client = crate::security::normalize_ip(&peer);
    // Reserve a connection slot atomically. Previously a Relaxed load + later
    // fetch_add allowed N concurrent admits (across N worker threads) to all
    // pass the cap check before any incremented the counter — letting the
    // live count briefly reach `max + worker_count - 1`. The CAS loop below
    // makes the cap a strict ceiling and uses AcqRel ordering so the count
    // is observed consistently on weakly-ordered architectures.
    let conns = &adm.conns;
    if cfg.max_connections > 0 {
        let mut cur = conns.load(Ordering::Acquire);
        loop {
            if cur >= cfg.max_connections {
                if let Some(suppressed) = adm.refusal_to_log("max_connections", client, now) {
                    warn_refused(
                        "max_connections",
                        peer,
                        cfg.max_connections,
                        cur,
                        suppressed,
                    );
                }
                return AdmitDecision::Reject(crate::helpers::ACCEPT_CAPACITY_RESP);
            }
            match conns.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,                  // slot reserved
                Err(observed) => cur = observed, // someone else moved it; retry
            }
        }
    } else {
        // Unlimited: still need to track the count (ConnGuard decrements on
        // task end, and we may use it for observability), but no cap check.
        conns.fetch_add(1, Ordering::AcqRel);
    }
    // From here on, returning without the guard gives the slot back.
    let mut guard = ConnGuard {
        adm: Arc::clone(adm),
        client: None,
    };

    // The global cap alone let one client hold every slot (idle CONNECT
    // tunnels cost it nothing), locking everyone else out with 503s.
    //
    // An IPv6 client is counted by its /64 when `ipv6_subnet_rate_limit` is
    // on, as the rate limiter counts it: a host normally owns a whole /64 and
    // can take a fresh address for every connection.
    let cap_key =
        crate::security::normalize_ip_for_rate_limit(client, cfg.rate_limit.ipv6_subnet_rate_limit);
    let limit = cfg.max_connections_per_client;
    let setting = "max_connections_per_client";
    {
        let mut per_client = adm
            .per_client
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let held = per_client.entry(cap_key).or_insert(0);
        if limit > 0 && *held >= limit {
            let holding = *held;
            if holding == 0 {
                per_client.remove(&cap_key);
            }
            drop(per_client);
            if let Some(suppressed) = adm.refusal_to_log(setting, client, now) {
                warn_refused(setting, peer, limit, holding, suppressed);
            }
            return AdmitDecision::Reject(RESP_429_CLIENT_CONNS);
        }
        *held += 1;
    }
    guard.client = Some(cap_key);

    // Rate-limit check AFTER the slots are reserved; the guard gives them back
    // if it rejects. (Order: cap before limiter keeps capacity rejection
    // cheaper than per-IP lookup.) A panic elsewhere while holding the lock
    // must not take every worker's accept loop down with it: the limiter's
    // table is still usable.
    let allowed = adm
        .limiter
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_allowed(peer);
    if !allowed {
        match adm.refusal_to_log("rate_limit", client, now) {
            Some(0) => warn!(client = %peer, "Connection refused: rate limit exceeded"),
            Some(suppressed) => {
                warn!(client = %peer, suppressed, "Connection refused: rate limit exceeded")
            }
            None => {}
        }
        return AdmitDecision::Reject(crate::helpers::ACCEPT_RATELIMIT_RESP);
    }
    AdmitDecision::Allowed(guard)
}

/// How often the "not in the allowlist" line is logged per address at most.
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Addresses whose dropped connections are being counted. A flood from more
/// addresses than this within one interval is not reported per address.
const DROP_LOG_MAX_ADDRESSES: usize = 4096;

/// Throttles the log line for connections from outside the allowlist: the
/// first one from an address is logged, later ones within the interval are
/// only counted, and the count is reported with the next line logged for
/// that address. Without it a connect loop from any reachable host wrote a
/// line per connection, enough to fill a disk.
#[derive(Default)]
struct DropLog {
    seen: Mutex<HashMap<IpAddr, (std::time::Instant, u64)>>,
}

impl DropLog {
    /// Whether to log a dropped connection from `peer` now; if so, how many
    /// were dropped without a log line since the last one.
    fn should_log(&self, peer: IpAddr, now: std::time::Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((last, suppressed)) = seen.get_mut(&peer) {
            if now.duration_since(*last) < DROP_LOG_INTERVAL {
                *suppressed += 1;
                return None;
            }
            let reported = *suppressed;
            *last = now;
            *suppressed = 0;
            return Some(reported);
        }
        if seen.len() >= DROP_LOG_MAX_ADDRESSES {
            seen.retain(|_, (last, _)| now.duration_since(*last) < DROP_LOG_INTERVAL);
            if seen.len() >= DROP_LOG_MAX_ADDRESSES {
                return None;
            }
        }
        seen.insert(peer, (now, 0));
        Some(0)
    }

    /// Forget addresses that have been quiet for a whole interval. Their
    /// uncounted drops, if any, are lost; the next one is logged afresh.
    fn cleanup(&self, now: std::time::Instant) {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.retain(|_, (last, _)| now.duration_since(*last) < DROP_LOG_INTERVAL);
    }
}

/// Pause before the next accept after `consecutive` failed ones. Accept can
/// fail persistently — most often when the process is out of file
/// descriptors — and retrying at once turned that into a loop burning a whole
/// CPU core. Grows to half a second, which is short enough not to matter when
/// the condition clears.
fn accept_error_backoff(consecutive: u32) -> Duration {
    Duration::from_millis((u64::from(consecutive) * 10).min(500))
}

/// Report an accept failure: the first of a run, then every hundredth.
fn log_accept_error(error: &std::io::Error, consecutive: u32) {
    if consecutive == 1 || consecutive.is_multiple_of(100) {
        warn!(error = %error, consecutive, "Accepting a connection failed");
    }
}

/// Periodically drop rate-limiter records that have aged out of the window,
/// and forget quiet addresses in the drop-log throttle. Without this an
/// address stays in the table until it is evicted for space, so the table
/// only ever grows to its cap.
fn spawn_admission_cleanup(adm: Arc<Admission>) {
    let _ = std::thread::Builder::new()
        .name("rate-limit-cleanup".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            adm.limiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .cleanup();
            adm.dropped.cleanup(std::time::Instant::now());
            adm.refused.cleanup();
        });
}

/// Holds an admitted connection's slots, in total and for its client, and
/// gives them back when the connection task ends.
pub struct ConnGuard {
    adm: Arc<Admission>,
    /// The client whose count this connection is in, once it has been added.
    client: Option<IpAddr>,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(client) = self.client {
            let mut per_client = self
                .adm
                .per_client
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(held) = per_client.get_mut(&client) {
                *held -= 1;
                if *held == 0 {
                    per_client.remove(&client);
                }
            }
        }
        self.adm.conns.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Forward-proxy hot loop, written once for every runtime. Per request: frame it,
/// rewrite absolute-form -> origin-form (hop-by-hop stripped, XFF added), run the
/// SSRF checks (blocklist/ports/literal-IP via `is_blocked_target`, plus
/// DNS-rebinding on resolved IPs), then connect/reuse the upstream (per-host
/// pool) and relay. CONNECT requests are tunneled. Enforces the per-connection
/// request cap; the connect timeout lives in the connector.
pub async fn proxy_forward<K: Connect>(
    mut client: K::Conn,
    connector: K,
    cfg: Arc<EngineConfig>,
    client_ip: IpAddr,
    pool: SharedPool<K::Conn>,
) {
    let security = &cfg.security;
    let dns_client = &cfg.dns_client;
    let mut req_acc: BytesMut = BytesMut::with_capacity(512);
    // Fast 1-slot reuse for consecutive same-target requests on this client
    // connection — avoids touching the shared pool in the common case.
    let mut current: Option<Held<K::Conn>> = None;
    let mut served: u32 = 0;
    // Header-read (slowloris) timeout + request body-size limit from config.
    let head_timeout = (!cfg.header_read_timeout.is_zero()).then_some(cfg.header_read_timeout);
    let max_body = cfg.max_request_body_bytes;
    let read_timeout = (!cfg.upstream_read_timeout.is_zero()).then_some(cfg.upstream_read_timeout);
    let client_timeout = (!cfg.client_idle_timeout.is_zero()).then_some(cfg.client_idle_timeout);
    let tunnel_idle = (!cfg.tunnel_idle_timeout.is_zero()).then_some(cfg.tunnel_idle_timeout);
    // The address this connection reached Bunker on, for the welcome page:
    // read once, when a request first needs it. Reading it per request was a
    // system call on every request to an IP-address URL.
    let mut local_addr: Option<Option<SocketAddr>> = None;
    // Where response heads are rewritten for the client (`relay_response`):
    // one buffer for the life of the connection.
    let mut head_scratch: Vec<u8> = Vec::new();

    loop {
        // Read the head and — unless the body is large — the whole request.
        // Parse-once: the head's metadata is handed to
        // rewrite_forward_with_metadata, which then skips its own httparse call.
        let RequestRead {
            bytes: req,
            meta,
            rest,
        } = match read_request(
            &mut client,
            &mut req_acc,
            head_timeout,
            client_timeout,
            max_body,
            STREAM_BODY_ABOVE,
        )
        .await
        {
            Ok(x) => x,
            Err(RelayErr::TooLarge) => {
                warn!(client = %client_ip, limit = max_body, "Request body over the size limit");
                reply(&mut client, RESP_413).await;
                break;
            }
            Err(RelayErr::Malformed) => {
                warn!(client = %client_ip, "Malformed request rejected (bad head or body framing)");
                reply(&mut client, RESP_400).await;
                break;
            }
            Err(RelayErr::TlsHandshake) => {
                // An HTTP 400 means nothing to a TLS client: just close.
                debug!(client = %client_ip, "TLS handshake on the plain-HTTP port; closed");
                break;
            }
            Err(RelayErr::Closed) => break, // EOF / slowloris timeout / stalled upload
        };
        // Per-connection request cap: the request that reaches it is still
        // served, and the connection is closed after its response. (Answering
        // the next request with an error instead would fail a request from a
        // client that did nothing wrong but reuse its connection.)
        served += 1;
        // The client's own wish counts too: `Connection: close`, or HTTP/1.0
        // (whose connections close after each response unless it asks for
        // keep-alive; keeping them open is not worth the corner cases).
        let last_request = (cfg.max_requests_per_conn > 0 && served >= cfg.max_requests_per_conn)
            || meta.version == 0
            || asks_to_close(&req, &meta);
        // A request addressed to Bunker itself gets the welcome page instead
        // of being proxied (to Bunker again, or refused). CONNECT never does.
        if let Some((welcome, visit)) = cfg.welcome.as_ref().and_then(|w| {
            let visit = welcome::classify_request(&req, &meta, w.listen_port, || {
                *local_addr.get_or_insert_with(|| client.local_addr())
            })?;
            Some((w, visit))
        }) {
            if cfg.log_requests {
                debug!(client = %client_ip, page = ?visit.page, "Welcome page");
            }
            // A body still to come is not read; the connection ends instead.
            let close = last_request || !matches!(rest, BodyRest::Complete);
            let response = welcome::respond(&visit, welcome, close);
            if write_client(&mut client, &response, client_timeout)
                .await
                .is_err()
                || close
            {
                break;
            }
            continue;
        }
        let forwarded_for = cfg.forwarded_for.then_some(client_ip);
        let (target, head, body) =
            match rewrite_forward_with_metadata(&req, forwarded_for, Some(&meta)) {
                Ok(x) => x,
                Err(ForwardError::IsConnect)
                    if !matches!(rest, BodyRest::Complete) || req.len() > meta.head_end =>
                {
                    // A CONNECT announcing a body is not a tunnel request. (A
                    // small one used to be read and silently dropped.)
                    warn!(client = %client_ip, "CONNECT with a request body rejected");
                    reply(&mut client, RESP_400).await;
                    break;
                }
                Err(ForwardError::IsConnect) => {
                    // CONNECT tunnel: validate target, connect, 200, then pump bytes.
                    let Some(target) = parse_connect_target(&req) else {
                        warn!(client = %client_ip, "CONNECT without a valid host:port");
                        reply(&mut client, RESP_400).await;
                        break;
                    };
                    if let Some(reason) =
                        is_blocked_target(&target.host, Some(target.port), security)
                    {
                        log_blocked(client_ip, &target, reason);
                        reply(&mut client, RESP_403).await;
                        break;
                    }
                    if cfg.log_requests {
                        // Per-request lines are DEBUG so the default INFO
                        // level stays quiet under normal traffic.
                        debug!(
                            client = %client_ip,
                            target = %format_args!("{}:{}", target.host, target.port),
                            "CONNECT tunnel"
                        );
                    }
                    // Release any pooled HTTP upstream we were holding.
                    if let Some(held) = current.take() {
                        park(&pool, held);
                    }
                    // Resolve + validate (rebinding) + connect to the tunnel target.
                    let (mut upstream, early) =
                        match open_upstream(&connector, &target, security, dns_client).await {
                            // A tunnel connection isn't pooled; created_at is unused.
                            Ok((c, _, early)) => (c, early),
                            Err(AcquireErr::Blocked(reason)) => {
                                log_blocked(client_ip, &target, reason);
                                reply(&mut client, RESP_403).await;
                                break;
                            }
                            Err(AcquireErr::Failed(why)) => {
                                log_upstream_failure(client_ip, &target, why);
                                reply(&mut client, RESP_502).await;
                                break;
                            }
                        };
                    if write_client(&mut client, CONNECT_OK, client_timeout)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    // Bytes the target sent with the parent proxy's reply.
                    if !early.is_empty()
                        && write_client(&mut client, &early, client_timeout)
                            .await
                            .is_err()
                    {
                        break;
                    }
                    // Forward any bytes the client pipelined after the CONNECT head
                    // (e.g. an eager TLS ClientHello) before starting the pump.
                    if !req_acc.is_empty()
                        && write_client(&mut upstream, &req_acc, read_timeout)
                            .await
                            .is_err()
                    {
                        break;
                    }
                    K::tunnel(client, upstream, tunnel_idle).await; // consumes both
                    return;
                }
                Err(e) => {
                    let reason = match e {
                        ForwardError::HttpsNotTunnelled => {
                            "https:// URL in a plain request (HTTPS needs CONNECT)"
                        }
                        ForwardError::NoTarget => "no target host",
                        ForwardError::Userinfo => "user name or password in the URL",
                        _ => "malformed request",
                    };
                    warn!(client = %client_ip, reason, "Request rejected");
                    reply(&mut client, RESP_400).await;
                    break;
                }
            };
        // SSRF: blocklist / port allowlist / literal private-IP.
        if let Some(reason) = is_blocked_target(&target.host, Some(target.port), security) {
            log_blocked(client_ip, &target, reason);
            reply(&mut client, RESP_403).await;
            break;
        }
        if cfg.log_requests {
            // DEBUG, like the CONNECT line above.
            debug!(
                client = %client_ip,
                host = %target.host,
                port = target.port,
                "HTTP forward"
            );
        }

        // What the response framing and the retry policy need to know about
        // the request. `head` is the rewritten head, so it starts with the method.
        let method = head.split(|&b| b == b' ').next().unwrap_or(&[]);
        let head_request = method == b"HEAD";
        let idempotent = is_idempotent_method(method);
        // 1xx interim responses are forwarded, except to HTTP/1.0 clients,
        // which don't know them (RFC 7231 §6.2). And except the origin's
        // `100 Continue` when the client sent `Expect: 100-continue`: the
        // proxy answers that itself (`read_request`), so the origin's would
        // be a second one; or the body came along with the head, and the
        // client needs none.
        let interim = Interim {
            forward: meta.version != 0,
            drop_continue: request_header_has_token(&req, &meta, b"expect", b"100-continue"),
        };
        // A body still on its way from the client can be sent only once, so
        // such a request is treated like a non-idempotent one below: it gets
        // a fresh connection and is never replayed.
        let streaming = !matches!(rest, BodyRest::Complete);
        let idempotent = idempotent && !streaming;

        // Acquire an upstream for this target: fast 1-slot, else pool, else
        // resolve+validate+connect. `reused` => might be a stale keep-alive.
        //
        // Non-idempotent requests (POST, PATCH, ...) always get a fresh
        // connection: if a reused keep-alive turned out to be dead we could
        // not tell whether the origin had already acted on the request, so we
        // could neither retry it safely nor avoid a spurious 502.
        //
        // A connection with anything to read before it has been asked is out
        // of step with us (see `ProxyIo::stale`) and is never reused. It is
        // checked once and, if stale, dropped here: a second check (`park`)
        // could miss what the first one consumed.
        let reusable = match current.take() {
            Some(held) if idempotent && held.target == target => {
                (!held.conn.stale()).then_some(held)
            }
            held => {
                if let Some(held) = held {
                    park(&pool, held);
                }
                None
            }
        };
        let acquired = match reusable {
            Some(held) => Ok((held.conn, held.created_at, true, held.shareable)),
            None => {
                let fresh = if idempotent {
                    acquire(&connector, &pool, &target, security, dns_client).await
                } else {
                    connect_fresh(&connector, &target, security, dns_client)
                        .await
                        .map(|(c, created_at)| (c, created_at, false))
                };
                // Anything from the pool was shareable when it went in.
                fresh.map(|(c, created_at, reused)| (c, created_at, reused, true))
            }
        };
        let (mut conn, mut created_at, reused, mut shareable) = match acquired {
            Ok(acquired) => acquired,
            Err(AcquireErr::Blocked(reason)) => {
                log_blocked(client_ip, &target, reason);
                reply(&mut client, RESP_403).await;
                break;
            }
            Err(AcquireErr::Failed(why)) => {
                log_upstream_failure(client_ip, &target, why);
                reply(&mut client, RESP_502).await;
                break;
            }
        };

        // Send the request and wait for the response head. Retry once on a
        // fresh connection only when it is safe: the connection was a reused
        // keep-alive, the request is idempotent, and the upstream closed
        // without sending a single response byte (the signature of a stale
        // idle connection). Anything else — a reset mid-head, an unparseable
        // response, a timeout — is an error response, never a replay.
        let started = if streaming {
            // Head and the part of the body in hand, then the rest of the
            // body as the client sends it, then the response head.
            let sent = match send_request(&mut conn, &head, &body, read_timeout).await {
                Ok(()) => {
                    pump_request_body(
                        &mut client,
                        &mut conn,
                        &mut req_acc,
                        rest,
                        max_body,
                        client_timeout,
                        read_timeout,
                    )
                    .await
                }
                Err(failed) => Err(PumpErr::Upstream {
                    timed_out: failed.timed_out,
                }),
            };
            match sent {
                Ok(()) => read_response_head(&mut conn, head_request, interim, read_timeout).await,
                Err(PumpErr::Upstream { timed_out }) => Err(RoundtripFailed {
                    retryable: false,
                    timed_out,
                }),
                Err(PumpErr::TooLarge) => {
                    warn!(client = %client_ip, limit = max_body, "Request body over the size limit");
                    reply(&mut client, RESP_413).await;
                    break;
                }
                Err(PumpErr::Malformed) => {
                    warn!(client = %client_ip, "Malformed request rejected (bad body framing)");
                    reply(&mut client, RESP_400).await;
                    break;
                }
                // The client went away or stalled mid-upload: nobody to answer.
                Err(PumpErr::ClientGone) => break,
            }
        } else {
            match begin_roundtrip(&mut conn, &head, &body, head_request, interim, read_timeout)
                .await
            {
                Ok(r) => Ok(r),
                Err(failed) if reused && idempotent && failed.retryable => {
                    match connect_fresh(&connector, &target, security, dns_client).await {
                        Ok((fresh, fresh_ca)) => {
                            conn = fresh;
                            created_at = fresh_ca;
                            shareable = true;
                            begin_roundtrip(
                                &mut conn,
                                &head,
                                &body,
                                head_request,
                                interim,
                                read_timeout,
                            )
                            .await
                        }
                        Err(_) => Err(failed),
                    }
                }
                Err(failed) => Err(failed),
            }
        };
        let started = match started {
            Ok(r) => r,
            Err(failed) => {
                let (status, why) = if failed.timed_out {
                    (RESP_504, "no response within the read timeout")
                } else {
                    (RESP_502, "no valid response")
                };
                log_upstream_failure(client_ip, &target, why);
                reply(&mut client, status).await;
                break;
            }
        };

        // A 407 is about authenticating to a proxy, and the client's proxy
        // is this one, which asks for nothing: relayed, it would have the
        // client offer the origin (whoever runs it) its proxy credentials.
        if started.status == 407 {
            warn!(
                client = %client_ip,
                target = %format_args!("{}:{}", target.host, target.port),
                reason = "upstream asked for proxy authentication (407)",
                "Upstream request failed"
            );
            reply(&mut client, RESP_502).await;
            break;
        }

        // NTLM and Negotiate authenticate the connection, not the request:
        // once either has been offered or used on it, it belongs to this
        // client and is never put in the shared pool for another one.
        let request_auth = meta.headers.iter().any(|h| {
            req[h.name.clone()].eq_ignore_ascii_case(b"authorization")
                && is_connection_auth(&req[h.value.clone()])
        });
        if request_auth || started.connection_auth {
            shareable = false;
        }

        // Relay the response as it arrives. From here on the client has (or is
        // about to have) part of the response, so a failure can only be
        // signalled by closing its connection.
        let relayed = relay_response(
            &mut client,
            &mut conn,
            started,
            read_timeout,
            client_timeout,
            last_request,
            &mut head_scratch,
        )
        .await;

        // Keep the upstream for the next request (fast path) only if it can
        // carry one; otherwise it is dropped (closed) here.
        //
        // Nor after a body on a method that gives a body no meaning: an origin
        // that ignores it would read it as a request of its own (smuggled in
        // by the client), and that request's answer would be waiting for the
        // next one sent on this connection.
        let ignorable_body = matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE")
            && (streaming || !body.is_empty());
        // An HTTP/1.0 request went upstream as HTTP/1.0; the origin may well
        // close after answering it, whatever its response says.
        if relayed.upstream_reusable && !ignorable_body && meta.version != 0 {
            current = Some(Held {
                target,
                conn,
                created_at,
                shareable,
            });
        }
        if !relayed.client_open || last_request {
            break;
        }
    }

    // Return the live upstream (if any) to the pool for cross-connection reuse.
    if let Some(held) = current {
        park(&pool, held);
    }
}

/// True if a `name` header of the request lists `token` (both compared
/// case-insensitively).
fn request_header_has_token(req: &[u8], meta: &MessageMetadata, name: &[u8], token: &[u8]) -> bool {
    meta.headers
        .iter()
        .filter(|h| req[h.name.clone()].eq_ignore_ascii_case(name))
        .flat_map(|h| req[h.value.clone()].split(|&c| c == b','))
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
}

/// True if the request has `Connection: close`.
fn asks_to_close(req: &[u8], meta: &MessageMetadata) -> bool {
    request_header_has_token(req, meta, b"connection", b"close")
}

/// An upstream connection kept by a client connection for its next request.
struct Held<C> {
    target: Target,
    conn: C,
    /// When the connection was opened (for the pool's lifetime limit).
    created_at: std::time::Instant,
    /// Whether it may be handed to other clients through the pool. Not after
    /// connection-bound authentication (NTLM, Negotiate) was used on it.
    shareable: bool,
}

/// Put a held connection in the pool for other clients, or close it if it
/// must not be shared or already has something unasked to read.
fn park<C: ProxyIo>(pool: &SharedPool<C>, held: Held<C>) {
    if held.shareable && !held.conn.stale() {
        let Held {
            target,
            conn,
            created_at,
            ..
        } = held;
        pool.borrow_mut()
            .checkin(target.host, target.port, conn, created_at);
    }
}

/// Reason logged when a hostname resolved to a private/internal address.
const REBINDING: &str = "resolved to a private/internal address";

/// Reason logged when the parent proxy (`proxy.upstream_proxy`) refused the
/// target with a 403.
const PARENT_REFUSED: &str = "refused by the upstream proxy";

/// A request the security policy refused. Always logged, whatever
/// `log_requests` says: refusals are the audit trail of an egress proxy.
fn log_blocked(client: IpAddr, target: &Target, reason: &str) {
    warn!(
        client = %client,
        target = %format_args!("{}:{}", target.host, target.port),
        reason,
        "Request blocked"
    );
}

/// A request that was allowed but could not be served by the upstream.
fn log_upstream_failure(client: IpAddr, target: &Target, reason: &str) {
    // Covers failures that never reach a connect, such as a lookup that
    // could not get out either.
    crate::platform::outbound_block::upstream_failed();
    warn!(
        client = %client,
        target = %format_args!("{}:{}", target.host, target.port),
        reason,
        "Upstream request failed"
    );
}

/// Get a connection for `target`: pooled if available (reused=true), else
/// resolve+validate+connect a fresh one (reused=false). Returns the connection,
/// its creation time (for lifetime tracking), and whether it was reused.
async fn acquire<K: Connect>(
    connector: &K,
    pool: &SharedPool<K::Conn>,
    target: &Target,
    security: &SecurityConfig,
    dns_client: &Arc<crate::dns::DnsClient>,
) -> Result<(K::Conn, std::time::Instant, bool), AcquireErr> {
    // Skip (and close) connections that have something unasked to read or
    // have been closed: see `ProxyIo::stale`.
    loop {
        let Some((c, created_at)) = pool.borrow_mut().checkout(&target.host, target.port) else {
            break;
        };
        if !c.stale() {
            return Ok((c, created_at, true));
        }
    }
    connect_fresh(connector, target, security, dns_client)
        .await
        .map(|(c, created_at)| (c, created_at, false))
}

/// Methods a proxy may automatically retry (RFC 7231 §4.2.2). HTTP methods are
/// case-sensitive, so this is an exact match.
fn is_idempotent_method(method: &[u8]) -> bool {
    matches!(
        method,
        b"GET" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"TRACE"
    )
}

/// The final response head has arrived; the body (if any) is still to be
/// relayed by `relay_response`.
struct ResponseStarted {
    /// Forwarded 1xx interim responses that preceded the final one, if any.
    interim: Option<BytesMut>,
    /// Everything read so far, starting with the final response's head.
    buf: BytesMut,
    /// Length of that head.
    head: usize,
    body: ResponseBody,
    keep_alive: bool,
    status: u16,
    /// A 401 offering NTLM or Negotiate (see `framing::is_connection_auth`).
    connection_auth: bool,
}

/// A round-trip that produced no response head.
struct RoundtripFailed {
    /// The upstream closed (or the write failed) before a single response
    /// byte arrived — the only case in which the request may be replayed on
    /// another connection.
    retryable: bool,
    /// The upstream stayed silent past the read timeout (-> 504, not 502).
    timed_out: bool,
}

impl RoundtripFailed {
    const BAD_RESPONSE: Self = RoundtripFailed {
        retryable: false,
        timed_out: false,
    };
}

/// Which 1xx interim responses from the upstream are relayed to the client.
#[derive(Debug, Clone, Copy)]
struct Interim {
    /// Relay them at all (not to HTTP/1.0 clients).
    forward: bool,
    /// Except `100 Continue`, when the request carried
    /// `Expect: 100-continue`: the proxy has handled that itself.
    drop_continue: bool,
}

/// Upper bound on 1xx interim responses per request, so an upstream can't keep
/// a worker reading them forever.
const MAX_INTERIM_RESPONSES: usize = 16;

/// How much room to offer the upstream per read while relaying a body. This,
/// not the size of the response, is what bounds the proxy's memory use.
const RELAY_READ_BYTES: usize = 64 * 1024;

/// Write to the client, giving up if it accepts nothing for `limit`. Each call
/// carries at most about one read's worth of data, so this is an idle limit:
/// a client that keeps reading, however slowly, is not cut off for the size of
/// the response.
async fn write_client<C: ProxyIo>(
    client: &mut C,
    data: &[u8],
    limit: Option<Duration>,
) -> std::io::Result<()> {
    match limit {
        Some(t) => C::timeout(t, client.write_all(data))
            .await
            .unwrap_or_else(|| Err(std::io::ErrorKind::TimedOut.into())),
        None => client.write_all(data).await,
    }
}

/// A body piece up to this size is copied behind a rewritten head, so the
/// two go out as one buffer; a larger one is written alongside it (vectored).
/// Kept small: the buffer it is copied into lives as long as the connection.
const COPY_BEHIND_HEAD: usize = 4 * 1024;

/// Write the next piece of a response to the client, preceded by `lead` (a
/// rewritten head) if it has not gone out yet: both in one write.
async fn write_piece<C: ProxyIo>(
    client: &mut C,
    lead: &mut Option<&mut Vec<u8>>,
    piece: &[u8],
    limit: Option<Duration>,
) -> std::io::Result<()> {
    let Some(head) = lead.take() else {
        return write_client(client, piece, limit).await;
    };
    if piece.len() <= COPY_BEHIND_HEAD {
        head.extend_from_slice(piece);
        return write_client(client, head, limit).await;
    }
    match limit {
        Some(t) => C::timeout(t, client.write_all_vectored(head, piece))
            .await
            .unwrap_or_else(|| Err(std::io::ErrorKind::TimedOut.into())),
        None => client.write_all_vectored(head, piece).await,
    }
}

/// Send a refusal or error response, with a bounded wait: the connection is
/// closed right after, so a client that doesn't read it gets no longer.
async fn reply<C: ProxyIo>(client: &mut C, response: &[u8]) {
    let _ = write_client(client, response, Some(REJECT_WRITE_TIMEOUT)).await;
}

/// One read from the upstream, bounded by the idle timeout when one is set.
async fn read_upstream<C: ProxyIo>(
    conn: &mut C,
    acc: &mut BytesMut,
    timeout: Option<Duration>,
) -> std::io::Result<usize> {
    match timeout {
        Some(t) => conn.read_append_timeout(acc, t).await,
        None => conn.read_append(acc).await,
    }
}

/// Send one request on `conn` and read until the final response head is in.
/// Takes head and body separately so the upstream write goes out as one
/// `writev(2)` call (no head+body concatenation copy) — `write_all_vectored`
/// handles the fallback if vectored I/O isn't available on the backend.
///
/// The head is framed with the response rules of RFC 7230 §3.3.3 (see
/// `scan_response_head`): `head_request` suppresses the body, and 1xx interim
/// responses are skipped over (and kept for relaying as `interim` says).
/// Nothing is written to the client here, so a failure can still be answered
/// with an error status or, when `retryable`, a second attempt.
async fn begin_roundtrip<C: ProxyIo>(
    conn: &mut C,
    head: &Bytes,
    body: &Bytes,
    head_request: bool,
    interim: Interim,
    read_timeout: Option<Duration>,
) -> Result<ResponseStarted, RoundtripFailed> {
    send_request(conn, head, body, read_timeout).await?;
    read_response_head(conn, head_request, interim, read_timeout).await
}

/// Write a request head and the body bytes in hand to the upstream.
async fn send_request<C: ProxyIo>(
    conn: &mut C,
    head: &Bytes,
    body: &Bytes,
    read_timeout: Option<Duration>,
) -> Result<(), RoundtripFailed> {
    // An upstream that accepts the connection but stops taking the request is
    // as stuck as one that never answers, so the same limit covers the send.
    let sent = match read_timeout {
        Some(t) => C::timeout(t, conn.write_all_vectored(head, body)).await,
        None => Some(conn.write_all_vectored(head, body).await),
    };
    match sent {
        Some(Ok(())) => Ok(()),
        Some(Err(_)) => Err(RoundtripFailed {
            retryable: true,
            timed_out: false,
        }),
        None => Err(RoundtripFailed {
            retryable: false,
            timed_out: true,
        }),
    }
}

/// Why forwarding the rest of a request body stopped.
enum PumpErr {
    /// The client closed, failed or stalled before the body was complete.
    ClientGone,
    /// The body grew past `max_request_body_bytes` (chunked: no length was
    /// declared, so this is only known once it happens).
    TooLarge,
    /// Bad chunk framing.
    Malformed,
    /// The upstream stopped accepting the body.
    Upstream { timed_out: bool },
}

/// Forward the rest of a request body from the client to the upstream as it
/// arrives. Each piece is written upstream before the next is read, so a body
/// of any size passes through in about one read's worth of memory, and a slow
/// origin slows the client down instead of filling the proxy.
///
/// `acc` is the client's read buffer: it may already hold the next part of
/// the body, and bytes after the body's end (a pipelined request) stay in it.
async fn pump_request_body<C: ProxyIo>(
    client: &mut C,
    upstream: &mut C,
    acc: &mut BytesMut,
    mut rest: BodyRest,
    max_body: u64,
    client_timeout: Option<Duration>,
    upstream_timeout: Option<Duration>,
) -> Result<(), PumpErr> {
    loop {
        // How much of what is buffered belongs to this body, and is it the end?
        let (ready, done) = match &mut rest {
            BodyRest::Complete => return Ok(()),
            BodyRest::Length(left) => {
                let take = (acc.len() as u64).min(*left);
                *left -= take;
                (take as usize, *left == 0)
            }
            BodyRest::Chunked { tracker, seen } => {
                let (n, done) = match tracker.advance(acc) {
                    ChunkProgress::Malformed => return Err(PumpErr::Malformed),
                    ChunkProgress::Done(n) => (n, true),
                    ChunkProgress::More(n) => (n, false),
                };
                // The last piece counts too: it can carry up to a read's
                // worth of chunk data before the terminator.
                *seen += n as u64;
                if max_body > 0 && *seen > max_body {
                    return Err(PumpErr::TooLarge);
                }
                (n, done)
            }
        };
        if ready > 0 {
            let written = match upstream_timeout {
                Some(t) => C::timeout(t, upstream.write_all(&acc[..ready])).await,
                None => Some(upstream.write_all(&acc[..ready]).await),
            };
            match written {
                Some(Ok(())) => {}
                Some(Err(_)) => return Err(PumpErr::Upstream { timed_out: false }),
                None => return Err(PumpErr::Upstream { timed_out: true }),
            }
            acc.advance(ready);
        }
        if done {
            return Ok(());
        }
        if acc.capacity() - acc.len() < RELAY_READ_BYTES / 4 {
            acc.reserve(RELAY_READ_BYTES);
        }
        let read = match client_timeout {
            Some(t) => client.read_append_timeout(acc, t).await,
            None => client.read_append(acc).await,
        };
        match read {
            Ok(n) if n > 0 => {}
            _ => return Err(PumpErr::ClientGone),
        }
    }
}

/// Read from the upstream until the final response head is in.
///
/// `read_timeout` bounds the whole head (interim responses included), not
/// just each wait: an upstream sending a byte now and then could otherwise
/// hold the request open indefinitely.
async fn read_response_head<C: ProxyIo>(
    conn: &mut C,
    head_request: bool,
    policy: Interim,
    read_timeout: Option<Duration>,
) -> Result<ResponseStarted, RoundtripFailed> {
    let deadline = read_timeout.map(|t| std::time::Instant::now() + t);
    let mut acc: BytesMut = BytesMut::with_capacity(4096);
    let mut interim: Option<BytesMut> = None; // forwarded 1xx bytes, if any
    let mut interim_count = 0usize;
    // How much of `acc` has been looked at for the end of the head.
    let mut scanned = 0;
    loop {
        let state = if head_may_be_complete(&acc, scanned) {
            scan_response_head(&acc, head_request)
        } else {
            ResponseHead::Incomplete
        };
        scanned = acc.len();
        // As for requests: a head that ended in the read crossing the limit
        // is over it all the same.
        if let ResponseHead::Complete { head, .. } = &state {
            if *head > MAX_HEAD_BYTES {
                return Err(RoundtripFailed::BAD_RESPONSE);
            }
        }
        match state {
            ResponseHead::Complete {
                head,
                interim: true,
                status,
                ..
            } => {
                interim_count += 1;
                if interim_count > MAX_INTERIM_RESPONSES {
                    return Err(RoundtripFailed::BAD_RESPONSE);
                }
                let msg = acc.split_to(head);
                if policy.forward && !(status == 100 && policy.drop_continue) {
                    // A 1xx carries the upstream hop's own headers just as
                    // the final response does: strip them the same way.
                    let out = interim.get_or_insert_with(BytesMut::new);
                    let mut clean = Vec::new();
                    if client_response_head_into(&msg, false, &mut clean) {
                        out.extend_from_slice(&clean);
                    } else {
                        out.extend_from_slice(&msg);
                    }
                }
                // The final response follows; scan what's already buffered
                // from its start.
                scanned = 0;
            }
            ResponseHead::Complete {
                head,
                keep_alive,
                body,
                status,
                connection_auth,
                ..
            } => {
                return Ok(ResponseStarted {
                    interim,
                    buf: acc,
                    head,
                    body,
                    keep_alive,
                    status,
                    connection_auth,
                })
            }
            ResponseHead::Error(_) => return Err(RoundtripFailed::BAD_RESPONSE),
            ResponseHead::Incomplete => {
                if acc.len() > MAX_HEAD_BYTES {
                    return Err(RoundtripFailed::BAD_RESPONSE); // head never ends
                }
                let nothing_yet = interim_count == 0 && acc.is_empty();
                let left = match deadline {
                    Some(at) => match at.checked_duration_since(std::time::Instant::now()) {
                        Some(left) if !left.is_zero() => Some(left),
                        _ => {
                            return Err(RoundtripFailed {
                                retryable: false,
                                timed_out: true,
                            })
                        }
                    },
                    None => None,
                };
                match read_upstream(conn, &mut acc, left).await {
                    Ok(n) if n > 0 => {}
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(RoundtripFailed {
                            retryable: false,
                            timed_out: true,
                        })
                    }
                    // EOF or I/O error before a full head.
                    _ => {
                        return Err(RoundtripFailed {
                            retryable: nothing_yet,
                            timed_out: false,
                        })
                    }
                }
            }
        }
    }
}

/// Response headers that describe the upstream hop only and are not passed
/// to the client (RFC 7230 §6.1). `Transfer-Encoding` is hop-by-hop too, but
/// stays: the body is relayed as it came, so it keeps its framing.
const HOP_BY_HOP_RESPONSE: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authentication-info",
    b"proxy-connection",
    b"te",
    b"upgrade",
];

/// The response head as the client should get it, or `None` when it can go
/// as it came: the upstream hop's own headers (see `HOP_BY_HOP_RESPONSE`, and
/// any header named in `Connection`) removed, and, when `close`, a
/// `Connection: close` telling the client this connection ends after it.
/// `head` is a complete, already-validated head ending in an empty line.
#[cfg(test)]
fn client_response_head(head: &[u8], close: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    client_response_head_into(head, close, &mut out).then_some(out)
}

/// `client_response_head`, written into `out` (cleared first) so a connection
/// can reuse one buffer for every response. Returns false, leaving `out`
/// untouched, when the head can go as it came.
///
/// This runs on every response, and most carry `Connection: keep-alive`, so
/// it allocates nothing beyond `out`: the header lines are walked in place,
/// and the names listed in `Connection` are kept on the stack unless there
/// are unusually many.
fn client_response_head_into(head: &[u8], close: bool, out: &mut Vec<u8>) -> bool {
    fn name_of(line: &[u8]) -> &[u8] {
        line.split(|&b| b == b':').next().unwrap_or_default()
    }
    let lines = head.strip_suffix(b"\r\n\r\n").unwrap_or(head);
    let mut lines = lines.split_inclusive(|&b| b == b'\n');
    let status = lines.next().unwrap_or_default();
    let fields = lines;

    // Names listed in `Connection` (except the framing headers, which stay).
    const FEW: usize = 16;
    let mut few: [&[u8]; FEW] = [&[]; FEW];
    let mut few_len = 0;
    let mut many: Vec<&[u8]> = Vec::new();
    for line in fields.clone() {
        let name = name_of(line);
        if !name.eq_ignore_ascii_case(b"connection") {
            continue;
        }
        let value = line.get(name.len() + 1..).unwrap_or_default();
        for token in value.split(|&b| b == b',').map(|t| t.trim_ascii()) {
            if token.eq_ignore_ascii_case(b"content-length")
                || token.eq_ignore_ascii_case(b"transfer-encoding")
            {
                continue;
            }
            if few_len < FEW {
                few[few_len] = token;
                few_len += 1;
            } else {
                many.push(token);
            }
        }
    }
    let nominated = &few[..few_len];
    let dropped = |name: &[u8]| {
        HOP_BY_HOP_RESPONSE
            .iter()
            .chain(nominated.iter())
            .chain(many.iter())
            .any(|h| name.eq_ignore_ascii_case(h))
    };
    if !close && !fields.clone().any(|line| dropped(name_of(line))) {
        return false;
    }
    out.clear();
    out.reserve(head.len() + 24);
    out.extend_from_slice(status);
    for line in fields {
        if !dropped(name_of(line)) {
            out.extend_from_slice(line);
        }
    }
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    true
}

/// What relaying a response left behind.
struct Relayed {
    /// The upstream connection can carry another request.
    upstream_reusable: bool,
    /// The client connection can carry another request. False when the body
    /// was delimited by upstream close (closing is what marks its end), and
    /// when the response could not be delivered in full.
    client_open: bool,
}

impl Relayed {
    /// The response was cut short, or the client went away: neither
    /// connection is in a known state.
    const ABORTED: Self = Relayed {
        upstream_reusable: false,
        client_open: false,
    };
}

/// Relay a started response to the client, passing the body on as it arrives.
/// Each piece is written to the client before the next is read from the
/// upstream, so memory use stays at about one read however large the body is
/// (a download of any size, or a stream that never ends), and a slow client
/// slows the upstream down instead of filling the proxy. A client that stops
/// reading altogether is dropped after `client_timeout`.
async fn relay_response<C: ProxyIo>(
    client: &mut C,
    conn: &mut C,
    started: ResponseStarted,
    read_timeout: Option<Duration>,
    client_timeout: Option<Duration>,
    announce_close: bool,
    scratch: &mut Vec<u8>,
) -> Relayed {
    let ResponseStarted {
        interim,
        mut buf,
        head,
        body,
        keep_alive,
        ..
    } = started;
    if let Some(pre) = interim {
        if write_client(client, &pre, client_timeout).await.is_err() {
            return Relayed::ABORTED;
        }
    }
    // The upstream hop's own headers are not passed on. And when the proxy
    // is about to close the client connection (request cap, or the client
    // asked), say so in this response, so the client opens a new connection
    // for its next request instead of sending it into a closed one.
    //
    // A rewritten head (`lead`) goes out in the same write as the first piece
    // of the body, in place of `buf[..head]`, so rewriting costs no extra
    // system call: `from` is where the first piece starts in `buf`.
    let mut lead: Option<&mut Vec<u8>> = None;
    let mut from = 0;
    if client_response_head_into(&buf[..head], announce_close, scratch) {
        lead = Some(scratch);
        from = head;
    }
    // Make room for the next read. `buf` is emptied after every write, so this
    // reuses one allocation rather than growing.
    fn make_room(buf: &mut BytesMut) {
        if buf.capacity() - buf.len() < RELAY_READ_BYTES / 4 {
            buf.reserve(RELAY_READ_BYTES);
        }
    }

    match body {
        ResponseBody::None => {
            if write_piece(client, &mut lead, &buf[from..head], client_timeout)
                .await
                .is_err()
            {
                return Relayed::ABORTED;
            }
            // Bytes after the response mean the upstream is out of step with
            // us; such a connection must not carry another request.
            Relayed {
                upstream_reusable: keep_alive && buf.len() == head,
                client_open: true,
            }
        }
        ResponseBody::Length(len) => {
            let mut remaining = len;
            let mut offset = head; // the head goes out with the first piece
            let mut surplus = false;
            loop {
                let available = (buf.len() - offset) as u64;
                let take = available.min(remaining) as usize;
                surplus |= available > remaining;
                if write_piece(client, &mut lead, &buf[from..offset + take], client_timeout)
                    .await
                    .is_err()
                {
                    return Relayed::ABORTED;
                }
                from = 0;
                remaining -= take as u64;
                if remaining == 0 {
                    return Relayed {
                        upstream_reusable: keep_alive && !surplus,
                        client_open: true,
                    };
                }
                buf.clear();
                offset = 0;
                make_room(&mut buf);
                match read_upstream(conn, &mut buf, read_timeout).await {
                    Ok(n) if n > 0 => {}
                    // Closed, failed or stalled short of the declared length.
                    _ => return Relayed::ABORTED,
                }
            }
        }
        ResponseBody::Chunked => {
            let mut tracker = ChunkedTracker::new();
            let mut offset = head;
            loop {
                match tracker.advance(&buf[offset..]) {
                    ChunkProgress::Done(n) => {
                        if write_piece(client, &mut lead, &buf[from..offset + n], client_timeout)
                            .await
                            .is_err()
                        {
                            return Relayed::ABORTED;
                        }
                        return Relayed {
                            upstream_reusable: keep_alive && buf.len() == offset + n,
                            client_open: true,
                        };
                    }
                    ChunkProgress::More(n) => {
                        let ready = offset + n;
                        if ready > 0 {
                            if write_piece(client, &mut lead, &buf[from..ready], client_timeout)
                                .await
                                .is_err()
                            {
                                return Relayed::ABORTED;
                            }
                            // Keep only the unfinished line, if any.
                            buf.advance(ready);
                        }
                        offset = 0;
                        from = 0;
                    }
                    ChunkProgress::Malformed => return Relayed::ABORTED,
                }
                make_room(&mut buf);
                match read_upstream(conn, &mut buf, read_timeout).await {
                    Ok(n) if n > 0 => {}
                    _ => return Relayed::ABORTED,
                }
            }
        }
        ResponseBody::UntilClose => {
            loop {
                if (lead.is_some() || buf.len() > from)
                    && write_piece(client, &mut lead, &buf[from..], client_timeout)
                        .await
                        .is_err()
                {
                    return Relayed::ABORTED;
                }
                from = 0;
                buf.clear();
                make_room(&mut buf);
                match read_upstream(conn, &mut buf, read_timeout).await {
                    Ok(0) => break, // upstream closed: end of body
                    Ok(_) => {}
                    Err(_) => return Relayed::ABORTED,
                }
            }
            // The client has no length to find the end by; closing its
            // connection is what terminates the body.
            Relayed {
                upstream_reusable: false,
                client_open: false,
            }
        }
    }
}

// ===================== tokio backend (portable) =====================

mod tokio_backend {
    use super::{proxy_forward, Admission, Connect, EngineConfig, ProxyIo};
    use bytes::BytesMut;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// `ProxyIo` over a tokio TcpStream.
    pub struct TokioConn(pub tokio::net::TcpStream);

    impl ProxyIo for TokioConn {
        async fn read_append(&mut self, acc: &mut BytesMut) -> std::io::Result<usize> {
            // read_buf appends into the BytesMut's spare capacity (BytesMut: BufMut).
            self.0.read_buf(acc).await
        }
        async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
            self.0.write_all(data).await
        }
        /// Vectored write: one `writev(2)` syscall for head + body when both
        /// fit, falling back to `write_all` for any leftover bytes on a
        /// partial write. The common case (TCP loopback, kernel buffer space
        /// available) is a single syscall — the actual zero-copy win when
        /// proxying a rewritten head followed by an unmodified body slice.
        async fn write_all_vectored(&mut self, head: &[u8], body: &[u8]) -> std::io::Result<()> {
            if head.is_empty() {
                return self.0.write_all(body).await;
            }
            if body.is_empty() {
                return self.0.write_all(head).await;
            }
            let bufs = [std::io::IoSlice::new(head), std::io::IoSlice::new(body)];
            let total = head.len() + body.len();
            let n = self.0.write_vectored(&bufs).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write_vectored returned 0",
                ));
            }
            if n == total {
                return Ok(());
            }
            // Partial write — uncommon on loopback, but handle it. Finish with
            // sequential write_all; cheaper than reconstructing IoSlices.
            if n < head.len() {
                self.0.write_all(&head[n..]).await?;
                self.0.write_all(body).await
            } else {
                self.0.write_all(&body[n - head.len()..]).await
            }
        }
        async fn read_append_timeout(
            &mut self,
            acc: &mut BytesMut,
            dur: std::time::Duration,
        ) -> std::io::Result<usize> {
            tokio::time::timeout(dur, self.0.read_buf(acc))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))?
        }
        async fn timeout<F: std::future::Future>(
            dur: std::time::Duration,
            fut: F,
        ) -> Option<F::Output> {
            tokio::time::timeout(dur, fut).await.ok()
        }
        fn stale(&self) -> bool {
            // When tokio still thinks the socket may be readable (on Windows
            // it does after every read that returned data), the response read
            // that follows the request would first make a system call only to
            // be told "nothing yet". Make that call here instead, as a real
            // read: data or EOF mean the connection is out of step (the byte
            // read is discarded with the connection); "nothing yet" clears
            // tokio's readiness, so the response read skips its own wasted
            // call. The check stays as strict as a peek and costs nothing.
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            if let std::task::Poll::Ready(ready) = self.0.poll_read_ready(&mut cx) {
                if ready.is_err() {
                    return true;
                }
                let mut byte = [0u8; 1];
                match self.0.try_read(&mut byte) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
                    _ => return true, // data, EOF or error
                }
            }
            // tokio has seen nothing since the socket last ran dry, but an
            // event may not have been delivered yet: ask the socket itself.
            // tokio sockets are non-blocking, so this returns at once.
            let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
            match socket2::SockRef::from(&self.0).peek(&mut probe) {
                Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
                Ok(_) => true, // data waiting (n > 0) or closed (n == 0)
            }
        }
        fn local_addr(&self) -> Option<SocketAddr> {
            self.0.local_addr().ok()
        }
    }

    /// Opens upstream connections via tokio. Hostname resolution is delegated
    /// to the shared `DnsClient` in `EngineConfig` — this connector only deals
    /// with already-resolved addresses.
    pub struct TokioConnector {
        pub connect_timeout: std::time::Duration,
        pub tcp_keepalive: crate::config::TcpKeepaliveConfig,
        pub upstream_proxy: Option<SocketAddr>,
    }
    impl Connect for TokioConnector {
        type Conn = TokioConn;
        async fn connect(&self, addr: SocketAddr) -> std::io::Result<TokioConn> {
            let connect = tokio::net::TcpStream::connect(addr);
            let stream = if self.connect_timeout.is_zero() {
                connect.await?
            } else {
                tokio::time::timeout(self.connect_timeout, connect)
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout")
                    })??
            };
            let _ = stream.set_nodelay(true);
            let _ = crate::helpers::apply_tcp_keepalive(&stream, &self.tcp_keepalive);
            Ok(TokioConn(stream))
        }
        fn connect_timeout(&self) -> Option<std::time::Duration> {
            (!self.connect_timeout.is_zero()).then_some(self.connect_timeout)
        }
        fn upstream_proxy(&self) -> Option<SocketAddr> {
            self.upstream_proxy
        }
        async fn tunnel(
            mut client: TokioConn,
            mut upstream: TokioConn,
            idle: Option<std::time::Duration>,
        ) {
            let Some(idle) = idle else {
                // tokio's built-in bidirectional copy.
                let _ = tokio::io::copy_bidirectional(&mut client.0, &mut upstream.0).await;
                return;
            };
            // The pumps only flag that they moved something; the watchdog
            // reads the clock now and then, not on every piece (see
            // `TunnelWatch`).
            let active = std::cell::Cell::new(false);
            let (mut cr, mut cw) = client.0.split();
            let (mut ur, mut uw) = upstream.0.split();
            // Both directions until both have ended; the first error ends
            // the tunnel (as copy_bidirectional does).
            let pumps = async {
                tokio::try_join!(
                    pump(&mut cr, &mut uw, &active),
                    pump(&mut ur, &mut cw, &active)
                )
            };
            let watchdog = async {
                let mut watch = super::TunnelWatch::new(idle, std::time::Instant::now());
                loop {
                    tokio::time::sleep(watch.every()).await;
                    if watch.idle_out(active.replace(false), std::time::Instant::now()) {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = pumps => {}
                _ = watchdog => {}
            }
        }
    }

    /// Copy one direction of a tunnel until the reader ends, then pass the
    /// end on by shutting down the writer. Flags each piece moved in
    /// `active`, for the idle limit.
    async fn pump<R, W>(
        from: &mut R,
        to: &mut W,
        active: &std::cell::Cell<bool>,
    ) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; super::TUNNEL_BUF_BYTES];
        loop {
            let n = from.read(&mut buf).await?;
            if n == 0 {
                return to.shutdown().await;
            }
            to.write_all(&buf[..n]).await?;
            active.set(true);
        }
    }

    /// Forward-proxy runner (tokio): acceptor/thread-per-core distribution, each
    /// connection served by `proxy_forward`. On accept it enforces the source-IP
    /// allowlist, the global connection cap (shared atomic), and per-IP rate
    /// limiting (shared, checked once per connection). Per-worker pool + a
    /// timeout-configured connector come from `cfg`.
    pub fn run_forward(
        listen: SocketAddr,
        cfg: Arc<EngineConfig>,
        threads: usize,
    ) -> std::io::Result<()> {
        let listener = exclusive_listener(listen)?;
        // Shared across workers: rate limiter and connection counts.
        let admission = Admission::new(cfg.rate_limit.clone());
        super::spawn_admission_cleanup(Arc::clone(&admission));
        let mut senders = Vec::with_capacity(threads);
        let mut workers = Vec::with_capacity(threads);
        for _ in 0..threads {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<std::net::TcpStream>();
            senders.push(tx);
            let cfg = Arc::clone(&cfg);
            let admission = Arc::clone(&admission);
            workers.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("current_thread runtime");
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let pool = super::new_pool::<TokioConn>(
                        cfg.pool_max_per_host,
                        super::per_worker_pool_cap(cfg.pool_max_total, threads),
                        cfg.pool_idle_timeout,
                        cfg.pool_max_lifetime,
                    );
                    if let Some(every) =
                        super::pool_sweep_interval(cfg.pool_idle_timeout, cfg.pool_max_lifetime)
                    {
                        let pool = pool.clone();
                        tokio::task::spawn_local(async move {
                            loop {
                                tokio::time::sleep(every).await;
                                pool.borrow_mut().sweep(std::time::Instant::now());
                            }
                        });
                    }
                    while let Some(std_stream) = rx.recv().await {
                        let _ = std_stream.set_nonblocking(true);
                        let peer = std_stream
                            .peer_addr()
                            .map(|a| a.ip())
                            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        // Convert before admit so we can write the rejection
                        // response back to the client on the Reject branch.
                        let mut client = match tokio::net::TcpStream::from_std(std_stream) {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let guard = match super::admit(&cfg, &admission, peer) {
                            super::AdmitDecision::Allowed(guard) => guard,
                            super::AdmitDecision::SilentDrop => continue,
                            super::AdmitDecision::Reject(bytes) => {
                                // Off the accept path, and bounded: a client
                                // that doesn't read must not hold this loop.
                                tokio::task::spawn_local(async move {
                                    let _ = tokio::time::timeout(
                                        super::REJECT_WRITE_TIMEOUT,
                                        client.write_all(bytes),
                                    )
                                    .await;
                                });
                                continue;
                            }
                        };
                        let _ = client.set_nodelay(true);
                        let _ = crate::helpers::apply_tcp_keepalive(&client, &cfg.tcp_keepalive);
                        let cfg = Arc::clone(&cfg);
                        let pool = pool.clone();
                        let connector = TokioConnector {
                            connect_timeout: cfg.connect_timeout,
                            tcp_keepalive: cfg.tcp_keepalive.clone(),
                            upstream_proxy: cfg.upstream_proxy,
                        };
                        tokio::task::spawn_local(async move {
                            let _g = guard;
                            proxy_forward(TokioConn(client), connector, cfg, peer, pool).await;
                        });
                    }
                });
            }));
        }
        // Returns only when no worker is left to take connections. Dropping
        // the senders (moved into it) lets any worker still running finish.
        let result = accept_loop(listener, senders);
        for w in workers {
            let _ = w.join();
        }
        result
    }

    /// The proxy's listening socket (single shared, acceptor model), which no
    /// other socket may bind while it is open.
    ///
    /// On Unix, SO_REUSEADDR only lets a restart bind while old connections
    /// are in TIME_WAIT; a second listener on the same port still fails. On
    /// Windows it means something else: any later socket that also sets it
    /// can bind the same port, so a second Bunker (say, one started by hand
    /// next to the one started at login, perhaps with an older config) would
    /// share the port and take an unpredictable share of the connections,
    /// instead of failing with "address in use". SO_EXCLUSIVEADDRUSE is
    /// what Windows servers use to own their port.
    fn exclusive_listener(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        #[cfg(windows)]
        set_exclusive_address_use(&sock)?;
        #[cfg(not(windows))]
        sock.set_reuse_address(true)?;
        sock.bind(&addr.into())?;
        sock.listen(1024)?;
        Ok(sock.into())
    }

    /// Set SO_EXCLUSIVEADDRUSE, which socket2 has no setter for.
    #[cfg(windows)]
    fn set_exclusive_address_use(sock: &socket2::Socket) -> std::io::Result<()> {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
        }
        const SOL_SOCKET: i32 = 0xffff;
        const SO_EXCLUSIVEADDRUSE: i32 = !4; // ~SO_REUSEADDR, as in winsock2.h
        let on: i32 = 1;
        // SAFETY: the socket handle is valid for the duration of the call, and
        // `optval` points at a live i32 whose size is passed as `optlen`.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&on as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Blocking accept loop on the calling thread; round-robins sockets to
    /// workers.
    ///
    /// A worker that has stopped (its thread panicked) is taken out of the
    /// rotation and the connection goes to the next one. This used to end the
    /// loop, so one dead worker stopped the proxy from accepting anything
    /// while the process kept running. Returns an error only when every
    /// worker has stopped.
    fn accept_loop(
        listener: std::net::TcpListener,
        mut senders: Vec<tokio::sync::mpsc::UnboundedSender<std::net::TcpStream>>,
    ) -> std::io::Result<()> {
        let mut i = 0usize;
        let mut failures = 0u32;
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => {
                    failures = 0;
                    s
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    super::log_accept_error(&e, failures);
                    std::thread::sleep(super::accept_error_backoff(failures));
                    continue;
                }
            };
            loop {
                if senders.is_empty() {
                    return Err(std::io::Error::other(
                        "every proxy worker thread has stopped",
                    ));
                }
                let next = i % senders.len();
                match senders[next].send(stream) {
                    Ok(()) => {
                        i = next + 1;
                        break;
                    }
                    Err(tokio::sync::mpsc::error::SendError(back)) => {
                        tracing::error!(
                            remaining = senders.len() - 1,
                            "A proxy worker thread stopped; the others take its connections"
                        );
                        senders.remove(next);
                        stream = back;
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        mod review_lifecycle;
        use crate::config::TcpKeepaliveConfig;

        /// Regression: the engine ignored `proxy.tcp_keepalive`, so a peer
        /// that vanished without closing was never noticed and its CONNECT
        /// tunnel stayed open for good.
        #[tokio::test]
        async fn connector_applies_tcp_keepalive() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let keepalive = |enabled| TcpKeepaliveConfig {
                enabled,
                time_seconds: 77,
                ..TcpKeepaliveConfig::default()
            };

            let on = TokioConnector {
                connect_timeout: std::time::Duration::ZERO,
                upstream_proxy: None,
                tcp_keepalive: keepalive(true),
            };
            let conn = on.connect(addr).await.unwrap();
            let sock = socket2::SockRef::from(&conn.0);
            assert!(sock.keepalive().unwrap());
            // socket2 has no getter for the idle time on Windows, so there
            // only the on/off state can be read back.
            #[cfg(not(windows))]
            assert_eq!(
                sock.tcp_keepalive_time().unwrap(),
                std::time::Duration::from_secs(77)
            );

            let off = TokioConnector {
                connect_timeout: std::time::Duration::ZERO,
                upstream_proxy: None,
                tcp_keepalive: keepalive(false),
            };
            let conn = off.connect(addr).await.unwrap();
            assert!(!socket2::SockRef::from(&conn.0).keepalive().unwrap());
        }

        /// A connected pair of tokio sockets: (the proxy's end, the peer's).
        async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
            let (peer, accepted) = tokio::join!(peer, listener.accept());
            (accepted.unwrap().0, peer.unwrap())
        }

        /// Regression: each resolved address got the whole connect timeout,
        /// so three dead addresses held a request for three times the limit.
        #[tokio::test]
        async fn connect_timeout_bounds_all_attempts_together() {
            use std::time::{Duration, Instant};
            struct Hanging;
            impl Connect for Hanging {
                type Conn = TokioConn;
                async fn connect(&self, _: SocketAddr) -> std::io::Result<TokioConn> {
                    std::future::pending().await
                }
                fn connect_timeout(&self) -> Option<Duration> {
                    Some(Duration::from_millis(300))
                }
                async fn tunnel(_: TokioConn, _: TokioConn, _: Option<Duration>) {}
            }
            let addrs: Vec<SocketAddr> = (1..=3)
                .map(|i| SocketAddr::from(([93, 184, 216, i], 80)))
                .collect();
            let started = Instant::now();
            assert!(super::super::connect_first_reachable(&Hanging, addrs)
                .await
                .is_err());
            let took = started.elapsed();
            assert!(took >= Duration::from_millis(250), "{took:?}");
            assert!(took < Duration::from_millis(700), "{took:?}");
        }

        /// `stale` sees data sent unasked, and a peer that has closed, without
        /// waiting. (It may consume what it finds: a stale connection is
        /// dropped.)
        #[tokio::test]
        async fn stale_detects_unasked_data_and_close() {
            let (ours, mut peer) = socket_pair().await;
            let conn = TokioConn(ours);
            assert!(!conn.stale());
            peer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !conn.stale() {
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }

            let (ours, peer) = socket_pair().await;
            let conn = TokioConn(ours);
            assert!(!conn.stale());
            drop(peer);
            while !conn.stale() {
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        /// The keep-alive cycle `stale` runs in: a response is read (which on
        /// Windows leaves tokio thinking the socket is still readable), the
        /// idle connection is checked, and the next response must still be
        /// delivered whole. Unasked bytes after a response are always caught,
        /// whichever way the check goes.
        #[tokio::test]
        async fn stale_check_between_responses_keeps_the_connection_working() {
            let timeout = std::time::Duration::from_secs(5);
            let (ours, mut peer) = socket_pair().await;
            let mut conn = TokioConn(ours);
            for round in 0..20 {
                let response =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}", round % 10);
                peer.write_all(response.as_bytes()).await.unwrap();
                let mut buf = BytesMut::new();
                while buf.len() < response.len() {
                    let n = tokio::time::timeout(timeout, conn.read_append(&mut buf))
                        .await
                        .expect("response delivered")
                        .unwrap();
                    assert!(n > 0);
                }
                assert_eq!(&buf[..], response.as_bytes());
                assert!(!conn.stale(), "round {round}: nothing unasked yet");
            }
            // Something unasked after a response is caught, and stays caught
            // once the caller has dropped the connection: nothing to reuse.
            peer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            let deadline = std::time::Instant::now() + timeout;
            while !conn.stale() {
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        /// Regression: a CONNECT tunnel had no idle limit, and TCP keep-alive
        /// is answered by a live but idle peer, so idle tunnels stayed open
        /// for good — enough of them used up every connection slot.
        #[tokio::test]
        async fn tunnel_closes_once_idle_but_not_while_in_use() {
            use std::time::{Duration, Instant};
            let (proxy_client, mut client) = socket_pair().await;
            let (proxy_upstream, mut server) = socket_pair().await;
            let idle = Duration::from_millis(300);
            let tunnel = <TokioConnector as Connect>::tunnel(
                TokioConn(proxy_client),
                TokioConn(proxy_upstream),
                Some(idle),
            );
            let peers = async {
                let started = Instant::now();
                let mut buf = [0u8; 8];
                // Traffic every 100 ms, in alternating directions, for
                // well past the limit.
                for round in 0..8 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if round % 2 == 0 {
                        client.write_all(b"ping").await.unwrap();
                        server.read_exact(&mut buf[..4]).await.unwrap();
                    } else {
                        server.write_all(b"pong").await.unwrap();
                        client.read_exact(&mut buf[..4]).await.unwrap();
                    }
                }
                assert!(started.elapsed() > idle * 2);
                // Then silence: both ends see the tunnel close.
                let quiet = Instant::now();
                assert_eq!(client.read(&mut buf).await.unwrap(), 0);
                assert_eq!(server.read(&mut buf).await.unwrap(), 0);
                assert!(quiet.elapsed() >= idle - Duration::from_millis(50));
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(tunnel, peers)
            })
            .await
            .expect("the idle tunnel was not closed");
        }

        /// A half-close is passed on, and the other direction keeps working.
        #[tokio::test]
        async fn tunnel_passes_on_a_half_close() {
            let (proxy_client, mut client) = socket_pair().await;
            let (proxy_upstream, mut server) = socket_pair().await;
            let tunnel = <TokioConnector as Connect>::tunnel(
                TokioConn(proxy_client),
                TokioConn(proxy_upstream),
                Some(std::time::Duration::from_secs(60)),
            );
            let peers = async {
                client.write_all(b"request").await.unwrap();
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                server.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"request");
                server.write_all(b"response").await.unwrap();
                drop(server);
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"response");
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(tunnel, peers)
            })
            .await
            .expect("tunnel did not finish");
        }

        /// Regression: the accept loop stopped for good as soon as one worker
        /// had died, while the process kept running.
        #[test]
        fn accept_loop_skips_a_dead_worker_and_stops_when_none_is_left() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (dead_tx, dead_rx) = tokio::sync::mpsc::unbounded_channel();
            let (live_tx, mut live_rx) = tokio::sync::mpsc::unbounded_channel();
            drop(dead_rx);
            let looping = std::thread::spawn(move || accept_loop(listener, vec![dead_tx, live_tx]));

            let _a = std::net::TcpStream::connect(addr).unwrap();
            let _b = std::net::TcpStream::connect(addr).unwrap();
            assert!(live_rx.blocking_recv().is_some());
            assert!(live_rx.blocking_recv().is_some());

            // With the last worker gone, the loop reports it instead of
            // carrying on with nobody to serve the connections.
            drop(live_rx);
            let _c = std::net::TcpStream::connect(addr).unwrap();
            assert!(looping.join().unwrap().is_err());
        }

        /// Regression: the listener set SO_REUSEADDR, which on Windows let a
        /// second listener bind the same port and share its connections.
        #[test]
        fn a_second_listener_cannot_bind_the_proxy_port() {
            let first = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = first.local_addr().unwrap();
            assert!(exclusive_listener(addr).is_err());
            // Nor can a socket that asks to share the address.
            let other = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .unwrap();
            other.set_reuse_address(true).unwrap();
            assert!(other.bind(&addr.into()).is_err());
        }
    }
}

#[allow(unused_imports)] // used by examples (separate crates), not the lib/bin
pub use tokio_backend::{run_forward as run_tokio_forward, TokioConn, TokioConnector};

// ===================== monoio backend (Linux / io_uring) =====================

#[cfg(all(feature = "engine-uring", target_os = "linux"))]
mod monoio_backend {
    use super::{proxy_forward, Admission, Connect, EngineConfig, ProxyIo};
    use monoio::io::{AsyncReadRent, AsyncWriteRentExt};
    use monoio::net::{TcpListener, TcpStream};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::SocketAddr;
    use std::sync::Arc;

    /// `ProxyIo` over a monoio io_uring TcpStream. Bridges monoio's owned-buffer
    /// completion model to the accumulator interface, reusing read/write buffers
    /// so the hot path doesn't allocate per operation.
    pub struct MonoConn {
        stream: TcpStream,
        rbuf: Vec<u8>,
        wbuf: Vec<u8>,
    }

    impl MonoConn {
        fn new(stream: TcpStream) -> Self {
            MonoConn {
                stream,
                rbuf: vec![0u8; 16 * 1024],
                wbuf: Vec::with_capacity(16 * 1024),
            }
        }
    }

    impl ProxyIo for MonoConn {
        async fn read_append(&mut self, acc: &mut bytes::BytesMut) -> std::io::Result<usize> {
            // monoio uses owned-buffer completion IO, so we read into the
            // recycled rbuf and append the result into the caller's BytesMut.
            // The append is a single memcpy of the just-read bytes — the
            // zero-copy win is on the OTHER side (relay_once's split_to+freeze
            // on the BytesMut, which doesn't copy at all).
            let buf = std::mem::take(&mut self.rbuf);
            let (res, buf) = self.stream.read(buf).await;
            match res {
                Ok(n) => {
                    acc.extend_from_slice(&buf[..n]);
                    self.rbuf = buf;
                    Ok(n)
                }
                Err(e) => {
                    self.rbuf = buf;
                    Err(e)
                }
            }
        }
        async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
            let mut buf = std::mem::take(&mut self.wbuf);
            buf.clear();
            buf.extend_from_slice(data);
            let (res, buf) = self.stream.write_all(buf).await;
            self.wbuf = buf;
            res.map(|_| ())
        }
        // Note: monoio backend uses the default `write_all_vectored` (two
        // sequential write_all calls). monoio's TcpStream doesn't expose a
        // simple writev for arbitrary borrowed slices — using its
        // owned-buffer API for two-slot vectored writes would require an
        // extra buffer concatenation, defeating the purpose. The tokio
        // backend gets the writev win; monoio gets correctness.
        async fn read_append_timeout(
            &mut self,
            acc: &mut bytes::BytesMut,
            dur: std::time::Duration,
        ) -> std::io::Result<usize> {
            // monoio::time::timeout works on the io_uring runtime (timer enabled).
            match monoio::time::timeout(dur, self.read_append(acc)).await {
                Ok(r) => r,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "read timeout",
                )),
            }
        }
        async fn timeout<F: std::future::Future>(
            dur: std::time::Duration,
            fut: F,
        ) -> Option<F::Output> {
            monoio::time::timeout(dur, fut).await.ok()
        }
        fn stale(&self) -> bool {
            use std::os::fd::{AsRawFd, BorrowedFd};
            // The socket may be in blocking mode under io_uring, so ask for
            // a non-blocking peek explicitly (Linux flag values).
            const MSG_PEEK: std::os::raw::c_int = 0x2;
            const MSG_DONTWAIT: std::os::raw::c_int = 0x40;
            // SAFETY: the descriptor belongs to `self.stream`, which outlives
            // this borrow; it is only used for the recv call below.
            let fd = unsafe { BorrowedFd::borrow_raw(self.stream.as_raw_fd()) };
            let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
            match socket2::SockRef::from(&fd).recv_with_flags(&mut probe, MSG_PEEK | MSG_DONTWAIT) {
                Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
                Ok(_) => true, // data waiting (n > 0) or closed (n == 0)
            }
        }
        fn local_addr(&self) -> Option<SocketAddr> {
            use std::os::fd::{AsRawFd, BorrowedFd};
            // SAFETY: as in `stale`: the descriptor belongs to `self.stream`
            // and is only used for this one call.
            let fd = unsafe { BorrowedFd::borrow_raw(self.stream.as_raw_fd()) };
            socket2::SockRef::from(&fd).local_addr().ok()?.as_socket()
        }
    }

    /// Apply the configured TCP keep-alive to a monoio stream.
    fn apply_keepalive(stream: &TcpStream, config: &crate::config::TcpKeepaliveConfig) {
        use std::os::fd::{AsRawFd, BorrowedFd};
        // SAFETY: the descriptor belongs to `stream`, which outlives this
        // borrow; it is only used for the setsockopt calls below.
        let fd = unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) };
        let _ = crate::helpers::apply_tcp_keepalive_to(socket2::SockRef::from(&fd), config);
    }

    fn reuseport_listener(addr: SocketAddr) -> std::net::TcpListener {
        let sock =
            Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_reuse_address(true).unwrap();
        sock.set_reuse_port(true).unwrap();
        sock.set_nonblocking(true).unwrap();
        sock.bind(&addr.into()).unwrap();
        sock.listen(1024).unwrap();
        sock.into()
    }

    /// Opens upstream connections via monoio. Hostname resolution is now
    /// delegated to the shared `DnsClient` in `EngineConfig` — both the
    /// Upstream variant (forwards via the configured DNS upstreams) and the
    /// Os variant (wraps `os_resolve`, with optional caching) are fully async
    /// and cross-runtime-safe (the DNS work runs on the tokio main runtime,
    /// not on the monoio per-core worker, via the spawned DNS server task).
    /// This connector only deals with already-resolved addresses.
    pub struct MonoConnector {
        pub connect_timeout: std::time::Duration,
        pub tcp_keepalive: crate::config::TcpKeepaliveConfig,
        pub upstream_proxy: Option<SocketAddr>,
    }
    impl Connect for MonoConnector {
        type Conn = MonoConn;
        async fn connect(&self, addr: SocketAddr) -> std::io::Result<MonoConn> {
            let connect = TcpStream::connect_addr(addr);
            let stream = if self.connect_timeout.is_zero() {
                connect.await?
            } else {
                monoio::time::timeout(self.connect_timeout, connect)
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout")
                    })??
            };
            let _ = stream.set_nodelay(true);
            apply_keepalive(&stream, &self.tcp_keepalive);
            Ok(MonoConn::new(stream))
        }
        fn connect_timeout(&self) -> Option<std::time::Duration> {
            (!self.connect_timeout.is_zero()).then_some(self.connect_timeout)
        }
        fn upstream_proxy(&self) -> Option<SocketAddr> {
            self.upstream_proxy
        }
        async fn tunnel(client: MonoConn, upstream: MonoConn, idle: Option<std::time::Duration>) {
            // monoio has no copy_bidirectional: split each stream and run both
            // unidirectional copies concurrently on this thread via join!.
            use monoio::io::Splitable;
            let (mut cr, mut cw) = client.stream.into_split();
            let (mut ur, mut uw) = upstream.stream.into_split();
            let last = std::cell::Cell::new(std::time::Instant::now());
            let pumps = async {
                monoio::join!(pump(&mut cr, &mut uw, &last), pump(&mut ur, &mut cw, &last));
            };
            let watchdog = async {
                match idle {
                    Some(idle) => {
                        while let Some(left) = super::tunnel_idle_left(last.get(), idle) {
                            monoio::time::sleep(left).await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            monoio::select! {
                _ = pumps => {}
                _ = watchdog => {}
            }
        }
    }

    /// Copy one direction of a tunnel until the reader ends or fails.
    ///
    /// When it ends, pass that on by shutting down the write side it was
    /// feeding. Without it a peer that finishes sending and waits for the
    /// other to close (an ordinary half-close) left the tunnel open for good,
    /// since the other side never learned the stream had ended. tokio's
    /// copy_bidirectional does the same. Records each piece moved in `last`,
    /// for the idle limit.
    async fn pump<R, W>(from: &mut R, to: &mut W, last: &std::cell::Cell<std::time::Instant>)
    where
        R: AsyncReadRent,
        W: monoio::io::AsyncWriteRent,
    {
        let mut buf: Vec<u8> = Vec::with_capacity(super::TUNNEL_BUF_BYTES);
        loop {
            buf.clear();
            let (read, back) = from.read(buf).await;
            buf = back;
            match read {
                Ok(n) if n > 0 => {}
                _ => break,
            }
            let (written, back) = to.write_all(buf).await;
            buf = back;
            if written.is_err() {
                break;
            }
            last.set(std::time::Instant::now());
        }
        let _ = to.shutdown().await;
    }

    /// Forward-proxy runner (io_uring): per-core monoio runtime + SO_REUSEPORT.
    /// Admission control (source-IP allowlist, global connection cap, per-IP rate
    /// limit) is shared across workers; the per-worker pool + timeout-configured
    /// connector come from `cfg`.
    pub fn run_forward(
        listen: SocketAddr,
        cfg: Arc<EngineConfig>,
        threads: usize,
    ) -> std::io::Result<()> {
        let admission = Admission::new(cfg.rate_limit.clone());
        super::spawn_admission_cleanup(Arc::clone(&admission));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let cfg = Arc::clone(&cfg);
            let admission = Arc::clone(&admission);
            handles.push(std::thread::spawn(move || {
                worker_forward(listen, cfg, admission, threads)
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        Ok(())
    }

    fn worker_forward(
        listen: SocketAddr,
        cfg: Arc<EngineConfig>,
        admission: Arc<Admission>,
        threads: usize,
    ) {
        let std_listener = reuseport_listener(listen);
        let mut rt = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .expect("monoio runtime");
        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).expect("from_std");
            let pool = super::new_pool::<MonoConn>(
                cfg.pool_max_per_host,
                super::per_worker_pool_cap(cfg.pool_max_total, threads),
                cfg.pool_idle_timeout,
                cfg.pool_max_lifetime,
            );
            if let Some(every) =
                super::pool_sweep_interval(cfg.pool_idle_timeout, cfg.pool_max_lifetime)
            {
                let pool = pool.clone();
                monoio::spawn(async move {
                    loop {
                        monoio::time::sleep(every).await;
                        pool.borrow_mut().sweep(std::time::Instant::now());
                    }
                });
            }
            let mut failures = 0u32;
            loop {
                match listener.accept().await {
                    Ok((mut client, peer)) => {
                        failures = 0;
                        let peer_ip = peer.ip();
                        let guard = match super::admit(&cfg, &admission, peer_ip) {
                            super::AdmitDecision::Allowed(guard) => guard,
                            super::AdmitDecision::SilentDrop => continue,
                            super::AdmitDecision::Reject(bytes) => {
                                // Off the accept path, and bounded: a client
                                // that doesn't read must not hold this loop.
                                // monoio's write_all takes ownership; the
                                // to_vec() copy is only paid on reject paths.
                                monoio::spawn(async move {
                                    let _ = monoio::time::timeout(
                                        super::REJECT_WRITE_TIMEOUT,
                                        client.write_all(bytes.to_vec()),
                                    )
                                    .await;
                                });
                                continue;
                            }
                        };
                        let _ = client.set_nodelay(true);
                        apply_keepalive(&client, &cfg.tcp_keepalive);
                        let cfg = Arc::clone(&cfg);
                        let pool = pool.clone();
                        let connector = MonoConnector {
                            connect_timeout: cfg.connect_timeout,
                            tcp_keepalive: cfg.tcp_keepalive.clone(),
                            upstream_proxy: cfg.upstream_proxy,
                        };
                        monoio::spawn(async move {
                            let _g = guard;
                            proxy_forward(MonoConn::new(client), connector, cfg, peer_ip, pool)
                                .await;
                        });
                    }
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        super::log_accept_error(&e, failures);
                        monoio::time::sleep(super::accept_error_backoff(failures)).await;
                        continue;
                    }
                }
            }
        });
    }
}

#[cfg(all(feature = "engine-uring", target_os = "linux"))]
#[allow(unused_imports)]
pub use monoio_backend::{run_forward as run_monoio_forward, MonoConn, MonoConnector};

// ===================== platform-selecting entry point =====================

/// Which runtime backend to drive the shared proxy engine with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Best for the platform: io_uring (monoio) on Linux, tokio elsewhere.
    Auto,
    /// Portable thread-per-core tokio (works everywhere, incl. Windows).
    Tokio,
    /// io_uring (monoio) — Linux only.
    Uring,
}

/// How often the host's own addresses are re-read for the blocked set.
const LOCAL_ADDRESS_REFRESH: Duration = Duration::from_secs(60);

/// Load the proxy host's own addresses into the blocked set now, and keep
/// them current: addresses come and go (DHCP, IPv6 privacy addresses, VPNs).
fn spawn_local_address_refresh() {
    match crate::security::refresh_local_addresses() {
        Ok(held) => debug!(blocks = held, "Blocking the proxy host's own addresses"),
        Err(e) => warn!(error = %e, "Could not list this host's addresses to block them"),
    }
    let _ = std::thread::Builder::new()
        .name("local-addresses".into())
        .spawn(|| loop {
            std::thread::sleep(LOCAL_ADDRESS_REFRESH);
            if let Err(e) = crate::security::refresh_local_addresses() {
                debug!(error = %e, "Could not re-read this host's addresses");
            }
        });
}

/// Run the FORWARD proxy (per-request routing + SSRF) with the chosen backend,
/// selecting per platform exactly like `run`. No fixed upstream — each request's
/// target is parsed and routed. `security` drives the source-IP allowlist and
/// the SSRF blocklist.
pub fn run_forward(
    listen: std::net::SocketAddr,
    cfg: Arc<EngineConfig>,
    threads: usize,
    backend: Backend,
) -> std::io::Result<()> {
    if cfg.security.block_private_ips {
        spawn_local_address_refresh();
    }
    let resolved = match backend {
        Backend::Auto => {
            if cfg!(all(feature = "engine-uring", target_os = "linux")) {
                Backend::Uring
            } else {
                Backend::Tokio
            }
        }
        b => b,
    };
    match resolved {
        Backend::Tokio => run_tokio_forward(listen, cfg, threads),
        Backend::Uring => {
            #[cfg(all(feature = "engine-uring", target_os = "linux"))]
            {
                run_monoio_forward(listen, cfg, threads)
            }
            #[cfg(not(all(feature = "engine-uring", target_os = "linux")))]
            {
                let _ = cfg;
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "io_uring backend not built (enable feature `engine-uring` on Linux)",
                ))
            }
        }
        Backend::Auto => unreachable!("resolved above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod review_admission;
    mod review_destination;
    mod review_request;
    mod review_response;

    /// Read one whole request (never a partial body), as most of these tests
    /// want it: its bytes, with anything after it left in `acc`.
    async fn relay_once<C: ProxyIo>(
        src: &mut C,
        acc: &mut BytesMut,
        head_timeout: Option<Duration>,
        max_body: u64,
    ) -> Result<Bytes, RelayErr> {
        relay_once_with_metadata(src, acc, head_timeout, None, max_body)
            .await
            .map(|(bytes, _)| bytes)
    }

    /// `relay_once`, with a body idle limit and the parsed head's metadata.
    async fn relay_once_with_metadata<C: ProxyIo>(
        src: &mut C,
        acc: &mut BytesMut,
        head_timeout: Option<Duration>,
        body_idle_timeout: Option<Duration>,
        max_body: u64,
    ) -> Result<(Bytes, MessageMetadata), RelayErr> {
        let request = read_request(
            src,
            acc,
            head_timeout,
            body_idle_timeout,
            max_body,
            usize::MAX,
        )
        .await?;
        assert!(matches!(request.rest, BodyRest::Complete));
        Ok((request.bytes, request.meta))
    }

    /// In-memory ProxyIo: replays scripted read chunks, captures writes.
    struct MockConn {
        reads: std::collections::VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }
    impl MockConn {
        fn new(chunks: Vec<&[u8]>) -> Self {
            MockConn {
                reads: chunks.into_iter().map(|c| c.to_vec()).collect(),
                written: Vec::new(),
            }
        }
    }
    impl ProxyIo for MockConn {
        async fn read_append(&mut self, acc: &mut bytes::BytesMut) -> std::io::Result<usize> {
            match self.reads.pop_front() {
                Some(chunk) => {
                    acc.extend_from_slice(&chunk);
                    Ok(chunk.len())
                }
                None => Ok(0), // EOF
            }
        }
        async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
            self.written.extend_from_slice(data);
            Ok(())
        }
    }

    // A tiny single-threaded executor so we can drive the async core in tests
    // without pulling in a runtime.
    fn block_on<F: std::future::Future>(mut fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = unsafe { std::pin::Pin::new_unchecked(&mut fut) };
        loop {
            // MockConn never returns Pending, so a single poll suffices; loop for safety.
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn relay_one_request_reassembled_across_chunks() {
        // Head split across two reads, then the body.
        let mut conn = MockConn::new(vec![
            b"POST / HTTP/1.1\r\nHost: x\r\n",
            b"Content-Length: 5\r\n\r\nhel",
            b"lo",
        ]);
        let mut acc = bytes::BytesMut::new();
        let msg = block_on(relay_once(&mut conn, &mut acc, None, 0)).expect("complete");
        assert_eq!(
            &msg[..],
            &b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"[..]
        );
        assert!(acc.is_empty());
    }

    #[test]
    fn relay_leaves_pipelined_remainder() {
        let mut conn = MockConn::new(vec![
            b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n",
        ]);
        let mut acc = bytes::BytesMut::new();
        let first = block_on(relay_once(&mut conn, &mut acc, None, 0)).expect("first");
        assert_eq!(&first[..], &b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"[..]);
        // The second request stays buffered for the next call.
        let second = block_on(relay_once(&mut conn, &mut acc, None, 0)).expect("second");
        assert_eq!(&second[..], &b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n"[..]);
    }

    #[test]
    fn relay_rejects_smuggling() {
        let mut conn = MockConn::new(vec![
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ]);
        let mut acc = bytes::BytesMut::new();
        assert!(block_on(relay_once(&mut conn, &mut acc, None, 0)).is_err());
    }

    #[test]
    fn relay_eof_returns_none() {
        let mut conn = MockConn::new(vec![]); // immediate EOF
        let mut acc = bytes::BytesMut::new();
        assert!(block_on(relay_once(&mut conn, &mut acc, None, 0)).is_err());
    }

    /// Stub Connect that panics on any use — proves resolve_target's literal-IP
    /// branch never touches DNS or TCP (no .connect()).
    struct PanicConnect;
    impl Connect for PanicConnect {
        type Conn = MockConn;
        async fn connect(&self, _: SocketAddr) -> std::io::Result<MockConn> {
            unreachable!("connect must not be called from resolve_target")
        }
        async fn tunnel(_: MockConn, _: MockConn, _: Option<Duration>) {
            unreachable!()
        }
    }

    /// DnsClient::Os with `cache: None` — a literal-IP target never reaches
    /// the resolver, so the cache doesn't matter; this is the minimal client
    /// we can construct for tests that exercise the literal-IP shortcut.
    fn panic_client() -> Arc<crate::dns::DnsClient> {
        Arc::new(crate::dns::DnsClient::new_os(None))
    }

    /// Verifies the defense-in-depth check: resolve_target rejects private
    /// literal IPs on its own (no upstream is_blocked_target needed) when
    /// block_private_ips is on, including the IPv4-mapped IPv6 form.
    #[test]
    fn resolve_target_blocks_literal_private_ip_defense_in_depth() {
        let sec = SecurityConfig {
            block_private_ips: true,
            ..SecurityConfig::default()
        };
        let dns = panic_client();

        // Native IPv4 private.
        assert!(matches!(
            block_on(resolve_target("127.0.0.1", 80, &sec, &dns)),
            Err(AcquireErr::Blocked(_))
        ));

        // IPv4-mapped IPv6 private (the bypass class — the one we just fixed
        // in is_private_ip; this test proves the protection also applies at
        // resolve_target's literal-IP short-circuit).
        assert!(matches!(
            block_on(resolve_target("::ffff:127.0.0.1", 80, &sec, &dns)),
            Err(AcquireErr::Blocked(_))
        ));

        // Public IP must pass through (literal-IP shortcut: doesn't call DnsClient).
        assert!(block_on(resolve_target("8.8.8.8", 80, &sec, &dns)).is_ok());

        // When block_private_ips is OFF, private literal IPs are allowed (sanity).
        let off = SecurityConfig {
            block_private_ips: false,
            ..SecurityConfig::default()
        };
        assert!(block_on(resolve_target("127.0.0.1", 80, &off, &dns)).is_ok());
    }

    // ---- proxy_forward end-to-end over scripted connections ----

    /// A `MockConn` behind a shared handle, so a test can keep inspecting what
    /// was written after `proxy_forward` has taken ownership of the connection.
    #[derive(Clone)]
    struct SharedConn {
        conn: Rc<std::cell::RefCell<MockConn>>,
        opts: Rc<std::cell::RefCell<ConnOpts>>,
    }
    /// Optional misbehaviour for a `SharedConn`.
    #[derive(Default)]
    struct ConnOpts {
        /// Once the scripted reads run out, time out instead of reporting EOF
        /// (an upstream that has gone silent).
        stall_when_drained: bool,
        /// Fail writes once this many bytes have been accepted (a client that
        /// has gone away).
        fail_writes_after: Option<usize>,
        /// Once this many bytes have been accepted, writes never complete (a
        /// client that is connected but has stopped reading).
        stall_writes_after: Option<usize>,
        /// The limit passed with each read that asked for one.
        timed_reads: Vec<Duration>,
        /// Each read takes this long (a peer that trickles its data).
        read_delay: Option<Duration>,
        /// `stale()` reports whether scripted reads are left (data the peer
        /// sent without being asked).
        stale_when_unread: bool,
        /// With `stale_when_unread`: a check that finds data consumes it, as
        /// the tokio backend's may.
        stale_consumes: bool,
        /// Another connection to observe: at every read on this one, how many
        /// bytes the watched one had been sent so far is appended to `seen`.
        watch: Option<Rc<std::cell::RefCell<MockConn>>>,
        seen: Vec<usize>,
        /// What `local_addr()` reports, and how many times it was asked.
        local_addr: Option<SocketAddr>,
        local_addr_reads: usize,
    }
    impl SharedConn {
        fn new(chunks: Vec<&[u8]>) -> Self {
            SharedConn {
                conn: Rc::new(std::cell::RefCell::new(MockConn::new(chunks))),
                opts: Rc::default(),
            }
        }
        fn written(&self) -> String {
            String::from_utf8_lossy(&self.conn.borrow().written).into_owned()
        }
        fn unread(&self) -> usize {
            self.conn.borrow().reads.len()
        }
        fn stalling(self) -> Self {
            self.opts.borrow_mut().stall_when_drained = true;
            self
        }
        fn failing_writes_after(self, bytes: usize) -> Self {
            self.opts.borrow_mut().fail_writes_after = Some(bytes);
            self
        }
        fn stalling_writes_after(self, bytes: usize) -> Self {
            self.opts.borrow_mut().stall_writes_after = Some(bytes);
            self
        }
        fn stale_when_unread(self) -> Self {
            self.opts.borrow_mut().stale_when_unread = true;
            self
        }
        fn stale_consumes(self) -> Self {
            self.opts.borrow_mut().stale_consumes = true;
            self
        }
        fn slow_reads(self, each: Duration) -> Self {
            self.opts.borrow_mut().read_delay = Some(each);
            self
        }
        fn timed_reads(&self) -> Vec<Duration> {
            self.opts.borrow().timed_reads.clone()
        }
        fn watching(self, other: &SharedConn) -> Self {
            self.opts.borrow_mut().watch = Some(Rc::clone(&other.conn));
            self
        }
        fn seen(&self) -> Vec<usize> {
            self.opts.borrow().seen.clone()
        }
        fn with_local_addr(self, addr: SocketAddr) -> Self {
            self.opts.borrow_mut().local_addr = Some(addr);
            self
        }
        fn local_addr_reads(&self) -> usize {
            self.opts.borrow().local_addr_reads
        }
    }
    impl ProxyIo for SharedConn {
        async fn read_append(&mut self, acc: &mut bytes::BytesMut) -> std::io::Result<usize> {
            let mut opts = self.opts.borrow_mut();
            if let Some(delay) = opts.read_delay {
                std::thread::sleep(delay);
            }
            if let Some(watched) = opts.watch.clone() {
                opts.seen.push(watched.borrow().written.len());
            }
            match self.conn.borrow_mut().reads.pop_front() {
                Some(chunk) => {
                    acc.extend_from_slice(&chunk);
                    Ok(chunk.len())
                }
                None if opts.stall_when_drained => Err(std::io::ErrorKind::TimedOut.into()),
                None => Ok(0), // EOF
            }
        }
        async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
            let stall = self.opts.borrow().stall_writes_after;
            if stall.is_some_and(|limit| self.conn.borrow().written.len() >= limit) {
                return std::future::pending().await;
            }
            let mut conn = self.conn.borrow_mut();
            if let Some(limit) = self.opts.borrow().fail_writes_after {
                if conn.written.len() >= limit {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
            }
            conn.written.extend_from_slice(data);
            Ok(())
        }
        async fn read_append_timeout(
            &mut self,
            acc: &mut bytes::BytesMut,
            dur: Duration,
        ) -> std::io::Result<usize> {
            self.opts.borrow_mut().timed_reads.push(dur);
            self.read_append(acc).await
        }
        fn stale(&self) -> bool {
            let opts = self.opts.borrow();
            let found = opts.stale_when_unread && !self.conn.borrow().reads.is_empty();
            if found && opts.stale_consumes {
                self.conn.borrow_mut().reads.pop_front();
            }
            found
        }
        fn local_addr(&self) -> Option<SocketAddr> {
            let mut opts = self.opts.borrow_mut();
            opts.local_addr_reads += 1;
            opts.local_addr
        }
        /// These connections are never "slow": an operation either completes
        /// at once or never does. So one poll decides — pending means the
        /// limit would have expired.
        async fn timeout<F: std::future::Future>(_dur: Duration, fut: F) -> Option<F::Output> {
            let mut fut = std::pin::pin!(fut);
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(out) => Some(out),
                    std::task::Poll::Pending => None,
                })
            })
            .await
        }
    }

    /// Hands out pre-scripted upstream connections in order. A connect beyond
    /// the script fails (-> 502), so `connects()` tells how many were opened.
    #[derive(Clone)]
    struct ScriptConnect {
        upstreams: Rc<std::cell::RefCell<std::collections::VecDeque<SharedConn>>>,
        connects: Rc<std::cell::Cell<usize>>,
    }
    impl ScriptConnect {
        fn new(upstreams: &[SharedConn]) -> Self {
            ScriptConnect {
                upstreams: Rc::new(std::cell::RefCell::new(upstreams.iter().cloned().collect())),
                connects: Rc::new(std::cell::Cell::new(0)),
            }
        }
        fn connects(&self) -> usize {
            self.connects.get()
        }
    }
    impl Connect for ScriptConnect {
        type Conn = SharedConn;
        async fn connect(&self, _: SocketAddr) -> std::io::Result<SharedConn> {
            self.connects.set(self.connects.get() + 1);
            self.upstreams
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| std::io::Error::other("no scripted upstream left"))
        }
        async fn tunnel(_: SharedConn, _: SharedConn, _: Option<Duration>) {
            unreachable!("no CONNECT in these tests")
        }
    }

    fn forward_test_config() -> Arc<EngineConfig> {
        Arc::new(forward_test_engine_config())
    }

    /// `forward_test_config` with both idle timeouts switched on.
    fn forward_test_config_with_timeouts() -> Arc<EngineConfig> {
        Arc::new(EngineConfig {
            upstream_read_timeout: Duration::from_secs(7),
            client_idle_timeout: Duration::from_secs(9),
            ..forward_test_engine_config()
        })
    }

    fn forward_test_engine_config() -> EngineConfig {
        EngineConfig {
            security: Arc::new(SecurityConfig::default()),
            dns_client: panic_client(), // targets are literal IPs: never resolved
            rate_limit: RateLimitConfig::default(),
            pool_max_per_host: 4,
            pool_max_total: 16,
            pool_idle_timeout: Duration::ZERO,
            pool_max_lifetime: Duration::ZERO,
            connect_timeout: Duration::ZERO,
            upstream_proxy: None,
            header_read_timeout: Duration::ZERO,
            upstream_read_timeout: Duration::ZERO,
            client_idle_timeout: Duration::ZERO,
            tunnel_idle_timeout: Duration::ZERO,
            tcp_keepalive: crate::config::TcpKeepaliveConfig::default(),
            forwarded_for: true,
            max_request_body_bytes: 0,
            max_requests_per_conn: 0,
            max_connections: 0,
            max_connections_per_client: 0,
            log_requests: false,
            welcome: None,
        }
    }

    /// Run `proxy_forward` for one client connection sending `requests` (one
    /// read each), against the scripted `upstreams`. Returns what the client
    /// received and the connector (for its connect count).
    fn run_forward_test(requests: Vec<&[u8]>, upstreams: &[SharedConn]) -> (String, ScriptConnect) {
        run_forward_with(SharedConn::new(requests), upstreams)
    }

    /// Like `run_forward_test`, for a client connection the test built itself.
    fn run_forward_with(client: SharedConn, upstreams: &[SharedConn]) -> (String, ScriptConnect) {
        run_forward_cfg(client, upstreams, forward_test_config())
    }

    fn run_forward_cfg(
        client: SharedConn,
        upstreams: &[SharedConn],
        cfg: Arc<EngineConfig>,
    ) -> (String, ScriptConnect) {
        let connector = ScriptConnect::new(upstreams);
        let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
        block_on(proxy_forward(
            client.clone(),
            connector.clone(),
            cfg,
            "10.0.0.7".parse().unwrap(),
            pool,
        ));
        (client.written(), connector)
    }

    /// Regression: admission unwrapped the rate limiter's lock, so one panic
    /// while it was held made every later accept panic, and with it the
    /// worker thread's accept loop.
    #[test]
    fn admit_survives_a_poisoned_rate_limiter_lock() {
        let cfg = forward_test_engine_config();
        let adm = Admission::new(cfg.rate_limit.clone());
        let held = Arc::clone(&adm);
        let _ = std::thread::spawn(move || {
            let _guard = held.limiter.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(adm.limiter.is_poisoned());
        assert!(matches!(
            admit(&cfg, &adm, "10.0.0.7".parse().unwrap()),
            AdmitDecision::Allowed(_)
        ));
    }

    /// Regression: only the global cap limited connections, so one client
    /// could hold every slot (e.g. with idle CONNECT tunnels) and lock all
    /// others out.
    #[test]
    fn one_client_cannot_take_every_connection_slot() {
        let cfg = EngineConfig {
            max_connections: 10,
            max_connections_per_client: 3,
            ..forward_test_engine_config()
        };
        let adm = Admission::new(cfg.rate_limit.clone());
        let greedy: IpAddr = "10.0.0.7".parse().unwrap();
        // The same client spelled as an IPv4-mapped IPv6 address counts too.
        let greedy_mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
        let mut held = Vec::new();
        for peer in [greedy, greedy_mapped, greedy] {
            match admit(&cfg, &adm, peer) {
                AdmitDecision::Allowed(guard) => held.push(guard),
                _ => panic!("the first three are within the cap"),
            }
        }
        assert!(matches!(
            admit(&cfg, &adm, greedy_mapped),
            AdmitDecision::Reject(RESP_429_CLIENT_CONNS)
        ));
        // The refusal gave its global slot back, and others still get in.
        assert_eq!(adm.open(), 3);
        let other = admit(&cfg, &adm, "10.0.0.8".parse().unwrap());
        assert!(matches!(other, AdmitDecision::Allowed(_)));
        drop(other);
        // A finished connection frees the client's slot.
        held.pop();
        assert_eq!(adm.open(), 2);
        assert!(matches!(
            admit(&cfg, &adm, greedy),
            AdmitDecision::Allowed(_)
        ));
        drop(held);
        assert_eq!(adm.open(), 0);
        assert!(adm.per_client.lock().unwrap().is_empty());
    }

    /// Regression: each refusal at a connection limit wrote its own WARN
    /// line, so a client retrying at once filled the log.
    #[test]
    fn connection_refusals_are_logged_once_a_minute_with_a_count() {
        let cfg = EngineConfig {
            max_connections_per_client: 1,
            ..forward_test_engine_config()
        };
        let adm = Admission::new(cfg.rate_limit.clone());
        let a: IpAddr = "203.0.113.30".parse().unwrap();
        let b: IpAddr = "203.0.113.31".parse().unwrap();
        let t0 = std::time::Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let _held_a = admit_at(&cfg, &adm, a, at(0));
        let _held_b = admit_at(&cfg, &adm, b, at(0));
        // The first refusal is logged; the next ones within the minute are
        // counted, per client.
        for s in 1..=5 {
            assert!(matches!(
                admit_at(&cfg, &adm, a, at(s)),
                AdmitDecision::Reject(_)
            ));
        }
        let kind = "max_connections_per_client";
        // Still within the minute: held back too (the fifth since the line).
        assert_eq!(adm.refusal_to_log(kind, a, at(30)), None);
        // Another client has its own allowance.
        assert_eq!(adm.refusal_to_log(kind, b, at(30)), Some(0));
        // A minute after the first line, the next one carries the count.
        assert_eq!(adm.refusal_to_log(kind, a, at(61)), Some(5));
        assert_eq!(adm.refusal_to_log(kind, a, at(62)), None);
    }

    /// Regression: every connection from outside the allowlist was logged,
    /// so a connect loop from any reachable host could fill the disk.
    #[test]
    fn drops_from_outside_the_allowlist_are_logged_once_per_interval() {
        let log = DropLog::default();
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        let t0 = std::time::Instant::now();
        assert_eq!(log.should_log(a, t0), Some(0));
        for _ in 0..5 {
            assert_eq!(log.should_log(a, t0 + Duration::from_secs(1)), None);
        }
        // Another address is reported on its own.
        assert_eq!(log.should_log(b, t0 + Duration::from_secs(2)), Some(0));
        // After the interval, the next line carries the count it held back.
        assert_eq!(log.should_log(a, t0 + DROP_LOG_INTERVAL), Some(5));
        assert_eq!(log.should_log(a, t0 + DROP_LOG_INTERVAL), None);
        log.cleanup(t0 + DROP_LOG_INTERVAL * 3);
        assert!(log.seen.lock().unwrap().is_empty());
    }

    const GET: &[u8] = b"GET http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n";
    const OK_2: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";

    /// Regression: a chunked upload reached the origin without its
    /// Transfer-Encoding header, so the chunk bytes parsed as a second request.
    #[test]
    fn forward_chunked_upload_keeps_its_framing() {
        let upstream = SharedConn::new(vec![OK_2]);
        let (client, _) = run_forward_test(
            vec![
                b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: 93.184.216.34\r\n\
                   Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ],
            std::slice::from_ref(&upstream),
        );
        let sent = upstream.written();
        assert!(sent.starts_with("POST /up HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("Transfer-Encoding: chunked\r\n"), "{sent}");
        assert!(sent.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "{sent}");
        assert_eq!(client.as_bytes(), OK_2);
    }

    /// Regression: a HEAD response advertising a Content-Length made the proxy
    /// wait for a body that never comes. It must complete at the head, and the
    /// upstream connection must stay usable for the next request.
    #[test]
    fn forward_head_response_has_no_body() {
        let head_resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 1256\r\n\r\n";
        let upstream = SharedConn::new(vec![head_resp, OK_2]);
        let (client, connector) = run_forward_test(
            vec![
                b"HEAD http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n",
                GET,
            ],
            &[upstream],
        );
        let expected = [head_resp, OK_2].concat();
        assert_eq!(client.as_bytes(), &expected[..]);
        assert_eq!(connector.connects(), 1, "upstream should be reused");
    }

    /// Regression: `100 Continue` was returned as the whole response and the
    /// real one stayed queued on the upstream, to be served to the next request.
    #[test]
    fn interim_response_is_followed_by_the_final_one() {
        let upstream = SharedConn::new(vec![
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond",
        ]);
        let (client, connector) = run_forward_test(
            vec![
                // No Expect: the 100 is the origin's own idea, and relayed.
                b"PUT http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\
                  Content-Length: 1\r\n\r\nx",
                GET,
            ],
            &[upstream],
        );
        assert_eq!(
            client,
            "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst\
             HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"
        );
        assert_eq!(connector.connects(), 1);
    }

    /// An HTTP/1.0 client doesn't know 1xx responses: drop them, keep the final.
    #[test]
    fn interim_response_is_not_sent_to_http10_clients() {
        let upstream = SharedConn::new(vec![b"HTTP/1.1 100 Continue\r\n\r\n", OK_2]);
        let (client, _) = run_forward_test(
            vec![b"GET http://93.184.216.34/a HTTP/1.0\r\nHost: 93.184.216.34\r\n\r\n"],
            &[upstream],
        );
        assert_eq!(client, OK_2_CLOSING);
    }

    /// `OK_2` as sent to a client whose connection closes after it.
    const OK_2_CLOSING: &str =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

    /// Regression: a response with no Content-Length / chunked encoding reached
    /// the client as headers only. The body runs to upstream close; afterwards
    /// the client connection is closed and the upstream is not reused.
    #[test]
    fn forward_close_delimited_response_delivers_the_body() {
        let upstream = SharedConn::new(vec![
            b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>",
            b"body</html>",
        ]);
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare.clone()]);
        assert_eq!(
            client,
            "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>body</html>"
        );
        // The second pipelined request is not served: the connection closed.
        assert_eq!(connector.connects(), 1);
        assert_eq!(spare.written(), "");
    }

    /// An upstream that announces `Connection: close` must not be reused.
    #[test]
    fn forward_does_not_reuse_upstream_after_connection_close() {
        let first = SharedConn::new(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
        ]);
        let second = SharedConn::new(vec![OK_2]);
        let (_, connector) = run_forward_test(vec![GET, GET], &[first.clone(), second.clone()]);
        assert_eq!(connector.connects(), 2);
        assert_eq!(first.written().matches("GET /a").count(), 1);
        assert_eq!(second.written().matches("GET /a").count(), 1);
    }

    /// A stale keep-alive (closed with no response byte) is the one case where
    /// an idempotent request is replayed on a fresh connection.
    #[test]
    fn forward_retries_idempotent_request_on_stale_connection() {
        let stale = SharedConn::new(vec![OK_2]); // answers once, then EOF
        let fresh = SharedConn::new(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew"]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[stale, fresh.clone()]);
        assert!(client.ends_with("\r\n\r\nnew"), "{client}");
        assert!(!client.contains("502"), "{client}");
        assert_eq!(connector.connects(), 2);
        assert_eq!(fresh.written().matches("GET /a").count(), 1);
    }

    /// Regression: once response bytes have arrived the origin has acted on the
    /// request, so a failure is a 502 — never a replay.
    #[test]
    fn forward_does_not_retry_after_a_partial_response() {
        let upstream = SharedConn::new(vec![
            OK_2,
            b"HTTP/1.1 200 OK\r\nContent-Len", // then EOF
        ]);
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare.clone()]);
        assert!(
            client.ends_with(std::str::from_utf8(RESP_502).unwrap()),
            "{client}"
        );
        assert_eq!(connector.connects(), 1, "must not reconnect to replay");
        assert_eq!(spare.written(), "");
    }

    /// A body cut short after its head went out can't become a 502 any more:
    /// the client gets what arrived and then a closed connection, which tells
    /// it the response is incomplete. The request is not replayed, and nothing
    /// else is served on either connection.
    #[test]
    fn forward_truncated_body_closes_the_client_connection() {
        let truncated: [&[u8]; 2] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        ];
        for response in truncated {
            let upstream = SharedConn::new(vec![OK_2, response]); // then EOF
            let spare = SharedConn::new(vec![OK_2, OK_2]);
            let (client, connector) =
                run_forward_test(vec![GET, GET, GET], &[upstream, spare.clone()]);
            let mut expected = OK_2.to_vec();
            expected.extend_from_slice(response);
            assert_eq!(client.as_bytes(), expected);
            assert_eq!(connector.connects(), 1, "must not reconnect to replay");
            assert_eq!(spare.written(), "");
        }
    }

    /// Regression: the whole response was read into memory before any of it
    /// was sent on, so a large download cost its size in RAM and an endless
    /// stream never reached the client at all. Each piece must be on its way
    /// to the client before the next one is read.
    #[test]
    fn forward_streams_the_body_as_it_arrives() {
        let cases: [Vec<&[u8]>; 3] = [
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
                b"one",
                b"two",
                b"six",
            ],
            vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"3\r\none\r\n",
                b"3\r\ntwo\r\n",
                b"0\r\n\r\n",
            ],
            // An event stream: no length at all.
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
                b"data: 1\n\n",
                b"data: 2\n\n",
                b"data: 3\n\n",
            ],
        ];
        for pieces in cases {
            let client = SharedConn::new(vec![GET]);
            let upstream = SharedConn::new(pieces.clone()).watching(&client);
            let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
            assert_eq!(received.as_bytes(), pieces.concat());

            // Before the upstream's read number n+1, the client had already
            // been sent everything from reads 1..=n. (The very first read
            // happens with nothing sent yet.)
            let seen = upstream.seen();
            let mut sent = 0usize;
            for (n, piece) in pieces.iter().enumerate() {
                assert_eq!(seen[n], sent, "before read {} of {pieces:?}", n + 1);
                sent += piece.len();
            }
        }
    }

    /// Framing that straddles read boundaries (a chunk-size line and a chunk's
    /// CRLF split across reads) is relayed byte for byte, and the upstream
    /// stays usable for the next request.
    #[test]
    fn forward_streamed_responses_keep_the_upstream_reusable() {
        let responses: [Vec<&[u8]>; 3] = [
            vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1",
                b"0\r\n0123456789abcdef\r",
                b"\n3;x=y\r\nab",
                b"c\r\n0\r\nX-Trailer: t\r",
                b"\n\r\n",
            ],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nab",
                b"cd",
                b"ef",
            ],
            // Everything in one read, the common case for small responses.
            vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"],
        ];
        for pieces in responses {
            let mut script = pieces.clone();
            script.push(OK_2);
            let upstream = SharedConn::new(script);
            let (client, connector) =
                run_forward_test(vec![GET, GET], std::slice::from_ref(&upstream));
            let mut expected = pieces.concat();
            expected.extend_from_slice(OK_2);
            assert_eq!(client.as_bytes(), expected);
            assert_eq!(connector.connects(), 1, "upstream should be reused");
            assert_eq!(upstream.written().matches("GET /a").count(), 2);
        }
    }

    /// Bytes beyond the end of a response mean the upstream is out of step;
    /// they are not sent to the client and the connection is not reused.
    #[test]
    fn forward_drops_surplus_bytes_and_the_connection_that_sent_them() {
        let responses: [&[u8]; 2] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOKjunk",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\njunk",
        ];
        for response in responses {
            // The first upstream would answer a second request if asked.
            let first = SharedConn::new(vec![response, OK_2]);
            let second = SharedConn::new(vec![OK_2]);
            let (client, connector) = run_forward_test(vec![GET, GET], &[first.clone(), second]);
            assert!(!client.contains("junk"), "{client}");
            assert!(client.ends_with("OK"), "{client}");
            assert_eq!(connector.connects(), 2);
            assert_eq!(first.written().matches("GET /a").count(), 1);
        }
    }

    /// A malformed chunked body is not passed on past the bad framing.
    #[test]
    fn forward_stops_at_malformed_chunked_framing() {
        let upstream = SharedConn::new(vec![
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n",
            b"zz\r\nsmuggled",
        ]);
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare]);
        assert!(client.ends_with("2\r\nOK\r\n"), "{client}");
        assert_eq!(connector.connects(), 1);
    }

    /// When the client goes away mid-download the proxy stops pulling from the
    /// upstream instead of reading the rest of an (endless) body.
    #[test]
    fn forward_stops_reading_when_the_client_is_gone() {
        let mut script: Vec<&[u8]> = vec![b"HTTP/1.1 200 OK\r\n\r\n"];
        script.extend(std::iter::repeat_n(&b"0123456789"[..], 1000));
        let upstream = SharedConn::new(script);
        let client = SharedConn::new(vec![GET]).failing_writes_after(100);
        let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert!(received.len() < 200, "{}", received.len());
        assert!(upstream.unread() > 900, "{} reads left", upstream.unread());
    }

    /// An upstream that never answers gets a 504 once the read timeout fires,
    /// and the request is not replayed, even on a reused connection.
    #[test]
    fn forward_answers_504_when_the_upstream_is_silent() {
        let upstream = SharedConn::new(vec![OK_2]).stalling();
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare.clone()]);
        assert!(
            client.ends_with(std::str::from_utf8(RESP_504).unwrap()),
            "{client}"
        );
        assert_eq!(
            connector.connects(),
            1,
            "a timeout is not a stale connection"
        );
        assert_eq!(spare.written(), "");
    }

    /// An upstream that stalls mid-body: the client's connection is closed
    /// rather than left waiting forever.
    #[test]
    fn forward_closes_the_client_when_the_upstream_stalls_mid_body() {
        let upstream =
            SharedConn::new(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"]).stalling();
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare]);
        assert!(client.ends_with("\r\n\r\nabc"), "{client}");
        assert_eq!(connector.connects(), 1);
    }

    /// A client that stays connected but stops reading used to block the
    /// write to it forever, holding its connection and an upstream one. With
    /// the idle limit on, the transfer is abandoned instead.
    #[test]
    fn forward_gives_up_on_a_client_that_stops_reading() {
        let mut script: Vec<&[u8]> = vec![b"HTTP/1.1 200 OK\r\n\r\n"];
        script.extend(std::iter::repeat_n(&b"0123456789"[..], 1000));
        let upstream = SharedConn::new(script);
        let client = SharedConn::new(vec![GET, GET]).stalling_writes_after(100);
        let (received, connector) = run_forward_cfg(
            client.clone(),
            std::slice::from_ref(&upstream),
            forward_test_config_with_timeouts(),
        );
        assert!(received.len() < 200, "{}", received.len());
        assert!(upstream.unread() > 900, "{} reads left", upstream.unread());
        // The connection is dropped: the second request is never read.
        assert_eq!(client.unread(), 1);
        assert_eq!(connector.connects(), 1);
    }

    /// An upstream that connects but never takes the request is a timeout
    /// (504), and the request is not replayed elsewhere.
    #[test]
    fn forward_answers_504_when_the_upstream_stops_accepting_the_request() {
        let upstream = SharedConn::new(vec![OK_2]).stalling_writes_after(0);
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_cfg(
            SharedConn::new(vec![GET]),
            &[upstream, spare.clone()],
            forward_test_config_with_timeouts(),
        );
        assert_eq!(client.as_bytes(), RESP_504);
        assert_eq!(connector.connects(), 1);
        assert_eq!(spare.written(), "");
    }

    /// Regression: the request body read before forwarding had only a
    /// per-read idle limit, so a client could keep a connection by sending
    /// one byte just inside it, indefinitely. It now has a total deadline.
    #[test]
    fn trickled_request_body_hits_its_total_deadline() {
        let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
        let mut chunks: Vec<&[u8]> = vec![head];
        chunks.extend(std::iter::repeat_n(&b"x"[..], 10));
        let mut conn = SharedConn::new(chunks).slow_reads(Duration::from_millis(10));
        let mut acc = BytesMut::new();
        let result = block_on(relay_once_with_metadata(
            &mut conn,
            &mut acc,
            None,
            Some(Duration::from_millis(40)),
            0,
        ));
        assert!(matches!(result, Err(RelayErr::Closed)), "{result:?}");
        assert!(conn.unread() > 0, "gave up before the body was in");
    }

    /// Regression: the response head had only a per-read idle limit, so an
    /// origin trickling it a byte at a time held the request open forever.
    #[test]
    fn trickled_response_head_gets_504() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        let chunks: Vec<&[u8]> = resp.chunks(2).collect();
        let upstream = SharedConn::new(chunks).slow_reads(Duration::from_millis(10));
        let cfg = Arc::new(EngineConfig {
            upstream_read_timeout: Duration::from_millis(40),
            ..forward_test_engine_config()
        });
        let (client, _) = run_forward_cfg(
            SharedConn::new(vec![GET]),
            std::slice::from_ref(&upstream),
            cfg,
        );
        assert_eq!(client.as_bytes(), RESP_504);
        assert!(upstream.unread() > 0);
    }

    /// Regression: with `Expect: 100-continue` the proxy sent its own 100 and
    /// then relayed the origin's, so the client saw two.
    #[test]
    fn expect_100_continue_gets_a_single_100() {
        let upstream = SharedConn::new(vec![b"HTTP/1.1 100 Continue\r\n\r\n", OK_2]);
        let client = SharedConn::new(vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\
              Expect: 100-continue\r\n\r\n",
            b"hello",
        ]);
        let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(received.as_bytes(), [CONTINUE_100, OK_2].concat());
        // Other interim responses still get through.
        let upstream = SharedConn::new(vec![
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
            OK_2,
        ]);
        let client = SharedConn::new(vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\
              Expect: 100-continue\r\n\r\nhello",
        ]);
        let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(
            received,
            format!(
                "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n{}",
                std::str::from_utf8(OK_2).unwrap()
            )
        );
    }

    /// Regression: a small body sent with CONNECT was read and silently
    /// dropped, and the tunnel opened anyway.
    #[test]
    fn connect_with_a_body_is_refused() {
        let (client, connector) = run_forward_test(
            vec![
                b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\
                   Content-Length: 5\r\n\r\nhello",
            ],
            &[],
        );
        assert_eq!(client.as_bytes(), RESP_400);
        assert_eq!(connector.connects(), 0);
    }

    /// Regression: an upstream connection was reused without checking it,
    /// so a response it had sent unasked (planted by a request smuggled in
    /// the previous body) answered the next request — possibly another
    /// client's, through the pool.
    #[test]
    fn upstream_with_unasked_data_is_not_reused() {
        let planted: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nPLANTED!";
        let first = SharedConn::new(vec![OK_2, planted]).stale_when_unread();
        let second = SharedConn::new(vec![OK_2]);
        // Same client: the fast path checks too.
        let (client, connector) = run_forward_test(vec![GET, GET], &[first.clone(), second]);
        assert_eq!(client.as_bytes(), [OK_2, OK_2].concat());
        assert_eq!(connector.connects(), 2);

        // Through the pool: a stale idle connection is skipped and closed.
        let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
        let stale = SharedConn::new(vec![planted]).stale_when_unread();
        pool.borrow_mut()
            .checkin("93.184.216.34".into(), 80, stale, std::time::Instant::now());
        let fresh = SharedConn::new(vec![OK_2]);
        let connector = ScriptConnect::new(std::slice::from_ref(&fresh));
        let client = SharedConn::new(vec![GET]);
        block_on(proxy_forward(
            client.clone(),
            connector.clone(),
            forward_test_config(),
            "10.0.0.8".parse().unwrap(),
            Rc::clone(&pool),
        ));
        assert_eq!(client.written().as_bytes(), OK_2);
        assert_eq!(connector.connects(), 1);
    }

    /// A stale check may consume what it finds, so a connection found stale
    /// must be dropped on the spot. Regression guard: the fast path used to
    /// hand a stale connection to `park`, whose own check would then find
    /// nothing left and put the out-of-step connection in the shared pool.
    #[test]
    fn upstream_found_stale_is_dropped_even_if_the_check_consumed_the_evidence() {
        let planted: &[u8] = b"X";
        let first = SharedConn::new(vec![OK_2, planted])
            .stale_when_unread()
            .stale_consumes();
        let second = SharedConn::new(vec![OK_2]);
        let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
        let connector = ScriptConnect::new(&[first.clone(), second]);
        let client = SharedConn::new(vec![GET, GET]);
        block_on(proxy_forward(
            client.clone(),
            connector.clone(),
            forward_test_config(),
            "10.0.0.8".parse().unwrap(),
            Rc::clone(&pool),
        ));
        assert_eq!(client.written().as_bytes(), [OK_2, OK_2].concat());
        assert_eq!(connector.connects(), 2);
        // Only the second (clean) connection may be pooled at the end.
        assert_eq!(pool.borrow().total, 1);
        assert!(pool.borrow_mut().checkout("93.184.216.34", 80).is_some());
        assert!(pool.borrow_mut().checkout("93.184.216.34", 80).is_none());
    }

    /// Regression: the welcome page check read the connection's local address
    /// (a system call) for every request to an IP-address URL. It is read
    /// once per connection, and the page still answers on that connection.
    #[test]
    fn local_address_is_read_once_per_connection() {
        let cfg = Arc::new(EngineConfig {
            welcome: Some(welcome::WelcomeConfig {
                dns_port: None,
                listen_port: None,
            }),
            ..forward_test_engine_config()
        });
        let to_bunker: &[u8] =
            b"GET http://192.0.2.10:8080/ HTTP/1.1\r\nHost: 192.0.2.10:8080\r\n\r\n";
        let client = SharedConn::new(vec![GET, GET, GET, to_bunker])
            .with_local_addr("192.0.2.10:8080".parse().unwrap());
        let upstream = SharedConn::new(vec![OK_2, OK_2, OK_2]);
        let (written, connector) = run_forward_cfg(client.clone(), &[upstream], cfg);
        // Three requests proxied on one upstream connection, then the page.
        assert!(written
            .starts_with(&String::from_utf8_lossy(&[OK_2, OK_2, OK_2].concat()).into_owned()));
        assert!(
            written[3 * OK_2.len()..].starts_with("HTTP/1.1 200 OK\r\n"),
            "{written}"
        );
        assert!(written.contains("text/html"), "{written}");
        assert_eq!(connector.connects(), 1);
        assert_eq!(client.local_addr_reads(), 1);
    }

    /// Regression: after a GET carrying a body, the upstream connection was
    /// kept. An origin that ignores bodies on GET reads the body as a request
    /// of its own, whose answer then waits for the next request.
    #[test]
    fn upstream_is_not_reused_after_a_body_on_get() {
        let get_with_body: &[u8] =
            b"GET http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\
            Content-Length: 5\r\n\r\nhello";
        let a = SharedConn::new(vec![OK_2, OK_2]);
        let b = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![get_with_body, GET], &[a, b]);
        assert_eq!(client.as_bytes(), [OK_2, OK_2].concat());
        assert_eq!(connector.connects(), 2);

        // A POST body is ordinary and doesn't stop reuse by this client.
        let post: &[u8] = b"POST http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\
            Content-Length: 5\r\n\r\nhello";
        let a = SharedConn::new(vec![OK_2, OK_2]);
        let (_, connector) = run_forward_test(vec![post, GET], &[a]);
        assert_eq!(connector.connects(), 1);
    }

    /// Regression: an upstream connection on which NTLM or Negotiate was used
    /// went back to the shared pool, handing the user's authenticated
    /// connection to the next client. It stays with its own client.
    #[test]
    fn connection_authenticated_upstream_is_not_shared() {
        let pooled_after = |request: &[u8], response: &[u8], again: bool| {
            let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
            let mut script = vec![response];
            let mut requests = vec![request];
            if again {
                script.push(OK_2);
                requests.push(request);
            }
            let upstream = SharedConn::new(script);
            let connector = ScriptConnect::new(&[upstream]);
            block_on(proxy_forward(
                SharedConn::new(requests),
                connector.clone(),
                forward_test_config(),
                "10.0.0.7".parse().unwrap(),
                Rc::clone(&pool),
            ));
            let pooled = pool.borrow().total;
            (pooled, connector.connects())
        };
        let ntlm: &[u8] = b"GET http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\
            Authorization: NTLM TlRMTVNTUAADAAAA\r\n\r\n";
        let challenge: &[u8] =
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n";
        // Baseline: an ordinary keep-alive connection is pooled.
        assert_eq!(pooled_after(GET, OK_2, false), (1, 1));
        assert_eq!(pooled_after(ntlm, OK_2, false), (0, 1));
        assert_eq!(pooled_after(GET, challenge, false), (0, 1));
        // Its own client keeps using it (the handshake needs that).
        assert_eq!(pooled_after(ntlm, OK_2, true), (0, 1));
    }

    /// Regression: the origin's hop-by-hop headers (Connection, Keep-Alive,
    /// Proxy-Authenticate, ones named in Connection, ...) reached the client.
    #[test]
    fn hop_by_hop_response_headers_are_not_relayed() {
        let resp: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: keep-alive, X-Hop\r\n\
            Keep-Alive: timeout=5\r\nX-Hop: 1\r\nProxy-Authenticate: Basic\r\nX-Kept: 2\r\n\
            Transfer-Encoding: chunked\r\nUpgrade: h2c\r\n\r\n2\r\nOK\r\n0\r\n\r\n";
        let upstream = SharedConn::new(vec![resp, OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[upstream]);
        assert_eq!(
            client,
            format!(
                "HTTP/1.1 200 OK\r\nX-Kept: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n{}",
                std::str::from_utf8(OK_2).unwrap()
            )
        );
        assert_eq!(connector.connects(), 1, "still reused");
        // An ordinary head goes out as it came.
        assert_eq!(
            client_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", false),
            None
        );
        assert_eq!(
            client_response_head(b"HTTP/1.1 204 No Content\r\n\r\n", false),
            None
        );
        assert_eq!(
            client_response_head(b"HTTP/1.1 204 No Content\r\n\r\n", true).unwrap(),
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        );
        // A framing header can't be removed by naming it in Connection.
        assert_eq!(
            client_response_head(
                b"HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 2\r\n\r\n",
                false
            )
            .unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
        );
    }

    /// Regression: an origin's 407 was relayed, inviting the client to send
    /// its proxy credentials to whoever runs that origin. It is a 502.
    #[test]
    fn upstream_407_becomes_502() {
        let resp: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
            Proxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n";
        let upstream = SharedConn::new(vec![resp]);
        let (client, _) = run_forward_test(vec![GET, GET], &[upstream]);
        assert_eq!(client.as_bytes(), RESP_502);
    }

    /// Regression: an HTTP/1.0 request went upstream as HTTP/1.1, so the
    /// origin could answer with chunked encoding the client can't read, and
    /// the client's connection was kept open although HTTP/1.0 closes it.
    #[test]
    fn http10_client_gets_an_http10_request_upstream_and_a_closed_connection() {
        let get10: &[u8] = b"GET http://93.184.216.34/a HTTP/1.0\r\nHost: 93.184.216.34\r\n\r\n";
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let (client, connector) =
            run_forward_test(vec![get10, GET], std::slice::from_ref(&upstream));
        assert!(upstream.written().starts_with("GET /a HTTP/1.0\r\n"));
        assert_eq!(client, OK_2_CLOSING);
        // The second request was never read: the connection was closed.
        assert_eq!(connector.connects(), 1);
        assert_eq!(upstream.unread(), 1);

        // HTTP/1.0 has no chunked encoding: such a request is refused.
        let chunked10: &[u8] = b"POST http://93.184.216.34/a HTTP/1.0\r\nHost: 93.184.216.34\r\n\
            Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let (client, connector) = run_forward_test(vec![chunked10], &[]);
        assert_eq!(client.as_bytes(), RESP_400);
        assert_eq!(connector.connects(), 0);
    }

    /// Regression: a client's `Connection: close` was ignored, and its
    /// connection kept open for another request.
    #[test]
    fn client_connection_close_is_honoured() {
        let closing: &[u8] = b"GET http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\
            Connection: keep-alive, Close\r\n\r\n";
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let (client, connector) =
            run_forward_test(vec![closing, GET], std::slice::from_ref(&upstream));
        assert_eq!(client, OK_2_CLOSING);
        assert_eq!(connector.connects(), 1);
        assert_eq!(upstream.unread(), 1);
    }

    /// Regression: error responses were written with no time limit, so a
    /// client that stopped reading held its connection forever.
    #[test]
    fn error_response_to_a_client_that_does_not_read_is_bounded() {
        let client = SharedConn::new(vec![
            b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ])
        .stalling_writes_after(0);
        // Returns (instead of hanging) although the 403 is never taken.
        let (written, connector) = run_forward_with(client, &[]);
        assert_eq!(written, "");
        assert_eq!(connector.connects(), 0);
    }

    /// With the timeouts on, ordinary traffic is unaffected.
    #[test]
    fn forward_with_idle_timeouts_serves_normally() {
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let (client, connector) = run_forward_cfg(
            SharedConn::new(vec![GET, GET]),
            std::slice::from_ref(&upstream),
            forward_test_config_with_timeouts(),
        );
        assert_eq!(client.as_bytes(), [OK_2, OK_2].concat());
        assert_eq!(connector.connects(), 1);
        // Upstream reads carry (what is left of) the upstream limit, not the
        // client one.
        assert!(upstream
            .timed_reads()
            .iter()
            .all(|d| *d <= Duration::from_secs(7) && *d > Duration::from_secs(6)));
        assert!(!upstream.timed_reads().is_empty());
    }

    /// Regression: once the head had arrived, a request body could trickle in
    /// (or stop) with no limit at all. Body reads now carry the body limit;
    /// head reads keep the separate head deadline.
    #[test]
    fn stalled_upload_is_dropped_by_the_body_idle_limit() {
        let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
        let idle = Duration::from_secs(9);
        let head_limit = Duration::from_secs(30);

        let mut conn = SharedConn::new(vec![&head[..20], &head[20..], b"abc"]).stalling();
        let mut acc = BytesMut::new();
        let result = block_on(relay_once_with_metadata(
            &mut conn,
            &mut acc,
            Some(head_limit),
            Some(idle),
            0,
        ));
        assert!(matches!(result, Err(RelayErr::Closed)), "{result:?}");
        let limits = conn.timed_reads();
        // Two reads for the head (bounded by what is left of its deadline),
        // then the body reads, bounded by what is left of the body's.
        assert_eq!(limits.len(), 4, "{limits:?}");
        assert!(limits[..2].iter().all(|d| *d <= head_limit && *d > idle));
        assert!(limits[2..]
            .iter()
            .all(|d| *d <= idle && *d > idle - Duration::from_secs(1)));

        // Without the limit the body reads are untimed, as before.
        let mut conn = SharedConn::new(vec![head, b"abc", b"defghij"]);
        let mut acc = BytesMut::new();
        let result = block_on(relay_once_with_metadata(&mut conn, &mut acc, None, None, 0));
        assert!(result.is_ok());
        assert!(conn.timed_reads().is_empty());
    }

    /// Regression: with a cap of N requests per connection, request N+1 was
    /// answered with a 429. The cap now ends the connection after the Nth
    /// response; no request is failed for it.
    #[test]
    fn forward_request_cap_closes_after_the_last_response_without_an_error() {
        let upstream = SharedConn::new(vec![OK_2, OK_2, OK_2]);
        let client = SharedConn::new(vec![GET, GET, GET]);
        let cfg = Arc::new(EngineConfig {
            max_requests_per_conn: 2,
            ..forward_test_engine_config()
        });
        let (received, _) = run_forward_cfg(client.clone(), std::slice::from_ref(&upstream), cfg);
        // The last response says the connection is closing; the first doesn't.
        assert_eq!(
            received,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        );
        assert!(!received.contains("429"), "{received}");
        // The third request was never read: the connection closed first.
        assert_eq!(client.unread(), 1);
        assert_eq!(upstream.written().matches("GET /a").count(), 2);
    }

    #[test]
    fn connection_close_replaces_any_existing_connection_header() {
        let close =
            |head: &[u8]| String::from_utf8(client_response_head(head, true).unwrap()).unwrap();
        assert_eq!(
            close(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            close(b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\nX: 1\r\nConnection: y\r\n\r\n"),
            "HTTP/1.1 200 OK\r\nX: 1\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            close(b"HTTP/1.1 204 No Content\r\n\r\n"),
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        );
    }

    /// The closing announcement must not disturb how the body is relayed.
    #[test]
    fn forward_last_request_announces_close_for_every_body_kind() {
        let bodies: [(&[u8], &str); 3] = [
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
            ),
            (
                b"HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n",
                "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
            ),
            (
                b"HTTP/1.0 200 OK\r\n\r\nuntil close",
                "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nuntil close",
            ),
        ];
        for (response, expected) in bodies {
            let cfg = Arc::new(EngineConfig {
                max_requests_per_conn: 1,
                ..forward_test_engine_config()
            });
            let upstream = SharedConn::new(vec![response]);
            let (received, _) = run_forward_cfg(
                SharedConn::new(vec![GET]),
                std::slice::from_ref(&upstream),
                cfg,
            );
            assert_eq!(received, expected);
        }
    }

    /// Regression: only the first resolved address was tried, so a host with
    /// one dead address was unreachable even though another was up.
    #[test]
    fn connect_fresh_falls_back_to_the_next_address() {
        // Fails the first `failures` connects, then hands out the script.
        struct Flaky {
            failures: std::cell::Cell<usize>,
            attempts: std::cell::Cell<usize>,
        }
        impl Connect for Flaky {
            type Conn = SharedConn;
            async fn connect(&self, _: SocketAddr) -> std::io::Result<SharedConn> {
                self.attempts.set(self.attempts.get() + 1);
                if self.failures.get() > 0 {
                    self.failures.set(self.failures.get() - 1);
                    return Err(std::io::ErrorKind::ConnectionRefused.into());
                }
                Ok(SharedConn::new(vec![]))
            }
            async fn tunnel(_: SharedConn, _: SharedConn, _: Option<Duration>) {}
        }
        let flaky = |failures| Flaky {
            failures: std::cell::Cell::new(failures),
            attempts: std::cell::Cell::new(0),
        };
        let addrs = |n: u8| -> Vec<SocketAddr> {
            (1..=n)
                .map(|i| SocketAddr::from(([93, 184, 216, i], 80)))
                .collect()
        };

        let c = flaky(1);
        assert!(block_on(connect_first_reachable(&c, addrs(2))).is_ok());
        assert_eq!(c.attempts.get(), 2);

        // Bounded: a long list of dead addresses is not walked to the end.
        let c = flaky(usize::MAX);
        assert!(block_on(connect_first_reachable(&c, addrs(10))).is_err());
        assert_eq!(c.attempts.get(), MAX_CONNECT_ATTEMPTS);
    }

    /// `parent_connect` asks for the tunnel in authority form and hands back
    /// what came after the reply head; anything but a 2xx fails it.
    #[test]
    fn parent_proxy_tunnel_request_and_reply() {
        let target = |host: &str| Target {
            host: host.to_string(),
            port: 22,
        };
        // A reply in two pieces, with the SSH banner behind it.
        let mut conn = SharedConn::new(vec![
            b"HTTP/1.0 200 Connection",
            b" established\r\n\r\nSSH-2.0-x\r\n",
        ]);
        let early = block_on(parent_connect(&mut conn, &target("github.com"), None));
        assert_eq!(&early.ok().unwrap()[..], b"SSH-2.0-x\r\n");
        assert_eq!(
            conn.written(),
            "CONNECT github.com:22 HTTP/1.1\r\nHost: github.com:22\r\n\r\n"
        );

        let mut conn = SharedConn::new(vec![b"HTTP/1.1 200 OK\r\n\r\n"]);
        assert!(
            block_on(parent_connect(&mut conn, &target("2001:db8::1"), None))
                .ok()
                .unwrap()
                .is_empty()
        );
        assert!(conn
            .written()
            .starts_with("CONNECT [2001:db8::1]:22 HTTP/1.1\r\n"));

        let refused = |reply: &'static [u8]| {
            let mut conn = SharedConn::new(vec![reply]);
            block_on(parent_connect(&mut conn, &target("example.com"), None)).err()
        };
        assert!(matches!(
            refused(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
            Some(AcquireErr::Blocked(PARENT_REFUSED))
        ));
        assert!(matches!(
            refused(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
            Some(AcquireErr::Failed("parent proxy refused the tunnel"))
        ));
        // Closed before a complete head, or not HTTP at all.
        assert!(matches!(
            refused(b"HTTP/1.1 200 OK\r\n"),
            Some(AcquireErr::Failed("no reply from the parent proxy"))
        ));
        assert!(matches!(
            refused(b"SSH-2.0-x\r\n\r\n"),
            Some(AcquireErr::Failed("no reply from the parent proxy"))
        ));
    }

    /// With a parent proxy, only the parent is connected to and the hostname
    /// is not resolved here; a literal private IP is still refused without
    /// any connection.
    #[test]
    fn upstream_proxy_connects_only_to_the_parent() {
        struct ViaParent {
            parent: SocketAddr,
            dialed: RefCell<Vec<SocketAddr>>,
            conn: SharedConn,
        }
        impl Connect for ViaParent {
            type Conn = SharedConn;
            async fn connect(&self, addr: SocketAddr) -> std::io::Result<SharedConn> {
                self.dialed.borrow_mut().push(addr);
                Ok(self.conn.clone())
            }
            fn upstream_proxy(&self) -> Option<SocketAddr> {
                Some(self.parent)
            }
            async fn tunnel(_: SharedConn, _: SharedConn, _: Option<Duration>) {}
        }
        let via = ViaParent {
            parent: SocketAddr::from(([192, 168, 1, 48], 8080)),
            dialed: RefCell::new(vec![]),
            conn: SharedConn::new(vec![b"HTTP/1.0 200 Connection established\r\n\r\n"]),
        };
        // `.invalid` never resolves, so success shows no lookup was made.
        let dns = panic_client();
        let sec = SecurityConfig {
            block_private_ips: true,
            ..SecurityConfig::default()
        };
        let host = Target {
            host: "no-such-name.invalid".to_string(),
            port: 80,
        };
        assert!(block_on(connect_fresh(&via, &host, &sec, &dns)).is_ok());
        assert_eq!(*via.dialed.borrow(), vec![via.parent]);
        assert!(via
            .conn
            .written()
            .starts_with("CONNECT no-such-name.invalid:80 "));

        let private = Target {
            host: "10.0.0.5".to_string(),
            port: 80,
        };
        assert!(matches!(
            block_on(connect_fresh(&via, &private, &sec, &dns)),
            Err(AcquireErr::Blocked(_))
        ));
        assert_eq!(
            via.dialed.borrow().len(),
            1,
            "no connection for a blocked target"
        );

        // Allowed private addresses are connected to directly, not through
        // the parent (which could not reach this host's loopback).
        let open = SecurityConfig {
            block_private_ips: false,
            ..SecurityConfig::default()
        };
        let loopback = Target {
            host: "127.0.0.2".to_string(),
            port: 8000,
        };
        assert!(block_on(connect_fresh(&via, &loopback, &open, &dns)).is_ok());
        assert_eq!(
            via.dialed.borrow().last(),
            Some(&SocketAddr::from(([127, 0, 0, 2], 8000)))
        );
    }

    /// Regression: `GET https://...` on the proxy port went out in clear text.
    #[test]
    fn forward_refuses_https_urls_without_contacting_the_origin() {
        let upstream = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(
            vec![b"GET https://93.184.216.34/a HTTP/1.1\r\nCookie: s=secret\r\n\r\n"],
            std::slice::from_ref(&upstream),
        );
        assert_eq!(client.as_bytes(), RESP_400);
        assert_eq!(connector.connects(), 0);
        assert_eq!(upstream.written(), "");
    }

    /// The debug line for a rejected request shows its first line only,
    /// escaped and capped, never the headers after it.
    #[test]
    fn rejected_request_line_is_escaped_capped_and_headerless() {
        assert_eq!(
            rejected_request_line(b"GET /proxy.pac HTTP/1.1\r\nCookie: secret\r\n\r\n"),
            "GET /proxy.pac HTTP/1.1"
        );
        // A TLS ClientHello on the plain-HTTP port: binary, escaped.
        assert_eq!(
            rejected_request_line(b"\x16\x03\x01\x02\x00\x01"),
            "\\x16\\x03\\x01\\x02\\x00\\x01"
        );
        // A forged log line can't get through: the CR is escaped, the LF ends it.
        assert_eq!(
            rejected_request_line(b"GET /\rWARN x\nInjected"),
            "GET /\\rWARN x"
        );
        // An HTTP/2 preface's first line, as it is.
        assert_eq!(
            rejected_request_line(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            "PRI * HTTP/2.0"
        );
        // A long line is cut at the cap and marked.
        let long = [b'a'; 100];
        let out = rejected_request_line(&long);
        assert_eq!(out, format!("{}...", "a".repeat(REJECTED_LINE_BYTES)));
    }

    /// A TLS ClientHello on the plain-HTTP port is told apart from malformed
    /// HTTP, and the connection gets no reply.
    #[test]
    fn tls_handshake_on_the_http_port_is_closed_quietly() {
        // The first bytes of a real ClientHello, as an iPhone sent them.
        let hello: &[u8] = b"\x16\x03\x01\x05\xe5\x01\x00\x05\xe1\x03\x03\x81_\xd2|v\x02";
        let mut client = MockConn::new(vec![hello]);
        let mut acc = BytesMut::new();
        let res = block_on(read_request(
            &mut client,
            &mut acc,
            None,
            None,
            0,
            usize::MAX,
        ));
        assert!(
            matches!(res, Err(RelayErr::TlsHandshake)),
            "{:?}",
            res.err()
        );
        assert!(
            client.written.is_empty(),
            "nothing is written to a TLS client"
        );
        // Malformed HTTP is still Malformed.
        let mut client = MockConn::new(vec![&b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..]]);
        let mut acc = BytesMut::new();
        let res = block_on(read_request(
            &mut client,
            &mut acc,
            None,
            None,
            0,
            usize::MAX,
        ));
        assert!(matches!(res, Err(RelayErr::Malformed)), "{:?}", res.err());
        assert!(is_tls_handshake(b"\x16\x03\x03"));
        assert!(!is_tls_handshake(b"\x16"));
        assert!(!is_tls_handshake(b"GET / HTTP/1.1"));
    }

    /// A request with framing the proxy refuses (here, a bare LF hidden in a
    /// chunk extension) gets a 400 and never reaches the origin.
    #[test]
    fn forward_answers_400_to_malformed_framing() {
        let upstream = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(
            vec![
                b"POST http://93.184.216.34/x HTTP/1.1\r\nHost: h\r\n\
                   Transfer-Encoding: chunked\r\n\r\n5;a=b\nfoo\r\nhello\r\n0\r\n\r\n",
            ],
            std::slice::from_ref(&upstream),
        );
        assert_eq!(client.as_bytes(), RESP_400);
        assert_eq!(connector.connects(), 0);
    }

    // ---- request bodies forwarded as they arrive ----

    const UPLOAD_HEAD: &[u8] =
        b"PUT http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 200000\r\n\r\n";

    /// Regression: an upload was read into memory whole before the origin saw
    /// any of it. A large one now goes upstream piece by piece: by the time
    /// the client's later pieces are read, the earlier ones have been written.
    #[test]
    fn large_upload_is_forwarded_while_it_arrives() {
        let piece = vec![b'x'; 50_000];
        let upstream = SharedConn::new(vec![OK_2]);
        let client =
            SharedConn::new(vec![UPLOAD_HEAD, &piece, &piece, &piece, &piece]).watching(&upstream);
        let (received, connector) =
            run_forward_with(client.clone(), std::slice::from_ref(&upstream));
        assert_eq!(received.as_bytes(), OK_2);
        assert_eq!(connector.connects(), 1);

        let sent = upstream.conn.borrow().written.clone();
        let body_at = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(sent.starts_with(b"PUT /up HTTP/1.1\r\n"));
        assert_eq!(sent.len() - body_at, 200_000);
        assert!(sent[body_at..].iter().all(|&b| b == b'x'));

        // What the upstream had been sent at each of the client's reads: the
        // head went out before the body was read, and each piece before the
        // next one.
        let seen = client.seen();
        assert_eq!(seen[0], 0, "nothing before the head is read");
        assert!(
            seen[1] > 0,
            "head forwarded before any body was read: {seen:?}"
        );
        for pair in seen[1..5].windows(2) {
            assert_eq!(pair[1] - pair[0], 50_000, "{seen:?}");
        }
    }

    /// A large chunked upload is streamed too, and a request pipelined behind
    /// it is still served: the bytes after the body stay with the client.
    #[test]
    fn large_chunked_upload_is_streamed_and_the_next_request_served() {
        let chunk = {
            let mut c = b"7530\r\n".to_vec(); // 30000 bytes
            c.extend(std::iter::repeat_n(b'y', 30_000));
            c.extend_from_slice(b"\r\n");
            c
        };
        let mut last = b"0\r\n\r\n".to_vec();
        last.extend_from_slice(GET); // pipelined
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let client = SharedConn::new(vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
            &chunk,
            &chunk,
            &chunk,
            &chunk[..1000], // a chunk split across reads
            &chunk[1000..],
            &last,
        ]);
        let (received, connector) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(received.as_bytes(), [OK_2, OK_2].concat());
        // The upload opened the connection; the request after it reuses it.
        assert_eq!(connector.connects(), 1);
        let sent = upstream.written();
        assert!(
            sent.contains("Transfer-Encoding: chunked\r\n"),
            "{}",
            &sent[..200]
        );
        assert_eq!(sent.matches("7530\r\n").count(), 4);
        // The body ends exactly at its terminator; the pipelined request
        // follows as a request of its own, rewritten like any other.
        assert_eq!(sent.matches("\r\n0\r\n\r\nGET /a HTTP/1.1\r\n").count(), 1);
        assert_eq!(sent.matches("GET ").count(), 1);
    }

    /// A request whose body is still arriving can be sent only once: it must
    /// not ride a reused connection that might be stale, idempotent or not.
    #[test]
    fn streamed_upload_gets_a_fresh_connection_and_is_never_replayed() {
        let piece = vec![b'x'; 100_000];
        let first = SharedConn::new(vec![OK_2, OK_2]); // would answer again
        let second = SharedConn::new(vec![]); // closes without answering
        let third = SharedConn::new(vec![OK_2]);
        let client = SharedConn::new(vec![GET, UPLOAD_HEAD, &piece, &piece]);
        let (received, connector) =
            run_forward_with(client, &[first.clone(), second.clone(), third.clone()]);
        assert!(
            received.ends_with(std::str::from_utf8(RESP_502).unwrap()),
            "{received}"
        );
        assert_eq!(
            connector.connects(),
            2,
            "fresh connection for the upload, no retry"
        );
        assert!(!first.written().contains("PUT /up"));
        assert!(second.written().contains("PUT /up"));
        assert_eq!(third.written(), "");
    }

    /// The size limit applies to a streamed chunked upload as it goes.
    #[test]
    fn streamed_chunked_upload_over_the_limit_gets_413() {
        let chunk = {
            let mut c = b"7530\r\n".to_vec();
            c.extend(std::iter::repeat_n(b'y', 30_000));
            c.extend_from_slice(b"\r\n");
            c
        };
        let mut script: Vec<&[u8]> = vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];
        script.extend(std::iter::repeat_n(&chunk[..], 50));
        let client = SharedConn::new(script);
        let upstream = SharedConn::new(vec![OK_2]);
        let cfg = Arc::new(EngineConfig {
            max_request_body_bytes: 200_000,
            ..forward_test_engine_config()
        });
        let (received, _) = run_forward_cfg(client.clone(), std::slice::from_ref(&upstream), cfg);
        assert_eq!(received.as_bytes(), RESP_413);
        assert!(client.unread() > 30, "stopped reading once over the limit");
        assert!(upstream.conn.borrow().written.len() < 260_000);
    }

    /// Regression: the last piece of a streamed chunked upload (the one with
    /// the terminator) was not counted, so it could carry a read's worth of
    /// data past the limit.
    #[test]
    fn last_piece_of_a_streamed_chunked_upload_counts_toward_the_limit() {
        let chunk = {
            let mut c = b"7530\r\n".to_vec();
            c.extend(std::iter::repeat_n(b'y', 30_000));
            c.extend_from_slice(b"\r\n");
            c
        };
        let last = [&chunk[..], b"0\r\n\r\n"].concat();
        let client = SharedConn::new(vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
            &chunk,
            &chunk,
            &chunk,
            &last,
        ]);
        let upstream = SharedConn::new(vec![OK_2]);
        let cfg = Arc::new(EngineConfig {
            max_request_body_bytes: 100_000, // the first three chunks fit
            ..forward_test_engine_config()
        });
        let (received, _) = run_forward_cfg(client, std::slice::from_ref(&upstream), cfg);
        assert_eq!(received.as_bytes(), RESP_413);
        assert!(!upstream.written().ends_with("0\r\n\r\n"));
    }

    /// Bad chunk framing in the streamed part of an upload is still refused.
    #[test]
    fn streamed_upload_with_bad_framing_gets_400() {
        let chunk = {
            let mut c = b"13880\r\n".to_vec(); // 80000 bytes
            c.extend(std::iter::repeat_n(b'y', 80_000));
            c.extend_from_slice(b"\r\n");
            c
        };
        let client = SharedConn::new(vec![
            b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
            &chunk,
            b"5;x=1\nsmuggled\r\nhello\r\n0\r\n\r\n",
        ]);
        let upstream = SharedConn::new(vec![OK_2]);
        let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(received.as_bytes(), RESP_400);
        assert!(!upstream.written().contains("smuggled"));
    }

    /// A client that disappears mid-upload gets no response, and the origin's
    /// connection is dropped rather than reused.
    #[test]
    fn upload_abandoned_by_the_client_ends_quietly() {
        let piece = vec![b'x'; 50_000];
        let upstream = SharedConn::new(vec![OK_2]);
        let client = SharedConn::new(vec![UPLOAD_HEAD, &piece]); // 150000 bytes short
        let (received, connector) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(received, "");
        assert_eq!(connector.connects(), 1);
        assert_eq!(upstream.unread(), 1, "the response was never read");
    }

    /// Regression: a client that sent `Expect: 100-continue` waited for a
    /// go-ahead that the proxy never gave (it was waiting for the body). The
    /// proxy now answers 100 itself — to HTTP/1.1 clients, for small and
    /// large bodies alike.
    #[test]
    fn expect_100_continue_is_answered_before_the_body_is_read() {
        let body = vec![b'z'; 100_000];
        let cases: [(&[u8], &[u8], bool); 3] = [
            (
                b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                b"hello",
                true,
            ),
            (
                b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 100000\r\nExpect: 100-continue\r\n\r\n",
                &body,
                true,
            ),
            (
                b"POST http://93.184.216.34/up HTTP/1.0\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                b"hello",
                false,
            ),
        ];
        for (head, body, go_ahead) in cases {
            let upstream = SharedConn::new(vec![OK_2]);
            let client = SharedConn::new(vec![head, body]);
            let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
            let expected: Vec<u8> = if go_ahead {
                [CONTINUE_100, OK_2].concat()
            } else {
                // The HTTP/1.0 client's connection closes after it.
                OK_2_CLOSING.as_bytes().to_vec()
            };
            assert_eq!(received.as_bytes(), expected);
            assert!(upstream.conn.borrow().written.ends_with(body));
        }
        // No go-ahead when the body came along with the head anyway.
        let upstream = SharedConn::new(vec![OK_2]);
        let (received, _) = run_forward_test(
            vec![b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello"],
            std::slice::from_ref(&upstream),
        );
        assert_eq!(received.as_bytes(), OK_2);
    }

    /// A response head that never ends is cut off instead of buffered.
    #[test]
    fn forward_rejects_an_endless_response_head() {
        let mut script: Vec<&[u8]> = vec![b"HTTP/1.1 200 OK\r\n"];
        let filler = [b'a'; 1024];
        script.extend(std::iter::repeat_n(&filler[..], 1000));
        let upstream = SharedConn::new(script);
        let (client, _) = run_forward_test(vec![GET], std::slice::from_ref(&upstream));
        assert_eq!(client.as_bytes(), RESP_502);
        assert!(upstream.unread() > 900, "{} reads left", upstream.unread());
    }

    /// Regression: the body limit was only applied to a chunked upload once it
    /// was complete, so one that never completed was buffered without bound.
    #[test]
    fn chunked_upload_over_the_limit_is_rejected_while_still_arriving() {
        let mut script: Vec<&[u8]> =
            vec![b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"];
        script.extend(std::iter::repeat_n(&b"8\r\n01234567\r\n"[..], 1000));
        let mut conn = MockConn::new(script);
        let mut acc = BytesMut::new();
        let result = block_on(relay_once(&mut conn, &mut acc, None, 100));
        assert!(matches!(result, Err(RelayErr::TooLarge)), "{result:?}");
        assert!(conn.reads.len() > 900, "{} reads left", conn.reads.len());

        // Within the limit it still goes through.
        let mut ok = MockConn::new(vec![
            b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"8\r\n01234567\r\n",
            b"0\r\n\r\n",
        ]);
        let mut acc = BytesMut::new();
        assert!(block_on(relay_once(&mut ok, &mut acc, None, 100)).is_ok());
    }

    /// Regression: the head was parsed from its start after every read, so a
    /// head arriving a byte at a time cost time quadratic in its length. It
    /// is now parsed once, when its end has arrived.
    #[test]
    fn head_arriving_a_byte_at_a_time_is_parsed_once() {
        let mut head = b"GET http://h/ HTTP/1.1\r\nHost: h\r\n".to_vec();
        for i in 0..90 {
            head.extend_from_slice(format!("X-Pad-{i}: {}\r\n", "v".repeat(40)).as_bytes());
        }
        head.extend_from_slice(b"\r\n");
        HEAD_PARSES.with(|n| n.set(0));
        let mut conn = MockConn::new(head.chunks(1).collect());
        let mut acc = BytesMut::new();
        let msg = block_on(relay_once(&mut conn, &mut acc, None, 0)).unwrap();
        assert_eq!(msg.len(), head.len());
        assert_eq!(HEAD_PARSES.with(|n| n.get()), 1);

        // A bare LF is still caught however the head is split.
        let bad = b"GET http://h/ HTTP/1.1\r\nHost: h\nX: y\r\n\r\n";
        let mut conn = MockConn::new(bad.chunks(1).collect());
        let mut acc = BytesMut::new();
        assert!(matches!(
            block_on(relay_once(&mut conn, &mut acc, None, 0)),
            Err(RelayErr::Malformed)
        ));
    }

    /// Same for responses: a trickled response head is still found, framed
    /// and relayed correctly, including after an interim response.
    #[test]
    fn response_head_arriving_a_byte_at_a_time_is_relayed() {
        let resp: &[u8] =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        let upstream = SharedConn::new(resp.chunks(1).collect());
        let (client, _) = run_forward_test(vec![GET], std::slice::from_ref(&upstream));
        assert_eq!(client.as_bytes(), resp);
    }

    /// Regression: every read re-scanned the whole request, so an upload sent
    /// in small pieces cost work in proportion to the square of its size.
    /// However many reads it takes, the head is parsed only until it is
    /// complete and the body is followed incrementally after that.
    #[test]
    fn upload_arriving_in_many_reads_is_not_rescanned_each_time() {
        let scans_for = |script: Vec<&[u8]>| {
            HEAD_PARSES.with(|n| n.set(0));
            let mut conn = MockConn::new(script);
            let mut acc = BytesMut::new();
            let msg = block_on(relay_once(&mut conn, &mut acc, None, 0)).unwrap();
            (HEAD_PARSES.with(|n| n.get()), msg.len())
        };

        let head: &[u8] =
            b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut chunked: Vec<&[u8]> = vec![head];
        // Chunks split across reads at awkward places.
        chunked.extend(
            std::iter::repeat_n(&b"8\r\n0123"[..], 2000).flat_map(|a| [a, &b"4567\r\n"[..]]),
        );
        chunked.push(b"0\r\n\r\n");
        let (scans, len) = scans_for(chunked);
        assert_eq!(len, head.len() + 2000 * 13 + 5);
        assert!(scans <= 3, "{scans} scans for a 4001-read chunked upload");

        let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 4000\r\n\r\n";
        let mut sized: Vec<&[u8]> = vec![head];
        sized.extend(std::iter::repeat_n(&b"ab"[..], 2000));
        let (scans, len) = scans_for(sized);
        assert_eq!(len, head.len() + 4000);
        assert!(scans <= 3, "{scans} scans for a 2001-read sized upload");

        // The head itself arriving in pieces still works.
        let pieces: Vec<&[u8]> = vec![
            b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Le",
            b"ngth: 3\r\n\r",
            b"\nab",
            b"c",
        ];
        let expected: usize = pieces.iter().map(|p| p.len()).sum();
        let (_, len) = scans_for(pieces);
        assert_eq!(len, expected);
    }

    /// A malformed chunked upload is still rejected when the shortcut is in use.
    #[test]
    fn malformed_chunked_upload_is_rejected_mid_stream() {
        let mut conn = MockConn::new(vec![
            b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"3\r\nabc\r\n",
            b"zz\r\nabc\r\n",
            b"0\r\n\r\n",
        ]);
        let mut acc = BytesMut::new();
        let result = block_on(relay_once(&mut conn, &mut acc, None, 0));
        assert!(matches!(result, Err(RelayErr::Malformed)), "{result:?}");
        assert_eq!(
            conn.reads.len(),
            1,
            "rejected as soon as the bad chunk arrived"
        );
    }

    #[test]
    fn accept_error_backoff_grows_and_is_capped() {
        assert_eq!(accept_error_backoff(1), Duration::from_millis(10));
        assert_eq!(accept_error_backoff(20), Duration::from_millis(200));
        assert_eq!(accept_error_backoff(50), Duration::from_millis(500));
        assert_eq!(accept_error_backoff(u32::MAX), Duration::from_millis(500));
    }

    /// A request head that never ends is cut off instead of buffered.
    #[test]
    fn endless_request_head_is_rejected() {
        let mut script: Vec<&[u8]> = vec![b"GET http://h/ HTTP/1.1\r\n"];
        let filler = [b'a'; 1024];
        script.extend(std::iter::repeat_n(&filler[..], 1000));
        let mut conn = MockConn::new(script);
        let mut acc = BytesMut::new();
        let result = block_on(relay_once(&mut conn, &mut acc, None, 0));
        assert!(matches!(result, Err(RelayErr::Closed)), "{result:?}");
        assert!(conn.reads.len() > 900, "{} reads left", conn.reads.len());
    }

    #[test]
    fn pool_sweep_closes_expired_connections_for_hosts_never_revisited() {
        let start = std::time::Instant::now();
        let mut pool: ConnPool<u8> = ConnPool::new(4, 2, Duration::from_secs(10), Duration::ZERO);
        pool.checkin("a.test".into(), 80, 1, start);
        pool.checkin("b.test".into(), 80, 2, start);
        // At the total cap: nothing more can be pooled.
        pool.checkin("c.test".into(), 80, 3, start);
        assert_eq!(pool.total, 2);

        // Within the idle timeout nothing is closed.
        assert_eq!(pool.sweep(start + Duration::from_secs(5)), 0);
        assert_eq!(pool.total, 2);

        // Past it, both go, the host entries with them, and the cap is free
        // again even though neither host was asked for.
        assert_eq!(pool.sweep(start + Duration::from_secs(60)), 2);
        assert_eq!(pool.total, 0);
        assert!(pool.idle.is_empty());
        pool.checkin("c.test".into(), 80, 3, std::time::Instant::now());
        assert_eq!(pool.total, 1);
    }

    #[test]
    fn pool_sweep_honours_max_lifetime_and_keeps_live_connections() {
        let start = std::time::Instant::now();
        let mut pool: ConnPool<u8> = ConnPool::new(4, 8, Duration::ZERO, Duration::from_secs(30));
        // Created long enough ago to expire at the sweep below; the second is
        // younger and must survive.
        pool.checkin("a.test".into(), 80, 1, start);
        pool.checkin("a.test".into(), 80, 2, start + Duration::from_secs(20));
        assert_eq!(pool.total, 2);

        assert_eq!(pool.sweep(start + Duration::from_secs(40)), 1);
        assert_eq!(pool.total, 1);
        assert_eq!(pool.checkout("a.test", 80).map(|(c, _)| c), Some(2));
    }

    /// `connection_pool.enabled: false` is passed down as a per-host cap of
    /// zero: nothing is kept.
    #[test]
    fn pool_with_a_zero_per_host_cap_keeps_nothing() {
        let mut pool: ConnPool<u8> = ConnPool::new(0, 16, Duration::ZERO, Duration::ZERO);
        pool.checkin("a.test".into(), 80, 1, std::time::Instant::now());
        assert_eq!(pool.total, 0);
        assert!(pool.checkout("a.test", 80).is_none());
    }

    #[test]
    fn pool_sweep_interval_follows_the_shortest_expiry() {
        let secs = Duration::from_secs;
        assert_eq!(pool_sweep_interval(Duration::ZERO, Duration::ZERO), None);
        assert_eq!(pool_sweep_interval(secs(60), secs(300)), Some(secs(30)));
        assert_eq!(
            pool_sweep_interval(secs(20), Duration::ZERO),
            Some(secs(10))
        );
        assert_eq!(pool_sweep_interval(Duration::ZERO, secs(1)), Some(secs(1)));
        assert_eq!(pool_sweep_interval(secs(3600), secs(7200)), Some(secs(30)));
    }

    #[test]
    fn pool_cap_is_split_between_workers() {
        assert_eq!(per_worker_pool_cap(1000, 8), 125);
        assert_eq!(per_worker_pool_cap(1000, 1), 1000);
        assert_eq!(per_worker_pool_cap(4, 8), 1);
        assert_eq!(per_worker_pool_cap(1000, 0), 1000);
    }

    /// Regression: a POST on a reused connection that failed was sent again,
    /// so the origin could execute it twice. A POST now always travels on a
    /// fresh connection and is never replayed.
    #[test]
    fn forward_never_replays_a_post() {
        const POST: &[u8] = b"POST http://93.184.216.34/charge HTTP/1.1\r\n\
            Host: 93.184.216.34\r\nContent-Length: 1\r\n\r\nx";
        let kept = SharedConn::new(vec![OK_2]); // serves the GET, stays open
        let dies = SharedConn::new(vec![]); // accepts the POST, then EOF
        let spare = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(
            vec![GET, POST],
            &[kept.clone(), dies.clone(), spare.clone()],
        );

        // The POST did not ride the kept-alive connection...
        assert!(!kept.written().contains("POST"), "{}", kept.written());
        // ...it went out exactly once, on its own connection...
        assert_eq!(dies.written().matches("POST /charge").count(), 1);
        // ...and its failure was reported, not retried.
        assert!(
            client.ends_with(std::str::from_utf8(RESP_502).unwrap()),
            "{client}"
        );
        assert_eq!(connector.connects(), 2);
        assert_eq!(spare.written(), "");
    }

    #[test]
    fn idempotent_methods_are_matched_exactly() {
        for m in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
            assert!(is_idempotent_method(m.as_bytes()), "{m}");
        }
        for m in ["POST", "PATCH", "CONNECT", "get", ""] {
            assert!(!is_idempotent_method(m.as_bytes()), "{m}");
        }
    }

    /// PanicConnect retained for symmetry / future tests that may need a
    /// connector that must never be touched. Silence the unused-struct warning.
    #[allow(dead_code)]
    fn _ensure_panic_connect_lives(_pc: PanicConnect) {}
}
