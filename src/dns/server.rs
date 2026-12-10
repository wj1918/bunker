//! DNS server implementation with caching, rate limiting, and failover.

use crate::config::{DnsCacheConfig, DnsFailoverConfig, DnsSecurityConfig, LoggingConfig};
use crate::dns::breaker::Breaker;
use crate::dns::cache::{cacheable_ttl, CacheKey, DnsCache};
use crate::dns::os;
use crate::dns::resolver::{DnsResolver, UdpDnsResolver};
use crate::dns::validation::{create_dns_error_response, validate_dns_query};
use crate::dns::wire::{
    answer_for, builder, extract_ips, fit_within, udp_payload_limit, DnsQuery, DnsResponse,
    RecordType, ResponseCode, EDNS_UDP_SIZE,
};
use crate::error::DnsError;
use crate::security::{is_source_ip_allowed, DnsRateLimiter};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

/// Bind the DNS UDP socket. Call this synchronously on the main thread before
/// spawning the loop, so bind failures (notably EACCES on port 53 when running
/// non-root on Linux) are reported deterministically rather than fire-and-forget
/// inside a spawned task — the latter caused a UX bug where main printed
/// "DNS server listening on …" even when the server had failed to start.
pub async fn bind_dns_socket(listen_addr: SocketAddr) -> std::io::Result<Arc<UdpSocket>> {
    let socket = UdpSocket::bind(listen_addr).await?;
    #[cfg(windows)]
    disable_udp_connreset(&socket);
    Ok(Arc::new(socket))
}

/// Run the DNS server with caching and failover support. Thin wrapper that
/// binds then runs — for callers that want the legacy combined behavior. New
/// code should call `bind_dns_socket` + `run_dns_server_on` separately so the
/// bind error is observable on the main thread.
#[allow(dead_code)] // kept for external/test callers; the bin uses bind+run_on
#[allow(clippy::too_many_arguments)]
pub async fn run_dns_server(
    listen_addr: SocketAddr,
    upstreams: Vec<String>,
    security: DnsSecurityConfig,
    cache_config: DnsCacheConfig,
    failover_config: DnsFailoverConfig,
    logging: LoggingConfig,
    allowed_source_ips: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let socket = bind_dns_socket(listen_addr).await?;
    let cache = Arc::new(Mutex::new(DnsCache::new(cache_config.clone())));
    run_dns_server_on(
        socket,
        upstreams,
        security,
        cache_config,
        failover_config,
        logging,
        allowed_source_ips,
        cache,
        None,
    )
    .await
}

/// Run the DNS server loop on an already-bound socket.
///
/// `cache` is the shared `Arc<Mutex<DnsCache>>` instance — same Arc handed to
/// the proxy's `DnsClient` so cache entries warm both sides. The cache config
/// (`max_entries`, `min/max_ttl_seconds`, `enabled`) was already applied when
/// the cache was built; `cache_config` is passed in here only for the startup
/// banner.
#[allow(clippy::too_many_arguments)]
pub async fn run_dns_server_on(
    socket: Arc<UdpSocket>,
    upstreams: Vec<String>,
    security: DnsSecurityConfig,
    cache_config: DnsCacheConfig,
    failover_config: DnsFailoverConfig,
    logging: LoggingConfig,
    allowed_source_ips: Vec<String>,
    cache: Arc<Mutex<DnsCache>>,
    breaker: Option<Arc<Breaker>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let enable_logging = logging.log_requests;
    let has_ip_allowlist = !allowed_source_ips.is_empty();
    let listen_addr = socket.local_addr()?;

    // Parse all upstream addresses. Empty list is valid: bunker becomes a
    // thin DNS server fronting the host's OS resolver
    // (`OsResolverHandler` mode in the design doc).
    let mut upstream_addrs = Vec::new();
    for upstream in &upstreams {
        let addr: SocketAddr = upstream.parse()?;
        upstream_addrs.push(addr);
    }
    let upstream_addrs = Arc::new(upstream_addrs);
    let os_resolver_mode = upstream_addrs.is_empty();

    let rate_limiter = Arc::new(Mutex::new(DnsRateLimiter::new(security.clone())));
    let failover_config = Arc::new(failover_config);
    let security = Arc::new(security);
    let min_ttl_seconds = cache_config.min_ttl_seconds as u32;

    // Create the resolver with generics (zero-cost abstraction).
    // Only used in Upstream mode; kept around so the spawn-loop can reuse
    // the same Arc.
    let resolver = Arc::new(UdpDnsResolver::new((*security).clone()).with_breaker(breaker.clone()));

    if enable_logging {
        // Clean human-readable startup banner via println — keeps startup
        // output consistent with main.rs's other "X started/listening on Y"
        // lines (no timestamp / module-path noise from the tracing format).
        // Drops down to bunker's structured logger at debug! for anyone
        // who wants the same info in machine-readable form (RUST_LOG=debug).
        let upstream_summary = if os_resolver_mode {
            "OS-resolver (getaddrinfo)".to_string()
        } else {
            format!("{:?}", *upstream_addrs)
        };
        println!(
            "DNS server started: listen={} upstreams={} rate_limit={} \
             block_any={} block_zone_xfer={} cache_enabled={} cache_max_entries={}",
            listen_addr,
            upstream_summary,
            security.rate_limit_enabled,
            security.block_any_queries,
            security.block_zone_transfers,
            cache_config.enabled,
            cache_config.max_entries,
        );
        debug!(
            listen = %listen_addr,
            upstreams = ?*upstream_addrs,
            os_resolver_mode = os_resolver_mode,
            rate_limit = security.rate_limit_enabled,
            block_any = security.block_any_queries,
            block_zone_xfer = security.block_zone_transfers,
            cache_enabled = cache_config.enabled,
            cache_max_entries = cache_config.max_entries,
            "DNS server started"
        );
    }

    // Spawn cleanup task for rate limiter
    let rate_limiter_cleanup = Arc::clone(&rate_limiter);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
            rate_limiter_cleanup.lock().await.cleanup();
        }
    });

    // Spawn cleanup task for DNS cache
    let cache_cleanup = Arc::clone(&cache);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
            cache_cleanup.lock().await.cleanup();
        }
    });

    // DNS over TCP on the same address, for answers too large for UDP: a client
    // that receives a truncated UDP answer retries over TCP. Failing to bind
    // (the port may be taken for TCP by something else) leaves UDP working.
    match TcpListener::bind(listen_addr).await {
        Ok(listener) => {
            let ctx = TcpContext {
                upstreams: Arc::clone(&upstream_addrs),
                security: Arc::clone(&security),
                cache: Arc::clone(&cache),
                failover: Arc::clone(&failover_config),
                // Over TCP the whole answer is wanted, so a truncated upstream
                // answer is followed up over TCP as well.
                resolver: Arc::new(
                    UdpDnsResolver::new((*security).clone())
                        .with_tcp_fallback()
                        .with_breaker(breaker.clone()),
                ),
                rate_limiter: Arc::clone(&rate_limiter),
                allowed_source_ips: Arc::new(allowed_source_ips.clone()),
                min_ttl_seconds,
                enable_logging,
            };
            tokio::spawn(serve_tcp(listener, ctx));
            if enable_logging {
                info!(listen = %listen_addr, "DNS server also listening on TCP");
            }
        }
        Err(e) => {
            warn!(listen = %listen_addr, error = %e, "DNS over TCP unavailable (bind failed); serving UDP only");
        }
    }

    // Room for the largest possible datagram. Real queries are small, but a
    // smaller buffer lets anyone — before the allowlist is even consulted —
    // make every read fail (Windows: WSAEMSGSIZE) by sending big datagrams.
    let mut recv_buf = vec![0u8; MAX_DATAGRAM];
    let mut consecutive_recv_errors: u32 = 0;
    let large_answers = Arc::new(LargeAnswers::default());
    loop {
        // A receive error must never end the serve loop. Errors that concern
        // one datagram (see `is_per_datagram_error`) say nothing about the
        // socket's health and are skipped at once: backing off on them would
        // let a stranger's datagrams delay everyone's queries. Other errors
        // back off if they keep repeating, so a broken socket cannot spin the
        // loop.
        let (len, src) = match socket.recv_from(&mut recv_buf).await {
            Ok(received) => {
                consecutive_recv_errors = 0;
                received
            }
            Err(e) if is_per_datagram_error(&e) => {
                debug!(error = %e, "DNS receive error for one datagram; skipped");
                continue;
            }
            Err(e) => {
                consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                warn!(
                    error = %e,
                    consecutive = consecutive_recv_errors,
                    "DNS receive error; continuing to serve"
                );
                let backoff = recv_error_backoff(consecutive_recv_errors);
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
                continue;
            }
        };
        // Check source IP allowlist
        if has_ip_allowlist && !is_source_ip_allowed(&src.ip(), &allowed_source_ips) {
            // Silently drop - don't even send REFUSED to unauthorized IPs
            continue;
        }

        // Only queries get an answer. Responses (QR=1) are dropped before
        // anything — even the rate limiter's REFUSED — can reply to them: a
        // response forged to come from this server's own address would
        // otherwise be answered by the server to itself, forever.
        if !is_answerable(&recv_buf[..len], src) {
            continue;
        }
        let buf = recv_buf[..len].to_vec();

        if enable_logging {
            debug!(bytes = len, client = %src, "DNS query received");
        }

        // Check rate limit
        {
            let mut limiter = rate_limiter.lock().await;
            if !limiter.is_allowed(src.ip()) {
                if let Some(suppressed) = throttled(enable_logging, "rate", src.ip()) {
                    warn!(
                        client = %src.ip(),
                        max_qps = security.max_qps,
                        suppressed,
                        "DNS rate limit exceeded"
                    );
                }
                // Send REFUSED response
                if let Some(response) = create_dns_error_response(&buf, ResponseCode::Refused) {
                    let _ = socket.send_to(&response, src).await;
                }
                continue;
            }
        }

        let socket_clone = Arc::clone(&socket);
        let security_clone = Arc::clone(&security);
        let cache_clone = Arc::clone(&cache);
        let large_answers = Arc::clone(&large_answers);

        if os_resolver_mode {
            // Mode 2: no upstreams — answer each query by calling getaddrinfo
            // and synthesizing a wire response. The server-level cache check +
            // serve-stale logic lives inside handle_dns_query_os so it works
            // exactly like the Upstream path from the operator's perspective.
            tokio::spawn(async move {
                send_or_servfail(
                    &socket_clone,
                    &buf,
                    src,
                    handle_dns_query_os(
                        &buf,
                        src,
                        &security_clone,
                        cache_clone,
                        min_ttl_seconds,
                        enable_logging,
                    )
                    .await,
                    &large_answers,
                    enable_logging,
                )
                .await;
            });
        } else {
            // Mode 1: forward to configured upstreams.
            let upstreams_clone = Arc::clone(&upstream_addrs);
            let failover_clone = Arc::clone(&failover_config);
            let resolver_clone = Arc::clone(&resolver);
            tokio::spawn(async move {
                send_or_servfail(
                    &socket_clone,
                    &buf,
                    src,
                    handle_dns_query(
                        &*resolver_clone,
                        &buf,
                        src,
                        &upstreams_clone,
                        &security_clone,
                        cache_clone,
                        &failover_clone,
                        enable_logging,
                    )
                    .await,
                    &large_answers,
                    enable_logging,
                )
                .await;
            });
        }
    }
}

/// Everything a DNS-over-TCP connection needs, shared by reference count.
#[derive(Clone)]
struct TcpContext {
    upstreams: Arc<Vec<SocketAddr>>,
    security: Arc<DnsSecurityConfig>,
    cache: Arc<Mutex<DnsCache>>,
    failover: Arc<DnsFailoverConfig>,
    resolver: Arc<UdpDnsResolver>,
    rate_limiter: Arc<Mutex<DnsRateLimiter>>,
    allowed_source_ips: Arc<Vec<String>>,
    min_ttl_seconds: u32,
    enable_logging: bool,
}

/// TCP connections served at once. TCP is the exception path (large answers),
/// and each connection holds a socket and a task, so the number is kept small.
const MAX_TCP_CONNECTIONS: usize = 64;
/// How long a TCP client may take to send its next query (or the rest of one).
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Queries answered on one TCP connection before it is closed.
const MAX_TCP_QUERIES_PER_CONNECTION: usize = 100;
/// TCP connections one client may hold at once, so that no client can take
/// all `MAX_TCP_CONNECTIONS` (by opening them and sending nothing, say).
const MAX_TCP_CONNECTIONS_PER_CLIENT: usize = 8;

/// Who a client is, for per-client limits: its address, or for IPv6 its
/// /64, the block one host can pick addresses from at will.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::from(octets)
        }
        v4 => v4,
    }
}

/// Open TCP connections per client (see `client_key`).
#[derive(Default)]
struct TcpClients {
    open: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
}

/// One client's claim on a connection, given back when dropped.
struct TcpClientSlot {
    clients: Arc<TcpClients>,
    key: IpAddr,
}

impl TcpClients {
    /// A connection for `ip`, unless it already holds the most it may.
    fn claim(self: &Arc<Self>, ip: IpAddr) -> Option<TcpClientSlot> {
        let key = client_key(ip);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let count = open.entry(key).or_insert(0);
        if *count >= MAX_TCP_CONNECTIONS_PER_CLIENT {
            return None;
        }
        *count += 1;
        Some(TcpClientSlot {
            clients: Arc::clone(self),
            key,
        })
    }
}

impl Drop for TcpClientSlot {
    fn drop(&mut self) {
        let mut open = self.clients.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// The classic UDP answer size, which every client can take.
const PLAIN_UDP_SIZE: usize = 512;
/// Bytes of large UDP answers (over `PLAIN_UDP_SIZE`) a client may receive
/// per second, and at most at once.
const LARGE_ANSWER_RATE: f64 = 4096.0;
const LARGE_ANSWER_BURST: f64 = 16384.0;
/// Clients whose budget is remembered at once.
const LARGE_ANSWER_CLIENTS: usize = 4096;

/// A per-client budget for large answers over UDP.
///
/// A UDP query's source address can be forged, so the server can be made to
/// send its answers to someone else, an allowed address on the LAN: a query
/// of 40-odd bytes for a name with a large answer bought up to about 70
/// times that, 20 times a second (`max_qps`). Two limits bring that down.
/// No UDP answer is larger than 1232 bytes, the size recommended to avoid
/// fragmentation, whatever the client advertises. And answers over 512
/// bytes come out of a budget of 4 KB a second per client (16 KB at once);
/// past it, the client gets the "truncated, ask over TCP" reply instead,
/// which is no larger than its query. A real client then asks over TCP,
/// which a forged address cannot do. What is left is 512-byte answers
/// within `max_qps`.
#[derive(Default)]
struct LargeAnswers {
    budgets: std::sync::Mutex<std::collections::HashMap<IpAddr, (f64, Instant)>>,
}

impl LargeAnswers {
    /// Whether `bytes` more may go to `ip` now (and if so, take them).
    fn allow(&self, ip: IpAddr, bytes: usize, now: Instant) -> bool {
        let key = client_key(ip);
        let mut budgets = self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        let refill = |(tokens, at): (f64, Instant)| {
            let gained = now.saturating_duration_since(at).as_secs_f64() * LARGE_ANSWER_RATE;
            (tokens + gained).min(LARGE_ANSWER_BURST)
        };
        if !budgets.contains_key(&key) && budgets.len() >= LARGE_ANSWER_CLIENTS {
            // A full budget is the same as none remembered.
            budgets.retain(|_, budget| refill(*budget) < LARGE_ANSWER_BURST);
            if budgets.len() >= LARGE_ANSWER_CLIENTS {
                return false;
            }
        }
        let budget = budgets.entry(key).or_insert((LARGE_ANSWER_BURST, now));
        let tokens = refill(*budget);
        let cost = bytes as f64;
        if tokens < cost {
            *budget = (tokens, now);
            return false;
        }
        *budget = (tokens - cost, now);
        true
    }
}

/// Accept loop for DNS over TCP.
async fn serve_tcp(listener: TcpListener, ctx: TcpContext) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
    let clients = Arc::new(TcpClients::default());
    let mut failures = 0u32;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => {
                failures = 0;
                accepted
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                if failures == 1 {
                    warn!(error = %e, "DNS TCP accept failed");
                }
                tokio::time::sleep(recv_error_backoff(failures.saturating_add(3))).await;
                continue;
            }
        };
        // Same source allowlist as UDP; unauthorized peers get no answer.
        if !ctx.allowed_source_ips.is_empty()
            && !is_source_ip_allowed(&peer.ip(), &ctx.allowed_source_ips)
        {
            continue;
        }
        // At either limit the connection is simply closed.
        let Some(client_slot) = clients.claim(peer.ip()) else {
            continue;
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _slots = (slot, client_slot);
            serve_tcp_connection(stream, peer, &ctx).await;
        });
    }
}

/// Answer the queries on one DNS-over-TCP connection (RFC 1035 §4.2.2: every
/// message is preceded by its length as two bytes).
async fn serve_tcp_connection(mut stream: TcpStream, peer: SocketAddr, ctx: &TcpContext) {
    for _ in 0..MAX_TCP_QUERIES_PER_CONNECTION {
        let read = async {
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await?;
            let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query).await?;
            Ok::<_, std::io::Error>(query)
        };
        // EOF, an error, or a client that went quiet: done with this connection.
        let Ok(Ok(query)) = tokio::time::timeout(TCP_IDLE_TIMEOUT, read).await else {
            return;
        };

        let response = if !ctx.rate_limiter.lock().await.is_allowed(peer.ip()) {
            if let Some(suppressed) = throttled(ctx.enable_logging, "rate", peer.ip()) {
                warn!(client = %peer.ip(), max_qps = ctx.security.max_qps, suppressed, "DNS rate limit exceeded");
            }
            create_dns_error_response(&query, ResponseCode::Refused)
        } else {
            let result = if ctx.upstreams.is_empty() {
                handle_dns_query_os(
                    &query,
                    peer,
                    &ctx.security,
                    Arc::clone(&ctx.cache),
                    ctx.min_ttl_seconds,
                    ctx.enable_logging,
                )
                .await
            } else {
                handle_dns_query(
                    &*ctx.resolver,
                    &query,
                    peer,
                    &ctx.upstreams,
                    &ctx.security,
                    Arc::clone(&ctx.cache),
                    &ctx.failover,
                    ctx.enable_logging,
                )
                .await
            };
            match result {
                Ok(response) => Some(response),
                Err(_) => create_dns_error_response(&query, ResponseCode::ServFail),
            }
        };
        // Nothing sensible to say (the query was not even a DNS header): close.
        let Some(response) = response else { return };
        let Ok(length) = u16::try_from(response.len()) else {
            return;
        };
        let write = async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&response).await
        };
        if !matches!(
            tokio::time::timeout(TCP_IDLE_TIMEOUT, write).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
}

/// The largest UDP payload there can be; the receive buffer is this big so no
/// datagram can fail a read for being too large.
const MAX_DATAGRAM: usize = 65_535;

/// Whether a datagram that arrived from `src` deserves an answer at all: it
/// must hold a whole DNS header, be a query rather than a response, and come
/// from a port a reply can be sent to.
fn is_answerable(datagram: &[u8], src: SocketAddr) -> bool {
    datagram.len() >= 12 && !crate::dns::wire::is_response(datagram) && src.port() != 0
}

/// Whether a receive error concerns only one datagram rather than the socket:
/// a datagram larger than the buffer (WSAEMSGSIZE on Windows; the buffer is the
/// maximum size, so this is a safety net), or the report that an earlier reply
/// hit a closed port (ICMP port unreachable, WSAECONNRESET on Windows; also
/// switched off at bind time, see `disable_udp_connreset`).
fn is_per_datagram_error(e: &std::io::Error) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    e.kind() == std::io::ErrorKind::ConnectionReset
        || (cfg!(windows) && e.raw_os_error() == Some(WSAEMSGSIZE))
}

/// Stop Windows from failing the next `recv_from` with WSAECONNRESET whenever
/// a reply this socket sent was met by ICMP port unreachable. Anyone could
/// trigger that with queries forged from an allowed host's closed port.
#[cfg(windows)]
fn disable_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            socket: usize,
            control_code: u32,
            in_buffer: *const std::ffi::c_void,
            in_size: u32,
            out_buffer: *mut std::ffi::c_void,
            out_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut std::ffi::c_void,
            completion: *const std::ffi::c_void,
        ) -> i32;
    }
    // _WSAIOW(IOC_VENDOR, 12)
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    let off: u32 = 0; // FALSE
    let mut returned: u32 = 0;
    // SAFETY: a valid socket handle, an input buffer of the stated size, no
    // output buffer, and a synchronous call (no OVERLAPPED).
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&off as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc != 0 {
        // Not fatal: such errors are skipped by the serve loop anyway.
        debug!(error = %std::io::Error::last_os_error(), "could not disable UDP connection-reset reports");
    }
}

/// Delay before the next receive attempt after `consecutive` receive errors in
/// a row. The first few errors retry immediately (a stray ICMP-induced reset is
/// a one-off); after that the delay grows linearly up to one second.
fn recv_error_backoff(consecutive: u32) -> std::time::Duration {
    const FREE_RETRIES: u32 = 3;
    let over = consecutive.saturating_sub(FREE_RETRIES);
    std::time::Duration::from_millis((u64::from(over) * 10).min(1000))
}

/// Whether to write a log line of kind `what` about `client`: `Some` with the
/// number of such lines left out since the last one. See `log_throttle`.
pub(crate) fn throttled(enable_logging: bool, what: &'static str, client: IpAddr) -> Option<u64> {
    if !enable_logging {
        return None;
    }
    crate::dns::log_throttle::log_throttle().allow(what, client)
}

/// Common path for both Upstream and Os spawn arms: send the response on
/// success, or build + send a SERVFAIL on error. Extracted to keep the spawn
/// blocks tight.
async fn send_or_servfail(
    socket: &UdpSocket,
    query_buf: &[u8],
    src: SocketAddr,
    result: Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>,
    large_answers: &LargeAnswers,
    enable_logging: bool,
) {
    match result {
        Ok(response) => {
            // An answer larger than this client can take over UDP (a cached
            // one fetched for a client with a bigger limit, say) goes out as
            // "truncated, retry over TCP" instead. So does one larger than
            // Bunker sends over UDP at all, or beyond this client's budget
            // for large answers (see `LargeAnswers`).
            let mut limit = udp_payload_limit(query_buf).min(usize::from(EDNS_UDP_SIZE));
            if response.len() > PLAIN_UDP_SIZE
                && response.len() <= limit
                && !large_answers.allow(src.ip(), response.len(), Instant::now())
            {
                limit = PLAIN_UDP_SIZE;
            }
            let response = fit_within(response, limit);
            if enable_logging {
                debug!(bytes = response.len(), client = %src, "DNS sending response");
            }
            if let Err(e) = socket.send_to(&response, src).await {
                if let Some(suppressed) = throttled(enable_logging, "send", src.ip()) {
                    error!(client = %src, error = %e, suppressed, "DNS failed to send response");
                }
            } else if enable_logging {
                debug!(client = %src, "DNS response sent");
            }
        }
        Err(e) => {
            let not_asked = matches!(
                e.downcast_ref::<DnsError>(),
                Some(DnsError::UpstreamsNotAnswering)
            );
            if enable_logging && not_asked {
                debug!(client = %src, "DNS lookup answered SERVFAIL: upstreams not answering");
            } else if let Some(suppressed) = throttled(enable_logging, "failed", src.ip()) {
                error!(client = %src, error = %e, suppressed, "DNS query handling failed");
            }
            if let Some(response) = create_dns_error_response(query_buf, ResponseCode::ServFail) {
                let _ = socket.send_to(&response, src).await;
            }
        }
    }
}

/// The answer to the welcome page's DNS check, if `name` is a check name
/// (`<random>.<address>.bunker-check`): this machine's address the name
/// carries, or no such name. Answered here and never forwarded, so it passes
/// only for clients that use this server. `None` for every other name.
fn dns_check_reply(
    query_buf: &[u8],
    name: &str,
    qtype: RecordType,
    client: SocketAddr,
) -> Option<Vec<u8>> {
    use crate::proxy::welcome::{dns_check_answer, DNS_CHECK_TTL};
    match dns_check_answer(name, client.ip())? {
        // An A question about an IPv6 address (or the reverse), or another
        // type, gets an empty answer: the name exists, with no such record.
        Some(ip) => Some(builder::build_response_with_ips(
            query_buf,
            &[ip],
            qtype,
            DNS_CHECK_TTL,
        )),
        None => create_dns_error_response(query_buf, ResponseCode::NxDomain),
    }
}

/// Handle a DNS query with caching, validation, and failover.
/// Made public for testing with mock resolvers.
#[allow(clippy::too_many_arguments)]
pub async fn handle_dns_query<R: DnsResolver>(
    resolver: &R,
    query_buf: &[u8],
    client: SocketAddr,
    upstreams: &[SocketAddr],
    security: &DnsSecurityConfig,
    cache: Arc<Mutex<DnsCache>>,
    failover: &DnsFailoverConfig,
    enable_logging: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    // Parse the query
    let query = match DnsQuery::parse(query_buf) {
        Ok(q) => q,
        Err(e) => {
            if let Some(suppressed) = throttled(enable_logging, "parse", client.ip()) {
                warn!(
                    client = %client,
                    error = %e,
                    bytes = query_buf.len(),
                    suppressed,
                    "DNS failed to parse query"
                );
            }
            return Err(format!("Failed to parse query: {}", e).into());
        }
    };

    let id = query.id();
    let query_name = query.name().to_string();
    let query_type = query.query_type();

    if enable_logging {
        // Per-query at DEBUG (was INFO) — keeps default `logging.level: info`
        // production output quiet. Set `logging.level: debug` (or
        // RUST_LOG=debug) to see every received query.
        debug!(
            id = id,
            client = %client,
            name = %crate::helpers::Escaped(&query_name),
            qtype = %query_type,
            "DNS query"
        );
    }

    // Validate query (standard query, block ANY, zone transfers)
    if let Err((rcode, reason)) = validate_dns_query(&query, security) {
        if let Some(suppressed) = throttled(enable_logging, "blocked", client.ip()) {
            warn!(
                id = id,
                client = %client,
                reason = %reason,
                suppressed,
                "DNS query blocked"
            );
        }
        return create_dns_error_response(query_buf, rcode)
            .ok_or_else(|| "Failed to create error response".into());
    }

    if let Some(reply) = dns_check_reply(query_buf, &query_name, query_type, client) {
        return Ok(reply);
    }

    // Check cache first. A question in an unusual form (a compression
    // pointer, say) has no key and is simply not cached.
    let key = CacheKey::for_query(query_buf);
    if let Some(key) = &key {
        let cached = cache.lock().await.get(key);
        if let Some(cached) = cached {
            let cached_response = answer_for(query_buf, &cached);
            if enable_logging {
                debug!(
                    name = %crate::helpers::Escaped(&query_name),
                    qtype = %query_type,
                    client = %client,
                    "DNS cache hit"
                );
            }
            return Ok(cached_response);
        }
    }

    // Try upstreams with failover using generic resolver
    let timeout_duration = Duration::from_millis(failover.timeout_ms);

    if enable_logging {
        // What happens next is logged by whoever does it: "DNS trying
        // upstream" per upstream asked, or "failed fast" when none is.
        debug!(name = %crate::helpers::Escaped(&query_name), qtype = %query_type, "DNS cache miss");
    }

    // Use the generic resolver for failover
    match try_upstreams_with_resolver(
        resolver,
        query_buf,
        upstreams,
        timeout_duration,
        failover.max_retries,
        enable_logging,
    )
    .await
    {
        Ok(response_buf) => {
            crate::platform::outbound_block::upstream_succeeded();
            // Success! Cache the response
            if let Ok(response) = DnsResponse::parse(&response_buf) {
                let answer_count = response.answer_count();
                if enable_logging {
                    debug!(
                        id = response.id(),
                        answers = answer_count,
                        "DNS response received"
                    );
                }

                // The same policy as the proxy's lookups (`cacheable_ttl`).
                // An answer fetched with CD (checking disabled) may be one
                // that does not validate: fine for the client that asked for
                // that, not for every other client, so it is not kept.
                let ttl = cacheable_ttl(&response_buf).filter(|_| !query.checking_disabled());
                if let (Some(key), Some(ttl)) = (key, ttl) {
                    cache.lock().await.put(key, response_buf.clone(), ttl);
                    if enable_logging {
                        debug!(
                            name = %crate::helpers::Escaped(&query_name),
                            qtype = %query_type,
                            ttl = ttl,
                            "DNS cached"
                        );
                    }
                }
            }
            Ok(response_buf)
        }
        Err(e) => {
            // The upstreams were not even asked: they are known not to be
            // answering, which has been said once already. Saying it again at
            // warning level for every lookup would bury everything else.
            let not_asked = matches!(e, DnsError::UpstreamsNotAnswering);

            // All upstreams failed - try serve stale if enabled
            let stale = match (&key, failover.serve_stale) {
                (Some(key), true) => cache.lock().await.get_stale(key),
                _ => None,
            };
            if let Some(stale) = stale {
                if enable_logging && not_asked {
                    debug!(
                        name = %crate::helpers::Escaped(&query_name),
                        qtype = %query_type,
                        "DNS serving stale cache (upstreams not answering)"
                    );
                } else if let Some(suppressed) = throttled(enable_logging, "stale", client.ip()) {
                    warn!(
                        name = %crate::helpers::Escaped(&query_name),
                        qtype = %query_type,
                        suppressed,
                        "DNS serving stale cache (upstreams failed)"
                    );
                }
                return Ok(answer_for(query_buf, &stale));
            }

            if not_asked {
                return Err(Box::new(e));
            }
            if let Some(suppressed) = throttled(enable_logging, "all failed", client.ip()) {
                error!(
                    upstreams = upstreams.len(),
                    attempts = 1 + failover.max_retries,
                    client = %client,
                    suppressed,
                    "DNS all upstreams failed"
                );
            }
            crate::platform::outbound_block::upstream_failed();
            Err("All upstreams failed".into())
        }
    }
}

/// Try upstream servers with failover logic.
/// Made public for testing with mock resolvers.
///
/// A thin wrapper: the failover policy (order, health, refusals) lives in one
/// place, `handle_dns_query_with_resolver`, shared with the proxy's resolver.
/// This used to be a second copy of that loop, and the two had drifted apart.
pub async fn try_upstreams_with_resolver<R: DnsResolver>(
    resolver: &R,
    query_buf: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    max_retries: u32,
    enable_logging: bool,
) -> Result<Vec<u8>, DnsError> {
    crate::dns::resolver::handle_dns_query_with_resolver(
        resolver,
        query_buf,
        upstreams,
        timeout,
        max_retries,
        enable_logging,
    )
    .await
}

/// Handle a DNS query in OS-resolver mode: parse the query, call getaddrinfo
/// via `tokio::net::lookup_host`, build a wire response from the matching
/// records, cache it, and return the bytes. Mirrors the validation /
/// rate-limit-blocked / cache-hit / serve-stale flow of `handle_dns_query`
/// so an operator switching between Mode 1 and Mode 2 sees the same
/// behavioral shape (just a different source of records).
///
/// Non-A/AAAA queries get a `NOTIMP` response — bunker in this mode is a
/// thin getaddrinfo wrapper, not a full forwarder, so types the OS resolver
/// can't satisfy (MX, TXT, PTR, …) get an honest "not implemented" rather
/// than a fabricated empty answer.
///
/// Names only this machine can resolve (`localhost`, its own name, names
/// asked of the local network) are refused; see `os::lookup_for_clients`. A
/// lookup that fails for want of a network or time gets SERVFAIL, and only
/// a definite "no such name" NXDOMAIN.
pub async fn handle_dns_query_os(
    query_buf: &[u8],
    client: SocketAddr,
    security: &DnsSecurityConfig,
    cache: Arc<Mutex<DnsCache>>,
    min_ttl_seconds: u32,
    enable_logging: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    handle_dns_query_os_with(
        query_buf,
        client,
        security,
        cache,
        min_ttl_seconds,
        enable_logging,
        |name| async move { os::lookup_for_clients(&name).await },
    )
    .await
}

/// `handle_dns_query_os` with the lookup given (tests use a stand-in).
async fn handle_dns_query_os_with<F, Fut>(
    query_buf: &[u8],
    client: SocketAddr,
    security: &DnsSecurityConfig,
    cache: Arc<Mutex<DnsCache>>,
    min_ttl_seconds: u32,
    enable_logging: bool,
    lookup: F,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<IpAddr>, os::LookupError>>,
{
    let query = match DnsQuery::parse(query_buf) {
        Ok(q) => q,
        Err(e) => {
            if let Some(suppressed) = throttled(enable_logging, "parse", client.ip()) {
                warn!(client = %client, error = %e, bytes = query_buf.len(), suppressed,
                      "DNS failed to parse query (os-resolver mode)");
            }
            return Err(format!("Failed to parse query: {}", e).into());
        }
    };

    let id = query.id();
    let query_name = query.name().to_string();
    let query_type = query.query_type();

    if enable_logging {
        debug!(id = id, client = %client, name = %crate::helpers::Escaped(&query_name), qtype = %query_type,
               "DNS query (os-resolver mode)");
    }

    // Validate (standard query, block ANY, AXFR/IXFR).
    if let Err((rcode, reason)) = validate_dns_query(&query, security) {
        if let Some(suppressed) = throttled(enable_logging, "blocked", client.ip()) {
            warn!(id = id, client = %client, reason = %reason, suppressed, "DNS query blocked");
        }
        return create_dns_error_response(query_buf, rcode)
            .ok_or_else(|| "Failed to create error response".into());
    }

    if let Some(reply) = dns_check_reply(query_buf, &query_name, query_type, client) {
        return Ok(reply);
    }

    // Only A and AAAA are answerable by getaddrinfo. Everything else gets
    // NOTIMP — honest rather than silently empty.
    if !matches!(query_type, RecordType::A | RecordType::AAAA) {
        if enable_logging {
            debug!(qtype = %query_type, client = %client,
                   "DNS qtype not supported in os-resolver mode → NOTIMP");
        }
        return create_dns_error_response(query_buf, ResponseCode::NotImp)
            .ok_or_else(|| "Failed to create NOTIMP response".into());
    }

    // Names that only mean something on this machine. Checked before the
    // cache, which the proxy's own lookups (not limited this way) fill too.
    let refuse = |why: &str| -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        if enable_logging {
            debug!(name = %crate::helpers::Escaped(&query_name), client = %client, reason = why,
                   "DNS query refused (os-resolver mode)");
        }
        create_dns_error_response(query_buf, ResponseCode::Refused)
            .ok_or_else(|| "Failed to create REFUSED response".into())
    };
    if let Some(why) = os::refused_name(&query_name) {
        return refuse(why);
    }

    // Cache check — uses the same shared Arc<Mutex<DnsCache>> the proxy's
    // DnsClient::Os also writes to, so a proxy lookup warms the LAN-side
    // response and vice versa.
    let key = CacheKey::for_query(query_buf);
    if let Some(key) = &key {
        let cached = cache.lock().await.get(key);
        if let Some(cached) = cached {
            if os::points_at_this_machine(&extract_ips(&cached, query_type)) {
                return refuse("resolves to this machine");
            }
            if enable_logging {
                debug!(name = %crate::helpers::Escaped(&query_name), qtype = %query_type, client = %client,
                       "DNS cache hit (os-resolver mode)");
            }
            return Ok(answer_for(query_buf, &cached));
        }
    }

    let ips: Vec<IpAddr> = match lookup(query_name.clone()).await {
        Ok(ips) => ips,
        Err(os::LookupError::Refused(why)) => return refuse(why),
        Err(e) => {
            if enable_logging {
                debug!(name = %crate::helpers::Escaped(&query_name), client = %client, error = %e,
                       "DNS os-resolver lookup failed");
            }
            // Serve-stale takes priority if there is an entry from before
            // the failure — but not over a definite "no such name".
            let stale = match (&key, &e) {
                (Some(key), os::LookupError::Failed(_)) => cache.lock().await.get_stale(key),
                _ => None,
            };
            if let Some(stale) = stale {
                if let Some(suppressed) = throttled(enable_logging, "stale", client.ip()) {
                    warn!(name = %crate::helpers::Escaped(&query_name), qtype = %query_type, suppressed,
                          "DNS serving stale cache (os-resolver lookup failed)");
                }
                return Ok(answer_for(query_buf, &stale));
            }
            // Only "no such name" is NXDOMAIN. A lookup that failed (no
            // network, timed out, too many at once) may work next time,
            // and NXDOMAIN would tell the client the name does not exist.
            let rcode = match e {
                os::LookupError::NotFound => ResponseCode::NxDomain,
                _ => ResponseCode::ServFail,
            };
            return create_dns_error_response(query_buf, rcode)
                .ok_or_else(|| "Failed to create error response".into());
        }
    };

    // Build a wire response with the matching family. `build_response_with_ips`
    // filters internally (A only keeps V4, AAAA only keeps V6), so a mixed
    // result from getaddrinfo Just Works.
    let response = builder::build_response_with_ips(query_buf, &ips, query_type, min_ttl_seconds);

    if enable_logging {
        let count = response.len();
        debug!(name = %crate::helpers::Escaped(&query_name), qtype = %query_type, bytes = count,
               "DNS os-resolver response built");
    }

    // Cache the response. TTL=0 → DnsCache::put's clamp raises it to
    // min_ttl_seconds.
    if let Some(key) = key {
        cache.lock().await.put(key, response.clone(), 0);
    }

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{builder, RecordType};

    #[test]
    fn recv_error_backoff_retries_immediately_then_caps() {
        use std::time::Duration;
        // First few errors: no delay (a stray connection-reset is a one-off).
        assert_eq!(recv_error_backoff(1), Duration::ZERO);
        assert_eq!(recv_error_backoff(3), Duration::ZERO);
        // Then it grows...
        assert_eq!(recv_error_backoff(4), Duration::from_millis(10));
        assert_eq!(recv_error_backoff(13), Duration::from_millis(100));
        // ...and is capped, including at the saturated counter value.
        assert_eq!(recv_error_backoff(10_000), Duration::from_secs(1));
        assert_eq!(recv_error_backoff(u32::MAX), Duration::from_secs(1));
    }

    /// Regression: with its source forged, a 40-byte query bought answers of
    /// up to 4 KB for another address, at 20 queries a second.
    #[test]
    fn large_udp_answers_come_out_of_a_per_client_budget() {
        let budget = LargeAnswers::default();
        let t0 = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        for i in 0..16 {
            assert!(budget.allow(a, 1000, t0), "answer {i}");
        }
        assert!(!budget.allow(a, 1000, t0), "burst used up");
        assert!(budget.allow("192.0.2.2".parse().unwrap(), 1000, t0));
        // It refills at 4 KB a second.
        let later = t0 + Duration::from_secs(1);
        for _ in 0..4 {
            assert!(budget.allow(a, 1000, later));
        }
        assert!(!budget.allow(a, 1000, later));
        // An IPv6 client counts by its /64.
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(budget.allow(v6("2001:db8::1"), 16000, t0));
        assert!(!budget.allow(v6("2001:db8::2"), 1000, t0));
    }

    /// Regression: one client could hold all 64 DNS-over-TCP connections.
    #[test]
    fn tcp_connections_are_limited_per_client() {
        let clients = Arc::new(TcpClients::default());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let mut held: Vec<_> = (0..MAX_TCP_CONNECTIONS_PER_CLIENT)
            .map(|_| clients.claim(a).expect("within the limit"))
            .collect();
        assert!(clients.claim(a).is_none());
        // The IPv4-mapped form is the same client.
        assert!(clients.claim("::ffff:192.0.2.1".parse().unwrap()).is_none());
        assert!(clients.claim("192.0.2.2".parse().unwrap()).is_some());
        held.pop();
        assert!(
            clients.claim(a).is_some(),
            "a closed connection frees its place"
        );

        // IPv6 addresses count by /64.
        let v6: Vec<_> = (0..MAX_TCP_CONNECTIONS_PER_CLIENT)
            .map(|i| clients.claim(format!("2001:db8::{i:x}").parse().unwrap()))
            .collect();
        assert!(v6.iter().all(Option::is_some));
        assert!(clients.claim("2001:db8::ffff".parse().unwrap()).is_none());
        assert!(clients.claim("2001:db8:0:1::1".parse().unwrap()).is_some());
        drop((held, v6));
        assert!(clients.open.lock().unwrap().is_empty());
    }

    #[test]
    fn only_queries_from_a_real_port_are_answerable() {
        let client: SocketAddr = "192.0.2.7:40000".parse().unwrap();
        let query = builder::build_query("example.com", RecordType::A, 1);
        assert!(is_answerable(&query, client));

        let mut response = query.clone();
        response[2] |= 0x80;
        assert!(!is_answerable(&response, client), "QR=1");
        assert!(
            !is_answerable(&query[..11], client),
            "shorter than a header"
        );
        assert!(
            !is_answerable(&query, "192.0.2.7:0".parse().unwrap()),
            "port 0"
        );
    }

    /// On Windows, a reply that meets ICMP "port unreachable" makes the
    /// socket's next receive fail with WSAECONNRESET, so anyone could fail
    /// the serve loop's reads with queries forged from a closed port of an
    /// allowed host. The DNS socket has that switched off: its receive just
    /// waits for the next datagram. (A plain socket shows the error, so the
    /// test can tell.)
    #[cfg(windows)]
    #[tokio::test]
    async fn the_dns_socket_does_not_report_unreachable_ports() {
        async fn reply_to_closed_port(socket: &UdpSocket) -> Option<std::io::Result<usize>> {
            let closed = {
                let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                gone.local_addr().unwrap()
            };
            socket.send_to(b"reply", closed).await.unwrap();
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buf))
                .await
                .ok()
                .map(|r| r.map(|(len, _)| len))
        }

        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reported = reply_to_closed_port(&plain).await;
        assert!(
            matches!(&reported, Some(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "a plain socket reports it: {reported:?}"
        );

        let dns = bind_dns_socket("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for _ in 0..3 {
            let reported = reply_to_closed_port(&dns).await;
            assert!(reported.is_none(), "the DNS socket reported {reported:?}");
        }
    }

    #[test]
    fn per_datagram_receive_errors_are_told_apart() {
        use std::io::{Error, ErrorKind};
        assert!(is_per_datagram_error(&Error::from(
            ErrorKind::ConnectionReset
        )));
        assert!(!is_per_datagram_error(&Error::from(ErrorKind::Other)));
        #[cfg(windows)]
        assert!(is_per_datagram_error(&Error::from_raw_os_error(10040)));
    }
    use crate::error::DnsError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Mock DNS resolver for testing
    struct MockDnsResolver {
        call_count: Arc<AtomicUsize>,
        fail_count: usize,
        response: Vec<u8>,
    }

    impl MockDnsResolver {
        fn new(fail_count: usize, response: Vec<u8>) -> Self {
            Self {
                call_count: Arc::new(AtomicUsize::new(0)),
                fail_count,
                response,
            }
        }

        fn always_succeed(response: Vec<u8>) -> Self {
            Self::new(0, response)
        }

        fn always_fail() -> Self {
            Self::new(usize::MAX, vec![])
        }

        fn calls(&self) -> usize {
            self.call_count.load(Ordering::SeqCst)
        }
    }

    impl DnsResolver for MockDnsResolver {
        async fn resolve(
            &self,
            _query: &[u8],
            _upstream: SocketAddr,
            _timeout: Duration,
            _enable_logging: bool,
        ) -> Result<Vec<u8>, DnsError> {
            let count = self.call_count.fetch_add(1, Ordering::SeqCst);
            if count < self.fail_count {
                Err(DnsError::Timeout)
            } else {
                Ok(self.response.clone())
            }
        }
    }

    fn test_security_config() -> DnsSecurityConfig {
        DnsSecurityConfig {
            rate_limit_enabled: false,
            max_qps: 100,
            block_any_queries: true,
            block_zone_transfers: true,
            verify_upstream_source: true,
            max_tracked_ips: 50000,
            ipv6_subnet_rate_limit: true,
            randomize_name_case: true,
        }
    }

    fn test_cache_config() -> DnsCacheConfig {
        DnsCacheConfig {
            enabled: true,
            max_entries: 1000,
            min_ttl_seconds: 60,
            max_ttl_seconds: 86400,
        }
    }

    fn test_failover_config() -> DnsFailoverConfig {
        DnsFailoverConfig {
            timeout_ms: 1000,
            max_retries: 1,
            serve_stale: true,
        }
    }

    /// Build a valid DNS query message
    fn build_dns_query(domain: &str, query_type: RecordType, id: u16) -> Vec<u8> {
        builder::build_query(domain, query_type, id)
    }

    /// Build an ANY query (should be blocked)
    fn build_any_query(domain: &str, id: u16) -> Vec<u8> {
        builder::build_query(domain, RecordType::ANY, id)
    }

    /// Build an AXFR query (should be blocked)
    fn build_axfr_query(domain: &str, id: u16) -> Vec<u8> {
        builder::build_query(domain, RecordType::AXFR, id)
    }

    /// Build a mock DNS response with one A record
    fn build_dns_response(domain: &str, ip: &str, id: u16, ttl: u32) -> Vec<u8> {
        builder::build_response(domain, ip, id, ttl, ResponseCode::NoError)
    }

    // ==================== try_upstreams_with_resolver tests ====================

    #[tokio::test]
    async fn test_try_upstreams_success_first_upstream() {
        let response = vec![1, 2, 3, 4];
        let resolver = MockDnsResolver::always_succeed(response.clone());
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            0,
            false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), response);
        assert_eq!(resolver.calls(), 1);
    }

    #[tokio::test]
    async fn test_try_upstreams_failover_to_second() {
        let response = vec![1, 2, 3, 4];
        let resolver = MockDnsResolver::new(1, response.clone()); // Fail once
        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            0,
            false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 2); // First failed, second succeeded
    }

    #[tokio::test]
    async fn test_try_upstreams_with_retries() {
        let response = vec![1, 2, 3, 4];
        let resolver = MockDnsResolver::new(2, response.clone()); // Fail twice
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            2, // 3 total attempts
            false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 3); // 2 failures + 1 success
    }

    #[tokio::test]
    async fn test_try_upstreams_all_fail() {
        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            1, // 2 total attempts
            false,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(resolver.calls(), 4); // 2 upstreams * 2 attempts
    }

    // ==================== handle_dns_query tests ====================

    #[tokio::test]
    async fn test_handle_query_success() {
        let query_id = 0x1234;
        let query = build_dns_query("example.com", RecordType::A, query_id);
        let response = build_dns_response("example.com", "93.184.216.34", query_id, 300);
        let resolver = MockDnsResolver::always_succeed(response.clone());

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 1);
    }

    #[tokio::test]
    async fn test_handle_query_cache_hit() {
        let query_id = 0x1234;
        let query = build_dns_query("cached.example.com", RecordType::A, query_id);
        let response = build_dns_response("cached.example.com", "1.2.3.4", query_id, 300);

        // Pre-populate cache
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        {
            let mut cache_guard = cache.lock().await;
            cache_guard.put(
                CacheKey::for_host("cached.example.com.", RecordType::A).unwrap(),
                response.clone(),
                300,
            );
        }

        let resolver = MockDnsResolver::always_fail(); // Should never be called
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 0); // Cache hit, resolver not called
    }

    #[tokio::test]
    async fn test_handle_query_any_blocked() {
        let query_id = 0x1234;
        let query = build_any_query("example.com", query_id);
        let resolver = MockDnsResolver::always_fail(); // Should never be called

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config(); // block_any_queries = true
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        // Should return REFUSED response
        assert!(result.is_ok());
        let response_bytes = result.unwrap();
        let response = DnsResponse::parse(&response_bytes).unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(resolver.calls(), 0); // Blocked before resolver called
    }

    #[tokio::test]
    async fn test_handle_query_axfr_blocked() {
        let query_id = 0x5678;
        let query = build_axfr_query("example.com", query_id);
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config(); // block_zone_transfers = true
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_ok());
        let response_bytes = result.unwrap();
        let response = DnsResponse::parse(&response_bytes).unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(resolver.calls(), 0);
    }

    #[tokio::test]
    async fn test_handle_query_serve_stale() {
        let query_id = 0x9ABC;
        let query = build_dns_query("stale.example.com", RecordType::A, query_id);
        let stale_response = build_dns_response("stale.example.com", "5.6.7.8", query_id, 1);

        // Pre-populate cache with "stale" entry
        let mut cache_config = test_cache_config();
        cache_config.min_ttl_seconds = 0; // Allow immediate expiration
        let cache = Arc::new(Mutex::new(DnsCache::new(cache_config)));
        {
            let mut cache_guard = cache.lock().await;
            // Store with TTL 0 so it becomes stale immediately
            cache_guard.put(
                CacheKey::for_host("stale.example.com.", RecordType::A).unwrap(),
                stale_response.clone(),
                0,
            );
        }

        let resolver = MockDnsResolver::always_fail(); // All upstreams fail
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let security = test_security_config();
        let mut failover = test_failover_config();
        failover.serve_stale = true;

        let result = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            false,
        )
        .await;

        // Should serve stale response when upstreams fail
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_query_all_upstreams_fail_no_stale() {
        let query_id = 0xDEAD;
        let query = build_dns_query("unknown.example.com", RecordType::A, query_id);
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let mut failover = test_failover_config();
        failover.serve_stale = false; // Disable serve_stale

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_handle_query_malformed() {
        let malformed_query = vec![0x00, 0x01, 0x02]; // Invalid DNS packet
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver,
            &malformed_query,
            client,
            &upstreams,
            &security,
            cache,
            &failover,
            false,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(resolver.calls(), 0); // Parse failed before resolver
    }

    #[tokio::test]
    async fn test_handle_query_caches_response() {
        let query_id = 0xBEEF;
        let query = build_dns_query("cacheme.example.com", RecordType::A, query_id);
        let response = build_dns_response("cacheme.example.com", "10.20.30.40", query_id, 600);
        let resolver = MockDnsResolver::always_succeed(response.clone());

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        // First query - should hit upstream
        let result1 = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            false,
        )
        .await;
        assert!(result1.is_ok());
        assert_eq!(resolver.calls(), 1);

        // Second query - should hit cache
        let result2 = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            false,
        )
        .await;
        assert!(result2.is_ok());
        assert_eq!(resolver.calls(), 1); // Still 1, cache hit
    }

    async fn ask_twice(query: &[u8], resolver: &MockDnsResolver) -> (Vec<u8>, Vec<u8>) {
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let (security, failover) = (test_security_config(), test_failover_config());
        let mut replies = Vec::new();
        for _ in 0..2 {
            let reply = handle_dns_query(
                resolver,
                query,
                client,
                &upstreams,
                &security,
                Arc::clone(&cache),
                &failover,
                false,
            )
            .await
            .unwrap();
            replies.push(reply);
        }
        (replies.remove(0), replies.remove(0))
    }

    /// Regression: an answer fetched with CD (checking disabled) was cached
    /// and served to every client, including ones that wanted only answers
    /// that validate.
    #[tokio::test]
    async fn answers_fetched_with_checking_disabled_are_not_cached() {
        let mut query = build_dns_query("cd.example.com", RecordType::A, 0x1001);
        query[3] |= 0x10; // CD
        let response = build_dns_response("cd.example.com", "192.0.2.9", 0x1001, 300);
        let resolver = MockDnsResolver::always_succeed(response);
        ask_twice(&query, &resolver).await;
        assert_eq!(resolver.calls(), 2, "not answered from the cache");
    }

    /// Regression: the server cached no negative answers, so every lookup
    /// of a missing name went upstream.
    #[tokio::test]
    async fn negative_answers_are_cached_on_the_server_path() {
        let query = build_dns_query("missing.example.com", RecordType::A, 0x2002);
        let mut nxdomain = create_dns_error_response(&query, ResponseCode::NxDomain).unwrap();
        nxdomain[9] = 1; // NSCOUNT: an SOA with TTL 300, MINIMUM 300
        nxdomain.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 1, 44, 0, 22, 0, 0]);
        nxdomain.extend_from_slice(&[0; 16]);
        nxdomain.extend_from_slice(&300u32.to_be_bytes());
        let resolver = MockDnsResolver::always_succeed(nxdomain);
        let (_, second) = ask_twice(&query, &resolver).await;
        assert_eq!(resolver.calls(), 1, "second answer from the cache");
        let parsed = DnsResponse::parse(&second).unwrap();
        assert_eq!(parsed.response_code(), ResponseCode::NxDomain);
        assert_eq!(&second[..2], &query[..2]);
    }

    #[tokio::test]
    async fn test_handle_query_failover_success() {
        let query_id = 0xCAFE;
        let query = build_dns_query("failover.example.com", RecordType::A, query_id);
        let response = build_dns_response("failover.example.com", "11.22.33.44", query_id, 300);
        let resolver = MockDnsResolver::new(1, response.clone()); // First fails

        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 2); // First upstream failed, second succeeded
    }

    #[tokio::test]
    async fn test_handle_query_empty_question_section() {
        // Build a query with no question section (QDCOUNT = 0)
        let mut query = Vec::new();
        query.extend_from_slice(&[0x11, 0x11]); // ID
        query.extend_from_slice(&[0x00, 0x00]); // Flags
        query.extend_from_slice(&[0x00, 0x00]); // QDCOUNT = 0
        query.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        query.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        query.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("No question section"));
    }

    #[tokio::test]
    async fn test_handle_query_any_allowed_when_disabled() {
        let query_id = 0x2222;
        let query = build_any_query("example.com", query_id);
        let response = build_dns_response("example.com", "1.2.3.4", query_id, 300);
        let resolver = MockDnsResolver::always_succeed(response);

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let mut security = test_security_config();
        security.block_any_queries = false; // Allow ANY queries
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 1); // Query was forwarded
    }

    // ==================== Logging path tests ====================

    #[tokio::test]
    async fn test_handle_query_success_with_logging() {
        let query_id = 0xAAAA;
        let query = build_dns_query("logged.example.com", RecordType::A, query_id);
        let response = build_dns_response("logged.example.com", "1.2.3.4", query_id, 300);
        let resolver = MockDnsResolver::always_succeed(response);

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        // Test with logging ENABLED
        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover,
            true, // enable_logging = true
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_query_cache_hit_with_logging() {
        let query_id = 0xBBBB;
        let query = build_dns_query("cached-log.example.com", RecordType::A, query_id);
        let response = build_dns_response("cached-log.example.com", "5.6.7.8", query_id, 300);

        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        {
            let mut cache_guard = cache.lock().await;
            cache_guard.put(
                CacheKey::for_host("cached-log.example.com.", RecordType::A).unwrap(),
                response,
                300,
            );
        }

        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            true, // enable_logging
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 0); // Cache hit
    }

    #[tokio::test]
    async fn test_handle_query_blocked_with_logging() {
        let query_id = 0xCCCC;
        let query = build_any_query("blocked-log.example.com", query_id);
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover,
            true, // enable_logging
        )
        .await;

        assert!(result.is_ok()); // Returns REFUSED response
    }

    #[tokio::test]
    async fn test_handle_query_malformed_with_logging() {
        let malformed_query = vec![0xFF, 0xFE, 0xFD];
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver,
            &malformed_query,
            client,
            &upstreams,
            &security,
            cache,
            &failover,
            true, // enable_logging
        )
        .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_try_upstreams_with_logging() {
        let response = vec![1, 2, 3, 4];
        let resolver = MockDnsResolver::new(1, response.clone()); // Fail once
        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            0,
            true, // enable_logging
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_try_upstreams_all_fail_with_logging() {
        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];

        let result = try_upstreams_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            1,
            true, // enable_logging
        )
        .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_handle_query_upstream_fail_serve_stale_with_logging() {
        let query_id = 0xDDDD;
        let query = build_dns_query("stale-log.example.com", RecordType::A, query_id);
        let stale_response = build_dns_response("stale-log.example.com", "9.9.9.9", query_id, 1);

        let mut cache_config = test_cache_config();
        cache_config.min_ttl_seconds = 0;
        let cache = Arc::new(Mutex::new(DnsCache::new(cache_config)));
        {
            let mut cache_guard = cache.lock().await;
            cache_guard.put(
                CacheKey::for_host("stale-log.example.com.", RecordType::A).unwrap(),
                stale_response,
                0,
            );
        }

        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let security = test_security_config();
        let mut failover = test_failover_config();
        failover.serve_stale = true;

        let result = handle_dns_query(
            &resolver,
            &query,
            client,
            &upstreams,
            &security,
            Arc::clone(&cache),
            &failover,
            true, // enable_logging
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_query_upstream_fail_no_stale_with_logging() {
        let query_id = 0xEEEE;
        let query = build_dns_query("nostale-log.example.com", RecordType::A, query_id);
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let mut failover = test_failover_config();
        failover.serve_stale = false;

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover,
            true, // enable_logging
        )
        .await;

        assert!(result.is_err());
    }

    /// The welcome page's DNS check names are answered by this server in
    /// both modes, and never sent upstream.
    #[tokio::test]
    async fn dns_check_names_are_answered_here() {
        let cache = || Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let local: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let resolver = MockDnsResolver::always_fail();
        let upstreams: Vec<SocketAddr> = vec!["192.0.2.53:53".parse().unwrap()];
        let ask = |name: &str, qtype| build_dns_query(name, qtype, 0x5150);

        let query = ask("r4nd0m.127-0-0-1.bunker-check", RecordType::A);
        let reply = handle_dns_query(
            &resolver,
            &query,
            local,
            &upstreams,
            &test_security_config(),
            cache(),
            &test_failover_config(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(rcode_of(&reply), ResponseCode::NoError);
        assert_eq!(
            extract_ips(&reply, RecordType::A),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(resolver.calls(), 0, "never forwarded");

        // An address that is not this machine's: no such name.
        let query = ask("r4nd0m.192-0-2-99.bunker-check", RecordType::A);
        let reply = handle_dns_query(
            &resolver,
            &query,
            local,
            &upstreams,
            &test_security_config(),
            cache(),
            &test_failover_config(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(rcode_of(&reply), ResponseCode::NxDomain);
        assert_eq!(resolver.calls(), 0, "never forwarded");

        // OS-resolver mode: the lookup is never made.
        let query = ask("r4nd0m.0--1.bunker-check", RecordType::AAAA);
        let reply = handle_dns_query_os_with(
            &query,
            local,
            &test_security_config(),
            cache(),
            60,
            false,
            |_| async { panic!("a check name was looked up") },
        )
        .await
        .unwrap();
        assert_eq!(rcode_of(&reply), ResponseCode::NoError);
        assert_eq!(
            extract_ips(&reply, RecordType::AAAA),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
    }

    // ==================== handle_dns_query_os tests ====================

    /// `handle_dns_query_os` with a stand-in for getaddrinfo.
    async fn os_query(
        name: &str,
        cache: &Arc<Mutex<DnsCache>>,
        answer: Result<Vec<IpAddr>, os::LookupError>,
    ) -> Vec<u8> {
        let query = build_dns_query(name, RecordType::A, 0x4001);
        let client: SocketAddr = "192.168.1.100:1234".parse().unwrap();
        handle_dns_query_os_with(
            &query,
            client,
            &test_security_config(),
            Arc::clone(cache),
            60,
            false,
            |_| async move { answer },
        )
        .await
        .unwrap()
    }

    fn rcode_of(reply: &[u8]) -> ResponseCode {
        DnsResponse::parse(reply).unwrap().response_code()
    }

    #[tokio::test]
    async fn os_handler_answers_from_the_lookup() {
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let reply = os_query("www.example.com", &cache, Ok(vec![ip])).await;
        assert_eq!(rcode_of(&reply), ResponseCode::NoError);
        assert_eq!(
            crate::dns::wire::extract_ips(&reply, RecordType::A),
            vec![ip]
        );
        // And from the cache next time.
        let again = os_query("www.example.com", &cache, Err(os::LookupError::NotFound)).await;
        assert_eq!(
            crate::dns::wire::extract_ips(&again, RecordType::A),
            vec![ip]
        );
    }

    /// Regression: LAN clients got `localhost`, the machine's own name and
    /// addresses, and names any host on the local network could answer.
    #[tokio::test]
    async fn os_handler_refuses_names_only_this_machine_can_resolve() {
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let loopback = Ok(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]);
        for name in ["localhost", "desktop-1234", "10.1.2.3", "printer.local"] {
            let reply = os_query(name, &cache, loopback.clone()).await;
            assert_eq!(rcode_of(&reply), ResponseCode::Refused, "{name}");
        }
        // Answers that point back at this machine, fresh or cached (the
        // proxy's own lookups fill the same cache).
        let reply = os_query(
            "me.example",
            &cache,
            Err(os::LookupError::Refused("resolves to this machine")),
        )
        .await;
        assert_eq!(rcode_of(&reply), ResponseCode::Refused);
        crate::dns::os_resolve_store_for_tests(&cache, "mine.example", "127.0.0.1").await;
        let reply = os_query("mine.example", &cache, Ok(vec![])).await;
        assert_eq!(rcode_of(&reply), ResponseCode::Refused);
    }

    /// Regression: every failed lookup was answered NXDOMAIN ("no such
    /// name"), even when it failed for want of a network or of time.
    #[tokio::test]
    async fn os_handler_answers_servfail_when_a_lookup_fails() {
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let reply = os_query(
            "www.example.com",
            &cache,
            Err(os::LookupError::Failed("timed out".into())),
        )
        .await;
        assert_eq!(rcode_of(&reply), ResponseCode::ServFail);
        let reply = os_query("gone.example.com", &cache, Err(os::LookupError::NotFound)).await;
        assert_eq!(rcode_of(&reply), ResponseCode::NxDomain);
    }

    /// The real OS-resolver path, end to end, for a name that cannot exist
    /// (RFC 2606 reserves .invalid). What the machine's resolver says depends
    /// on its network: with a reachable DNS server it is "no such name"
    /// (NXDOMAIN); offline, Windows cannot get an answer within the lookup
    /// time limit, and that is SERVFAIL by design. Either way it must be a
    /// reply, with no address in it. Which error means which reply is tested
    /// without a network in `os_handler_answers_servfail_when_a_lookup_fails`
    /// and `os::tests::only_a_definite_not_found_is_nxdomain`.
    ///
    /// Regression: this asserted NXDOMAIN only, and failed on a PC with no
    /// network.
    #[tokio::test]
    async fn os_handler_answers_an_invalid_name_with_no_address() {
        let query = build_dns_query("nope.invalid", RecordType::A, 0x4002);
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let client: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let result = handle_dns_query_os(&query, client, &security, cache, 60, false).await;
        assert!(result.is_ok(), "should return a DNS reply, not an error");
        let resp_bytes = result.unwrap();
        let resp = DnsResponse::parse(&resp_bytes).unwrap();
        let rcode = resp.response_code();
        assert!(
            matches!(rcode, ResponseCode::NxDomain | ResponseCode::ServFail),
            "expected NXDOMAIN (resolver reachable) or SERVFAIL (no network), got {rcode:?}"
        );
        assert!(crate::dns::wire::extract_ips(&resp_bytes, RecordType::A).is_empty());
    }

    #[tokio::test]
    async fn os_handler_notimp_for_mx() {
        // MX queries aren't answerable via getaddrinfo → NOTIMP rather than
        // a synthesized empty answer.
        let query = build_dns_query("example.com", RecordType::MX, 0x4003);
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let client: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let result = handle_dns_query_os(&query, client, &security, cache, 60, false).await;
        assert!(result.is_ok());
        let bytes = result.unwrap();
        let resp = DnsResponse::parse(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NotImp);
    }

    #[tokio::test]
    async fn os_handler_blocks_any_query() {
        let query = build_any_query("example.com", 0x4004);
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config(); // block_any_queries: true
        let client: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let result = handle_dns_query_os(&query, client, &security, cache, 60, false).await;
        assert!(result.is_ok());
        let bytes = result.unwrap();
        let resp = DnsResponse::parse(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::Refused);
    }

    #[tokio::test]
    async fn os_handler_caches_response() {
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let ip: IpAddr = "192.0.2.11".parse().unwrap();
        os_query("cached.example.com", &cache, Ok(vec![ip])).await;
        let mut guard = cache.lock().await;
        let cached = guard.get(&CacheKey::for_host("cached.example.com.", RecordType::A).unwrap());
        assert!(
            cached.is_some(),
            "first os_handler call should populate the cache"
        );
    }

    #[tokio::test]
    async fn os_handler_malformed_query_errors() {
        let malformed = vec![0xFF; 4];
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config();
        let client: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let result = handle_dns_query_os(&malformed, client, &security, cache, 60, false).await;
        assert!(result.is_err());
    }

    // ==================== IXFR blocked test ====================

    #[tokio::test]
    async fn test_handle_query_ixfr_blocked() {
        let query_id = 0xFFFF;
        let query = build_dns_query("example.com", RecordType::IXFR, query_id);
        let resolver = MockDnsResolver::always_fail();

        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];
        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let cache = Arc::new(Mutex::new(DnsCache::new(test_cache_config())));
        let security = test_security_config(); // block_zone_transfers = true
        let failover = test_failover_config();

        let result = handle_dns_query(
            &resolver, &query, client, &upstreams, &security, cache, &failover, false,
        )
        .await;

        assert!(result.is_ok());
        let response_bytes = result.unwrap();
        let response = DnsResponse::parse(&response_bytes).unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
    }
}
