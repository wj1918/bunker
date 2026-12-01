//! DNS resolver trait with generics for zero-cost abstraction.

use crate::config::DnsSecurityConfig;
use crate::dns::breaker::{Breaker, Permit};
use crate::dns::cache::CacheKey;
use crate::dns::wire::{answer_for, is_truncated, DnsQuery};
use crate::error::DnsError;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// DNS header size in octets (RFC 1035 §4.1.1).
const DNS_HEADER_SIZE: usize = 12;

/// Validate an upstream UDP DNS response against the query we sent.
///
/// Beyond the source-address check (already done by the caller), an honest
/// response from our upstream MUST:
///   - echo our transaction ID in the header (RFC 1035 §4.1.1)
///   - be a response (QR=1) to the same kind of request (same OPCODE)
///   - carry as many questions as we asked (QDCOUNT)
///   - echo our question section verbatim (same QNAME / QTYPE / QCLASS),
///     letter case included: that is what makes the random case of the name
///     sent (see `randomize_case`) worth anything
///
/// Without these, a spoofed packet that races to the ephemeral socket can
/// inject any IP — particularly dangerous because the source check alone is
/// gated on `verify_upstream_source` and can be bypassed by an on-path
/// attacker that can spoof the upstream's source IP. Treat both mismatch
/// classes as spoofing rather than parse errors.
fn validate_upstream_response(query_buf: &[u8], response_buf: &[u8]) -> Result<(), DnsError> {
    if response_buf.len() < DNS_HEADER_SIZE || query_buf.len() < DNS_HEADER_SIZE {
        return Err(DnsError::SpoofingDetected);
    }
    // ID check — first two bytes of the header, big-endian.
    if response_buf[0..2] != query_buf[0..2] {
        return Err(DnsError::SpoofingDetected);
    }
    // QR set, and the OPCODE (the four bits after it) the same as asked.
    const QR: u8 = 0x80;
    const OPCODE: u8 = 0x78;
    if response_buf[2] & QR == 0 || response_buf[2] & OPCODE != query_buf[2] & OPCODE {
        return Err(DnsError::SpoofingDetected);
    }
    // QDCOUNT.
    if response_buf[4..6] != query_buf[4..6] {
        return Err(DnsError::SpoofingDetected);
    }
    // QNAME / QTYPE / QCLASS echo. Parse the query (we built it, so this
    // should always succeed) to find the end of its question section, then
    // compare byte-for-byte. The response's question is at the same offset
    // and cannot use DNS compression (nothing precedes it to point at), so
    // an exact byte-equal compare is correct.
    let query = DnsQuery::parse(query_buf).map_err(|e| DnsError::ParseError(e.to_string()))?;
    let q_end = query.qname_end();
    if response_buf.len() < q_end {
        return Err(DnsError::SpoofingDetected);
    }
    if response_buf[DNS_HEADER_SIZE..q_end] != query_buf[DNS_HEADER_SIZE..q_end] {
        return Err(DnsError::SpoofingDetected);
    }
    Ok(())
}

/// Flip the letter case of the queried name at random ("0x20 encoding"):
/// `www.example.com` may go out as `wWW.eXamPLe.COm`. Upstreams answer names
/// whatever their case and echo the question as asked, so this changes
/// nothing for them; but a forged answer must now also guess the spelling,
/// one bit per letter, on top of the transaction ID and the source port.
fn randomize_case(wire: &mut [u8]) {
    let Some((name_end, ..)) = crate::dns::wire::first_question(wire) else {
        return;
    };
    let name = &mut wire[DNS_HEADER_SIZE..name_end];
    let mut noise = vec![0u8; name.len()];
    if getrandom::getrandom(&mut noise).is_err() {
        return;
    }
    // Length bytes are at most 63, never letters.
    for (byte, coin) in name.iter_mut().zip(noise) {
        if byte.is_ascii_alphabetic() && coin & 1 == 1 {
            *byte ^= 0x20;
        }
    }
}

/// What makes two lookups the same: the question (name compared as DNS
/// compares it, type and class) and the flags that change the answer (RD,
/// CD, and DO in the OPT record).
#[derive(Clone, PartialEq, Eq, Hash)]
struct LookupKey {
    question: CacheKey,
    flags: u8,
}

impl LookupKey {
    fn for_query(query: &[u8]) -> Option<LookupKey> {
        let question = CacheKey::for_query(query)?;
        let rd = query[2] & 0x01;
        let cd = query[3] & 0x10;
        let dnssec_ok = if crate::dns::wire::dnssec_ok(query) {
            0x80
        } else {
            0
        };
        Some(LookupKey {
            question,
            flags: rd | cd | dnssec_ok,
        })
    }
}

type Waiters = Vec<tokio::sync::oneshot::Sender<Result<Vec<u8>, DnsError>>>;

/// Lookups on their way to the upstreams, so that the same question asked
/// again meanwhile waits for that answer instead of being sent again.
///
/// Without this, N clients asking for the same name at once put N queries
/// in flight, and a forged answer had N chances to match one of them. It
/// also spares the upstreams a burst of identical queries when a popular
/// name expires.
#[derive(Default)]
pub struct SharedLookups {
    pending: Mutex<HashMap<LookupKey, Waiters>>,
}

/// The first lookup of a question: asks the upstreams and hands its result to
/// the lookups that joined it. Dropped without a result (its caller went
/// away), it lets them go, and they ask for themselves.
struct Leading<'a> {
    shared: &'a SharedLookups,
    key: Option<LookupKey>,
}

impl Leading<'_> {
    fn finish(mut self, result: &Result<Vec<u8>, DnsError>) {
        if let Some(key) = self.key.take() {
            let waiters = lock(&self.shared.pending).remove(&key).unwrap_or_default();
            for waiter in waiters {
                let _ = waiter.send(result.clone());
            }
        }
    }
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            lock(&self.shared.pending).remove(&key);
        }
    }
}

enum Joined<'a> {
    Leading(Leading<'a>),
    Waiting(tokio::sync::oneshot::Receiver<Result<Vec<u8>, DnsError>>),
}

impl SharedLookups {
    fn join(&self, key: LookupKey) -> Joined<'_> {
        let mut pending = lock(&self.pending);
        if let Some(waiters) = pending.get_mut(&key) {
            let (tx, rx) = tokio::sync::oneshot::channel();
            waiters.push(tx);
            return Joined::Waiting(rx);
        }
        pending.insert(key.clone(), Vec::new());
        Joined::Leading(Leading {
            shared: self,
            key: Some(key),
        })
    }

    /// Lookups being waited for (test only).
    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.pending).len()
    }
}

/// DNS resolver trait using generics for zero-cost abstraction.
///
/// This trait allows for different resolver implementations:
/// - UdpDnsResolver: Default UDP-based resolver
/// - Can be extended for DoH, DoT, etc.
pub trait DnsResolver: Send + Sync {
    /// Resolve a DNS query and return the response bytes
    fn resolve(
        &self,
        query: &[u8],
        upstream: SocketAddr,
        timeout: Duration,
        enable_logging: bool,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> + Send;

    /// Whether `upstream` recently failed to answer and should be tried last.
    fn is_down(&self, _upstream: SocketAddr) -> bool {
        false
    }

    /// Record whether `upstream` answered (`true`) or timed out / errored.
    fn report(&self, _upstream: SocketAddr, _answered: bool) {}

    /// The breaker that decides whether the upstreams are asked at all, if
    /// this resolver has one. See `crate::dns::breaker`.
    fn breaker(&self) -> Option<&Arc<Breaker>> {
        None
    }

    /// Where identical lookups in progress are merged, if this resolver
    /// merges them. See `SharedLookups`.
    fn shared_lookups(&self) -> Option<&SharedLookups> {
        None
    }
}

/// Largest payload a UDP datagram can carry (65535 minus IP and UDP headers
/// is smaller still; this bound is simply never exceeded).
pub(crate) const MAX_UDP_PAYLOAD: usize = 65535;

/// How long an upstream that failed to answer is tried last instead of first.
const DOWN_COOLDOWN: Duration = Duration::from_secs(30);

/// Datagrams queued for one waiting query. More than one, because a datagram
/// that carries the right transaction ID can still fail the checks, and the
/// genuine answer may be behind it. Beyond this many unread, extras are dropped.
const WAITER_QUEUE: usize = 8;

/// Attempts at picking a transaction ID no other in-flight query is using.
const ID_ATTEMPTS: usize = 16;

/// A candidate answer and the address it came from.
type Datagram = (Vec<u8>, SocketAddr);

/// Queries awaiting an answer on one socket, by the transaction ID sent.
type Inflight = Arc<Mutex<HashMap<u16, mpsc::Sender<Datagram>>>>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The one socket all queries to an upstream share.
///
/// It is bound on the first query and then kept, whatever happens on it.
/// Opening and closing a socket per query is what this replaces: at a few
/// thousand lookups a second on Windows that crashes the machine (a
/// use-after-free in `afd.sys`, seen as bugchecks 0xD1, 0xA and 0xC5). So
/// nothing here may close the socket in response to load or errors — a
/// failing upstream would turn that back into the same churn.
///
/// One thing does replace it: the breaker, when it checks whether the
/// upstreams are reachable (see "Sockets" in `crate::dns::breaker`). A
/// network change can leave a socket dead for good, and without that a
/// resolver would never recover from one. The breaker allows it at most once
/// in several seconds, which is nowhere near churn.
struct UpstreamSocket {
    socket: Arc<UdpSocket>,
    /// Connected to the upstream, so the OS drops datagrams from anyone else.
    connected: bool,
    inflight: Inflight,
    receiver: tokio::task::JoinHandle<()>,
}

impl Drop for UpstreamSocket {
    fn drop(&mut self) {
        self.receiver.abort();
    }
}

impl UpstreamSocket {
    async fn open(upstream: SocketAddr, connect: bool) -> std::io::Result<Self> {
        let bind_addr = if upstream.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        if connect {
            socket.connect(upstream).await?;
        }
        let socket = Arc::new(socket);
        let inflight = Inflight::default();
        let receiver = tokio::spawn(receive_datagrams(
            Arc::clone(&socket),
            Arc::clone(&inflight),
        ));
        Ok(Self {
            socket,
            connected: connect,
            inflight,
            receiver,
        })
    }

    async fn send(&self, wire: &[u8], upstream: SocketAddr) -> std::io::Result<()> {
        let mut retried = false;
        loop {
            let sent = if self.connected {
                self.socket.send(wire).await
            } else {
                self.socket.send_to(wire, upstream).await
            };
            match sent {
                Ok(_) => return Ok(()),
                // An ICMP "port unreachable" for an earlier query is reported
                // on the next call. It says nothing about this one: try again.
                Err(e) if !retried && is_icmp_report(&e) => retried = true,
                Err(e) => return Err(e),
            }
        }
    }

    /// Reserve an unused transaction ID and the queue its answers arrive on.
    fn register(&self) -> Option<(Registration, mpsc::Receiver<Datagram>)> {
        let (tx, rx) = mpsc::channel(WAITER_QUEUE);
        let mut inflight = lock(&self.inflight);
        for _ in 0..ID_ATTEMPTS {
            let id = crate::dns::client::random_query_id();
            if let std::collections::hash_map::Entry::Vacant(slot) = inflight.entry(id) {
                slot.insert(tx);
                let registration = Registration {
                    inflight: Arc::clone(&self.inflight),
                    id,
                };
                return Some((registration, rx));
            }
        }
        None
    }
}

/// A query's claim on its transaction ID, released when the query ends —
/// including when its future is dropped mid-wait.
struct Registration {
    inflight: Inflight,
    id: u16,
}

impl Drop for Registration {
    fn drop(&mut self) {
        lock(&self.inflight).remove(&self.id);
    }
}

fn is_icmp_report(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    )
}

/// Hand each datagram arriving on a shared socket to the query whose
/// transaction ID it carries. One without a waiting query — a late answer to
/// a query that timed out, or junk — is dropped.
async fn receive_datagrams(socket: Arc<UdpSocket>, inflight: Inflight) {
    // Room for the largest possible UDP payload. Client queries are forwarded
    // verbatim, including an EDNS0 OPT record that tells the upstream it may
    // answer with up to 1232 / 4096 / ... bytes; a 512-byte buffer silently
    // cut such answers short on Linux (and was then cached corrupted) and
    // failed the read outright on Windows.
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(datagram) => datagram,
            Err(e) if is_icmp_report(&e) => continue,
            Err(_) => {
                // Never give up on the socket (see `UpstreamSocket`), but do
                // not spin on an error that repeats.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if len < 2 {
            continue;
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let waiter = lock(&inflight).get(&id).cloned();
        if let Some(waiter) = waiter {
            // Copy out just the datagram: the result is long-lived (it is
            // cached), so it must not keep the 64 KiB allocation.
            let _ = waiter.try_send((buf[..len].to_vec(), from));
        }
    }
}

/// UDP-based DNS resolver implementation
pub struct UdpDnsResolver {
    security: DnsSecurityConfig,
    /// Fetch the full answer over TCP when the UDP one comes back truncated.
    tcp_fallback: bool,
    /// Upstreams that recently failed to answer, and when.
    down: Mutex<HashMap<SocketAddr, std::time::Instant>>,
    /// The socket for each upstream asked so far.
    sockets: Mutex<HashMap<SocketAddr, Arc<UpstreamSocket>>>,
    /// Shared with the other resolvers that ask the same upstreams.
    breaker: Option<Arc<Breaker>>,
    /// The breaker's socket generation these sockets were opened under.
    socket_generation: AtomicU64,
    /// Identical lookups in progress through this resolver.
    shared: SharedLookups,
}

impl UdpDnsResolver {
    pub fn new(security: DnsSecurityConfig) -> Self {
        Self {
            security,
            tcp_fallback: false,
            down: Default::default(),
            sockets: Default::default(),
            breaker: None,
            socket_generation: AtomicU64::new(0),
            shared: SharedLookups::default(),
        }
    }

    /// Forget the sockets, so that the next query to each upstream opens a
    /// new one. A query in flight keeps the socket it is using; the socket
    /// closes when the last such query ends.
    pub(crate) fn drop_sockets(&self) {
        lock(&self.sockets).clear();
    }

    /// Fail lookups fast while `breaker` says the upstreams are not answering.
    pub fn with_breaker(mut self, breaker: Option<Arc<Breaker>>) -> Self {
        self.breaker = breaker;
        self
    }

    async fn socket_for(&self, upstream: SocketAddr) -> std::io::Result<Arc<UpstreamSocket>> {
        // The breaker has asked for new sockets since these were opened.
        if let Some(breaker) = &self.breaker {
            let current = breaker.socket_generation();
            if self.socket_generation.swap(current, Ordering::Relaxed) != current {
                self.drop_sockets();
            }
        }
        if let Some(existing) = lock(&self.sockets).get(&upstream) {
            return Ok(Arc::clone(existing));
        }
        let opened =
            Arc::new(UpstreamSocket::open(upstream, self.security.verify_upstream_source).await?);
        // Two first queries can both get here; the second one's socket is
        // dropped and both use the first.
        Ok(Arc::clone(
            lock(&self.sockets).entry(upstream).or_insert(opened),
        ))
    }

    /// When an upstream's UDP answer is truncated (TC bit), ask it again over
    /// TCP and return the full answer.
    ///
    /// For callers that need the whole answer themselves: the proxy's own
    /// lookups, and queries that reached the DNS server over TCP. A query
    /// from a UDP client is better served by passing the truncated answer
    /// through — the client then retries over TCP, as the protocol intends.
    pub fn with_tcp_fallback(mut self) -> Self {
        self.tcp_fallback = true;
        self
    }
}

/// One DNS exchange over TCP (RFC 1035 §4.2.2: each message is preceded by its
/// length as two bytes), bounded by `timeout` in total.
async fn query_over_tcp(
    query: &[u8],
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, DnsError> {
    let exchange = async {
        let length = u16::try_from(query.len())
            .map_err(|_| std::io::Error::other("query too long for DNS over TCP"))?;
        let mut stream = TcpStream::connect(upstream).await?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(response)) => {
            validate_upstream_response(query, &response)?;
            Ok(response)
        }
        Ok(Err(e)) => Err(DnsError::ParseError(e.to_string())),
        Err(_) => Err(DnsError::Timeout),
    }
}

impl DnsResolver for UdpDnsResolver {
    async fn resolve(
        &self,
        query: &[u8],
        upstream: SocketAddr,
        timeout: Duration,
        enable_logging: bool,
    ) -> Result<Vec<u8>, DnsError> {
        if query.len() < DNS_HEADER_SIZE {
            return Err(DnsError::ParseError(
                "query shorter than a DNS header".into(),
            ));
        }
        let socket = self
            .socket_for(upstream)
            .await
            .map_err(|e| DnsError::ParseError(e.to_string()))?;

        // Queries to this upstream share one socket, so answers are told apart
        // by transaction ID alone. The caller's ID may collide with another
        // caller's; the query goes out under an ID unique among those in
        // flight (and unpredictable), and the answer gets the caller's back.
        let (registration, mut answers) = socket.register().ok_or(DnsError::UpstreamFailed)?;
        let mut wire = query.to_vec();
        wire[..2].copy_from_slice(&registration.id.to_be_bytes());
        if self.security.randomize_name_case {
            randomize_case(&mut wire);
        }

        socket
            .send(&wire, upstream)
            .await
            .map_err(|e| DnsError::ParseError(e.to_string()))?;

        let deadline = tokio::time::Instant::now() + timeout;
        let mut warned = false;

        // Wait for the upstream's answer until the deadline. A datagram that
        // is not that answer — wrong source, wrong question — is dropped and
        // the wait continues. Giving up on the first such datagram (as this
        // used to) let anyone who could reach the socket fail a lookup with a
        // single junk packet, before the genuine answer had a chance to
        // arrive. (One with another transaction ID never gets this far.)
        loop {
            let (mut answer, from) = match tokio::time::timeout_at(deadline, answers.recv()).await {
                Ok(Some(datagram)) => datagram,
                Ok(None) | Err(_) => return Err(DnsError::Timeout),
            };
            // Source check (anti-spoofing), then transaction-ID and
            // question-section echo. The latter run unconditionally — they
            // also cover an on-path attacker who spoofs the upstream's address.
            let problem = if self.security.verify_upstream_source && from != upstream {
                Some("unexpected source")
            } else if validate_upstream_response(&wire, &answer).is_err() {
                Some("ID or question mismatch")
            } else {
                None
            };
            match problem {
                None => {
                    // The caller's ID, and the name as the caller spelled it
                    // (the answer echoes the spelling sent; records in it
                    // that point back to the question follow along).
                    answer[..2].copy_from_slice(&query[..2]);
                    if let Some((name_end, ..)) = crate::dns::wire::first_question(query) {
                        answer[DNS_HEADER_SIZE..name_end]
                            .copy_from_slice(&query[DNS_HEADER_SIZE..name_end]);
                    }
                    if self.tcp_fallback && is_truncated(&answer) {
                        // Too big for UDP. If TCP fails too, the truncated
                        // answer is still the best we have.
                        if let Ok(full) = query_over_tcp(query, upstream, timeout).await {
                            return Ok(full);
                        }
                    }
                    return Ok(answer);
                }
                Some(problem) => {
                    // Once per query, and once a minute per sender: a flood
                    // must not flood the log too.
                    if !warned {
                        warned = true;
                        if let Some(suppressed) =
                            crate::dns::server::throttled(enable_logging, "ignored", from.ip())
                        {
                            warn!(
                                from = %from,
                                expected = %upstream,
                                problem,
                                suppressed,
                                "DNS datagram ignored (possible spoofing attempt)"
                            );
                        }
                    }
                }
            }
        }
    }

    fn is_down(&self, upstream: SocketAddr) -> bool {
        lock(&self.down)
            .get(&upstream)
            .is_some_and(|since| since.elapsed() < DOWN_COOLDOWN)
    }

    fn report(&self, upstream: SocketAddr, answered: bool) {
        let mut down = lock(&self.down);
        if answered {
            down.remove(&upstream);
        } else {
            down.insert(upstream, std::time::Instant::now());
        }
    }

    fn breaker(&self) -> Option<&Arc<Breaker>> {
        self.breaker.as_ref()
    }

    fn shared_lookups(&self) -> Option<&SharedLookups> {
        Some(&self.shared)
    }
}

/// An answer that says this upstream could not or would not resolve the name,
/// as opposed to an answer about the name. Another upstream may do better.
fn is_upstream_refusal(response: &[u8]) -> bool {
    const SERVFAIL: u8 = 2;
    const NOTIMP: u8 = 4;
    const REFUSED: u8 = 5;
    response
        .get(3)
        .is_some_and(|flags| matches!(flags & 0x0f, SERVFAIL | NOTIMP | REFUSED))
}

/// Handle DNS query with failover support using a generic resolver.
///
/// Upstreams are tried in the configured order, except that one which
/// recently failed to answer goes to the back of the queue — otherwise every
/// lookup would wait out the full timeout on a dead first upstream. An
/// upstream that answers SERVFAIL / REFUSED / NOTIMP counts as failed for this
/// query and the next is asked; if none does better, that answer is returned
/// so the client still sees the real response code.
///
/// If the resolver has a breaker and it is open, the upstreams are not asked
/// at all and the lookup fails at once. Otherwise the breaker is told how the
/// lookup went: any reply from an upstream, or none from any of them.
///
/// If the resolver merges identical lookups (`SharedLookups`) and the same
/// question is already on its way, this waits for that answer instead.
#[allow(dead_code)]
pub async fn handle_dns_query_with_resolver<R: DnsResolver>(
    resolver: &R,
    query_buf: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    max_retries: u32,
    enable_logging: bool,
) -> Result<Vec<u8>, DnsError> {
    let lookup = || {
        lookup_with_breaker(
            resolver,
            query_buf,
            upstreams,
            timeout,
            max_retries,
            enable_logging,
        )
    };
    let (Some(shared), Some(key)) = (resolver.shared_lookups(), LookupKey::for_query(query_buf))
    else {
        return lookup().await;
    };
    match shared.join(key) {
        Joined::Leading(leading) => {
            let result = lookup().await;
            leading.finish(&result);
            result
        }
        Joined::Waiting(answer) => match answer.await {
            Ok(Ok(response)) => Ok(answer_for(query_buf, &response)),
            Ok(Err(e)) => Err(e),
            // The lookup we were waiting for was abandoned: ask ourselves.
            Err(_) => lookup().await,
        },
    }
}

/// `handle_dns_query_with_resolver` for one lookup of its own.
async fn lookup_with_breaker<R: DnsResolver>(
    resolver: &R,
    query_buf: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    max_retries: u32,
    enable_logging: bool,
) -> Result<Vec<u8>, DnsError> {
    let Some(breaker) = resolver.breaker() else {
        return ask_upstreams(
            resolver,
            query_buf,
            upstreams,
            timeout,
            max_retries,
            enable_logging,
        )
        .await;
    };

    let permit = breaker.before_lookup();
    if permit == Permit::FailFast {
        if enable_logging {
            // A lookup for a host is usually an A and an AAAA query at once;
            // without these the two lines look like one logged twice.
            match DnsQuery::parse(query_buf) {
                Ok(query) => debug!(
                    name = %crate::helpers::Escaped(query.name()),
                    qtype = %query.query_type(),
                    "DNS lookup failed fast: upstreams not answering"
                ),
                Err(_) => debug!("DNS lookup failed fast: upstreams not answering"),
            }
        }
        crate::platform::outbound_block::upstream_failed();
        return Err(DnsError::UpstreamsNotAnswering);
    }

    // If the caller goes away mid-lookup this future is dropped without a
    // result; a probe's slot must be given back all the same.
    struct Unreported<'a>(&'a Breaker, Permit, bool);
    impl Drop for Unreported<'_> {
        fn drop(&mut self) {
            if !self.2 {
                self.0.lookup_abandoned(self.1);
            }
        }
    }
    let mut unreported = Unreported(breaker.as_ref(), permit, false);

    let result = ask_upstreams(
        resolver,
        query_buf,
        upstreams,
        timeout,
        max_retries,
        enable_logging,
    )
    .await;
    unreported.2 = true;
    breaker.after_lookup(permit, result.is_ok());
    result
}

/// Ask the upstreams, with failover. See `handle_dns_query_with_resolver`.
async fn ask_upstreams<R: DnsResolver>(
    resolver: &R,
    query_buf: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    max_retries: u32,
    enable_logging: bool,
) -> Result<Vec<u8>, DnsError> {
    let total_attempts = 1 + max_retries;
    let mut refusal: Option<Vec<u8>> = None;

    for attempt in 0..total_attempts {
        if attempt > 0 && enable_logging {
            debug!(attempt = attempt, max_retries = max_retries, "DNS retry");
        }

        // Healthy upstreams first, in configured order; then the rest.
        let (healthy, down): (Vec<SocketAddr>, Vec<SocketAddr>) =
            upstreams.iter().partition(|u| !resolver.is_down(**u));
        for (idx, upstream) in healthy.iter().chain(down.iter()).enumerate() {
            if enable_logging {
                debug!(
                    upstream = %upstream,
                    index = idx + 1,
                    total = upstreams.len(),
                    "DNS trying upstream"
                );
            }

            match resolver
                .resolve(query_buf, *upstream, timeout, enable_logging)
                .await
            {
                Ok(response) => {
                    resolver.report(*upstream, true);
                    if !is_upstream_refusal(&response) {
                        return Ok(response);
                    }
                    if enable_logging {
                        debug!(upstream = %upstream, "DNS upstream refused or failed the query");
                    }
                    refusal = Some(response);
                }
                Err(e) => {
                    resolver.report(*upstream, false);
                    // Clients can make lookups fail (names whose servers are
                    // slow on purpose): once a minute per upstream at most.
                    if let Some(suppressed) =
                        crate::dns::server::throttled(enable_logging, "upstream", upstream.ip())
                    {
                        warn!(upstream = %upstream, error = %e, suppressed, "DNS upstream failed");
                    }
                    // Continue to next upstream
                }
            }
        }
        // Every upstream was asked. If one of them answered (with a refusal),
        // asking the same servers again will not change it.
        if refusal.is_some() {
            break;
        }
    }

    refusal.ok_or(DnsError::UpstreamFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Mock resolver for testing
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

    #[tokio::test]
    async fn test_mock_resolver_success() {
        let resolver = MockDnsResolver::new(0, vec![1, 2, 3, 4]);
        let upstream: SocketAddr = "8.8.8.8:53".parse().unwrap();

        let result = resolver
            .resolve(&[0, 1], upstream, Duration::from_secs(1), false)
            .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), vec![1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn test_mock_resolver_failure() {
        let resolver = MockDnsResolver::new(5, vec![1, 2, 3, 4]);
        let upstream: SocketAddr = "8.8.8.8:53".parse().unwrap();

        let result = resolver
            .resolve(&[0, 1], upstream, Duration::from_secs(1), false)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_failover_tries_multiple_upstreams() {
        let resolver = MockDnsResolver::new(1, vec![1, 2, 3, 4]);
        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];

        let result = handle_dns_query_with_resolver(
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
    async fn test_failover_with_retries() {
        let resolver = MockDnsResolver::new(3, vec![1, 2, 3, 4]);
        let upstreams: Vec<SocketAddr> = vec!["8.8.8.8:53".parse().unwrap()];

        let result = handle_dns_query_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            3, // 4 total attempts
            false,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(resolver.calls(), 4); // 3 failures + 1 success
    }

    // ---------- validate_upstream_response (anti-spoofing) ----------

    use crate::dns::wire::{builder, RecordType, ResponseCode};

    #[test]
    fn validate_accepts_matching_id_and_qname() {
        let query = builder::build_query("example.com", RecordType::A, 0xABCD);
        let resp = builder::build_response(
            "example.com",
            "93.184.216.34",
            0xABCD,
            300,
            ResponseCode::NoError,
        );
        assert!(validate_upstream_response(&query, &resp).is_ok());
    }

    #[test]
    fn validate_rejects_mismatched_id() {
        let query = builder::build_query("example.com", RecordType::A, 0xABCD);
        // Same QNAME but a different transaction ID — spoofed off-path response.
        let resp = builder::build_response(
            "example.com",
            "93.184.216.34",
            0x1234,
            300,
            ResponseCode::NoError,
        );
        assert!(matches!(
            validate_upstream_response(&query, &resp),
            Err(DnsError::SpoofingDetected)
        ));
    }

    #[test]
    fn validate_rejects_mismatched_qname() {
        let query = builder::build_query("good.com", RecordType::A, 0xABCD);
        // Echoed ID but the response's question is for a different name —
        // classic cache-poisoning vector.
        let resp =
            builder::build_response("evil.com", "6.6.6.6", 0xABCD, 300, ResponseCode::NoError);
        assert!(matches!(
            validate_upstream_response(&query, &resp),
            Err(DnsError::SpoofingDetected)
        ));
    }

    /// Regression: only the ID and the question were compared, so a message
    /// with QR=0, another OPCODE or another question count passed.
    #[test]
    fn validate_rejects_wrong_header_fields() {
        let query = builder::build_query("example.com", RecordType::A, 0xABCD);
        let good = builder::build_response(
            "example.com",
            "93.184.216.34",
            0xABCD,
            300,
            ResponseCode::NoError,
        );
        assert!(validate_upstream_response(&query, &good).is_ok());

        let mut not_a_response = good.clone();
        not_a_response[2] &= !0x80;
        let mut notify = good.clone();
        notify[2] |= 4 << 3;
        let mut two_questions = good.clone();
        two_questions[5] = 2;
        let mut no_question = good.clone();
        no_question[5] = 0;
        for (bad, what) in [
            (not_a_response, "QR=0"),
            (notify, "OPCODE"),
            (two_questions, "QDCOUNT 2"),
            (no_question, "QDCOUNT 0"),
        ] {
            assert!(
                matches!(
                    validate_upstream_response(&query, &bad),
                    Err(DnsError::SpoofingDetected)
                ),
                "{what}"
            );
        }
    }

    #[test]
    fn validate_rejects_truncated_response() {
        let query = builder::build_query("example.com", RecordType::A, 0xABCD);
        // Shorter than the DNS header — clearly bogus.
        let truncated = vec![0xAB, 0xCD, 0x81, 0x80];
        assert!(matches!(
            validate_upstream_response(&query, &truncated),
            Err(DnsError::SpoofingDetected)
        ));
    }

    #[tokio::test]
    async fn test_all_upstreams_fail() {
        let resolver = MockDnsResolver::new(10, vec![1, 2, 3, 4]);
        let upstreams: Vec<SocketAddr> =
            vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()];

        let result = handle_dns_query_with_resolver(
            &resolver,
            &[0, 1],
            &upstreams,
            Duration::from_secs(1),
            0,
            false,
        )
        .await;

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), DnsError::UpstreamFailed));
    }

    /// Regression: upstream answers were read into a 512-byte buffer, so a
    /// larger answer (normal once the client advertises EDNS0) came back cut
    /// short on Linux and failed the read on Windows.
    #[tokio::test]
    async fn udp_resolver_returns_answers_larger_than_512_bytes() {
        use crate::dns::wire::{builder, RecordType};
        use std::net::{IpAddr, Ipv4Addr};

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let query = builder::build_query("big.test", RecordType::A, 0x4242);
        // 100 A records: well over 512 bytes, under a typical 1232-byte limit.
        let ips: Vec<IpAddr> = (0..100)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .collect();
        let big = builder::build_response_with_ips(&query, &ips, RecordType::A, 60);
        assert!(big.len() > 512, "test answer is only {} bytes", big.len());

        let expected = big.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, from) = upstream.recv_from(&mut buf).await.unwrap();
            upstream
                .send_to(&with_id_of(&buf, &big), from)
                .await
                .unwrap();
        });

        let resolver = UdpDnsResolver::new(DnsSecurityConfig::default());
        let got = resolver
            .resolve(&query, upstream_addr, Duration::from_secs(3), false)
            .await
            .expect("large answer should be accepted");
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        // The cached copy must not pin the 64 KiB receive buffer.
        assert!(got.capacity() < 4096, "capacity {}", got.capacity());
    }

    // ---------- stray datagrams, failover, upstream health ----------

    fn udp_resolver() -> UdpDnsResolver {
        UdpDnsResolver::new(DnsSecurityConfig::default())
    }

    /// `reply` under the transaction ID of the query the upstream received,
    /// and with its name spelled as received if it is the same name, as a
    /// real server answers. (The resolver sends its own ID, not the caller's,
    /// and the name in random case.)
    fn with_id_of(received_query: &[u8], reply: &[u8]) -> Vec<u8> {
        let mut reply = reply.to_vec();
        reply[..2].copy_from_slice(&received_query[..2]);
        let first = crate::dns::wire::first_question;
        if let (Some((q, ..)), Some((r, ..))) = (first(received_query), first(&reply)) {
            if q == r && received_query[12..q].eq_ignore_ascii_case(&reply[12..r]) {
                reply[12..r].copy_from_slice(&received_query[12..q]);
            }
        }
        reply
    }

    /// `reply` under an ID that is not the received query's.
    fn with_other_id(received_query: &[u8], reply: &[u8]) -> Vec<u8> {
        let mut reply = reply.to_vec();
        reply[0] = !received_query[0];
        reply[1] = received_query[1];
        reply
    }

    /// Regression: the first datagram that was not the upstream's answer
    /// failed the lookup. Now it is ignored and the real answer is used.
    #[tokio::test]
    async fn stray_datagrams_do_not_fail_the_lookup() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let answer = builder::build_response(
            "example.com",
            "93.184.216.34",
            0xBEEF,
            300,
            ResponseCode::NoError,
        );
        let wrong_id =
            builder::build_response("example.com", "6.6.6.6", 0x0001, 300, ResponseCode::NoError);
        let wrong_name = builder::build_response(
            "evil.example",
            "6.6.6.6",
            0xBEEF,
            300,
            ResponseCode::NoError,
        );

        let expected = answer.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, resolver_addr) = upstream.recv_from(&mut buf).await.unwrap();
            let answer = with_id_of(&buf, &answer);
            let wrong_name = with_id_of(&buf, &wrong_name);
            let wrong_id = with_other_id(&buf, &wrong_id);
            // From an unrelated address, with a perfectly valid-looking answer.
            stranger.send_to(&wrong_name, resolver_addr).await.unwrap();
            stranger.send_to(&answer, resolver_addr).await.unwrap();
            // From the upstream's own address, but not answering our query.
            upstream.send_to(&wrong_id, resolver_addr).await.unwrap();
            upstream.send_to(&wrong_name, resolver_addr).await.unwrap();
            upstream.send_to(&[0u8; 3], resolver_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            upstream.send_to(&answer, resolver_addr).await.unwrap();
        });

        let got = udp_resolver()
            .resolve(&query, upstream_addr, Duration::from_secs(3), false)
            .await;
        assert_eq!(got.unwrap(), expected);
    }

    /// Junk alone never satisfies the query: it still times out.
    #[tokio::test]
    async fn only_stray_datagrams_end_in_a_timeout() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let wrong_id =
            builder::build_response("example.com", "6.6.6.6", 0x0001, 300, ResponseCode::NoError);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, resolver_addr) = upstream.recv_from(&mut buf).await.unwrap();
            let wrong_id = with_other_id(&buf, &wrong_id);
            let wrong_name = with_id_of(
                &buf,
                &builder::build_response("evil.example", "6.6.6.6", 0, 300, ResponseCode::NoError),
            );
            for _ in 0..5 {
                upstream.send_to(&wrong_id, resolver_addr).await.unwrap();
                upstream.send_to(&wrong_name, resolver_addr).await.unwrap();
            }
        });
        let got = udp_resolver()
            .resolve(&query, upstream_addr, Duration::from_millis(300), false)
            .await;
        assert!(matches!(got, Err(DnsError::Timeout)), "{got:?}");
    }

    /// Per-upstream scripted answers, recording the order upstreams are asked
    /// in and keeping the health marks the failover logic reports.
    #[derive(Default)]
    struct ScriptedResolver {
        answers: std::collections::HashMap<SocketAddr, Vec<u8>>,
        asked: std::sync::Mutex<Vec<SocketAddr>>,
        down: std::sync::Mutex<std::collections::HashSet<SocketAddr>>,
    }
    impl DnsResolver for ScriptedResolver {
        async fn resolve(
            &self,
            _query: &[u8],
            upstream: SocketAddr,
            _timeout: Duration,
            _enable_logging: bool,
        ) -> Result<Vec<u8>, DnsError> {
            self.asked.lock().unwrap().push(upstream);
            self.answers
                .get(&upstream)
                .cloned()
                .ok_or(DnsError::Timeout)
        }
        fn is_down(&self, upstream: SocketAddr) -> bool {
            self.down.lock().unwrap().contains(&upstream)
        }
        fn report(&self, upstream: SocketAddr, answered: bool) {
            let mut down = self.down.lock().unwrap();
            if answered {
                down.remove(&upstream);
            } else {
                down.insert(upstream);
            }
        }
    }

    fn reply(rcode: ResponseCode) -> Vec<u8> {
        builder::build_response("example.com", "93.184.216.34", 1, 300, rcode)
    }

    async fn ask(
        resolver: &ScriptedResolver,
        upstreams: &[SocketAddr],
        retries: u32,
    ) -> Result<Vec<u8>, DnsError> {
        handle_dns_query_with_resolver(
            resolver,
            &[0, 1],
            upstreams,
            Duration::from_secs(1),
            retries,
            false,
        )
        .await
    }

    /// Regression: SERVFAIL from the first upstream was returned as the
    /// answer and the second upstream was never asked.
    #[tokio::test]
    async fn refusal_from_one_upstream_fails_over_to_the_next() {
        let (a, b): (SocketAddr, SocketAddr) = (
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
        );
        for refusal in [
            ResponseCode::ServFail,
            ResponseCode::Refused,
            ResponseCode::NotImp,
        ] {
            let mut resolver = ScriptedResolver::default();
            resolver.answers.insert(a, reply(refusal));
            resolver.answers.insert(b, reply(ResponseCode::NoError));
            let got = ask(&resolver, &[a, b], 1).await.unwrap();
            assert_eq!(got, reply(ResponseCode::NoError), "{refusal:?}");
            assert_eq!(*resolver.asked.lock().unwrap(), vec![a, b]);
        }

        // NXDOMAIN is an answer about the name, not a failure of the server.
        let mut resolver = ScriptedResolver::default();
        resolver.answers.insert(a, reply(ResponseCode::NxDomain));
        resolver.answers.insert(b, reply(ResponseCode::NoError));
        assert_eq!(
            ask(&resolver, &[a, b], 1).await.unwrap(),
            reply(ResponseCode::NxDomain)
        );
        assert_eq!(*resolver.asked.lock().unwrap(), vec![a]);
    }

    /// When every upstream refuses, the client gets that answer (not a
    /// made-up error), and the same servers are not asked again.
    #[tokio::test]
    async fn refusal_from_every_upstream_is_returned_as_is() {
        let (a, b): (SocketAddr, SocketAddr) = (
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
        );
        let mut resolver = ScriptedResolver::default();
        resolver.answers.insert(a, reply(ResponseCode::ServFail));
        resolver.answers.insert(b, reply(ResponseCode::Refused));
        assert_eq!(
            ask(&resolver, &[a, b], 3).await.unwrap(),
            reply(ResponseCode::Refused)
        );
        assert_eq!(resolver.asked.lock().unwrap().len(), 2);
    }

    /// Regression: a dead first upstream was tried first on every lookup, so
    /// each one waited out the full timeout. After it fails once it goes to
    /// the back; when it answers again it returns to its place.
    #[tokio::test]
    async fn an_upstream_that_failed_is_tried_last_until_it_answers() {
        let (dead, live): (SocketAddr, SocketAddr) = (
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
        );
        let mut resolver = ScriptedResolver::default();
        resolver.answers.insert(live, reply(ResponseCode::NoError));

        ask(&resolver, &[dead, live], 0).await.unwrap();
        assert_eq!(
            std::mem::take(&mut *resolver.asked.lock().unwrap()),
            vec![dead, live]
        );
        // Second lookup: straight to the live one.
        ask(&resolver, &[dead, live], 0).await.unwrap();
        assert_eq!(
            std::mem::take(&mut *resolver.asked.lock().unwrap()),
            vec![live]
        );

        // If the live one dies too, the marked-down one is still tried.
        resolver.answers.clear();
        resolver.answers.insert(dead, reply(ResponseCode::NoError));
        ask(&resolver, &[dead, live], 0).await.unwrap();
        assert_eq!(
            std::mem::take(&mut *resolver.asked.lock().unwrap()),
            vec![live, dead]
        );
        // It answered, so it is first again.
        ask(&resolver, &[dead, live], 0).await.unwrap();
        assert_eq!(
            std::mem::take(&mut *resolver.asked.lock().unwrap()),
            vec![dead]
        );
    }

    #[test]
    fn udp_resolver_remembers_and_forgets_failed_upstreams() {
        let resolver = udp_resolver();
        let upstream: SocketAddr = "192.0.2.1:53".parse().unwrap();
        assert!(!resolver.is_down(upstream));
        resolver.report(upstream, false);
        assert!(resolver.is_down(upstream));
        resolver.report(upstream, true);
        assert!(!resolver.is_down(upstream));
    }

    // ---------- one shared socket per upstream ----------

    /// An upstream that answers every query with one A record under the ID
    /// it was asked with, and records the address each query came from.
    async fn echoing_upstream() -> (SocketAddr, Arc<std::sync::Mutex<Vec<SocketAddr>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let sources = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&sources);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                seen.lock().unwrap().push(from);
                let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
                let reply = builder::build_response_with_ips(&buf[..len], &[ip], RecordType::A, 60);
                let _ = socket.send_to(&reply, from).await;
            }
        });
        (addr, sources)
    }

    /// Regression: every query opened and closed its own socket. At a few
    /// thousand lookups a second that crashes Windows (a use-after-free in
    /// afd.sys). Queries to an upstream must all leave from one socket, and
    /// each caller must still get its own answer, under its own ID.
    #[tokio::test]
    async fn concurrent_queries_share_one_socket_and_get_their_own_answers() {
        let (upstream, sources) = echoing_upstream().await;
        let resolver = Arc::new(udp_resolver());

        const QUERIES: usize = 128;
        let mut lookups = Vec::new();
        for i in 0..QUERIES {
            let resolver = Arc::clone(&resolver);
            lookups.push(tokio::spawn(async move {
                // Every caller uses the same ID: they must not get mixed up.
                let query = builder::build_query(&format!("q{i}.test"), RecordType::A, 0x1234);
                let answer = resolver
                    .resolve(&query, upstream, Duration::from_secs(5), false)
                    .await
                    .unwrap_or_else(|e| panic!("query {i}: {e:?}"));
                assert_eq!(answer[..2], query[..2], "query {i}: caller's ID");
                assert_eq!(
                    answer[DNS_HEADER_SIZE..query.len()],
                    query[DNS_HEADER_SIZE..],
                    "query {i}: someone else's answer"
                );
            }));
        }
        for lookup in lookups {
            lookup.await.unwrap();
        }

        let sources = sources.lock().unwrap();
        assert_eq!(sources.len(), QUERIES);
        let distinct: std::collections::HashSet<_> = sources.iter().collect();
        assert_eq!(distinct.len(), 1, "queries left from {distinct:?}");
        // Nothing is left registered once every query has its answer.
        let sockets = lock(&resolver.sockets);
        assert_eq!(sockets.len(), 1);
        assert!(lock(&sockets[&upstream].inflight).is_empty());
    }

    /// A query that times out, or is dropped while waiting, gives its
    /// transaction ID back, and the socket keeps working afterwards.
    #[tokio::test]
    async fn abandoned_queries_release_their_ids() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let resolver = udp_resolver();
        let query = builder::build_query("example.com", RecordType::A, 7);

        let timed_out = resolver
            .resolve(&query, silent_addr, Duration::from_millis(50), false)
            .await;
        assert!(matches!(timed_out, Err(DnsError::Timeout)), "{timed_out:?}");
        let dropped = tokio::time::timeout(
            Duration::from_millis(50),
            resolver.resolve(&query, silent_addr, Duration::from_secs(30), false),
        )
        .await;
        assert!(dropped.is_err());
        assert!(lock(&lock(&resolver.sockets)[&silent_addr].inflight).is_empty());

        // The same socket then carries a query that is answered.
        let mut buf = [0u8; 512];
        let answering = async {
            // Skip the two queries nobody is waiting for any more.
            for _ in 0..2 {
                silent.recv_from(&mut buf).await.unwrap();
            }
            let (len, from) = silent.recv_from(&mut buf).await.unwrap();
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            let reply = builder::build_response_with_ips(&buf[..len], &[ip], RecordType::A, 60);
            silent.send_to(&reply, from).await.unwrap();
        };
        let (answer, ()) = tokio::join!(
            resolver.resolve(&query, silent_addr, Duration::from_secs(3), false),
            answering
        );
        assert_eq!(answer.unwrap()[..2], query[..2]);
    }

    /// An upstream that is not listening makes the OS report an error on the
    /// shared socket. That must not break it for later queries.
    #[tokio::test]
    async fn socket_survives_an_unreachable_upstream() {
        let port = {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.local_addr().unwrap()
        };
        let resolver = udp_resolver();
        let query = builder::build_query("example.com", RecordType::A, 7);
        for _ in 0..3 {
            let got = resolver
                .resolve(&query, port, Duration::from_millis(100), false)
                .await;
            assert!(got.is_err(), "{got:?}");
        }

        // Something starts listening there: the same socket reaches it.
        let upstream = UdpSocket::bind(port).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = upstream.recv_from(&mut buf).await {
                let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
                let reply = builder::build_response_with_ips(&buf[..len], &[ip], RecordType::A, 60);
                let _ = upstream.send_to(&reply, from).await;
            }
        });
        let got = resolver
            .resolve(&query, port, Duration::from_secs(3), false)
            .await;
        assert_eq!(got.unwrap()[..2], query[..2]);
        assert_eq!(lock(&resolver.sockets).len(), 1);
    }

    // ---------- letter case, merged lookups ----------

    /// An upstream that answers every query with one A record, after
    /// `delay`, and records each query it receives. With `lowercase`, it
    /// echoes the question in lower case (as an upstream that does not
    /// preserve case would, or a forger who does not know the spelling).
    async fn recording_upstream(
        delay: Duration,
        lowercase: bool,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let query = buf[..len].to_vec();
                record.lock().unwrap().push(query.clone());
                let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
                let mut reply = builder::build_response_with_ips(&query, &[ip], RecordType::A, 60);
                if lowercase {
                    let (end, ..) = crate::dns::wire::first_question(&reply).unwrap();
                    reply[DNS_HEADER_SIZE..end].make_ascii_lowercase();
                }
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = socket.send_to(&reply, from).await;
                });
            }
        });
        (addr, seen)
    }

    /// Names go upstream in random letter case, and the caller gets the
    /// answer with the name spelled as it asked.
    #[tokio::test]
    async fn names_are_sent_in_random_case_and_answered_as_asked() {
        let (upstream, seen) = recording_upstream(Duration::ZERO, false).await;
        let resolver = udp_resolver();
        let name = "abcdefghijklmnop.example.com";
        let query = builder::build_query(name, RecordType::A, 0x1234);
        for _ in 0..8 {
            let answer = resolver
                .resolve(&query, upstream, Duration::from_secs(3), false)
                .await
                .unwrap();
            assert_eq!(&answer[..query.len()].len(), &query.len());
            assert_eq!(
                &answer[DNS_HEADER_SIZE..query.len()],
                &query[DNS_HEADER_SIZE..]
            );
        }
        let sent: Vec<Vec<u8>> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|q| q[DNS_HEADER_SIZE..].to_vec())
            .collect();
        assert!(sent
            .iter()
            .all(|q| q.eq_ignore_ascii_case(&query[DNS_HEADER_SIZE..])));
        let spellings: std::collections::HashSet<_> = sent.iter().collect();
        // 24 letters: eight lookups with fewer than 4 spellings would mean
        // the case is not random (chance about 1e-40).
        assert!(spellings.len() >= 4, "{spellings:?}");

        // Turned off: the name goes as given.
        let plain = UdpDnsResolver::new(DnsSecurityConfig {
            randomize_name_case: false,
            ..Default::default()
        });
        seen.lock().unwrap().clear();
        plain
            .resolve(&query, upstream, Duration::from_secs(3), false)
            .await
            .unwrap();
        assert_eq!(
            &seen.lock().unwrap()[0][DNS_HEADER_SIZE..],
            &query[DNS_HEADER_SIZE..]
        );
    }

    /// An answer that does not echo the spelling sent is not accepted.
    #[tokio::test]
    async fn an_answer_in_other_case_is_rejected() {
        let (upstream, _) = recording_upstream(Duration::ZERO, true).await;
        let query = builder::build_query("abcdefghijklmnop.example.com", RecordType::A, 1);
        let got = udp_resolver()
            .resolve(&query, upstream, Duration::from_millis(300), false)
            .await;
        // 24 letters all sent in lower case: a 1 in 16 million chance.
        assert!(matches!(got, Err(DnsError::Timeout)), "{got:?}");
    }

    /// Regression: every client asking for the same name at once put its own
    /// query in flight, and a forged answer had that many chances to match.
    #[tokio::test]
    async fn identical_lookups_in_progress_share_one_query() {
        let (upstream, seen) = recording_upstream(Duration::from_millis(200), false).await;
        let resolver = Arc::new(udp_resolver());
        let mut lookups = Vec::new();
        for i in 0..20u16 {
            let resolver = Arc::clone(&resolver);
            lookups.push(tokio::spawn(async move {
                // Same question, each client with its own ID and spelling.
                let name = if i % 2 == 0 {
                    "shared.example"
                } else {
                    "SHARED.example"
                };
                let query = builder::build_query(name, RecordType::A, 1000 + i);
                let answer = handle_dns_query_with_resolver(
                    &*resolver,
                    &query,
                    &[upstream],
                    Duration::from_secs(3),
                    0,
                    false,
                )
                .await
                .unwrap();
                assert_eq!(&answer[..2], &query[..2], "the client's own ID");
                assert_eq!(
                    &answer[DNS_HEADER_SIZE..query.len()],
                    &query[DNS_HEADER_SIZE..]
                );
                assert_eq!(
                    crate::dns::wire::extract_ips(&answer, RecordType::A).len(),
                    1
                );
            }));
        }
        for lookup in lookups {
            lookup.await.unwrap();
        }
        assert_eq!(seen.lock().unwrap().len(), 1, "one query upstream");
        assert_eq!(resolver.shared.len(), 0, "nothing left waiting");

        // Another type, or the CD flag, is another lookup.
        let a = builder::build_query("other.example", RecordType::A, 1);
        let aaaa = builder::build_query("other.example", RecordType::AAAA, 2);
        let mut cd = a.clone();
        cd[3] |= 0x10;
        seen.lock().unwrap().clear();
        let ask = |q: Vec<u8>| {
            let resolver = Arc::clone(&resolver);
            async move {
                handle_dns_query_with_resolver(
                    &*resolver,
                    &q,
                    &[upstream],
                    Duration::from_secs(3),
                    0,
                    false,
                )
                .await
            }
        };
        let (r1, r2, r3) = tokio::join!(ask(a), ask(aaaa), ask(cd));
        assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());
        assert_eq!(seen.lock().unwrap().len(), 3);
    }

    /// A lookup whose caller goes away does not strand those waiting on it.
    #[tokio::test]
    async fn waiters_ask_for_themselves_if_the_first_lookup_is_abandoned() {
        let (upstream, seen) = recording_upstream(Duration::from_millis(300), false).await;
        let resolver = Arc::new(udp_resolver());
        let query = builder::build_query("abandoned.example", RecordType::A, 1);
        let ask = || {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            async move {
                handle_dns_query_with_resolver(
                    &*resolver,
                    &query,
                    &[upstream],
                    Duration::from_secs(3),
                    0,
                    false,
                )
                .await
            }
        };
        let first = tokio::spawn(ask());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = tokio::spawn(ask());
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.abort();
        assert!(second.await.unwrap().is_ok());
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(resolver.shared.len(), 0);
    }

    // ---------- TCP fallback for truncated answers ----------

    /// An upstream that answers over UDP with an empty truncated reply and
    /// over TCP (same port) with the real answer.
    async fn truncating_upstream(answer: Vec<u8>) -> SocketAddr {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = udp.recv_from(&mut buf).await {
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x83; // response, TC set
                reply[3] = 0x80;
                let _ = udp.send_to(&reply, from).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    continue;
                }
                let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
                let _ = stream.read_exact(&mut query).await;
                let _ = stream.write_all(&(answer.len() as u16).to_be_bytes()).await;
                let _ = stream.write_all(&answer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn truncated_udp_answer_is_fetched_over_tcp_when_asked_to() {
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let full = builder::build_response(
            "example.com",
            "93.184.216.34",
            0xBEEF,
            300,
            ResponseCode::NoError,
        );
        let upstream = truncating_upstream(full.clone()).await;
        let wait = Duration::from_secs(3);

        // Without the fallback the truncated answer is passed through.
        let passed = udp_resolver()
            .resolve(&query, upstream, wait, false)
            .await
            .unwrap();
        assert!(is_truncated(&passed));

        let fetched = udp_resolver()
            .with_tcp_fallback()
            .resolve(&query, upstream, wait, false)
            .await
            .unwrap();
        assert_eq!(fetched, full);
    }

    /// An answer over TCP is held to the same checks as one over UDP, and if
    /// TCP yields nothing usable the truncated UDP answer is still returned.
    #[tokio::test]
    async fn tcp_fallback_rejects_a_mismatched_answer() {
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let wrong = builder::build_response(
            "evil.example",
            "6.6.6.6",
            0xBEEF,
            300,
            ResponseCode::NoError,
        );
        let upstream = truncating_upstream(wrong).await;
        let got = udp_resolver()
            .with_tcp_fallback()
            .resolve(&query, upstream, Duration::from_secs(3), false)
            .await
            .unwrap();
        assert!(is_truncated(&got), "fell back to the UDP answer");
        assert!(crate::dns::wire::extract_ips(&got, RecordType::A).is_empty());
    }
}
