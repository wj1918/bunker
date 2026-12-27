//! Lookups through the operating system's resolver (`getaddrinfo`), for the
//! modes without upstreams: the DNS server answering from it, and the
//! proxy's own lookups.
//!
//! `getaddrinfo` blocks, so it runs on tokio's blocking threads, which the
//! proxy needs as well. A lookup may take seconds (a single-label name that
//! is tried on the local network took three), and nothing bounded them: a
//! burst of slow names could take every blocking thread. Here each lookup
//! is given [`LOOKUP_TIMEOUT`], and at most [`MAX_LOOKUPS`] run at once; a
//! lookup that cannot get a slot within its time fails.
//!
//! The DNS server must also not hand the machine's own view of the network
//! to LAN clients ([`lookup_for_clients`]): names only this machine can
//! resolve, answered from its hosts file, its own name, or by asking the
//! local network over LLMNR/NetBIOS/mDNS — which any host there can answer,
//! and which would then be cached and served to everyone.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Longest wait for one lookup, including the wait for a slot.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Lookups running at once.
pub const MAX_LOOKUPS: usize = 16;

/// Why a lookup has no addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist (or has no addresses): NXDOMAIN.
    NotFound,
    /// The lookup failed, timed out or could not run: try again later
    /// (SERVFAIL), not "no such name".
    Failed(String),
    /// Not looked up, or not answered, for LAN clients; the reason.
    Refused(&'static str),
}

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LookupError::NotFound => write!(f, "no such name"),
            LookupError::Failed(why) => write!(f, "lookup failed: {why}"),
            LookupError::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

fn slots() -> &'static Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_LOOKUPS)))
}

/// Look `host` up, for Bunker's own use (the proxy).
pub async fn lookup(host: &str) -> Result<Vec<IpAddr>, LookupError> {
    let host = host.to_string();
    run_bounded(slots(), LOOKUP_TIMEOUT, move || resolve(&host, false)).await
}

/// Look `host` up for a LAN client of the DNS server. Refused, without a
/// lookup, for names that only mean something on this machine or its local
/// network:
///
/// - single-label names (`printer`, the machine's own name), which Windows
///   resolves by asking the local network;
/// - `.local` names (mDNS, the same);
/// - `localhost` and names under it;
/// - numeric names (`10.1.2.3.`), which come back as the address itself.
///
/// And refused after the lookup if any address points back at this machine
/// (loopback, or an address of one of its interfaces), which is what the
/// machine's own name, in any spelling, resolves to.
pub async fn lookup_for_clients(name: &str) -> Result<Vec<IpAddr>, LookupError> {
    if let Some(why) = refused_name(name) {
        return Err(LookupError::Refused(why));
    }
    let host = name.trim_end_matches('.').to_string();
    run_bounded(slots(), LOOKUP_TIMEOUT, move || resolve(&host, true)).await
}

/// Why `name` is not looked up for LAN clients, if it is not.
pub fn refused_name(name: &str) -> Option<&'static str> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if !name.contains('.') {
        return Some("single-label name");
    }
    if name.parse::<IpAddr>().is_ok()
        || name
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some("numeric name");
    }
    if name == "localhost" || name.ends_with(".localhost") {
        return Some("localhost");
    }
    if name.ends_with(".local") {
        return Some("local-network (.local) name");
    }
    None
}

/// The blocking part: `getaddrinfo`, and with `for_clients` the check that
/// no address is this machine's.
fn resolve(host: &str, for_clients: bool) -> Result<Vec<IpAddr>, LookupError> {
    let ips: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(classify)?
        .map(|sa| sa.ip())
        .collect();
    if for_clients && points_at_this_machine(&ips) {
        return Err(LookupError::Refused("resolves to this machine"));
    }
    Ok(ips)
}

/// Run `work` on a blocking thread once a slot is free, giving up after
/// `timeout` in all. The slot is held until `work` itself returns, timed
/// out or not, so slow lookups cannot pile up on the blocking threads.
async fn run_bounded<F>(
    slots: &Arc<Semaphore>,
    timeout: Duration,
    work: F,
) -> Result<Vec<IpAddr>, LookupError>
where
    F: FnOnce() -> Result<Vec<IpAddr>, LookupError> + Send + 'static,
{
    let slots = Arc::clone(slots);
    let bounded = async move {
        let slot = slots
            .acquire_owned()
            .await
            .map_err(|_| LookupError::Failed("closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        })
        .await
        .map_err(|e| LookupError::Failed(e.to_string()))?
    };
    match tokio::time::timeout(timeout, bounded).await {
        Ok(result) => result,
        Err(_) => Err(LookupError::Failed("timed out".into())),
    }
}

/// "No such name" as `getaddrinfo` reports it, or another failure. Only a
/// definite "not found" becomes NXDOMAIN; everything else (no network, a
/// timeout, `EAI_AGAIN`) may work next time and becomes SERVFAIL.
fn classify(e: std::io::Error) -> LookupError {
    #[cfg(windows)]
    {
        const WSAHOST_NOT_FOUND: i32 = 11001;
        const WSANO_DATA: i32 = 11004;
        if matches!(e.raw_os_error(), Some(WSAHOST_NOT_FOUND | WSANO_DATA)) {
            return LookupError::NotFound;
        }
    }
    #[cfg(not(windows))]
    {
        // std reports these as text from gai_strerror: EAI_NONAME is "Name
        // or service not known" (glibc), "nodename nor servname provided,
        // or not known" (macOS, BSD) or "Name does not resolve" (musl: the
        // static Linux release), EAI_NODATA "No address associated with
        // hostname" (glibc) or "Name has no usable address" (musl).
        let text = e.to_string();
        if text.contains("not known")
            || text.contains("No address associated")
            || text.contains("Name does not resolve")
            || text.contains("Name has no usable address")
        {
            return LookupError::NotFound;
        }
    }
    LookupError::Failed(e.to_string())
}

/// Whether any of `ips` is this machine (see `is_this_machine`). For answers
/// that come from the cache, which Bunker's own lookups fill as well.
pub fn points_at_this_machine(ips: &[IpAddr]) -> bool {
    ips.iter().any(is_this_machine)
}

/// Whether `ip` is this machine: loopback, unspecified, or an address of one
/// of its interfaces.
fn is_this_machine(ip: &IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
        v4 => *v4,
    };
    ip.is_loopback() || ip.is_unspecified() || local_addresses().contains(&ip)
}

/// This machine's interface addresses, read again at most once a minute
/// (they change with the network, but reading them is a system call per
/// interface).
fn local_addresses() -> Vec<IpAddr> {
    const REFRESH: Duration = Duration::from_secs(60);
    static LOCAL: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);
    let mut local = LOCAL.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, addrs)) = local.as_ref() {
        if at.elapsed() < REFRESH {
            return addrs.clone();
        }
    }
    let addrs: Vec<IpAddr> = if_addrs::get_if_addrs()
        .map(|interfaces| interfaces.iter().map(|i| i.ip()).collect())
        .unwrap_or_default();
    *local = Some((Instant::now(), addrs.clone()));
    addrs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: the server looked up whatever LAN clients asked, and
    /// handed them the machine's own view: `localhost`, its own name and
    /// addresses, and names answered by anyone on the local network.
    #[test]
    fn names_only_this_machine_can_resolve_are_refused() {
        for name in [
            "printer",
            "printer.",
            "DESKTOP-1234",
            ".",
            "",
            "localhost",
            "LocalHost.",
            "a.localhost",
            "10.1.2.3",
            "10.1.2.3.",
            "1.2.3.4.5",
            "::1",
            "host.local",
            "Host.LOCAL.",
        ] {
            assert!(refused_name(name).is_some(), "{name:?} looked up");
        }
        for name in [
            "example.com",
            "www.example.com.",
            "1.example.com",
            "123.example",
            "localhost.example.com",
            "local.example",
        ] {
            assert_eq!(refused_name(name), None, "{name:?} refused");
        }
    }

    #[tokio::test]
    async fn localhost_and_numeric_names_are_refused_without_a_lookup() {
        assert_eq!(
            lookup_for_clients("localhost.").await,
            Err(LookupError::Refused("single-label name"))
        );
        assert!(matches!(
            lookup_for_clients("127.0.0.1.").await,
            Err(LookupError::Refused(_))
        ));
        // Bunker's own lookups are not limited this way.
        assert!(lookup("localhost")
            .await
            .unwrap()
            .iter()
            .all(|ip| ip.is_loopback()));
    }

    #[test]
    fn this_machines_addresses_are_recognised() {
        assert!(is_this_machine(&"127.0.0.1".parse().unwrap()));
        assert!(is_this_machine(&"::1".parse().unwrap()));
        assert!(is_this_machine(&"::ffff:127.0.0.2".parse().unwrap()));
        assert!(is_this_machine(&"0.0.0.0".parse().unwrap()));
        for own in local_addresses() {
            assert!(is_this_machine(&own));
        }
        assert!(!is_this_machine(&"192.0.2.1".parse().unwrap()));
    }

    /// Regression: a lookup had no time limit and lookups had no limit in
    /// number, and they share tokio's blocking threads with the proxy.
    #[tokio::test]
    async fn slow_lookups_time_out_and_do_not_pile_up() {
        let slots = Arc::new(Semaphore::new(2));
        let slow = || {
            std::thread::sleep(Duration::from_millis(600));
            Ok(vec![])
        };
        let started = Instant::now();
        let (a, b, c) = tokio::join!(
            run_bounded(&slots, Duration::from_millis(200), slow),
            run_bounded(&slots, Duration::from_millis(200), slow),
            run_bounded(&slots, Duration::from_millis(200), slow),
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        for result in [a, b, c] {
            assert_eq!(result, Err(LookupError::Failed("timed out".into())));
        }
        // The two slots stay taken until the lookups really end.
        assert_eq!(slots.available_permits(), 0);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(slots.available_permits(), 2);
        let quick = run_bounded(&slots, Duration::from_secs(1), || Ok(vec![])).await;
        assert_eq!(quick, Ok(vec![]));
    }

    #[test]
    fn only_a_definite_not_found_is_nxdomain() {
        let timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out");
        assert!(matches!(classify(timeout), LookupError::Failed(_)));
        #[cfg(windows)]
        {
            assert_eq!(
                classify(std::io::Error::from_raw_os_error(11001)),
                LookupError::NotFound
            );
            // WSATRY_AGAIN: try again later.
            assert!(matches!(
                classify(std::io::Error::from_raw_os_error(11002)),
                LookupError::Failed(_)
            ));
        }
        #[cfg(not(windows))]
        {
            let gai = |text: &str| {
                std::io::Error::other(format!("failed to lookup address information: {text}"))
            };
            // glibc, macOS/BSD, then musl (the static Linux release build).
            for text in [
                "Name or service not known",
                "No address associated with hostname",
                "nodename nor servname provided, or not known",
                "Name does not resolve",
                "Name has no usable address",
            ] {
                assert_eq!(classify(gai(text)), LookupError::NotFound, "{text}");
            }
            // EAI_AGAIN as glibc and musl word it: may work next time.
            for text in ["Temporary failure in name resolution", "Try again"] {
                assert!(
                    matches!(classify(gai(text)), LookupError::Failed(_)),
                    "{text}"
                );
            }
        }
    }
}
