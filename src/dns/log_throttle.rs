//! Keeps clients from filling the log.
//!
//! Many DNS log lines are written because of something a client sent: a
//! query over its rate limit, a malformed or refused one, a datagram that is
//! not the answer it claims to be. At one line per packet, anyone who can
//! reach the port writes the log at the rate they send. Each such line is
//! now written at most once per [`INTERVAL`] per kind and client, with the
//! number of lines left out since the last one.
//!
//! The proxy's connection refusals (`proxy::engine`) are throttled the same
//! way, each `Admission` with a throttle of its own.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Least time between two lines of one kind about one client.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// Clients remembered at once. Beyond this, all further clients share one
/// allowance, so a flood from many addresses is bounded too.
const MAX_TRACKED: usize = 1024;

/// A kind of line, and the client it is about.
type Key = (&'static str, IpAddr);

/// The client of the allowance shared by all clients beyond `MAX_TRACKED`.
const OVERFLOW: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// Whether an entry is still worth keeping at `now`: it was written within
/// the interval, or it is a shared overflow allowance with lines left out.
/// The overflow allowance is always an interval old by the time the next
/// overflow client comes, so sweeping it like a client's entry lost its
/// count before it could ever be reported. (One per kind at most: bounded.)
fn worth_keeping(key: &Key, at: Instant, left_out: u64, now: Instant, interval: Duration) -> bool {
    now.saturating_duration_since(at) < interval || (key.1 == OVERFLOW && left_out > 0)
}

pub struct LogThrottle {
    interval: Duration,
    /// When a line of each kind was last written about each client, and how
    /// many have been left out since.
    seen: Mutex<HashMap<Key, (Instant, u64)>>,
}

/// The throttle the DNS server and resolver log through.
pub fn log_throttle() -> &'static LogThrottle {
    static THROTTLE: OnceLock<LogThrottle> = OnceLock::new();
    THROTTLE.get_or_init(|| LogThrottle::new(INTERVAL))
}

impl LogThrottle {
    pub fn new(interval: Duration) -> Self {
        LogThrottle {
            interval,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Whether to write a line of kind `what` about `who` now: `Some` with
    /// the number of such lines left out since the last one, or `None` to
    /// leave this one out.
    pub fn allow(&self, what: &'static str, who: IpAddr) -> Option<u64> {
        self.allow_at(what, who, Instant::now())
    }

    pub(crate) fn allow_at(&self, what: &'static str, who: IpAddr, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let interval = self.interval;
        let mut key = (what, who);
        if !seen.contains_key(&key) && seen.len() >= MAX_TRACKED {
            // Forget clients last logged a whole interval ago (their next
            // line is due anyway); if that frees nothing, this client shares
            // the overflow allowance.
            seen.retain(|k, (at, left_out)| worth_keeping(k, *at, *left_out, now, interval));
            if seen.len() >= MAX_TRACKED {
                key = (what, OVERFLOW);
            }
        }
        match seen.get_mut(&key) {
            Some((at, left_out)) if now.saturating_duration_since(*at) < interval => {
                *left_out += 1;
                None
            }
            Some((at, left_out)) => {
                let suppressed = *left_out;
                *at = now;
                *left_out = 0;
                Some(suppressed)
            }
            None => {
                seen.insert(key, (now, 0));
                Some(0)
            }
        }
    }

    /// Forget clients last logged a whole interval ago. Their next line is
    /// written anyway; only a count of lines left out since is lost (except
    /// the shared overflow allowance's, which is kept for its next line). Run
    /// now and then, so clients that came once do not stay until the table
    /// is full, where every new client would sweep it under the lock.
    pub fn cleanup(&self) {
        self.cleanup_at(Instant::now());
    }

    pub(crate) fn cleanup_at(&self, now: Instant) {
        let interval = self.interval;
        self.seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|k, (at, left_out)| worth_keeping(k, *at, *left_out, now, interval));
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod review_throttle;

    /// Regression: entries with lines left out were kept forever, so
    /// clients refused once stayed until the table was full, and from then
    /// on every new client swept 1024 entries under the lock.
    #[test]
    fn cleanup_forgets_clients_logged_an_interval_ago() {
        let throttle = LogThrottle::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(throttle.allow_at("refused", a, at(0)), Some(0));
        assert_eq!(throttle.allow_at("refused", a, at(1)), None); // left out
        assert_eq!(throttle.allow_at("refused", b, at(30)), Some(0));
        throttle.cleanup_at(at(59));
        assert_eq!(throttle.tracked(), 2);
        // a was logged 60 s ago (with one line left out since): forgotten.
        throttle.cleanup_at(at(60));
        assert_eq!(throttle.tracked(), 1);
        throttle.cleanup_at(at(90));
        assert_eq!(throttle.tracked(), 0);
        // Forgotten clients are logged at once next time.
        assert_eq!(throttle.allow_at("refused", a, at(91)), Some(0));
    }

    /// Regression: one log line per rate-limited, malformed or refused
    /// packet let any client write the log as fast as it could send.
    #[test]
    fn one_line_per_interval_per_kind_and_client_with_a_count() {
        let throttle = LogThrottle::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let at = |s| t0 + Duration::from_secs(s);

        assert_eq!(throttle.allow_at("rate", a, at(0)), Some(0));
        for s in 1..50 {
            assert_eq!(throttle.allow_at("rate", a, at(s)), None);
        }
        // Another client, or another kind, has its own allowance.
        assert_eq!(throttle.allow_at("rate", b, at(10)), Some(0));
        assert_eq!(throttle.allow_at("parse", a, at(10)), Some(0));
        // A minute on, one line, saying how many were left out.
        assert_eq!(throttle.allow_at("rate", a, at(60)), Some(49));
        assert_eq!(throttle.allow_at("rate", a, at(61)), None);
    }

    #[test]
    fn many_clients_share_one_allowance_beyond_the_limit() {
        let throttle = LogThrottle::new(Duration::from_secs(60));
        let now = Instant::now();
        let mut written = 0;
        for i in 0..(MAX_TRACKED as u32 + 5000) {
            let who = IpAddr::from((0x0a00_0000u32 + i).to_be_bytes());
            if throttle.allow_at("rate", who, now).is_some() {
                written += 1;
            }
        }
        assert_eq!(written, MAX_TRACKED + 1);
        assert!(throttle.seen.lock().unwrap().len() <= MAX_TRACKED + 1);
    }
}
