//! The once-a-minute request summary written with `logging.log_requests`.
//!
//! A line per request (at DEBUG) was unreadable: a Windows Update download
//! wrote one every 50 ms. With `log_requests: true` the proxy now writes, at
//! INFO, one line per client and host each minute with what it did there:
//!
//! ```text
//! Requests in the last minute: client=192.168.1.23 host=example.com requests=12 tunnels=3 blocked=1
//! ```
//!
//! `requests` (plain HTTP) and `tunnels` (CONNECT) count what clients asked
//! for, `failed` how many of those the origin could not serve, and `blocked`
//! the ones the security policy refused (not in the other counts). Counts
//! that are zero are left out. Bytes are not counted: a tunnel's are known
//! only to the runtime backend's pump.
//!
//! The per-request DEBUG lines are unchanged. With `log_requests: false`
//! nothing is counted and no summary is written.
//!
//! Counting happens on every request, from every worker, so the table is
//! split into shards, each behind its own lock: workers rarely wait on each
//! other, and a lookup of a pair already seen allocates nothing. The number
//! of pairs is capped per minute; requests beyond it are counted together
//! and reported in one "and N more" line.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tracing::info;

/// How often the summary is written.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// Client/host pairs counted in one minute; at most this many lines a minute.
const MAX_PAIRS: usize = 200;

/// Pairs beyond `MAX_PAIRS` remembered (by hash) per shard, only to say how
/// many there were. Past this the count is a lower bound.
const MAX_OVERFLOW_PAIRS: usize = 4096;

/// Shards of the table. A power of two, well above the usual worker count.
const SHARDS: usize = 16;

/// Longest host name kept, in bytes (a DNS name is at most 253).
const MAX_HOST_LEN: usize = 253;

/// What a request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A plain HTTP request forwarded to the origin.
    Request,
    /// A CONNECT tunnel opened.
    Tunnel,
    /// Refused by the security policy (403).
    Blocked,
    /// Allowed, but the origin could not be reached or failed (502/504).
    Failed,
}

/// Counts for one client/host pair, or for all pairs beyond the cap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub requests: u64,
    pub tunnels: u64,
    pub blocked: u64,
    pub failed: u64,
}

impl Counts {
    fn add(&mut self, event: Event) {
        match event {
            Event::Request => self.requests += 1,
            Event::Tunnel => self.tunnels += 1,
            Event::Blocked => self.blocked += 1,
            Event::Failed => self.failed += 1,
        }
    }

    fn merge(&mut self, other: &Counts) {
        self.requests += other.requests;
        self.tunnels += other.tunnels;
        self.blocked += other.blocked;
        self.failed += other.failed;
    }

    fn total(&self) -> u64 {
        self.requests + self.tunnels + self.blocked + self.failed
    }
}

#[derive(Default)]
struct Shard {
    pairs: HashMap<IpAddr, HashMap<Box<str>, Counts>>,
    /// Hashes of pairs not counted on their own: only how many there were.
    overflow_pairs: HashSet<u64>,
    overflow: Counts,
}

/// One minute's counts, taken out of the table.
#[derive(Debug, Default)]
pub struct Summary {
    /// Each counted pair; sorted by client, then busiest host first.
    pub pairs: Vec<(IpAddr, String, Counts)>,
    /// Pairs beyond the cap: how many (at least), and their counts together.
    pub more_pairs: usize,
    pub more: Counts,
}

pub struct RequestLog {
    /// Off until the summary is being written, so nothing piles up uncounted
    /// when `log_requests` is off.
    enabled: AtomicBool,
    /// Pairs in the table now, across all shards.
    tracked: AtomicUsize,
    shards: [Mutex<Shard>; SHARDS],
}

/// The table every worker counts into.
pub fn request_log() -> &'static RequestLog {
    static LOG: OnceLock<RequestLog> = OnceLock::new();
    LOG.get_or_init(RequestLog::new)
}

/// Count `event` for `client` and `host` in the shared table. Does nothing
/// unless the minute summary is running.
pub fn record(client: IpAddr, host: &str, event: Event) {
    request_log().record(client, host, event);
}

/// Start writing the minute summary, from a thread of its own. Called once,
/// when the proxy starts with `log_requests` on.
pub fn spawn_summary() {
    let log = request_log();
    if log.enabled.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("request-summary".into())
        .spawn(move || loop {
            std::thread::sleep(INTERVAL);
            for line in summary_lines(&log.take()) {
                info!("Requests in the last minute: {line}");
            }
        });
}

impl Default for RequestLog {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestLog {
    pub fn new() -> Self {
        RequestLog {
            enabled: AtomicBool::new(false),
            tracked: AtomicUsize::new(0),
            shards: std::array::from_fn(|_| Mutex::new(Shard::default())),
        }
    }

    pub fn record(&self, client: IpAddr, host: &str, event: Event) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        self.count(client, host, event);
    }

    fn count(&self, client: IpAddr, host: &str, event: Event) {
        let client = crate::security::normalize_ip(&client);
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (client, host).hash(&mut hasher);
        let hash = hasher.finish();
        let mut shard = self.shards[hash as usize % SHARDS]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(counts) = shard.pairs.get_mut(&client).and_then(|h| h.get_mut(host)) {
            counts.add(event);
            return;
        }
        // A host with odd characters is kept cleaned up, so look again.
        let key = clean_host(host);
        if *key != *host {
            if let Some(counts) = shard.pairs.get_mut(&client).and_then(|h| h.get_mut(&key)) {
                counts.add(event);
                return;
            }
        }
        // A new pair: counted on its own while there is room.
        let mut n = self.tracked.load(Ordering::Acquire);
        let room = loop {
            if n >= MAX_PAIRS {
                break false;
            }
            match self
                .tracked
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break true,
                Err(now) => n = now,
            }
        };
        if room {
            let mut counts = Counts::default();
            counts.add(event);
            shard.pairs.entry(client).or_default().insert(key, counts);
        } else {
            if shard.overflow_pairs.len() < MAX_OVERFLOW_PAIRS {
                shard.overflow_pairs.insert(hash);
            }
            shard.overflow.add(event);
        }
    }

    /// Take the counts so far, leaving the table empty for the next minute.
    pub fn take(&self) -> Summary {
        let mut summary = Summary::default();
        // Reset before taking the shards: a pair added while this runs may
        // then be counted against next minute's cap too, but never missed,
        // so the table never grows past the cap.
        self.tracked.store(0, Ordering::Release);
        for shard in &self.shards {
            let taken = std::mem::take(&mut *shard.lock().unwrap_or_else(|p| p.into_inner()));
            for (client, hosts) in taken.pairs {
                for (host, counts) in hosts {
                    summary.pairs.push((client, host.into_string(), counts));
                }
            }
            summary.more_pairs += taken.overflow_pairs.len();
            summary.more.merge(&taken.overflow);
        }
        summary.pairs.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(b.2.total().cmp(&a.2.total()))
                .then(a.1.cmp(&b.1))
        });
        summary
    }
}

/// A host name as it goes in the log: at most `MAX_HOST_LEN` bytes, with
/// anything but printable ASCII replaced, so a client can't write odd
/// characters or line breaks into the log.
fn clean_host(host: &str) -> Box<str> {
    host.chars()
        .take(MAX_HOST_LEN)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// `requests=12 tunnels=3`, leaving out the counts that are zero.
fn format_counts(counts: &Counts) -> String {
    let mut out = Vec::new();
    for (name, n) in [
        ("requests", counts.requests),
        ("tunnels", counts.tunnels),
        ("blocked", counts.blocked),
        ("failed", counts.failed),
    ] {
        if n > 0 {
            out.push(format!("{name}={n}"));
        }
    }
    out.join(" ")
}

/// The summary's lines: one per pair, then one for the pairs beyond the cap.
pub fn summary_lines(summary: &Summary) -> Vec<String> {
    let mut lines: Vec<String> = summary
        .pairs
        .iter()
        .map(|(client, host, counts)| {
            format!("client={client} host={host} {}", format_counts(counts))
        })
        .collect();
    if summary.more.total() > 0 {
        let at_least = if summary.more_pairs >= MAX_OVERFLOW_PAIRS * SHARDS {
            "at least "
        } else {
            ""
        };
        lines.push(format!(
            "and {at_least}{} more client/host pairs, not listed: {}",
            summary.more_pairs,
            format_counts(&summary.more)
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn counts_are_summed_per_client_and_host() {
        let log = RequestLog::new();
        let a = ip("192.168.1.23");
        for _ in 0..12 {
            log.count(a, "example.com", Event::Request);
        }
        log.count(a, "example.com", Event::Tunnel);
        log.count(a, "example.com", Event::Blocked);
        // The same client in its IPv4-mapped spelling.
        log.count(ip("::ffff:192.168.1.23"), "example.com", Event::Request);
        log.count(a, "example.org", Event::Failed);
        log.count(ip("192.168.1.9"), "example.com", Event::Tunnel);

        let summary = log.take();
        assert_eq!(
            summary_lines(&summary),
            [
                "client=192.168.1.9 host=example.com tunnels=1",
                "client=192.168.1.23 host=example.com requests=13 tunnels=1 blocked=1",
                "client=192.168.1.23 host=example.org failed=1",
            ]
        );
        // Taken: the next minute starts empty.
        assert!(summary_lines(&log.take()).is_empty());
    }

    #[test]
    fn nothing_is_counted_until_the_summary_runs() {
        let log = RequestLog::new();
        log.record(ip("10.0.0.1"), "example.com", Event::Request);
        assert!(log.take().pairs.is_empty());
        log.enabled.store(true, Ordering::Release);
        log.record(ip("10.0.0.1"), "example.com", Event::Request);
        assert_eq!(log.take().pairs.len(), 1);
    }

    #[test]
    fn pairs_beyond_the_cap_are_reported_together() {
        let log = RequestLog::new();
        let client = ip("10.0.0.1");
        for i in 0..MAX_PAIRS + 30 {
            let host = format!("host{i}.example");
            log.count(client, &host, Event::Request);
            log.count(client, &host, Event::Request);
        }
        // A pair already counted keeps being counted on its own.
        log.count(client, "host0.example", Event::Tunnel);
        let summary = log.take();
        assert_eq!(summary.pairs.len(), MAX_PAIRS);
        assert_eq!(summary.more_pairs, 30);
        let lines = summary_lines(&summary);
        assert_eq!(lines.len(), MAX_PAIRS + 1);
        assert_eq!(
            lines[0],
            "client=10.0.0.1 host=host0.example requests=2 tunnels=1"
        );
        assert_eq!(
            lines.last().unwrap(),
            "and 30 more client/host pairs, not listed: requests=60"
        );
        // The cap is per minute.
        log.count(client, "late.example", Event::Request);
        assert_eq!(log.take().pairs.len(), 1);
    }

    #[test]
    fn odd_characters_in_a_host_do_not_reach_the_log() {
        let log = RequestLog::new();
        let long = "a".repeat(400);
        log.count(ip("10.0.0.1"), "bad\nhost\u{1b}[0m", Event::Request);
        log.count(ip("10.0.0.1"), "bad\nhost\u{1b}[0m", Event::Request);
        log.count(ip("10.0.0.1"), &long, Event::Request);
        let lines = summary_lines(&log.take());
        assert_eq!(lines.len(), 2);
        assert!(lines
            .iter()
            .any(|l| l.ends_with("host=bad?host?[0m requests=2")));
        assert!(lines.iter().all(|l| !l.contains(&"a".repeat(254))));
    }
}
