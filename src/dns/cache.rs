//! DNS response cache for reducing upstream queries.
//!
//! # Size
//!
//! The cache is bounded twice: by `max_entries`, and by bytes, since one
//! answer can be up to 64 KiB (a TXT record set fetched over TCP, say).
//! Answers larger than [`MAX_ENTRY_BYTES`] are not cached at all, and all
//! entries together stay within [`BUDGET_BYTES_PER_ENTRY`] × `max_entries`.
//!
//! # Eviction
//!
//! When it is full, expired entries go first. After that, entries that have
//! been asked for only once since they were stored go before entries that
//! have been asked for again (a "segmented LRU"), least recently used first
//! within each group. So a flood of lookups for names nobody asks for twice
//! — the cheap way to flush a cache — mostly pushes out its own entries,
//! and the names clients keep using stay.
//!
//! # Keys
//!
//! Entries are keyed on the name in DNS wire format (length-prefixed labels)
//! with ASCII letters folded to lower case, plus the type and class asked
//! for. That is how DNS itself compares names: `A.example` and `a.example`
//! are the same name, while a label that contains a dot is not the same as
//! two labels, and non-ASCII bytes are compared exactly.

use crate::config::DnsCacheConfig;
use crate::dns::wire::{self, RecordType};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

/// Answers larger than this are not cached. Ordinary answers are a few
/// hundred bytes; the large ones are rare enough to fetch each time.
pub const MAX_ENTRY_BYTES: usize = 4096;

/// The cache's byte budget is this much per entry allowed by `max_entries`
/// (10 MB at the default 10,000 entries), counting each entry's answer, its
/// key and some bookkeeping.
const BUDGET_BYTES_PER_ENTRY: usize = 1024;

/// Bookkeeping counted per entry on top of its answer and key.
const ENTRY_OVERHEAD: usize = 96;

/// Share of `max_entries` that entries asked for more than once may hold, so
/// that new names always have some room.
const PROTECTED_PERCENT: usize = 80;

/// DNS class IN.
const CLASS_IN: u16 = 1;

/// Longest time a "no such name" or "no such record" answer is cached. The
/// name may be created at any moment; RFC 2308 suggests one to three hours as
/// the ceiling, and a forwarder serving a LAN has little to gain from that
/// much.
pub const MAX_NEGATIVE_TTL: u32 = 900;

/// Whether an upstream answer may be cached, and for how long (before the
/// cache applies its own min/max bounds). One policy for the DNS server and
/// the proxy's own lookups.
///
/// - An answer with records: for the lowest TTL among them.
/// - NXDOMAIN ("no such name") and NODATA (NOERROR without records, "no
///   record of this type"): for the negative TTL of the SOA record the
///   upstream sends with it (RFC 2308), at most `MAX_NEGATIVE_TTL`. NODATA
///   without an SOA is kept for the cache minimum, so that an IPv4-only host
///   does not cost an upstream query per lookup; NXDOMAIN without one is not
///   kept (RFC 2308 §5).
/// - Anything else — SERVFAIL, REFUSED and the like are usually transient,
///   and caching them would turn one bad reply into errors for every lookup
///   until the entry expires — a truncated answer (incomplete by definition),
///   or an answer with an extended RCODE: not cached.
pub fn cacheable_ttl(response: &[u8]) -> Option<u64> {
    let parsed = wire::DnsResponse::parse(response).ok()?;
    if wire::is_truncated(response) || wire::extended_rcode(response) != 0 {
        return None;
    }
    let negative = || wire::negative_ttl(response).map(|ttl| ttl.min(MAX_NEGATIVE_TTL));
    match parsed.response_code() {
        wire::ResponseCode::NoError if parsed.answer_count() > 0 => {
            Some(u64::from(parsed.min_ttl()))
        }
        wire::ResponseCode::NoError => Some(u64::from(negative().unwrap_or(0))),
        wire::ResponseCode::NxDomain => negative().map(u64::from),
        _ => None,
    }
}

/// What an entry is stored under. See "Keys" above.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    name: Box<[u8]>,
    qtype: u16,
    qclass: u16,
}

impl CacheKey {
    /// The key for a host name looked up by Bunker itself (class IN), or
    /// `None` if `host` is not a valid DNS name.
    pub fn for_host(host: &str, qtype: RecordType) -> Option<CacheKey> {
        let mut name = wire::encode_host(host)?;
        name.make_ascii_lowercase();
        Some(CacheKey {
            name: name.into_boxed_slice(),
            qtype: qtype.to_u16(),
            qclass: CLASS_IN,
        })
    }

    /// The key for the question in a client's query, or `None` if it has no
    /// question in the usual form (see `wire::first_question`).
    pub fn for_query(query: &[u8]) -> Option<CacheKey> {
        let (name_end, qtype, qclass) = wire::first_question(query)?;
        let mut name = query[12..name_end].to_vec();
        // Length bytes are at most 63, below 'A', so folding the whole
        // buffer changes letters only.
        name.make_ascii_lowercase();
        Some(CacheKey {
            name: name.into_boxed_slice(),
            qtype,
            qclass,
        })
    }
}

/// Which eviction group an entry is in. See "Eviction" above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    /// Stored, and not asked for since.
    Probation,
    /// Asked for at least once after it was stored.
    Protected,
}

/// A cached DNS response entry
struct DnsCacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
    #[cfg_attr(not(test), allow(dead_code))] // Read by tests; useful for debugging
    ttl_seconds: u64,
    segment: Segment,
    /// Position in its segment's use order.
    tick: u64,
}

impl DnsCacheEntry {
    fn size(&self, key: &CacheKey) -> usize {
        self.response.len() + key.name.len() + ENTRY_OVERHEAD
    }
}

/// DNS response cache for reducing upstream queries
pub struct DnsCache {
    entries: HashMap<CacheKey, DnsCacheEntry>,
    /// Use order of each segment's entries, least recent first.
    probation: BTreeMap<u64, CacheKey>,
    protected: BTreeMap<u64, CacheKey>,
    next_tick: u64,
    /// Sum of the entries' sizes.
    bytes: usize,
    config: DnsCacheConfig,
    /// When `put` last scanned for expired entries to make room.
    last_full_scan: Option<Instant>,
    /// `STALE_WINDOW`, shorter in tests.
    stale_window: Duration,
}

/// Minimum gap between the expired-entry scans `put` runs on a full cache.
///
/// A full cache of unexpired entries gains nothing from a scan, and the scan
/// is O(max_entries) under the cache lock, so it must not run per insert.
const FULL_SCAN_INTERVAL: Duration = Duration::from_secs(1);

/// How long an expired entry is kept for serving stale (RFC 8767 suggests one
/// to three days). Expired entries are the first to go when the cache is full.
const STALE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// TTL given to records in a stale answer (RFC 8767: 30 seconds), so clients
/// ask again soon instead of keeping an outdated answer for its old TTL.
const STALE_TTL: u32 = 30;

/// Whole seconds from `now` until `expires_at`, rounded up, so that a fresh
/// answer is never handed out with TTL 0.
fn seconds_left(expires_at: Instant, now: Instant) -> u32 {
    let left = expires_at.saturating_duration_since(now);
    let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

impl DnsCache {
    pub fn new(config: DnsCacheConfig) -> Self {
        DnsCache {
            entries: HashMap::new(),
            probation: BTreeMap::new(),
            protected: BTreeMap::new(),
            next_tick: 0,
            bytes: 0,
            config,
            last_full_scan: None,
            stale_window: STALE_WINDOW,
        }
    }

    fn byte_budget(&self) -> usize {
        self.config
            .max_entries
            .saturating_mul(BUDGET_BYTES_PER_ENTRY)
    }

    /// Move an entry's expiry `by` into the past, as if that much time had
    /// gone by (test only).
    #[cfg(test)]
    fn age(&mut self, key: &CacheKey, by: Duration) {
        let entry = self.entries.get_mut(key).unwrap();
        entry.expires_at = Instant::now().checked_sub(by).unwrap();
    }

    /// The TTL an entry was stored with, after the min/max bounds (test only).
    #[cfg(test)]
    pub fn stored_ttl(&self, host: &str, query_type: RecordType) -> Option<u64> {
        self.entries
            .get(&CacheKey::for_host(host, query_type)?)
            .map(|e| e.ttl_seconds)
    }

    /// The cached response for `key` if it has not expired, with its record
    /// TTLs counted down to the time it has left. The transaction ID and the
    /// question are as stored; see `wire::answer_for` to answer a client.
    pub fn get(&mut self, key: &CacheKey) -> Option<Vec<u8>> {
        if !self.config.enabled {
            return None;
        }
        let now = Instant::now();
        let entry = self.entries.get(key)?;
        if now >= entry.expires_at {
            return None;
        }
        let mut response = entry.response.clone();
        wire::cap_ttls(&mut response, seconds_left(entry.expires_at, now));
        self.touch(key);
        Some(response)
    }

    /// Get cached response even if expired (for serve_stale when all upstreams
    /// fail), within `STALE_WINDOW` of its expiry. An expired answer's TTLs
    /// are lowered to `STALE_TTL`.
    pub fn get_stale(&self, key: &CacheKey) -> Option<Vec<u8>> {
        let entry = self.entries.get(key)?;
        let now = Instant::now();
        if now >= entry.expires_at + self.stale_window {
            return None;
        }
        let mut response = entry.response.clone();
        let cap = if now >= entry.expires_at {
            STALE_TTL
        } else {
            seconds_left(entry.expires_at, now)
        };
        wire::cap_ttls(&mut response, cap);
        Some(response)
    }

    /// Store `response` under `key` for `ttl` seconds, raised or lowered to
    /// the configured bounds. Its record TTLs are lowered to that time too,
    /// so no client is told to keep an answer longer than `max_ttl_seconds`.
    /// Answers over `MAX_ENTRY_BYTES` are not stored.
    pub fn put(&mut self, key: CacheKey, mut response: Vec<u8>, ttl: u64) {
        if !self.config.enabled || response.len() > MAX_ENTRY_BYTES {
            return;
        }

        // Apply min/max TTL bounds
        let effective_ttl = ttl
            .max(self.config.min_ttl_seconds)
            .min(self.config.max_ttl_seconds);
        wire::cap_ttls(
            &mut response,
            u32::try_from(effective_ttl).unwrap_or(u32::MAX),
        );

        // Replacing an entry: take the old one out first, keeping its group.
        let segment = match self.remove(&key) {
            Some(old) => old.segment,
            None => Segment::Probation,
        };
        let size = response.len() + key.name.len() + ENTRY_OVERHEAD;
        self.make_room(size);
        if self.config.max_entries == 0 {
            return;
        }

        let tick = self.next_tick();
        self.order_mut(segment).insert(tick, key.clone());
        self.bytes += size;
        self.entries.insert(
            key,
            DnsCacheEntry {
                response,
                expires_at: Instant::now() + Duration::from_secs(effective_ttl),
                ttl_seconds: effective_ttl,
                segment,
                tick,
            },
        );
    }

    /// Evict until an entry of `size` bytes fits within both limits.
    fn make_room(&mut self, size: usize) {
        let full = |cache: &Self| {
            cache.entries.len() >= cache.config.max_entries
                || cache.bytes + size > cache.byte_budget()
        };
        if !full(self) {
            return;
        }
        // Drop expired entries first — kept for serving stale, they are
        // worth less than live ones — but scan at most once per interval:
        // on a cache full of live entries the scan frees nothing.
        let now = Instant::now();
        let scan_due = self
            .last_full_scan
            .is_none_or(|t| now.duration_since(t) >= FULL_SCAN_INTERVAL);
        if scan_due {
            self.last_full_scan = Some(now);
            self.remove_where(|entry| entry.expires_at <= now);
        }
        while full(self) {
            // Entries never asked for again go first, then the least
            // recently used of the rest.
            let victim = match self.probation.first_key_value() {
                Some((_, key)) => key.clone(),
                None => match self.protected.first_key_value() {
                    Some((_, key)) => key.clone(),
                    None => break,
                },
            };
            self.remove(&victim);
        }
    }

    /// A fresh entry was asked for: it moves to the protected group (or to
    /// that group's most recent end), and if the group is then over its
    /// share, the group's least recent entry goes back to probation.
    fn touch(&mut self, key: &CacheKey) {
        let tick = self.next_tick();
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        let (old_segment, old_tick) = (entry.segment, entry.tick);
        entry.segment = Segment::Protected;
        entry.tick = tick;
        self.order_mut(old_segment).remove(&old_tick);
        self.protected.insert(tick, key.clone());

        let share = self.config.max_entries * PROTECTED_PERCENT / 100;
        if self.protected.len() > share.max(1) {
            if let Some((_, demoted)) = self.protected.pop_first() {
                let tick = self.next_tick();
                if let Some(entry) = self.entries.get_mut(&demoted) {
                    entry.segment = Segment::Probation;
                    entry.tick = tick;
                }
                self.probation.insert(tick, demoted);
            }
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.next_tick += 1;
        self.next_tick
    }

    fn order_mut(&mut self, segment: Segment) -> &mut BTreeMap<u64, CacheKey> {
        match segment {
            Segment::Probation => &mut self.probation,
            Segment::Protected => &mut self.protected,
        }
    }

    fn remove(&mut self, key: &CacheKey) -> Option<DnsCacheEntry> {
        let entry = self.entries.remove(key)?;
        self.order_mut(entry.segment).remove(&entry.tick);
        self.bytes -= entry.size(key);
        Some(entry)
    }

    fn remove_where(&mut self, doomed: impl Fn(&DnsCacheEntry) -> bool) {
        let keys: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| doomed(entry))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }

    /// Remove entries expired for longer than `STALE_WINDOW`. Recently
    /// expired ones stay, for serving stale while the upstreams are down.
    pub fn cleanup(&mut self) {
        let now = Instant::now();
        let window = self.stale_window;
        self.remove_where(|entry| entry.expires_at + window <= now);
    }

    /// Get cache statistics (test only)
    #[cfg(test)]
    pub fn stats(&self) -> (usize, usize) {
        let total = self.entries.len();
        let now = Instant::now();
        let valid = self.entries.values().filter(|e| e.expires_at > now).count();
        (total, valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::builder;

    fn default_config() -> DnsCacheConfig {
        DnsCacheConfig::default()
    }

    fn config(max_entries: usize) -> DnsCacheConfig {
        DnsCacheConfig {
            enabled: true,
            max_entries,
            min_ttl_seconds: 30,
            max_ttl_seconds: 300,
        }
    }

    fn key(name: &str) -> CacheKey {
        CacheKey::for_host(name, RecordType::A).unwrap()
    }

    fn key_of(name: &str, qtype: RecordType) -> CacheKey {
        CacheKey::for_host(name, qtype).unwrap()
    }

    #[test]
    fn test_cache_new() {
        let cache = DnsCache::new(default_config());
        let (total, valid) = cache.stats();
        assert_eq!(total, 0);
        assert_eq!(valid, 0);
    }

    #[test]
    fn test_cache_put_get() {
        let mut cache = DnsCache::new(default_config());
        let response = vec![0, 1, 2, 3, 4, 5];
        cache.put(key("example.com"), response.clone(), 300);
        assert_eq!(cache.get(&key("example.com")), Some(response));
    }

    #[test]
    fn test_cache_disabled() {
        let config = DnsCacheConfig {
            enabled: false,
            ..default_config()
        };
        let mut cache = DnsCache::new(config);
        cache.put(key("example.com"), vec![0, 1, 2, 3], 300);
        assert!(cache.get(&key("example.com")).is_none());
        assert_eq!(cache.stats().0, 0);
    }

    #[test]
    fn test_cache_cleanup() {
        let mut cache = DnsCache::new(default_config());
        cache.put(key("example.com"), vec![0, 1, 2, 3], 1);
        assert_eq!(cache.stats().0, 1);
        cache.cleanup();
        assert_eq!(cache.stats().0, 1, "fresh entries stay");
    }

    #[test]
    fn fully_qualified_and_bare_names_share_an_entry() {
        let mut cache = DnsCache::new(default_config());
        cache.put(key("example.com."), vec![0, 0, 7], 300);
        assert!(cache.get(&key("example.com")).is_some());
        assert!(cache.get_stale(&key("EXAMPLE.com")).is_some());

        cache.put(key("other.test"), vec![0, 0, 8], 300);
        assert!(cache.get(&key("other.test.")).is_some());

        // Storing under the other spelling replaces, not duplicates.
        cache.put(key("example.com"), vec![0, 0, 9], 300);
        assert_eq!(cache.stats().0, 2);
        assert_eq!(cache.get(&key("example.com.")), Some(vec![0, 0, 9]));
    }

    #[test]
    fn test_cache_key_case_insensitive() {
        assert_eq!(key("EXAMPLE.COM"), key("example.com"));
        let mut cache = DnsCache::new(default_config());
        cache.put(key("EXAMPLE.COM"), vec![0, 1, 2, 3], 300);
        assert!(cache.get(&key("example.com")).is_some());
    }

    /// Regression: keys were the name as text, lower-cased with Unicode
    /// rules. A label containing a dot then matched two labels, and
    /// non-ASCII letters were folded although DNS compares them exactly.
    #[test]
    fn keys_compare_names_the_way_dns_does() {
        let query = |name_wire: &[u8]| {
            let mut q = builder::build_query("x", RecordType::A, 1);
            q.truncate(12);
            q.extend_from_slice(name_wire);
            q.extend_from_slice(&[0, 1, 0, 1]);
            q
        };
        let two_labels = CacheKey::for_query(&query(b"\x01a\x01b\x00")).unwrap();
        let dotted_label = CacheKey::for_query(&query(b"\x03a.b\x00")).unwrap();
        assert_ne!(two_labels, dotted_label);
        assert_eq!(two_labels, key("a.b"));
        assert_eq!(
            CacheKey::for_query(&query(b"\x01A\x01B\x00")),
            Some(key("a.b"))
        );
        assert_ne!(key("ÄB.example"), key("äb.example"));
        // A query and a host name meet on the same key.
        let q = builder::build_query("WWW.Example.com", RecordType::AAAA, 7);
        assert_eq!(
            CacheKey::for_query(&q),
            Some(key_of("www.example.com", RecordType::AAAA))
        );
        // The class counts too.
        let mut chaos = q.clone();
        let at = chaos.len() - 1;
        chaos[at] = 3;
        assert_ne!(CacheKey::for_query(&chaos), CacheKey::for_query(&q));
        // Not a valid name: no key.
        assert!(CacheKey::for_host("a..b", RecordType::A).is_none());
    }

    #[test]
    fn test_cache_different_record_types() {
        let mut cache = DnsCache::new(default_config());
        cache.put(key_of("example.com", RecordType::A), vec![1, 1, 1, 1], 300);
        cache.put(
            key_of("example.com", RecordType::AAAA),
            vec![2, 2, 2, 2],
            300,
        );
        let a = cache.get(&key_of("example.com", RecordType::A)).unwrap();
        let aaaa = cache.get(&key_of("example.com", RecordType::AAAA)).unwrap();
        assert_ne!(a, aaaa);
        assert!(cache.get(&key_of("example.com", RecordType::MX)).is_none());
    }

    #[test]
    fn test_cache_get_stale() {
        let mut cache = DnsCache::new(default_config());
        let response = vec![0, 1, 2, 3, 4, 5];
        cache.put(key("example.com"), response.clone(), 300);
        // get_stale works for valid entries too.
        assert_eq!(cache.get_stale(&key("example.com")), Some(response));
    }

    /// A response for example.com with one A record (TTL 600) and an OPT
    /// record, whose TTL field holds EDNS flags.
    fn response_with_ttl() -> Vec<u8> {
        let mut r = crate::dns::wire::builder::build_response(
            "example.com",
            "192.0.2.1",
            0x1111,
            600,
            crate::dns::wire::ResponseCode::NoError,
        );
        r[11] = 1; // ARCOUNT
        r.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0, 0]);
        r
    }

    fn ttls(response: &[u8]) -> (u32, [u8; 4]) {
        let parsed = crate::dns::wire::DnsResponse::parse(response).unwrap();
        let opt_ttl = response[response.len() - 6..response.len() - 2]
            .try_into()
            .unwrap();
        (parsed.min_ttl(), opt_ttl)
    }

    fn long_ttl_config() -> DnsCacheConfig {
        DnsCacheConfig {
            max_ttl_seconds: 3600,
            ..default_config()
        }
    }

    /// Regression: the periodic cleanup deleted entries as soon as they
    /// expired, so in an outage longer than a minute there was nothing left
    /// to serve stale.
    #[test]
    fn expired_entries_are_kept_and_served_stale_with_a_short_ttl() {
        let mut cache = DnsCache::new(long_ttl_config());
        cache.put(key("example.com"), response_with_ttl(), 600);

        // Still fresh: served as stored.
        let fresh = cache.get_stale(&key("example.com")).unwrap();
        assert_eq!(ttls(&fresh), (600, [0x00, 0x00, 0x80, 0x00]));

        // An hour past expiry, after a cleanup run: still there for stale.
        cache.age(&key("example.com"), Duration::from_secs(3600));
        cache.cleanup();
        assert!(cache.get(&key("example.com")).is_none());
        let stale = cache.get_stale(&key("example.com")).unwrap();
        assert_eq!(
            ttls(&stale),
            (STALE_TTL, [0x00, 0x00, 0x80, 0x00]),
            "records get the stale TTL; the OPT flags are left alone"
        );
    }

    #[test]
    fn entries_go_after_the_stale_window() {
        let mut cache = DnsCache::new(default_config());
        cache.stale_window = Duration::from_secs(60);
        cache.put(key("example.com"), response_with_ttl(), 600);
        cache.age(&key("example.com"), Duration::from_secs(61));
        assert!(cache.get_stale(&key("example.com")).is_none());
        cache.cleanup();
        assert_eq!(cache.stats().0, 0);
        assert_eq!(cache.bytes, 0);
    }

    /// Regression: TTLs were handed out as the upstream gave them, however
    /// long ago the answer was stored, and above `max_ttl_seconds` too.
    #[test]
    fn ttls_are_capped_and_count_down() {
        let mut cache = DnsCache::new(DnsCacheConfig {
            max_ttl_seconds: 300,
            ..default_config()
        });
        cache.put(key("example.com"), response_with_ttl(), 600);
        let fresh = cache.get(&key("example.com")).unwrap();
        assert_eq!(
            ttls(&fresh),
            (300, [0x00, 0x00, 0x80, 0x00]),
            "capped at max_ttl_seconds; the OPT flags are left alone"
        );

        // 100 seconds later, 200 are left.
        let entry = cache.entries.get_mut(&key("example.com")).unwrap();
        entry.expires_at -= Duration::from_secs(100);
        let later = cache.get(&key("example.com")).unwrap();
        assert!((199..=200).contains(&ttls(&later).0), "{}", ttls(&later).0);
        // A lower TTL in the answer is left as it is.
        cache.put(key("low.example"), response_with_ttl_of(20), 20);
        assert_eq!(ttls(&cache.get(&key("low.example")).unwrap()).0, 20);
    }

    fn response_with_ttl_of(ttl: u32) -> Vec<u8> {
        let mut r = response_with_ttl();
        let at = r.len() - 11 - 10; // the A record's TTL
        r[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
        r
    }

    #[test]
    fn a_full_cache_drops_expired_entries_before_live_ones() {
        let mut cache = DnsCache::new(config(2));
        cache.put(key("old.com"), vec![1, 1], 300);
        cache.put(key("live.com"), vec![2, 2], 300);
        cache.age(&key("old.com"), Duration::from_secs(10));
        cache.put(key("new.com"), vec![3, 3], 300);
        assert!(cache.get_stale(&key("old.com")).is_none());
        assert!(cache.get(&key("live.com")).is_some());
        assert!(cache.get(&key("new.com")).is_some());
    }

    #[test]
    fn test_cache_get_stale_nonexistent() {
        let cache = DnsCache::new(default_config());
        assert!(cache.get_stale(&key("nonexistent.com")).is_none());
    }

    #[test]
    fn test_cache_stays_at_cap_under_unique_names() {
        let mut cache = DnsCache::new(config(50));
        // Far more unique live names than the cap: the size must never exceed
        // it, and the newest entry must always be retrievable.
        for i in 0..1000u16 {
            let name = format!("host{i}.example.com");
            cache.put(key(&name), vec![0, 0, 1], 300);
            assert!(cache.stats().0 <= 50);
            assert!(cache.get(&key(&name)).is_some());
        }
        assert_eq!(cache.stats().0, 50);
    }

    #[test]
    fn test_cache_replace_when_full_does_not_evict() {
        let mut cache = DnsCache::new(config(3));
        cache.put(key("one.com"), vec![1, 1], 300);
        cache.put(key("two.com"), vec![2, 2], 300);
        cache.put(key("three.com"), vec![3, 3], 300);

        // Refreshing an existing name must not push another entry out.
        cache.put(key("two.com"), vec![9, 9], 300);

        assert_eq!(cache.stats().0, 3);
        for name in ["one.com", "two.com", "three.com"] {
            assert!(cache.get(&key(name)).is_some());
        }
    }

    /// Regression: the cache was bounded by entry count only, and answers
    /// can be 64 KiB, so 10,000 entries could take most of a gigabyte.
    #[test]
    fn the_cache_is_bounded_in_bytes() {
        let mut cache = DnsCache::new(config(100));
        let budget = cache.byte_budget();

        // Too large to cache at all.
        cache.put(key("huge.example"), vec![0; MAX_ENTRY_BYTES + 1], 300);
        assert!(cache.get(&key("huge.example")).is_none());

        // Many large answers: the total stays within the budget, well before
        // the entry limit is reached.
        for i in 0..100 {
            cache.put(
                key(&format!("big{i}.example")),
                vec![0; MAX_ENTRY_BYTES],
                300,
            );
            assert!(cache.bytes <= budget, "{} > {budget}", cache.bytes);
        }
        assert!(cache.stats().0 < 100);
        let counted: usize = cache
            .entries
            .iter()
            .map(|(key, entry)| entry.size(key))
            .sum();
        assert_eq!(cache.bytes, counted);
    }

    /// Regression: eviction removed an arbitrary entry, so a flood of
    /// one-off names pushed out the names clients actually use.
    #[test]
    fn a_flood_of_new_names_does_not_push_out_names_in_use() {
        let mut cache = DnsCache::new(config(100));
        let popular: Vec<String> = (0..20).map(|i| format!("popular{i}.example")).collect();
        for name in &popular {
            cache.put(key(name), vec![1; 64], 300);
            // Asked for again: these are in use.
            assert!(cache.get(&key(name)).is_some());
        }
        for i in 0..10_000 {
            cache.put(key(&format!("flood{i}.example")), vec![2; 64], 300);
        }
        for name in &popular {
            assert!(cache.get(&key(name)).is_some(), "{name} was evicted");
        }
        assert_eq!(cache.stats().0, 100);
    }

    /// Names asked for again cannot take the whole cache: new names always
    /// get some room.
    #[test]
    fn names_in_use_leave_room_for_new_ones() {
        let mut cache = DnsCache::new(config(10));
        for i in 0..10 {
            let name = format!("used{i}.example");
            cache.put(key(&name), vec![1], 300);
            cache.get(&key(&name));
        }
        assert!(cache.protected.len() <= 8);
        cache.put(key("new.example"), vec![2], 300);
        assert!(cache.get(&key("new.example")).is_some());
        assert_eq!(cache.entries.len(), 10);
        assert_eq!(
            cache.probation.len() + cache.protected.len(),
            cache.entries.len()
        );
    }

    #[test]
    fn test_cache_max_entries_eviction() {
        let mut cache = DnsCache::new(config(3));
        cache.put(key("one.com"), vec![1, 1], 300);
        cache.put(key("two.com"), vec![2, 2], 300);
        cache.put(key("three.com"), vec![3, 3], 300);
        assert_eq!(cache.stats().0, 3);

        // Add 4th entry - should trigger eviction
        cache.put(key("four.com"), vec![4, 4], 300);
        assert!(cache.stats().0 <= 3);
        assert!(cache.get(&key("four.com")).is_some());
    }

    #[test]
    fn test_cache_ttl_bounds() {
        let mut cache = DnsCache::new(DnsCacheConfig {
            enabled: true,
            min_ttl_seconds: 60,
            max_ttl_seconds: 3600,
            ..default_config()
        });
        cache.put(key("low.com"), vec![0, 1, 2, 3], 5);
        cache.put(key("high.com"), vec![0, 1, 2, 3], 10_000);
        assert_eq!(cache.stored_ttl("low.com", RecordType::A), Some(60));
        assert_eq!(cache.stored_ttl("high.com", RecordType::A), Some(3600));
    }

    #[test]
    fn test_cache_get_missing_entry() {
        let mut cache = DnsCache::new(default_config());
        assert!(cache.get(&key("nonexistent.com")).is_none());
    }

    #[test]
    fn test_cache_ptr_record() {
        let mut cache = DnsCache::new(default_config());
        let ptr = key_of("1.168.192.in-addr.arpa", RecordType::PTR);
        cache.put(ptr.clone(), vec![0, 1, 2, 3], 300);
        assert!(cache.get(&ptr).is_some());
    }
}
