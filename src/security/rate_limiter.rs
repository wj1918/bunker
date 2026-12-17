//! Rate limiting for HTTP proxy and DNS requests.
//!
//! Security hardening features:
//! - Bounded HashMap to prevent memory exhaustion attacks
//! - IPv6 /64 subnet normalization to prevent bypass via address rotation
//! - O(1) LRU eviction using VecDeque

use crate::config::{DnsSecurityConfig, RateLimitConfig};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};
use tracing::warn;

/// Normalize an IP address for rate limiting purposes.
/// For IPv6 with subnet rate limiting enabled, maps to /64 subnet.
///
/// An IPv4 client that arrives on a dual-stack listener shows up as
/// `::ffff:a.b.c.d`. Those are turned back into plain IPv4 first: every
/// mapped address has the same first 64 bits, so grouping them by /64 would
/// put all IPv4 clients into one bucket.
/// Also the key of the per-client connection cap, so both count an IPv6
/// client the same way.
pub fn normalize_ip_for_rate_limit(ip: IpAddr, ipv6_subnet: bool) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if ipv6_subnet {
                // Zero out the last 64 bits (interface identifier)
                let segments = v6.segments();
                let normalized = Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    segments[3],
                    0,
                    0,
                    0,
                    0,
                );
                IpAddr::V6(normalized)
            } else {
                ip
            }
        }
    }
}

/// One client's allowance: up to `max_requests` tokens, refilled steadily at
/// `max_requests / window_seconds` per second. Each new connection takes one.
#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// Per-client limit on new proxy connections. (The proxy asks it once per
/// accepted connection, not per request; `max_requests_per_connection`
/// bounds how many requests one connection may carry.)
///
/// Each client has a token bucket, a fixed few dozen bytes. It used to keep
/// one timestamp per connection in the window, up to `max_requests` of them
/// per client: about 1.6 GB at the default limits with every slot in use.
pub struct RateLimiter {
    buckets: HashMap<IpAddr, Bucket>,
    config: RateLimitConfig,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        RateLimiter {
            buckets: HashMap::new(),
            config,
        }
    }

    fn capacity(&self) -> f64 {
        f64::from(self.config.max_requests)
    }

    fn refill_per_second(&self) -> f64 {
        self.capacity() / self.config.window_seconds.max(1) as f64
    }

    /// The tokens in `bucket` at `now`.
    fn level(&self, bucket: &Bucket, now: Instant) -> f64 {
        let refilled =
            now.saturating_duration_since(bucket.updated).as_secs_f64() * self.refill_per_second();
        (bucket.tokens + refilled).min(self.capacity())
    }

    /// Whether a new connection from this IP should be allowed.
    pub fn is_allowed(&mut self, ip: IpAddr) -> bool {
        if !self.config.enabled {
            return true;
        }

        // Normalize IPv6 to /64 subnet if enabled
        let key = normalize_ip_for_rate_limit(ip, self.config.ipv6_subnet_rate_limit);
        let now = Instant::now();

        let bucket = match self.buckets.get(&key) {
            Some(bucket) => *bucket,
            None => {
                if self.buckets.len() >= self.config.max_tracked_ips.max(1) {
                    self.make_room(now);
                }
                Bucket {
                    tokens: self.capacity(),
                    updated: now,
                }
            }
        };
        let tokens = self.level(&bucket, now);
        let allowed = tokens >= 1.0;
        self.buckets.insert(
            key,
            Bucket {
                tokens: if allowed { tokens - 1.0 } else { tokens },
                updated: now,
            },
        );
        allowed
    }

    /// Free slots when the table is full. Clients whose bucket has refilled
    /// carry no state and go first. If that is not enough, the clients with
    /// the most tokens left go next — those that have used the least of
    /// their allowance.
    ///
    /// Eviction used to be in first-seen order, so a client that had used up
    /// its allowance was forgotten, and started afresh, after
    /// `max_tracked_ips` new addresses showed up. Now an address that made
    /// one connection is dropped long before a throttled one. A tenth of the
    /// table is freed at a time, so the full scan runs once per that many
    /// new clients rather than for each.
    fn make_room(&mut self, now: Instant) {
        let max = self.config.max_tracked_ips.max(1);
        let target = max - (max / 10).max(1);
        let capacity = self.capacity();
        let mut levels: Vec<(f64, IpAddr)> = self
            .buckets
            .iter()
            .map(|(ip, bucket)| (self.level(bucket, now), *ip))
            .collect();
        levels.retain(|(level, ip)| {
            let full = *level >= capacity;
            if full {
                self.buckets.remove(ip);
            }
            !full
        });
        if self.buckets.len() > target {
            let excess = self.buckets.len() - target;
            // Most tokens first.
            levels.select_nth_unstable_by(excess - 1, |a, b| b.0.total_cmp(&a.0));
            for (_, ip) in &levels[..excess] {
                self.buckets.remove(ip);
            }
            // Clients that were still being limited are being forgotten:
            // an attack from many addresses, or max_tracked_ips is too low.
            warn!(
                max_tracked_ips = max,
                evicted = excess,
                "HTTP rate limiter is full; forgot the clients that used the least of their allowance"
            );
        }
    }

    /// Forget clients whose bucket has refilled: they hold no state.
    pub fn cleanup(&mut self) {
        let now = Instant::now();
        let capacity = self.capacity();
        let levels: Vec<(IpAddr, f64)> = self
            .buckets
            .iter()
            .map(|(ip, bucket)| (*ip, self.level(bucket, now)))
            .collect();
        for (ip, level) in levels {
            if level >= capacity {
                self.buckets.remove(&ip);
            }
        }
    }

    /// Get current number of tracked IPs (for monitoring)
    #[allow(dead_code)]
    pub fn tracked_ip_count(&self) -> usize {
        self.buckets.len()
    }
}

/// DNS-specific rate limiter (queries per second)
pub struct DnsRateLimiter {
    queries: HashMap<IpAddr, (u32, Instant)>, // (count, window_start)
    /// Track insertion order for LRU eviction (O(1) front removal)
    insertion_order: VecDeque<IpAddr>,
    config: DnsSecurityConfig,
    /// When the "at capacity" warning was last written, and how many times
    /// it has been left out since: it is caused by new source addresses, so
    /// a flood of them would otherwise write one line each.
    capacity_warned: Option<(Instant, u64)>,
}

impl DnsRateLimiter {
    pub fn new(config: DnsSecurityConfig) -> Self {
        DnsRateLimiter {
            queries: HashMap::new(),
            insertion_order: VecDeque::new(),
            config,
            capacity_warned: None,
        }
    }

    pub fn is_allowed(&mut self, ip: IpAddr) -> bool {
        if !self.config.rate_limit_enabled {
            return true;
        }

        // Normalize IPv6 to /64 subnet if enabled
        let key = normalize_ip_for_rate_limit(ip, self.config.ipv6_subnet_rate_limit);

        let now = Instant::now();

        // Evict oldest entries if we're at capacity and this is a new IP
        if !self.queries.contains_key(&key) {
            self.evict_if_needed();
            self.insertion_order.push_back(key);
        }

        let entry = self.queries.entry(key).or_insert((0, now));

        // Reset window every second
        if now.saturating_duration_since(entry.1) > Duration::from_secs(1) {
            *entry = (1, now);
            return true;
        }

        entry.0 += 1;
        entry.0 <= self.config.max_qps
    }

    /// Evict oldest entries if at capacity (O(1) using VecDeque)
    fn evict_if_needed(&mut self) {
        if self.queries.len() >= self.config.max_tracked_ips {
            // Security alert: DNS rate limiter at capacity
            // This could indicate a distributed attack or need to increase max_tracked_ips
            // At most once a minute, with how many were left out.
            let now = Instant::now();
            match &mut self.capacity_warned {
                Some((at, left_out))
                    if now.saturating_duration_since(*at) < Duration::from_secs(60) =>
                {
                    *left_out += 1;
                }
                warned => {
                    let suppressed = warned.map_or(0, |(_, left_out)| left_out);
                    *warned = Some((now, 0));
                    warn!(
                        tracked_ips = self.config.max_tracked_ips,
                        suppressed, "DNS rate limiter at capacity, evicting oldest entries"
                    );
                }
            }
        }
        while self.queries.len() >= self.config.max_tracked_ips {
            if let Some(oldest_ip) = self.insertion_order.pop_front() {
                self.queries.remove(&oldest_ip);
            } else {
                break;
            }
        }
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.queries.retain(|_, (_, window_start)| {
            now.saturating_duration_since(*window_start) <= Duration::from_secs(5)
        });

        // Also clean up insertion_order
        self.insertion_order
            .retain(|ip| self.queries.contains_key(ip));
    }

    /// Get current number of tracked IPs (for monitoring)
    #[allow(dead_code)]
    pub fn tracked_ip_count(&self) -> usize {
        self.queries.len()
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    fn test_config() -> RateLimitConfig {
        RateLimitConfig {
            enabled: true,
            max_requests: 5,
            window_seconds: 60,
            max_tracked_ips: 100000,
            ipv6_subnet_rate_limit: true,
        }
    }

    #[test]
    fn test_rate_limiter_allows_under_limit() {
        let mut config = test_config();
        config.max_requests = 5;
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();

        for _ in 0..5 {
            assert!(limiter.is_allowed(ip));
        }
    }

    #[test]
    fn test_rate_limiter_blocks_over_limit() {
        let mut config = test_config();
        config.max_requests = 3;
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();

        for _ in 0..3 {
            assert!(limiter.is_allowed(ip));
        }

        assert!(!limiter.is_allowed(ip));
    }

    #[test]
    fn test_rate_limiter_disabled() {
        let mut config = test_config();
        config.enabled = false;
        config.max_requests = 1;
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();

        for _ in 0..100 {
            assert!(limiter.is_allowed(ip));
        }
    }

    #[test]
    fn test_rate_limiter_separate_ips() {
        let mut config = test_config();
        config.max_requests = 2;
        let mut limiter = RateLimiter::new(config);
        let ip1: IpAddr = "192.168.1.100".parse().unwrap();
        let ip2: IpAddr = "192.168.1.101".parse().unwrap();

        assert!(limiter.is_allowed(ip1));
        assert!(limiter.is_allowed(ip1));
        assert!(!limiter.is_allowed(ip1)); // blocked

        assert!(limiter.is_allowed(ip2));
        assert!(limiter.is_allowed(ip2));
        assert!(!limiter.is_allowed(ip2)); // blocked
    }

    #[test]
    fn test_rate_limiter_cleanup() {
        let config = test_config();
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();

        assert!(limiter.is_allowed(ip));
        assert!(!limiter.buckets.is_empty());

        limiter.cleanup();
        // The bucket has not refilled yet, so the client is still tracked.
        assert!(!limiter.buckets.is_empty());

        // Once it has, there is nothing to remember.
        limiter.buckets.get_mut(&ip).unwrap().updated -= Duration::from_secs(61);
        limiter.cleanup();
        assert!(limiter.buckets.is_empty());
    }

    #[test]
    fn the_allowance_refills_over_the_window() {
        let mut config = test_config();
        config.max_requests = 10;
        config.window_seconds = 10;
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();
        for _ in 0..10 {
            assert!(limiter.is_allowed(ip));
        }
        assert!(!limiter.is_allowed(ip));
        // 10 per 10 seconds: a token comes back every second. Move the
        // bucket's clock back 1.5 s rather than sleeping: a sleep can run
        // long on a busy machine (it did on macOS CI) and refill two.
        limiter.buckets.get_mut(&ip).unwrap().updated -= Duration::from_millis(1500);
        assert!(limiter.is_allowed(ip));
        assert!(!limiter.is_allowed(ip));
    }

    #[test]
    fn test_rate_limiter_ipv6_subnet_grouping() {
        // Test that IPv6 addresses in same /64 share rate limit
        let mut config = test_config();
        config.max_requests = 2;
        config.ipv6_subnet_rate_limit = true;
        let mut limiter = RateLimiter::new(config);

        // These are in the same /64 subnet (2001:db8:1234:5678::/64)
        let ip1: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:1234:5678::2".parse().unwrap();
        let ip3: IpAddr = "2001:db8:1234:5678:aaaa:bbbb:cccc:dddd".parse().unwrap();

        assert!(limiter.is_allowed(ip1)); // Count: 1
        assert!(limiter.is_allowed(ip2)); // Count: 2 (same /64)
        assert!(!limiter.is_allowed(ip3)); // Blocked (same /64, limit reached)

        // Different /64 should have separate limit
        let ip4: IpAddr = "2001:db8:1234:9999::1".parse().unwrap();
        assert!(limiter.is_allowed(ip4)); // Different /64, allowed
    }

    #[test]
    fn test_rate_limiter_ipv6_subnet_disabled() {
        // Test that disabling subnet grouping treats each IPv6 separately
        let mut config = test_config();
        config.max_requests = 1;
        config.ipv6_subnet_rate_limit = false;
        let mut limiter = RateLimiter::new(config);

        let ip1: IpAddr = "2001:db8::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8::2".parse().unwrap();

        assert!(limiter.is_allowed(ip1));
        assert!(!limiter.is_allowed(ip1)); // blocked

        assert!(limiter.is_allowed(ip2)); // Different IP, allowed
    }

    #[test]
    fn test_rate_limiter_max_tracked_ips() {
        let mut config = test_config();
        config.max_requests = 100;
        config.max_tracked_ips = 3; // Only track 3 IPs
        let mut limiter = RateLimiter::new(config);

        for i in 1..=10u8 {
            assert!(limiter.is_allowed(IpAddr::from([10, 0, 0, i])));
            assert!(limiter.tracked_ip_count() <= 3);
        }
    }

    /// Regression: eviction was in first-seen order, so a client that had
    /// used up its allowance started afresh once `max_tracked_ips` other
    /// addresses had connected.
    #[test]
    fn new_addresses_do_not_reset_a_throttled_client() {
        let mut config = test_config();
        config.max_requests = 5;
        config.max_tracked_ips = 20;
        let mut limiter = RateLimiter::new(config);
        let throttled: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..5 {
            assert!(limiter.is_allowed(throttled));
        }
        assert!(!limiter.is_allowed(throttled));

        for i in 0..1000u16 {
            let [hi, lo] = i.to_be_bytes();
            assert!(limiter.is_allowed(IpAddr::from([172, 16, hi, lo])));
            assert!(limiter.tracked_ip_count() <= 20);
        }
        assert!(!limiter.is_allowed(throttled));
    }

    #[test]
    fn test_rate_limiter_exact_limit() {
        let mut config = test_config();
        config.max_requests = 1;
        let mut limiter = RateLimiter::new(config);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        assert!(limiter.is_allowed(ip)); // First request allowed
        assert!(!limiter.is_allowed(ip)); // Second blocked
    }

    // DNS Rate Limiter tests
    #[test]
    fn test_dns_rate_limiter_allows() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 10;
        let mut limiter = DnsRateLimiter::new(config);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        for _ in 0..10 {
            assert!(limiter.is_allowed(ip));
        }
    }

    #[test]
    fn test_dns_rate_limiter_blocks() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 2;
        let mut limiter = DnsRateLimiter::new(config);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        assert!(limiter.is_allowed(ip));
        assert!(limiter.is_allowed(ip));
        assert!(!limiter.is_allowed(ip));
    }

    #[test]
    fn test_dns_rate_limiter_disabled() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = false;
        config.max_qps = 1;
        let mut limiter = DnsRateLimiter::new(config);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        for _ in 0..100 {
            assert!(limiter.is_allowed(ip));
        }
    }

    #[test]
    fn test_dns_rate_limiter_cleanup() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 10;
        let mut limiter = DnsRateLimiter::new(config);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        assert!(limiter.is_allowed(ip));
        limiter.cleanup();
        // Entry may or may not exist depending on timing
    }

    #[test]
    fn test_dns_rate_limiter_multiple_ips() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 1;
        let mut limiter = DnsRateLimiter::new(config);
        let ip1: IpAddr = "192.168.1.1".parse().unwrap();
        let ip2: IpAddr = "192.168.1.2".parse().unwrap();

        assert!(limiter.is_allowed(ip1));
        assert!(!limiter.is_allowed(ip1)); // blocked

        assert!(limiter.is_allowed(ip2)); // Different IP, allowed
        assert!(!limiter.is_allowed(ip2)); // blocked
    }

    #[test]
    fn test_dns_rate_limiter_window_reset() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 2;
        let mut limiter = DnsRateLimiter::new(config);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        // Make queries to hit limit
        assert!(limiter.is_allowed(ip));
        assert!(limiter.is_allowed(ip));
        assert!(!limiter.is_allowed(ip)); // blocked

        // Wait for window to reset (1+ second)
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // Window should be reset, allowing queries again
        assert!(limiter.is_allowed(ip));
    }

    #[test]
    fn test_dns_rate_limiter_ipv6_subnet() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 2;
        config.ipv6_subnet_rate_limit = true;
        let mut limiter = DnsRateLimiter::new(config);

        // Same /64 subnet
        let ip1: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:abcd:1234::ffff".parse().unwrap();

        assert!(limiter.is_allowed(ip1));
        assert!(limiter.is_allowed(ip2)); // Same /64, counts together
        assert!(!limiter.is_allowed(ip1)); // Blocked
    }

    #[test]
    fn test_dns_rate_limiter_max_tracked_ips() {
        let mut config = DnsSecurityConfig::default();
        config.rate_limit_enabled = true;
        config.max_qps = 100;
        config.max_tracked_ips = 2;
        let mut limiter = DnsRateLimiter::new(config);

        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();

        assert!(limiter.is_allowed(ip1));
        assert!(limiter.is_allowed(ip2));
        assert_eq!(limiter.tracked_ip_count(), 2);

        // Adding 3rd should evict oldest
        assert!(limiter.is_allowed(ip3));
        assert_eq!(limiter.tracked_ip_count(), 2);
    }

    #[test]
    fn ipv4_mapped_addresses_are_limited_per_ipv4_client() {
        let a: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let b: IpAddr = "::ffff:192.0.2.2".parse().unwrap();
        let plain_a: IpAddr = "192.0.2.1".parse().unwrap();

        for subnet in [true, false] {
            assert_eq!(normalize_ip_for_rate_limit(a, subnet), plain_a);
            assert_ne!(
                normalize_ip_for_rate_limit(a, subnet),
                normalize_ip_for_rate_limit(b, subnet)
            );
        }

        // One client using up its budget must not lock out another, and the
        // mapped and plain forms of one address share a budget.
        let mut limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            max_requests: 2,
            window_seconds: 60,
            ipv6_subnet_rate_limit: true,
            ..Default::default()
        });
        assert!(limiter.is_allowed(a));
        assert!(limiter.is_allowed(plain_a));
        assert!(!limiter.is_allowed(a));
        assert!(limiter.is_allowed(b));
    }

    #[test]
    fn test_normalize_ip_for_rate_limit() {
        // IPv4 should pass through unchanged
        let ipv4: IpAddr = "192.168.1.1".parse().unwrap();
        assert_eq!(normalize_ip_for_rate_limit(ipv4, true), ipv4);
        assert_eq!(normalize_ip_for_rate_limit(ipv4, false), ipv4);

        // IPv6 with subnet enabled should normalize to /64
        let ipv6: IpAddr = "2001:db8:1234:5678:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let expected: IpAddr = "2001:db8:1234:5678::".parse().unwrap();
        assert_eq!(normalize_ip_for_rate_limit(ipv6, true), expected);

        // IPv6 with subnet disabled should pass through
        assert_eq!(normalize_ip_for_rate_limit(ipv6, false), ipv6);
    }
}
