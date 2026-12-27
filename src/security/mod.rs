//! Security module for SSRF prevention, rate limiting, and access control.

mod ip_filter;
mod rate_limiter;

pub use ip_filter::{
    check_blocked_host_entry, is_blocked_target, is_private_ip, is_source_ip_allowed, normalize_ip,
    parse_allowlist_entry, refresh_local_addresses, resolved_addrs_blocked, split_host_port,
};
pub use rate_limiter::{normalize_ip_for_rate_limit, DnsRateLimiter, RateLimiter};
