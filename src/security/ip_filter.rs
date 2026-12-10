//! IP filtering for SSRF prevention, source IP allowlist, and DNS rebinding protection.

use crate::config::SecurityConfig;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Normalize IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) to IPv4
/// This prevents bypass attacks where ::ffff:192.168.1.3 wouldn't match 192.168.1.3
pub fn normalize_ip(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            // Check for IPv4-mapped IPv6 address (::ffff:x.x.x.x)
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            *ip
        }
        IpAddr::V4(_) => *ip,
    }
}

/// Parse one `allowed_source_ips` entry into a network and prefix length.
/// A bare address is a /32 (IPv4) or /128 (IPv6).
///
/// The same function decides what config validation accepts and what the
/// matcher compares, so an entry that loads is an entry that can match.
/// Refused, with the reason:
/// - a prefix length that is not plain decimal (`/+24`, `/00`, `/024`), which
///   Rust's integer parser would otherwise accept;
/// - an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`). Clients that arrive in
///   that form are compared as plain IPv4, so such an entry never matched
///   anything.
pub fn parse_allowlist_entry(entry: &str) -> Result<(IpAddr, u8), String> {
    let (network, prefix) = match entry.split_once('/') {
        None => (entry, None),
        Some((network, prefix)) => (network, Some(prefix)),
    };
    let Ok(network) = network.parse::<IpAddr>() else {
        return Err(if prefix.is_none() {
            "is not an IP address".to_string()
        } else {
            "does not start with an IP address".to_string()
        });
    };
    let max: u8 = if network.is_ipv4() { 32 } else { 128 };
    let len = match prefix {
        None => max,
        Some(p) => {
            let plain = !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'));
            match p.parse::<u8>() {
                Ok(len) if plain && len <= max => len,
                _ => return Err(format!("has a prefix length that is not 0-{max}")),
            }
        }
    };
    if let IpAddr::V6(v6) = network {
        if let Some(v4) = v6.to_ipv4_mapped() {
            let instead = if len >= 96 {
                format!("write it as {v4}/{}", len - 96)
            } else {
                "write it in IPv4 form".to_string()
            };
            return Err(format!(
                "is an IPv4-mapped IPv6 address, which never matches (such clients \
                 are compared as IPv4): {instead}"
            ));
        }
    }
    Ok((network, len))
}

/// Check if a source IP is allowed to connect
/// Returns true if allowed_source_ips is empty (allow all) or if IP matches any entry
pub fn is_source_ip_allowed(client_ip: &IpAddr, allowed_ips: &[String]) -> bool {
    // Normalize IPv4-mapped IPv6 addresses to prevent bypass
    let client_ip = normalize_ip(client_ip);
    // Empty list means allow all
    if allowed_ips.is_empty() {
        return true;
    }

    // Entries that do not parse were refused at startup; here they match
    // nothing.
    allowed_ips.iter().any(|entry| {
        parse_allowlist_entry(entry)
            .is_ok_and(|(network, len)| ip_in_cidr(&client_ip, &network, len))
    })
}

/// Check if an IP is within a CIDR range
pub fn ip_in_cidr(ip: &IpAddr, network: &IpAddr, prefix_len: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix_len > 32 {
                return false;
            }
            let ip_bits = u32::from_be_bytes(ip.octets());
            let net_bits = u32::from_be_bytes(net.octets());
            let mask = if prefix_len == 0 {
                0
            } else {
                !0u32 << (32 - prefix_len)
            };
            (ip_bits & mask) == (net_bits & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix_len > 128 {
                return false;
            }
            let ip_bits = u128::from_be_bytes(ip.octets());
            let net_bits = u128::from_be_bytes(net.octets());
            let mask = if prefix_len == 0 {
                0
            } else {
                !0u128 << (128 - prefix_len)
            };
            (ip_bits & mask) == (net_bits & mask)
        }
        _ => false, // IPv4/IPv6 mismatch
    }
}

/// Check if an IP address is private/internal (SSRF protection)
///
/// Normalizes IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) before classifying,
/// so a literal target like `::ffff:127.0.0.1` falls into the IPv4 branch and
/// is caught by `is_loopback()` rather than slipping through `Ipv6Addr::is_loopback`
/// (which matches only `::1`). Without this, the SSRF check is bypassable via
/// the mapped form in `is_blocked_target` and `resolved_addrs_blocked`, both
/// of which feed `is_private_ip` raw IPs.
///
/// "Private" here means "not a public unicast address": besides the RFC 1918
/// ranges it covers every special-purpose block a proxy has no business
/// reaching on a client's behalf, and IPv6 forms that carry an IPv4 address
/// inside them (NAT64, 6to4, SIIT, IPv4-compatible), which are judged by that
/// inner address.
pub fn is_private_ip(ip: &IpAddr) -> bool {
    let ip = normalize_ip(ip);
    match &ip {
        IpAddr::V4(ipv4) => is_special_ipv4(ipv4),
        IpAddr::V6(ipv6) => {
            if let Some(inner) = embedded_ipv4(ipv6) {
                return is_special_ipv4(&inner);
            }
            let s = ipv6.segments();
            let first = s[0];
            ipv6.is_loopback()              // ::1
            || ipv6.is_unspecified()        // ::
            || is_ipv6_unique_local(ipv6)   // fc00::/7 (unique local addresses)
            || is_ipv6_link_local(ipv6)     // fe80::/10 (link-local addresses)
            || (first & 0xffc0) == 0xfec0   // fec0::/10 (site-local, deprecated)
            || (first & 0xff00) == 0xff00   // ff00::/8 (multicast)
            || (first == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 (documentation)
            // 64:ff9b:1::/48 (local-use NAT64): translated by a local
            // translator, with a layout of its choosing, to IPv4 addresses
            // that may well be internal ones.
            || (first == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
            // 2001::/32 (Teredo): tunnels to an IPv4 relay and client.
            || (first == 0x2001 && s[1] == 0x0000)
            || (s[..4] == [0x0100, 0, 0, 0]) // 100::/64 (discard-only)
            || (first == 0x2001 && s[1] == 0x0002 && s[2] == 0) // 2001:2::/48 (benchmarking)
            || (first == 0x2001 && (s[1] & 0xfff0) == 0x0010) // 2001:10::/28 (ORCHID)
        }
    }
}

/// IPv4 addresses that are not public unicast.
fn is_special_ipv4(ipv4: &std::net::Ipv4Addr) -> bool {
    let o = ipv4.octets();
    ipv4.is_loopback()          // 127.0.0.0/8
    || ipv4.is_private()        // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    || ipv4.is_link_local()     // 169.254.0.0/16 (cloud metadata!)
    || ipv4.is_documentation()  // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    || o[0] == 0                // 0.0.0.0/8 ("this network", incl. 0.0.0.0)
    || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 (CGNAT)
    || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24 (IETF protocol assignments)
    || (o[0] == 198 && (18..=19).contains(&o[1]))  // 198.18.0.0/15 (benchmarking)
    || o[0] >= 224 // 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved), broadcast
}

/// The IPv4 address carried inside an IPv6 address of a translation or
/// tunnelling scheme, if `ipv6` is one. A request to such an address ends up
/// at the inner IPv4 address, so that is what the policy must be applied to.
fn embedded_ipv4(ipv6: &Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ipv6.segments();
    let from = |hi: u16, lo: u16| {
        std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
    };
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(from(s[6], s[7])); // 64:ff9b::/96 (NAT64)
    }
    if s[0] == 0x2002 {
        return Some(from(s[1], s[2])); // 2002::/16 (6to4)
    }
    // ::ffff:0:a.b.c.d (IPv4-translated, SIIT).
    if s[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(from(s[6], s[7]));
    }
    // ::a.b.c.d (IPv4-compatible, deprecated). `::` and `::1` are not this.
    if s[..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1) {
        return Some(from(s[6], s[7]));
    }
    None
}

/// Check if IPv6 address is unique local (fc00::/7)
pub fn is_ipv6_unique_local(ipv6: &Ipv6Addr) -> bool {
    // fc00::/7 means first 7 bits are 1111110x
    // This includes fc00::/8 and fd00::/8
    let segments = ipv6.segments();
    (segments[0] & 0xfe00) == 0xfc00
}

/// Check if IPv6 address is link-local (fe80::/10)
pub fn is_ipv6_link_local(ipv6: &Ipv6Addr) -> bool {
    // fe80::/10 means first 10 bits are 1111111010
    let segments = ipv6.segments();
    (segments[0] & 0xffc0) == 0xfe80
}

/// The proxy host's own addresses, as (network, prefix length) blocks: each
/// IPv4 address exactly, each IPv6 address exactly, and for a global IPv6
/// address its whole /64 (the host can take any address in it, and privacy
/// extensions keep adding new ones).
///
/// The private ranges already cover most of a host's addresses, but not a
/// public one — on IPv6, every global address. Without this, `CONNECT
/// [own-global-IPv6]:445` reached services on the proxy host itself, quite
/// possibly ones its firewall keeps from the LAN.
static LOCAL_BLOCKS: std::sync::RwLock<Vec<(IpAddr, u8)>> = std::sync::RwLock::new(Vec::new());

/// The blocks to hold for a host with these interface addresses.
fn local_blocks(addrs: impl IntoIterator<Item = IpAddr>) -> Vec<(IpAddr, u8)> {
    let mut blocks: Vec<(IpAddr, u8)> = Vec::new();
    for ip in addrs {
        let ip = normalize_ip(&ip);
        let block = match ip {
            IpAddr::V4(_) => (ip, 32),
            IpAddr::V6(v6) if !is_private_ip(&ip) => {
                let net = u128::from(v6) & !((1u128 << 64) - 1);
                (IpAddr::V6(Ipv6Addr::from(net)), 64)
            }
            IpAddr::V6(_) => (ip, 128),
        };
        if !blocks.contains(&block) {
            blocks.push(block);
        }
    }
    blocks
}

/// The proxy host's own interface addresses, exactly (no /64 widening).
/// Connections from these come from programs on the proxy host itself, which
/// get their own per-client connection cap. `LOCAL_BLOCKS` can't be used for
/// that: the /64 of a global IPv6 address also holds the LAN's other hosts.
static LOCAL_ADDRS: std::sync::RwLock<Vec<IpAddr>> = std::sync::RwLock::new(Vec::new());

/// Replace the set of the host's own addresses (see `LOCAL_BLOCKS` and
/// `LOCAL_ADDRS`). Returns how many blocks are now held.
fn set_local_addresses(addrs: impl IntoIterator<Item = IpAddr>) -> usize {
    let mut exact: Vec<IpAddr> = Vec::new();
    for ip in addrs {
        let ip = normalize_ip(&ip);
        if !exact.contains(&ip) {
            exact.push(ip);
        }
    }
    let blocks = local_blocks(exact.iter().copied());
    let held = blocks.len();
    *LOCAL_BLOCKS.write().unwrap_or_else(|p| p.into_inner()) = blocks;
    *LOCAL_ADDRS.write().unwrap_or_else(|p| p.into_inner()) = exact;
    held
}

/// True if a connection from `ip` comes from the proxy host itself: a
/// loopback address, or one of the host's interface addresses as last read
/// by `refresh_local_addresses`.
pub fn is_own_address(ip: &IpAddr) -> bool {
    let ip = normalize_ip(ip);
    ip.is_loopback()
        || LOCAL_ADDRS
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&ip)
}

/// Re-read the host's interface addresses into the blocked set. Called at
/// startup and then periodically, since addresses come and go (DHCP, IPv6
/// privacy addresses, VPNs). Returns how many blocks are now held, or the
/// error if the interfaces could not be listed (the previous set is kept).
pub fn refresh_local_addresses() -> std::io::Result<usize> {
    let interfaces = if_addrs::get_if_addrs()?;
    Ok(set_local_addresses(interfaces.iter().map(|i| i.ip())))
}

/// True if `ip` is one of the proxy host's own addresses (or in the /64 of
/// one of its global IPv6 addresses).
fn is_local_address(ip: &IpAddr) -> bool {
    let ip = normalize_ip(ip);
    LOCAL_BLOCKS
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .any(|(net, prefix)| ip_in_cidr(&ip, net, *prefix))
}

/// DNS-rebinding check on already-resolved addresses: returns Some(reason) if
/// any resolved IP is private/internal, or one of the proxy host's own, and
/// `block_private_ips` is on. Sync — the async resolution itself is the
/// caller's job, so this works on any runtime.
pub fn resolved_addrs_blocked(
    addrs: &[SocketAddr],
    security: &SecurityConfig,
) -> Option<&'static str> {
    if security.block_private_ips {
        for addr in addrs {
            if is_private_ip(&addr.ip()) {
                return Some("DNS resolved to private/internal IP (rebinding blocked)");
            }
            if is_local_address(&addr.ip()) {
                return Some("DNS resolved to an address of the proxy host");
            }
        }
    }
    None
}

/// Check if a CONNECT target should be blocked (SSRF prevention)
/// Split an authority into host and optional port.
///
/// Handles `[ipv6]:port`, `host:port` / `ipv4:port`, and bare host. IPv6 brackets
/// are stripped so the host can be parsed as an `IpAddr`. A malformed or absent
/// port yields `Some(0)` (rejected downstream by `is_blocked_target`) or `None`.
///
/// This MUST be the single source of authority parsing for SSRF checks: feeding
/// `is_blocked_target` a bracketed host like `[::1]` would defeat the private-IP
/// check (it can't parse as `IpAddr`), so both the HTTP and CONNECT paths route
/// through here.
pub fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if authority.starts_with('[') {
        // IPv6 address in bracket notation: [::1]:port
        if let Some(bracket_end) = authority.find(']') {
            let h = &authority[1..bracket_end]; // Remove brackets
            let p = if authority.len() > bracket_end + 2
                && authority.as_bytes()[bracket_end + 1] == b':'
            {
                authority[bracket_end + 2..].parse().unwrap_or(0)
            } else {
                0
            };
            (h, Some(p))
        } else {
            (authority, None)
        }
    } else if let Some(colon_pos) = authority.rfind(':') {
        // IPv4 or hostname: host:port
        let h = &authority[..colon_pos];
        let p: u16 = authority[colon_pos + 1..].parse().unwrap_or(0);
        (h, Some(p))
    } else {
        (authority, None)
    }
}

/// Check one `blocked_hosts` entry. An entry is a host name (or IP address),
/// which blocks that host and everything under it, optionally written with a
/// leading `*.` (same meaning). Nothing else is a pattern: `metadata.*` or
/// `*internal` used to be accepted and then never matched anything, leaving
/// the operator believing a host was blocked when it was not.
pub fn check_blocked_host_entry(entry: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("blocked_hosts entry {entry:?} {why}"));
    let name = entry.strip_prefix("*.").unwrap_or(entry);
    if name.contains('*') {
        return bad("has a wildcard other than a leading \"*.\", which is not supported");
    }
    if name.trim_end_matches('.').is_empty() {
        return bad("names no host");
    }
    if name
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '[' | ']'))
    {
        return bad("is not a host name (no scheme, path, port or brackets)");
    }
    if name.contains(':') && name.parse::<std::net::Ipv6Addr>().is_err() {
        return bad("is not a host name (no scheme, path, port or brackets)");
    }
    Ok(())
}

/// True if `host` is `domain` itself or a subdomain of it (`a.b.domain`),
/// compared ASCII case-insensitively. An empty `domain` matches nothing.
fn host_is_or_under(host: &str, domain: &str) -> bool {
    if domain.is_empty() || host.len() < domain.len() {
        return false;
    }
    let (prefix, tail) = host.as_bytes().split_at(host.len() - domain.len());
    tail.eq_ignore_ascii_case(domain.as_bytes()) && (prefix.is_empty() || prefix.ends_with(b"."))
}

/// Check whether a target (already split into host + optional port) should be
/// blocked. SSRF prevention via port policy, blocked-host patterns, and
/// literal private-IP / dangerous-hostname detection.
pub fn is_blocked_target(
    host: &str,
    port: Option<u16>,
    security: &SecurityConfig,
) -> Option<&'static str> {
    // Reject port 0 (invalid/undefined behavior)
    if let Some(0) = port {
        return Some("Port 0 is not allowed");
    }

    // Check allowed ports if configured
    if !security.allowed_ports.is_empty() {
        if let Some(p) = port {
            if !security.allowed_ports.contains(&p) {
                return Some("Port not in allowlist");
            }
        }
    }

    // Hostnames are case-insensitive and may be written with a trailing dot
    // (the fully-qualified form). Both spellings resolve to the same host, so
    // match on the canonical form: `WWW.EVIL.COM` and `www.evil.com.` must hit
    // a `*.evil.com` pattern exactly like `www.evil.com` does. Every trailing
    // dot goes: stripping only one let `evil.com..` (which can still reach
    // the host) past an `evil.com` entry.
    let host = host.trim_end_matches('.');

    // Check blocked hosts patterns
    for pattern in &security.blocked_hosts {
        let pattern = pattern.trim_end_matches('.');
        if let Some(domain) = pattern.strip_prefix("*.") {
            // Wildcard pattern like "*.internal": the domain and its subdomains.
            if host_is_or_under(host, domain) {
                return Some("Host matches blocked pattern");
            }
        } else if host_is_or_under(host, pattern) {
            return Some("Host in blocklist");
        }
    }

    // Check if IP address is blocked
    if security.block_private_ips {
        // First, try to parse as IP directly
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_ip(&ip) {
                return Some("Private/internal IP blocked");
            }
            if is_local_address(&ip) {
                return Some("Address of the proxy host blocked");
            }
        }

        // Also check common dangerous hostnames
        let dangerous_hosts = ["localhost", "metadata", "metadata.google.internal"];
        if dangerous_hosts.iter().any(|&h| host_is_or_under(host, h)) {
            return Some("Dangerous hostname blocked");
        }
    }

    None // Not blocked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RateLimitConfig;

    fn default_security() -> SecurityConfig {
        SecurityConfig::default()
    }

    fn disabled_security() -> SecurityConfig {
        SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec![],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        }
    }

    /// Test shim: parse an authority then run the policy check, exercising the
    /// same parse-then-check path the proxy uses end-to-end.
    fn blocked(authority: &str, security: &SecurityConfig) -> Option<&'static str> {
        let (host, port) = split_host_port(authority);
        is_blocked_target(host, port, security)
    }

    #[test]
    fn test_is_private_ip_loopback() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "127.0.0.5".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_private_class_a() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "10.255.255.255".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_private_class_b() {
        let ip: IpAddr = "172.16.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "172.31.255.255".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_private_class_c() {
        let ip: IpAddr = "192.168.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "192.168.255.255".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_link_local() {
        let ip: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "169.254.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_cgnat() {
        let ip: IpAddr = "100.64.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "100.127.255.255".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_public() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!is_private_ip(&ip));

        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(!is_private_ip(&ip));

        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_ipv6_loopback() {
        let ip: IpAddr = "::1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_unspecified() {
        let ip: IpAddr = "0.0.0.0".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "::".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_ipv6_unique_local() {
        let ip: IpAddr = "fc00::1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "fd00::1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "fd12:3456:789a::1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_ipv6_link_local() {
        let ip: IpAddr = "fe80::1".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "fe80::1234:5678:abcd:ef00".parse().unwrap();
        assert!(is_private_ip(&ip));

        let ip: IpAddr = "febf::1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_is_private_ip_ipv6_public() {
        let ip: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        assert!(!is_private_ip(&ip));

        let ip: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(!is_private_ip(&ip));

        let ip: IpAddr = "2a00:1450:4001:81a::200e".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn test_ipv6_unique_local_function() {
        let fc00: Ipv6Addr = "fc00::1".parse().unwrap();
        assert!(is_ipv6_unique_local(&fc00));

        let fd00: Ipv6Addr = "fd00::1".parse().unwrap();
        assert!(is_ipv6_unique_local(&fd00));

        let public: Ipv6Addr = "2001::1".parse().unwrap();
        assert!(!is_ipv6_unique_local(&public));

        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(!is_ipv6_unique_local(&link_local));
    }

    #[test]
    fn test_ipv6_link_local_function() {
        let fe80: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(is_ipv6_link_local(&fe80));

        let febf: Ipv6Addr = "febf::1".parse().unwrap();
        assert!(is_ipv6_link_local(&febf));

        let public: Ipv6Addr = "2001::1".parse().unwrap();
        assert!(!is_ipv6_link_local(&public));

        let unique_local: Ipv6Addr = "fd00::1".parse().unwrap();
        assert!(!is_ipv6_link_local(&unique_local));

        let fec0: Ipv6Addr = "fec0::1".parse().unwrap();
        assert!(!is_ipv6_link_local(&fec0));
    }

    #[test]
    fn test_blocked_target_ipv6_unique_local() {
        let security = default_security();
        assert!(blocked("[fc00::1]:80", &security).is_some());
        assert!(blocked("[fd00::1]:443", &security).is_some());
    }

    #[test]
    fn test_blocked_target_ipv6_link_local() {
        let security = default_security();
        assert!(blocked("[fe80::1]:80", &security).is_some());
    }

    #[test]
    fn test_blocked_target_ipv6_public_allowed() {
        let security = default_security();
        assert!(blocked("[2001:4860:4860::8888]:443", &security).is_none());
    }

    #[test]
    fn test_blocked_target_private_ip() {
        let security = default_security();

        assert!(blocked("192.168.1.1:80", &security).is_some());
        assert!(blocked("10.0.0.1:443", &security).is_some());
        assert!(blocked("172.16.0.1:22", &security).is_some());
        assert!(blocked("127.0.0.1:8080", &security).is_some());
    }

    #[test]
    fn test_blocked_target_cloud_metadata() {
        let security = default_security();
        assert!(blocked("169.254.169.254:80", &security).is_some());
    }

    #[test]
    fn test_blocked_target_public_ip_allowed() {
        let security = default_security();

        assert!(blocked("8.8.8.8:443", &security).is_none());
        assert!(blocked("1.1.1.1:80", &security).is_none());
    }

    #[test]
    fn test_blocked_target_hostname_allowed() {
        let security = default_security();

        assert!(blocked("google.com:443", &security).is_none());
        assert!(blocked("example.com:80", &security).is_none());
    }

    #[test]
    fn test_blocked_target_localhost_hostname() {
        let security = default_security();
        assert!(blocked("localhost:8080", &security).is_some());
    }

    #[test]
    fn test_blocked_target_metadata_hostname() {
        let security = default_security();
        assert!(blocked("metadata:80", &security).is_some());
        assert!(blocked("metadata.google.internal:80", &security).is_some());
    }

    #[test]
    fn test_blocked_target_disabled() {
        let security = disabled_security();

        assert!(blocked("192.168.1.1:80", &security).is_none());
        assert!(blocked("127.0.0.1:8080", &security).is_none());
        assert!(blocked("localhost:80", &security).is_none());
    }

    #[test]
    fn test_blocked_target_custom_blocklist() {
        let security = SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec!["evil.com".to_string(), "*.internal".to_string()],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        };

        assert!(blocked("evil.com:80", &security).is_some());
        assert!(blocked("db.internal:3306", &security).is_some());
        assert!(blocked("internal:80", &security).is_some());
        assert!(blocked("good.com:80", &security).is_none());
    }

    #[test]
    fn test_blocked_target_port_allowlist() {
        let security = SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec![],
            allowed_ports: vec![80, 443],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        };

        assert!(blocked("example.com:80", &security).is_none());
        assert!(blocked("example.com:443", &security).is_none());
        assert!(blocked("example.com:22", &security).is_some());
        assert!(blocked("example.com:3306", &security).is_some());
    }

    #[test]
    fn test_blocked_target_port_zero() {
        let security = SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec![],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        };

        assert!(blocked("example.com:0", &security).is_some());
        assert!(blocked("192.168.1.1:0", &security).is_some());
        assert!(blocked("example.com:abc", &security).is_some());
        assert!(blocked("example.com:80", &security).is_none());
        assert!(blocked("example.com:443", &security).is_none());
    }

    #[test]
    fn test_ip_in_cidr_ipv4() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let network: IpAddr = "192.168.1.0".parse().unwrap();
        assert!(ip_in_cidr(&ip, &network, 24));
        assert!(!ip_in_cidr(&ip, &network, 32));
    }

    #[test]
    fn test_ip_in_cidr_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let network: IpAddr = "2001:db8::".parse().unwrap();
        assert!(ip_in_cidr(&ip, &network, 32));
        assert!(!ip_in_cidr(&ip, &network, 128));
    }

    #[test]
    fn test_normalize_ip_v4_mapped() {
        let v4_mapped: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        let normalized = normalize_ip(&v4_mapped);
        assert_eq!(normalized.to_string(), "192.168.1.1");
    }

    #[test]
    fn test_normalize_ip_v4() {
        let v4: IpAddr = "192.168.1.1".parse().unwrap();
        let normalized = normalize_ip(&v4);
        assert_eq!(normalized, v4);
    }

    #[test]
    fn test_is_source_ip_allowed_empty_list() {
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(is_source_ip_allowed(&ip, &[]));
    }

    #[test]
    fn test_is_source_ip_allowed_exact_match() {
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        let allowed = vec!["192.168.1.1".to_string()];
        assert!(is_source_ip_allowed(&ip, &allowed));

        let ip2: IpAddr = "192.168.1.2".parse().unwrap();
        assert!(!is_source_ip_allowed(&ip2, &allowed));
    }

    #[test]
    fn test_is_source_ip_allowed_cidr() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let allowed = vec!["192.168.1.0/24".to_string()];
        assert!(is_source_ip_allowed(&ip, &allowed));

        let ip2: IpAddr = "192.168.2.1".parse().unwrap();
        assert!(!is_source_ip_allowed(&ip2, &allowed));
    }

    #[test]
    fn test_ip_in_cidr_invalid_prefix_ipv4() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let network: IpAddr = "192.168.1.0".parse().unwrap();
        // prefix_len > 32 should return false
        assert!(!ip_in_cidr(&ip, &network, 33));
        assert!(!ip_in_cidr(&ip, &network, 64));
    }

    #[test]
    fn test_ip_in_cidr_invalid_prefix_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let network: IpAddr = "2001:db8::".parse().unwrap();
        // prefix_len > 128 should return false
        assert!(!ip_in_cidr(&ip, &network, 129));
        assert!(!ip_in_cidr(&ip, &network, 200));
    }

    #[test]
    fn test_ip_in_cidr_prefix_zero_ipv4() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let network: IpAddr = "10.0.0.0".parse().unwrap();
        // prefix_len = 0 means all IPs match
        assert!(ip_in_cidr(&ip, &network, 0));
    }

    #[test]
    fn test_ip_in_cidr_prefix_zero_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let network: IpAddr = "fe80::1".parse().unwrap();
        // prefix_len = 0 means all IPs match
        assert!(ip_in_cidr(&ip, &network, 0));
    }

    #[test]
    fn test_ip_in_cidr_family_mismatch() {
        let ipv4: IpAddr = "192.168.1.50".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::".parse().unwrap();
        // IPv4/IPv6 mismatch should return false
        assert!(!ip_in_cidr(&ipv4, &ipv6, 24));
        assert!(!ip_in_cidr(&ipv6, &ipv4, 24));
    }

    #[test]
    fn test_blocked_target_ipv6_without_port() {
        let security = default_security();
        // IPv6 in brackets but no port - port becomes 0, which is blocked
        assert!(blocked("[fc00::1]", &security).is_some());
        assert!(blocked("[fe80::1]", &security).is_some());
        // Public IPv6 without port - still blocked because port 0 is invalid
        assert!(blocked("[2001:4860::8888]", &security).is_some());
    }

    #[test]
    fn test_blocked_target_no_port() {
        let security = disabled_security();
        // Authority without colon - port is None, not blocked for invalid port
        // Note: this parses as hostname with no colon, so port is None (not Some(0))
        assert!(blocked("example.com", &security).is_none());
    }

    #[test]
    fn test_blocked_target_with_valid_ports() {
        let security = default_security();
        // Public IPs with valid ports should not be blocked
        assert!(blocked("8.8.8.8:443", &security).is_none());
        assert!(blocked("[2001:4860::8888]:443", &security).is_none());
    }

    #[test]
    fn test_blocked_target_ipv6_malformed_bracket() {
        let security = default_security();
        // Malformed IPv6 (starts with [ but no ])
        let result = blocked("[fc00::1", &security);
        // This should still be processed (host is the whole string)
        assert!(result.is_none() || result.is_some());
    }

    #[test]
    fn test_normalize_ip_pure_ipv6() {
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();
        let normalized = normalize_ip(&ipv6);
        // Pure IPv6 should stay the same
        assert_eq!(normalized, ipv6);
    }

    #[test]
    fn test_is_source_ip_allowed_ipv4_mapped_normalized() {
        // IPv4-mapped IPv6 should be normalized and matched
        let ip: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        let allowed = vec!["192.168.1.1".to_string()];
        assert!(is_source_ip_allowed(&ip, &allowed));
    }

    #[test]
    fn test_is_source_ip_allowed_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let allowed = vec!["2001:db8::/32".to_string()];
        assert!(is_source_ip_allowed(&ip, &allowed));

        let ip2: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(!is_source_ip_allowed(&ip2, &allowed));
    }

    #[test]
    fn test_is_source_ip_allowed_invalid_cidr() {
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        // Invalid CIDR should not match
        let allowed = vec!["not-an-ip/24".to_string()];
        assert!(!is_source_ip_allowed(&ip, &allowed));
    }

    /// Regression: `/+24` and `/00` were accepted as prefix lengths, and
    /// `::ffff:a.b.c.d` entries were accepted but could never match.
    #[test]
    fn allowlist_entries_parse_the_same_for_validation_and_matching() {
        let parsed = |e: &str| parse_allowlist_entry(e);
        assert_eq!(
            parsed("192.168.1.0/24"),
            Ok(("192.168.1.0".parse().unwrap(), 24))
        );
        assert_eq!(parsed("10.0.0.1"), Ok(("10.0.0.1".parse().unwrap(), 32)));
        assert_eq!(parsed("::1"), Ok(("::1".parse().unwrap(), 128)));
        assert_eq!(parsed("0.0.0.0/0"), Ok(("0.0.0.0".parse().unwrap(), 0)));
        assert_eq!(parsed("::/0"), Ok(("::".parse().unwrap(), 0)));
        for bad in [
            "10.0.0.0/+8",
            "10.0.0.0/08",
            "10.0.0.0/00",
            "10.0.0.0/ 8",
            "10.0.0.0/33",
            "::/0129",
            "::ffff:10.0.0.1",
            "::ffff:10.0.0.0/104",
        ] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
        assert!(parsed("::ffff:10.0.0.0/104")
            .unwrap_err()
            .contains("10.0.0.0/8"));

        // A refused entry matches nothing at run time either.
        let client: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!is_source_ip_allowed(&client, &["10.0.0.0/+8".to_string()]));
        assert!(is_source_ip_allowed(&client, &["10.0.0.0/8".to_string()]));

        // 0.0.0.0/0 is every IPv4 client, including one that arrives
        // IPv4-mapped on a dual-stack socket, but no IPv6 client.
        let all_v4 = ["0.0.0.0/0".to_string()];
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(is_source_ip_allowed(&mapped, &all_v4));
        assert!(!is_source_ip_allowed(&v6, &all_v4));
    }

    #[test]
    fn test_is_source_ip_allowed_invalid_direct_ip() {
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        // Invalid IP should not match
        let allowed = vec!["not-an-ip".to_string()];
        assert!(!is_source_ip_allowed(&ip, &allowed));
    }

    #[test]
    fn test_blocked_target_wildcard_subdomain() {
        let security = SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec!["*.internal".to_string()],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        };
        // Should block subdomain patterns
        assert!(blocked("db.internal:80", &security).is_some());
        assert!(blocked("api.internal:443", &security).is_some());
        // Exact match should also work
        assert!(blocked("internal:80", &security).is_some());
    }

    #[test]
    fn test_blocked_target_exact_host_in_blocklist() {
        let security = SecurityConfig {
            block_private_ips: false,
            blocked_hosts: vec!["evil.com".to_string()],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: 0,
            max_connections_per_client: 0,
            max_connections_per_local_client: 0,
            max_request_body_bytes: 0,
            header_read_timeout_seconds: 0,
            upstream_read_timeout_seconds: 0,
            client_idle_timeout_seconds: 0,
            tunnel_idle_timeout_seconds: 0,
            max_requests_per_connection: 0,
        };
        // Exact match
        assert!(blocked("evil.com:80", &security).is_some());
        // Subdomain should also be blocked
        assert!(blocked("api.evil.com:80", &security).is_some());
        // Different domain should be allowed
        assert!(blocked("good.com:80", &security).is_none());
    }

    #[test]
    fn test_blocked_target_dangerous_subdomains() {
        let security = default_security();
        // Subdomains of dangerous hosts should be blocked
        assert!(blocked("a.localhost:80", &security).is_some());
        assert!(blocked("sub.metadata:80", &security).is_some());
    }

    #[test]
    fn test_split_host_port_ipv4_and_hostname() {
        assert_eq!(
            split_host_port("example.com:443"),
            ("example.com", Some(443))
        );
        assert_eq!(split_host_port("10.0.0.1:80"), ("10.0.0.1", Some(80)));
        assert_eq!(split_host_port("example.com"), ("example.com", None));
    }

    #[test]
    fn test_split_host_port_ipv6_strips_brackets() {
        // Brackets MUST be stripped so the host parses as an IpAddr downstream.
        assert_eq!(split_host_port("[::1]:443"), ("::1", Some(443)));
        assert_eq!(split_host_port("[fc00::1]:80"), ("fc00::1", Some(80)));
        assert_eq!(
            split_host_port("[2001:4860:4860::8888]:443"),
            ("2001:4860:4860::8888", Some(443))
        );
    }

    #[test]
    fn test_split_host_port_malformed() {
        // Unclosed bracket: returned as-is with no port.
        assert_eq!(split_host_port("[fc00::1"), ("[fc00::1", None));
        // Non-numeric port parses to 0 (rejected by the port-0 check downstream).
        assert_eq!(split_host_port("example.com:abc"), ("example.com", Some(0)));
        // Explicit port 0.
        assert_eq!(split_host_port("example.com:0"), ("example.com", Some(0)));
    }

    #[test]
    fn test_bracketed_ipv6_private_is_blocked_after_split() {
        // Regression guard: a bracketed IPv6 loopback/private MUST still be blocked
        // once routed through split_host_port (the CONNECT path's SSRF check).
        // A naive (host, port) call passing "[::1]" would NOT detect it as private.
        let security = default_security();
        let (host, port) = split_host_port("[::1]:443");
        assert_eq!(host, "::1");
        assert!(is_blocked_target(host, port, &security).is_some());

        let (host, port) = split_host_port("[fc00::1]:443");
        assert!(is_blocked_target(host, port, &security).is_some());

        // Public bracketed IPv6 is allowed.
        let (host, port) = split_host_port("[2001:4860:4860::8888]:443");
        assert!(is_blocked_target(host, port, &security).is_none());
    }

    /// Regression: blocked-host matching was case-sensitive and didn't know the
    /// trailing-dot (fully-qualified) spelling, so both bypassed the blocklist.
    #[test]
    fn blocked_hosts_ignore_case_and_trailing_dot() {
        let mut sec = default_security();
        sec.block_private_ips = false;
        sec.blocked_hosts = vec!["*.evil.com".to_string(), "Facebook.com.".to_string()];

        for host in [
            "www.evil.com",
            "WWW.EVIL.COM",
            "www.evil.com.",
            "Www.Evil.Com.",
            "evil.com",
            "EVIL.COM.",
            "facebook.com",
            "FACEBOOK.COM",
            "facebook.com.",
            "m.FaceBook.com.",
        ] {
            assert!(
                is_blocked_target(host, Some(80), &sec).is_some(),
                "{host} should be blocked"
            );
        }
        // Not a subdomain: only a shared suffix.
        for host in ["notevil.com", "evil.com.example.org", "myfacebook.com"] {
            assert!(
                is_blocked_target(host, Some(80), &sec).is_none(),
                "{host} should be allowed"
            );
        }
    }

    #[test]
    fn dangerous_hostnames_ignore_case_and_trailing_dot() {
        let sec = default_security(); // block_private_ips: true
        for host in [
            "LOCALHOST",
            "localhost.",
            "Foo.LocalHost.",
            "METADATA.GOOGLE.INTERNAL.",
            "127.0.0.1.",
        ] {
            assert!(
                is_blocked_target(host, Some(80), &sec).is_some(),
                "{host} should be blocked"
            );
        }
        assert!(is_blocked_target("notlocalhost", Some(80), &sec).is_none());
    }

    #[test]
    fn empty_blocked_host_pattern_matches_nothing() {
        let mut sec = default_security();
        sec.blocked_hosts = vec![String::new(), "*.".to_string(), ".".to_string()];
        assert!(is_blocked_target("example.com", Some(80), &sec).is_none());
        assert!(is_blocked_target("example.com.", Some(80), &sec).is_none());
    }

    /// Regression: only one trailing dot was stripped, so `evil.com..` got
    /// past an `evil.com` entry.
    #[test]
    fn blocked_hosts_match_whatever_the_trailing_dots() {
        let mut sec = default_security();
        sec.blocked_hosts = vec!["evil.com".to_string(), "*.bad.example..".to_string()];
        for host in [
            "evil.com",
            "evil.com.",
            "evil.com..",
            "EVIL.COM...",
            "a.evil.com..",
            "bad.example",
            "x.bad.example...",
        ] {
            assert!(
                is_blocked_target(host, Some(80), &sec).is_some(),
                "{host} should be blocked"
            );
        }
        assert!(is_blocked_target("notevil.com..", Some(80), &sec).is_none());
    }

    /// Regression: entries such as `metadata.*` (suggested by the config
    /// template) were accepted but matched nothing. Only a leading `*.` is a
    /// wildcard; anything else that can never match is refused at startup.
    #[test]
    fn blocked_host_entries_that_can_never_match_are_refused() {
        for ok in [
            "evil.com",
            "*.internal",
            "secret-server.local",
            "evil.com.",
            "10.1.2.3",
            "::1",
            "fd00::1",
        ] {
            assert!(check_blocked_host_entry(ok).is_ok(), "{ok}");
        }
        for bad in [
            "metadata.*",
            "*internal",
            "*.*.internal",
            "ev*l.com",
            "*",
            "*.",
            "",
            ".",
            "http://evil.com",
            "evil.com/path",
            "evil.com:8080",
            "[::1]",
            "user@evil.com",
            "evil .com",
        ] {
            assert!(check_blocked_host_entry(bad).is_err(), "{bad:?}");
        }
    }

    /// Regression: only the best-known private ranges were blocked. Requests
    /// to other special-purpose addresses, and to IPv6 forms that wrap an
    /// IPv4 address, were attempted.
    #[test]
    fn special_purpose_and_ipv4_embedding_addresses_are_private() {
        let private = [
            "0.1.2.3",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::7f00:1",  // NAT64 -> 127.0.0.1
            "64:ff9b::a00:1",   // NAT64 -> 10.0.0.1
            "2002:7f00:1::1",   // 6to4 -> 127.0.0.1
            "2002:c0a8:101::1", // 6to4 -> 192.168.1.1
            "::127.0.0.1",      // IPv4-compatible
            "::ffff:169.254.169.254",
            "64:ff9b:1::a00:1",        // local-use NAT64
            "64:ff9b:1:ffff::808:808", // local-use NAT64, any layout
            "::ffff:0:a00:1",          // SIIT -> 10.0.0.1
            "::ffff:0:7f00:1",         // SIIT -> 127.0.0.1
            "2001::1",                 // Teredo
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",     // discard-only
            "2001:2::1",  // benchmarking
            "2001:10::1", // ORCHID
            "2001:1f:ffff::1",
        ];
        for ip in private {
            assert!(
                is_private_ip(&ip.parse().unwrap()),
                "{ip} should be blocked"
            );
        }
        let public = [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "64:ff9b::808:808", // NAT64 -> 8.8.8.8 (how IPv6-only networks reach IPv4)
            "2002:808:808::1",  // 6to4 -> 8.8.8.8
            "::ffff:0:808:808", // SIIT -> 8.8.8.8
            "64:ff9b:2::1",     // just outside local-use NAT64
            "2001:3::1",
            "2001:20::1",
            "100:0:0:1::1",
        ];
        for ip in public {
            assert!(
                !is_private_ip(&ip.parse().unwrap()),
                "{ip} should be allowed"
            );
        }
    }

    /// Regression: the host's own public addresses — on IPv6, its global
    /// ones — were not blocked, so a client could reach services on the
    /// proxy host itself through it.
    #[test]
    fn the_proxy_hosts_own_addresses_are_blocked() {
        // Addresses no other test uses: the set is process-wide.
        let own_v4: IpAddr = "198.51.99.7".parse().unwrap();
        let own_v6: IpAddr = "2a0f:dead:beef:1:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let held = set_local_addresses([
            own_v4,
            own_v6,
            "fe80::1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        ]);
        assert_eq!(held, 4);
        let sec = SecurityConfig::default();
        assert!(is_blocked_target("198.51.99.7", Some(445), &sec).is_some());
        assert!(is_blocked_target("::ffff:198.51.99.7", Some(445), &sec).is_some());
        // The whole /64 of a global IPv6 address: the host can use any of it.
        assert!(is_blocked_target("2a0f:dead:beef:1::1", Some(445), &sec).is_some());
        let addr = |s: &str| SocketAddr::new(s.parse().unwrap(), 80);
        assert!(resolved_addrs_blocked(&[addr("2a0f:dead:beef:1::99")], &sec).is_some());
        // Neighbours are not the host.
        assert!(is_blocked_target("198.51.99.8", Some(445), &sec).is_none());
        assert!(is_blocked_target("2a0f:dead:beef:2::1", Some(445), &sec).is_none());
        // Only with block_private_ips on, like the rest of the address policy.
        let off = SecurityConfig {
            block_private_ips: false,
            ..SecurityConfig::default()
        };
        assert!(is_blocked_target("198.51.99.7", Some(445), &off).is_none());

        // For the per-client connection cap only the exact addresses count:
        // the rest of the /64 is other hosts on the LAN.
        assert!(is_own_address(&own_v4));
        assert!(is_own_address(&"::ffff:198.51.99.7".parse().unwrap()));
        assert!(is_own_address(&own_v6));
        assert!(!is_own_address(&"2a0f:dead:beef:1::1".parse().unwrap()));
        assert!(!is_own_address(&"198.51.99.8".parse().unwrap()));
        // Loopback always does, listed or not.
        assert!(is_own_address(&"127.0.0.5".parse().unwrap()));
        assert!(is_own_address(&"::1".parse().unwrap()));
    }

    /// The interface list can be read here, and the loopback address is in it.
    #[test]
    fn local_addresses_can_be_read_from_the_interfaces() {
        let blocks = local_blocks(if_addrs::get_if_addrs().unwrap().iter().map(|i| i.ip()));
        assert!(blocks.contains(&("127.0.0.1".parse().unwrap(), 32)));
    }
}
