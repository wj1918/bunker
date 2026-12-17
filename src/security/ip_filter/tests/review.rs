//! Review tests for destination filtering (SSRF): every special-purpose range
//! at its edges, the IPv6 forms that embed an IPv4 address, the proxy host's
//! own addresses, and `blocked_hosts` matching.

use super::*;
use std::net::Ipv4Addr;

fn ip(s: &str) -> IpAddr {
    s.parse()
        .unwrap_or_else(|e| panic!("test address {s:?}: {e}"))
}

fn on() -> SecurityConfig {
    SecurityConfig::default()
}

fn off() -> SecurityConfig {
    SecurityConfig {
        block_private_ips: false,
        ..SecurityConfig::default()
    }
}

fn with_hosts(entries: &[&str], block_private_ips: bool) -> SecurityConfig {
    SecurityConfig {
        block_private_ips,
        blocked_hosts: entries.iter().map(|e| e.to_string()).collect(),
        ..SecurityConfig::default()
    }
}

/// Asserts `s` is refused by every address check (literal and resolved) with
/// `block_private_ips` on, and by none with it off.
fn assert_blocked_everywhere(s: &str) {
    let a = ip(s);
    assert!(is_private_ip(&a), "{s} should be private");
    assert!(
        is_blocked_target(s, Some(443), &on()).is_some(),
        "{s} should be blocked as a literal target"
    );
    assert!(
        resolved_addrs_blocked(&[SocketAddr::new(a, 443)], &on()).is_some(),
        "{s} should be blocked as a resolved address"
    );
    assert!(
        is_blocked_target(s, Some(443), &off()).is_none(),
        "{s} must not be blocked with block_private_ips off"
    );
    assert!(resolved_addrs_blocked(&[SocketAddr::new(a, 443)], &off()).is_none());
}

/// Asserts `s` is a destination every address check lets through.
fn assert_allowed_everywhere(s: &str) {
    let a = ip(s);
    assert!(!is_private_ip(&a), "{s} should not be private");
    assert!(
        is_blocked_target(s, Some(443), &on()).is_none(),
        "{s} should be allowed as a literal target"
    );
    assert!(
        resolved_addrs_blocked(&[SocketAddr::new(a, 443)], &on()).is_none(),
        "{s} should be allowed as a resolved address"
    );
}

/// (first, last, public neighbours just outside the range).
const IPV4_RANGES: &[(&str, &str, &[&str])] = &[
    ("0.0.0.0", "0.255.255.255", &["1.0.0.0"]),
    ("10.0.0.0", "10.255.255.255", &["9.255.255.255", "11.0.0.0"]),
    (
        "100.64.0.0",
        "100.127.255.255",
        &["100.63.255.255", "100.128.0.0"],
    ),
    (
        "127.0.0.0",
        "127.255.255.255",
        &["126.255.255.255", "128.0.0.0"],
    ),
    (
        "169.254.0.0",
        "169.254.255.255",
        &["169.253.255.255", "169.255.0.0"],
    ),
    (
        "172.16.0.0",
        "172.31.255.255",
        &["172.15.255.255", "172.32.0.0"],
    ),
    (
        "192.0.0.0",
        "192.0.0.255",
        &["191.255.255.255", "192.0.1.0"],
    ),
    ("192.0.2.0", "192.0.2.255", &["192.0.1.255", "192.0.3.0"]),
    (
        "192.168.0.0",
        "192.168.255.255",
        &["192.167.255.255", "192.169.0.0"],
    ),
    (
        "198.18.0.0",
        "198.19.255.255",
        &["198.17.255.255", "198.20.0.0"],
    ),
    (
        "198.51.100.0",
        "198.51.100.255",
        &["198.51.99.255", "198.51.101.0"],
    ),
    (
        "203.0.113.0",
        "203.0.113.255",
        &["203.0.112.255", "203.0.114.0"],
    ),
    // Multicast, reserved and broadcast run together to the top.
    ("224.0.0.0", "255.255.255.255", &["223.255.255.255"]),
];

#[test]
fn every_special_ipv4_range_is_blocked_at_both_edges_and_its_neighbours_are_not() {
    for (first, last, outside) in IPV4_RANGES {
        assert_blocked_everywhere(first);
        assert_blocked_everywhere(last);
        for o in *outside {
            assert_allowed_everywhere(o);
        }
    }
    // A few well-known members in between.
    for s in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.0.8",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert_blocked_everywhere(s);
    }
}

/// (first, last, neighbours just outside that the code must not block). The
/// neighbours are listed only where the address next door is an ordinary
/// destination; outside 2000::/3 the space around these ranges is reserved.
const IPV6_RANGES: &[(&str, &str, &[&str])] = &[
    ("::", "::", &[]),
    ("::1", "::1", &[]),
    (
        "64:ff9b:1::",
        "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
        &["64:ff9b:2::"],
    ),
    ("100::", "100::ffff:ffff:ffff:ffff", &["100:0:0:1::"]),
    (
        "2001::",
        "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
        &["2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:1::1"],
    ),
    (
        "2001:2::",
        "2001:2:0:ffff:ffff:ffff:ffff:ffff",
        &["2001:2:1::", "2001:1:ffff:ffff:ffff:ffff:ffff:ffff"],
    ),
    (
        "2001:10::",
        "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
        &["2001:f:ffff:ffff:ffff:ffff:ffff:ffff", "2001:20::"],
    ),
    (
        "2001:db8::",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        &["2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"],
    ),
    ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &[]),
    ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &[]),
    ("fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &[]),
    ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &[]),
];

#[test]
fn every_special_ipv6_range_is_blocked_at_both_edges_and_its_neighbours_are_not() {
    for (first, last, outside) in IPV6_RANGES {
        assert_blocked_everywhere(first);
        assert_blocked_everywhere(last);
        for o in *outside {
            assert_allowed_everywhere(o);
        }
    }
}

/// The IPv6 spellings of `v4` that carry it inside: IPv4-mapped, NAT64
/// (64:ff9b::/96), 6to4 (2002::/16), SIIT (::ffff:0:0/96) and
/// IPv4-compatible (::/96).
fn embeddings(v4: Ipv4Addr) -> Vec<(&'static str, Ipv6Addr)> {
    let o = v4.octets();
    let hi = u16::from_be_bytes([o[0], o[1]]);
    let lo = u16::from_be_bytes([o[2], o[3]]);
    vec![
        ("mapped", v4.to_ipv6_mapped()),
        ("NAT64", Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo)),
        ("6to4", Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1)),
        ("SIIT", Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo)),
        ("compatible", Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo)),
    ]
}

/// An IPv6 address that delivers to an IPv4 one is judged by that IPv4
/// address, in every embedding form, at every edge of every IPv4 range, and
/// the public neighbours stay reachable in every form.
#[test]
fn ipv6_forms_embedding_an_ipv4_address_are_judged_by_it_at_every_edge() {
    for (first, last, outside) in IPV4_RANGES {
        for s in [first, last] {
            let v4: Ipv4Addr = s.parse().unwrap();
            for (form, v6) in embeddings(v4) {
                let text = v6.to_string();
                assert!(
                    is_private_ip(&IpAddr::V6(v6)),
                    "{form} {text} (of {s}) should be private"
                );
                assert!(
                    is_blocked_target(&text, Some(80), &on()).is_some(),
                    "{form} {text} (of {s}) should be blocked"
                );
                // As split from a bracketed authority, too.
                assert!(
                    blocked(&format!("[{text}]:80"), &on()).is_some(),
                    "[{text}]:80"
                );
            }
        }
        for s in *outside {
            let v4: Ipv4Addr = s.parse().unwrap();
            for (form, v6) in embeddings(v4) {
                assert!(
                    !is_private_ip(&IpAddr::V6(v6)),
                    "{form} {v6} (of public {s}) should be allowed"
                );
            }
        }
    }
}

/// Local-use NAT64 (64:ff9b:1::/48) is blocked whatever IPv4 address it
/// seems to carry, public or not: the translator's layout is its own.
#[test]
fn local_use_nat64_is_blocked_whatever_it_seems_to_carry() {
    for s in [
        "64:ff9b:1::8.8.8.8",
        "64:ff9b:1::808:808",
        "64:ff9b:1:808:808::",
        "64:ff9b:1:ffff::1",
    ] {
        assert_blocked_everywhere(s);
    }
}

/// Teredo (2001::/32) is blocked even when its server and (obfuscated)
/// client addresses are both public.
#[test]
fn teredo_is_blocked_even_with_public_server_and_client() {
    // Server 8.8.8.8, client 1.1.1.1 XOR 0xffffffff = fefe:fefe.
    assert_blocked_everywhere("2001:0:808:808:0:0:fefe:fefe");
    assert_blocked_everywhere("2001:0:4136:e378:8000:63bf:3fff:fdd2");
}

/// Upper-case and fully-expanded spellings of special IPv6 addresses are
/// the same addresses.
#[test]
fn ipv6_literal_spelling_does_not_matter() {
    for s in [
        "FE80::1",
        "fe80:0000:0000:0000:0000:0000:0000:0001",
        "0:0:0:0:0:0:0:1",
        "0000:0000:0000:0000:0000:ffff:7f00:0001",
        "::FFFF:127.0.0.1",
        "::ffff:7f00:1",
        "64:FF9B::7F00:1",
        "2002:7F00:0001:0000::",
        "FD00::1",
    ] {
        assert_blocked_everywhere(s);
    }
}

/// Scoped IPv6 literals (`fe80::1%eth0`) are not IP addresses to Rust's
/// parser, so the literal check cannot see them; they are names to the
/// proxy and are only stopped once resolved. Pin that down, so the reliance
/// on the post-resolution check (tested in the engine) is explicit.
#[test]
fn scoped_ipv6_literals_are_not_parsed_as_addresses() {
    for s in ["fe80::1%eth0", "fe80::1%1", "::1%1", "fe80::1%25eth0"] {
        assert!(s.parse::<IpAddr>().is_err(), "{s}");
        let authority = format!("[{s}]:443");
        assert_eq!(split_host_port(&authority), (s, Some(443)));
    }
    // What they resolve to is blocked.
    for s in ["fe80::1", "::1"] {
        assert!(resolved_addrs_blocked(&[SocketAddr::new(ip(s), 443)], &on()).is_some());
    }
}

/// Legacy IPv4 spellings (decimal, octal, hex, shortened) are not IP
/// addresses to Rust's parser: they reach the resolver as names, which may
/// turn them into an address (glibc does) that is then checked.
#[test]
fn legacy_numeric_ipv4_spellings_are_names_not_addresses() {
    for s in [
        "2130706433",
        "0x7f.1",
        "0x7f000001",
        "017700000001",
        "0177.0.0.1",
        "127.1",
        "127.0.1",
        "127.000.000.001",
        "0127.0.0.1",
    ] {
        assert!(s.parse::<IpAddr>().is_err(), "{s} parsed as an address");
    }
    // Whatever such a name resolves to is judged as an address.
    assert!(resolved_addrs_blocked(&[SocketAddr::new(ip("127.0.0.1"), 80)], &on()).is_some());
}

/// One private address among public ones blocks the whole answer, wherever
/// it is in the list and whatever its family.
#[test]
fn one_private_resolved_address_blocks_the_lot() {
    let public = [ip("93.184.216.34"), ip("2606:4700:4700::1111")];
    for bad in [
        "10.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",
        "fd00::1",
    ] {
        for at in 0..=public.len() {
            let mut addrs: Vec<SocketAddr> =
                public.iter().map(|a| SocketAddr::new(*a, 443)).collect();
            addrs.insert(at, SocketAddr::new(ip(bad), 443));
            assert!(
                resolved_addrs_blocked(&addrs, &on()).is_some(),
                "{bad} at {at}"
            );
            assert!(resolved_addrs_blocked(&addrs, &off()).is_none());
        }
    }
    let all_public: Vec<SocketAddr> = public.iter().map(|a| SocketAddr::new(*a, 443)).collect();
    assert!(resolved_addrs_blocked(&all_public, &on()).is_none());
    assert!(resolved_addrs_blocked(&[], &on()).is_none());
}

// ---- The proxy host's own addresses ----
//
// The set is process-wide. Every test that installs one installs exactly
// the set `the_proxy_hosts_own_addresses_are_blocked` uses, so tests running
// at the same time can never see a different one.

fn install_shared_own_set() {
    set_local_addresses([
        ip("198.51.99.7"),
        ip("2a0f:dead:beef:1:aaaa:bbbb:cccc:dddd"),
        ip("fe80::1"),
        ip("127.0.0.1"),
    ]);
}

/// The host's own addresses are blocked on every port, not only the
/// proxy's, whatever the listen address: the set is read from the
/// interfaces, not from where the proxy listens.
#[test]
fn own_addresses_are_blocked_on_every_port() {
    install_shared_own_set();
    let sec = on();
    for port in [1u16, 22, 80, 443, 445, 3389, 8080, 65535] {
        for host in [
            "198.51.99.7",
            "::ffff:198.51.99.7",
            "::FFFF:C633:6307",
            "2a0f:dead:beef:1::",
            "2a0f:dead:beef:1:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(
                is_blocked_target(host, Some(port), &sec),
                Some("Address of the proxy host blocked"),
                "{host} port {port}"
            );
            assert_eq!(
                resolved_addrs_blocked(&[SocketAddr::new(ip(host), port)], &sec),
                Some("DNS resolved to an address of the proxy host"),
                "{host} port {port}"
            );
        }
    }
    // The edges of the global address's /64, and its IPv4 neighbours.
    for host in [
        "2a0f:dead:beef:0:ffff:ffff:ffff:ffff",
        "2a0f:dead:beef:2::",
        "198.51.99.6",
        "198.51.99.8",
    ] {
        assert!(is_blocked_target(host, Some(443), &sec).is_none(), "{host}");
    }
}

/// With `block_private_ips` off, the host's own addresses are not blocked
/// either, literal or resolved, like the rest of the address policy.
#[test]
fn own_addresses_follow_block_private_ips() {
    install_shared_own_set();
    for host in ["198.51.99.7", "::ffff:198.51.99.7", "2a0f:dead:beef:1::5"] {
        assert!(
            is_blocked_target(host, Some(445), &off()).is_none(),
            "{host}"
        );
        let addr = SocketAddr::new(ip(host), 445);
        assert!(resolved_addrs_blocked(&[addr], &off()).is_none(), "{host}");
        assert!(resolved_addrs_blocked(&[addr], &on()).is_some(), "{host}");
    }
}

/// Which blocks a host's interface addresses turn into: IPv4 exactly
/// (IPv4-mapped ones as IPv4), a global IPv6 address as its whole /64, a
/// non-global IPv6 address exactly, with duplicates folded.
#[test]
fn local_blocks_shape() {
    let blocks = local_blocks([
        ip("203.0.113.9"),
        ip("::ffff:203.0.113.9"), // the same address, mapped
        ip("2a0f:1:2:3:4:5:6:7"),
        ip("2a0f:1:2:3:ffff::1"), // same /64
        ip("2002:808:808:1::1"),  // 6to4 of a public address: global
        ip("fd12:3456:789a:1::1"),
        ip("fe80::1234"),
        ip("::1"),
        ip("2002:a00:1::1"), // 6to4 of 10.0.0.1: private, so exact
    ]);
    assert_eq!(
        blocks,
        vec![
            (ip("203.0.113.9"), 32),
            (ip("2a0f:1:2:3::"), 64),
            (ip("2002:808:808:1::"), 64),
            (ip("fd12:3456:789a:1::1"), 128),
            (ip("fe80::1234"), 128),
            (ip("::1"), 128),
            (ip("2002:a00:1::1"), 128),
        ]
    );
    assert!(local_blocks(std::iter::empty()).is_empty());
}

/// Every address the interfaces report is covered by the blocks made from
/// them (the real list, read without changing the process-wide set).
#[test]
fn every_interface_address_is_covered_by_its_blocks() {
    let addrs: Vec<IpAddr> = if_addrs::get_if_addrs()
        .unwrap()
        .iter()
        .map(|i| i.ip())
        .collect();
    let blocks = local_blocks(addrs.iter().copied());
    for a in &addrs {
        let a = normalize_ip(a);
        assert!(
            blocks.iter().any(|(net, len)| ip_in_cidr(&a, net, *len)),
            "{a} not covered by {blocks:?}"
        );
    }
}

// ---- blocked_hosts ----

#[test]
fn blocked_hosts_exact_entry_blocks_the_host_and_its_subdomains_only() {
    let sec = with_hosts(&["example.com"], false);
    for host in [
        "example.com",
        "EXAMPLE.COM",
        "Example.Com.",
        "example.com...",
        "a.example.com",
        "a.b.c.Example.COM",
    ] {
        assert_eq!(
            is_blocked_target(host, Some(443), &sec),
            Some("Host in blocklist"),
            "{host}"
        );
    }
    for host in [
        "notexample.com",
        "example.com.evil.org",
        "example.co",
        "xample.com",
        "example.comm",
        "a-example.com",
        "a_example.com",
        "com",
        "example",
    ] {
        assert!(is_blocked_target(host, Some(443), &sec).is_none(), "{host}");
    }
}

#[test]
fn blocked_hosts_wildcard_entry_matches_like_the_plain_one() {
    let sec = with_hosts(&["*.Example.COM."], false);
    for host in ["example.com", "www.example.com", "a.b.EXAMPLE.com.."] {
        assert_eq!(
            is_blocked_target(host, Some(443), &sec),
            Some("Host matches blocked pattern"),
            "{host}"
        );
    }
    for host in ["notexample.com", "wwwexample.com", "example.com.au"] {
        assert!(is_blocked_target(host, Some(443), &sec).is_none(), "{host}");
    }
}

/// The blocklist applies before and independently of the private-address
/// policy, on every port, through every authority form.
#[test]
fn blocked_hosts_apply_with_either_private_ip_setting_and_any_port() {
    for block_private_ips in [true, false] {
        let sec = with_hosts(&["*.evil.example"], block_private_ips);
        for authority in [
            "evil.example:443",
            "x.evil.example:1",
            "X.EVIL.EXAMPLE.:65535",
            "x.evil.example",
        ] {
            assert!(blocked(authority, &sec).is_some(), "{authority}");
        }
    }
}

/// IDN entries match as written: an A-label (punycode) entry blocks the
/// A-label host in any ASCII case; it does not decode to, or match, the
/// Unicode spelling, and vice versa.
#[test]
fn idn_entries_match_as_written() {
    let sec = with_hosts(&["xn--bcher-kva.example"], false);
    assert!(is_blocked_target("xn--bcher-kva.example", Some(80), &sec).is_some());
    assert!(is_blocked_target("WWW.XN--BCHER-KVA.EXAMPLE.", Some(80), &sec).is_some());
    assert!(is_blocked_target("bücher.example", Some(80), &sec).is_none());

    let sec = with_hosts(&["bücher.example"], false);
    assert!(check_blocked_host_entry("bücher.example").is_ok());
    assert!(is_blocked_target("bücher.example", Some(80), &sec).is_some());
    assert!(is_blocked_target("www.bücher.example.", Some(80), &sec).is_some());
    // A non-ASCII host never panics the byte-wise suffix comparison.
    assert!(is_blocked_target("ü", Some(80), &sec).is_none());
    assert!(is_blocked_target("aü.example", Some(80), &sec).is_none());
}

/// IP-address entries block that literal target, whatever the private-IP
/// setting.
#[test]
fn ip_address_entries_block_the_literal_as_written() {
    let sec = with_hosts(&["93.184.216.34", "2606:4700:4700::1111"], false);
    assert!(is_blocked_target("93.184.216.34", Some(80), &sec).is_some());
    assert!(blocked("93.184.216.34:443", &sec).is_some());
    assert!(blocked("[2606:4700:4700::1111]:443", &sec).is_some());
    assert!(blocked(
        "[2606:4700:4700::1111]:443",
        &with_hosts(&["2606:4700:4700::1111"], true)
    )
    .is_some());
    assert!(blocked("[2606:4700:4700::1112]:443", &sec).is_none());
    assert!(blocked("93.184.216.35:443", &sec).is_none());
}

/// The entries the validation accepts and the reason it gives for each one
/// it refuses.
#[test]
fn blocked_host_entry_validation_reasons() {
    for ok in [
        "example.com",
        "EXAMPLE.COM",
        "*.example.com",
        "*.example.com.",
        "example.com...",
        "xn--bcher-kva.example",
        "localhost",
        "93.184.216.34",
        "2001:db8::1",
        "::ffff:10.0.0.1",
        "under_score.example",
    ] {
        assert_eq!(check_blocked_host_entry(ok), Ok(()), "{ok}");
    }
    let reason = |e: &str| check_blocked_host_entry(e).unwrap_err();
    for (bad, why) in [
        ("metadata.*", "wildcard other than a leading"),
        ("*.*", "wildcard other than a leading"),
        ("**.example.com", "wildcard other than a leading"),
        ("a.*.example.com", "wildcard other than a leading"),
        ("", "names no host"),
        ("...", "names no host"),
        ("*.", "names no host"),
        ("*...", "names no host"),
        ("example.com:443", "not a host name"),
        ("https://example.com", "not a host name"),
        ("example.com/", "not a host name"),
        ("[2001:db8::1]", "not a host name"),
        ("fe80::1%eth0", "not a host name"),
        ("user@example.com", "not a host name"),
        (" example.com", "not a host name"),
        ("example.com\t", "not a host name"),
        ("exa mple.com", "not a host name"),
    ] {
        let r = reason(bad);
        assert!(r.contains(why), "{bad:?}: {r}");
        assert!(r.contains("blocked_hosts entry"), "{bad:?}: {r}");
        assert!(r.contains(&format!("{bad:?}")), "{bad:?}: {r}");
    }
}

// ---- Gaps found by this review (now fixed) ----

/// 3fff::/20 is the second IPv6 documentation prefix (RFC 9637, 2024), not
/// globally reachable, like 2001:db8::/32 which is blocked.
#[test]
fn ipv6_documentation_prefix_3fff_is_blocked() {
    assert_blocked_everywhere("3fff::");
    assert_blocked_everywhere("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff");
    assert_allowed_everywhere("3fff:1000::");
}

/// 5f00::/16 holds SRv6 segment identifiers (RFC 9602, 2024); the IANA
/// special-purpose registry marks it not globally reachable.
#[test]
fn srv6_sid_prefix_is_blocked() {
    assert_blocked_everywhere("5f00::");
    assert_blocked_everywhere("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
}

/// An IP-address entry blocks the address however it is written (IPv6 zero
/// compression, IPv4-mapped form); it used to block only its exact text.
#[test]
fn ip_address_entries_block_every_spelling_of_the_address() {
    let sec = with_hosts(&["93.184.216.34", "2606:4700:4700::1111"], false);
    for authority in [
        "[::ffff:93.184.216.34]:443",
        "[::ffff:5db8:d822]:443",
        "[2606:4700:4700:0:0:0:0:1111]:443",
        "[2606:4700:4700::0:1111]:443",
    ] {
        assert!(blocked(authority, &sec).is_some(), "{authority}");
    }
}

/// `.example.com` (the squid / no_proxy way of saying "this domain and its
/// subdomains") means what it means there, like `example.com` and
/// `*.example.com`. It used to pass the validation and then match nothing.
#[test]
fn leading_dot_entry_is_refused_or_matches() {
    let entry = ".example.com";
    if check_blocked_host_entry(entry).is_ok() {
        let sec = with_hosts(&[entry], false);
        assert!(is_blocked_target("www.example.com", Some(443), &sec).is_some());
        assert!(is_blocked_target("example.com", Some(443), &sec).is_some());
    }
}

/// A leading-dot entry matches on label boundaries only, as the other forms
/// do, and the dot alone still names no host.
#[test]
fn leading_dot_entry_matches_the_domain_and_nothing_beside_it() {
    assert!(check_blocked_host_entry(".example.com").is_ok());
    assert!(check_blocked_host_entry(".example.com.").is_ok());
    for empty in [".", "..", "...", ".*"] {
        assert!(check_blocked_host_entry(empty).is_err(), "{empty:?}");
    }
    let sec = with_hosts(&[".Example.COM."], false);
    for host in ["example.com", "a.b.EXAMPLE.com", "www.example.com.."] {
        assert_eq!(
            is_blocked_target(host, Some(443), &sec),
            Some("Host in blocklist"),
            "{host}"
        );
    }
    for host in ["notexample.com", "example.com.evil", "example.co", "com"] {
        assert_eq!(is_blocked_target(host, Some(443), &sec), None, "{host}");
    }
}

/// An IP-address entry matches that address only: not a neighbour, not a
/// host name that happens to end in its digits, and an IPv4 entry not the
/// IPv6 address that shares its last 32 bits.
#[test]
fn ip_address_entries_match_that_address_and_nothing_else() {
    let sec = with_hosts(&["93.184.216.34", "2606:4700:4700::1111"], false);
    for authority in [
        "93.184.216.34:80",
        "[2606:4700:4700::1111]:443",
        "[2606:4700:4700:0000:0000:0000:0000:1111]:443",
    ] {
        assert_eq!(
            blocked(authority, &sec),
            Some("Host in blocklist"),
            "{authority}"
        );
    }
    for authority in [
        "93.184.216.35:443",
        "x.93.184.216.34:443",
        "[2606:4700:4700::1112]:443",
        "[2606:4700:4700::1:1111]:443",
    ] {
        assert_eq!(blocked(authority, &sec), None, "{authority}");
    }
}
