use super::*;

// Routing tests for "refuse a user name or password in the request target"
// (21ab7f1): every shape of userinfo is refused, on both entry points (with
// and without the framing pass's metadata), and an `@` that is not in the
// authority is left alone.

/// `rewrite_forward_with_metadata` both ways: parsing the head itself, and
/// with the metadata of the framing pass the engine uses. They must agree.
fn route_both_ways(raw: &str) -> Result<(Target, String), ForwardError> {
    let req = Bytes::from(raw.as_bytes().to_vec());
    let (_, meta) = crate::proxy::framing::scan_message_with_metadata(&req, true, 0);
    let meta = meta.unwrap_or_else(|| panic!("framing refused {raw:?}"));
    let render = |(t, head, body): (Target, Bytes, Bytes)| {
        (
            t,
            String::from_utf8([&head[..], &body[..]].concat()).unwrap(),
        )
    };
    let parsed = rewrite_forward_with_metadata(&req, Some(ip()), None).map(render);
    let reused = rewrite_forward_with_metadata(&req, Some(ip()), Some(&meta)).map(render);
    assert_eq!(parsed, reused, "{raw:?}");
    parsed
}

#[test]
fn every_form_of_userinfo_in_an_absolute_form_target_is_refused() {
    for target in [
        "http://user@example.com/",
        "http://user:pass@example.com/",
        "http://user:@example.com/",
        "http://:pass@example.com/",
        "http://:@example.com/",
        "http://@example.com/",
        "http://user@example.com",
        "http://user@example.com:8080/x",
        "http://user@example.com?q",
        "http://user@example.com#f",
        "http://a@b@example.com/",
        "http://u%40x@example.com/",
        "http://user%3Apass@example.com/",
        "http://example.com:80@other.example/",
        "http://example.com@/",
        "HTTP://user@example.com/",
        "Http://user:pass@example.com/",
        "http://user@[2001:db8::1]/",
        "http://user@[2001:db8::1]:8080/",
        "http://user@127.0.0.1/",
    ] {
        let raw = format!("GET {target} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(
            route_both_ways(&raw).unwrap_err(),
            ForwardError::Userinfo,
            "{target}"
        );
    }
}

/// An `@` after the end of the authority (`/`, `?` or `#`) is part of the
/// path, query or fragment, not a user name.
#[test]
fn at_sign_after_the_authority_is_not_userinfo() {
    for (target, host, port, path) in [
        ("http://example.com/@", "example.com", 80, "/@"),
        ("http://example.com/a@b", "example.com", 80, "/a@b"),
        ("http://example.com/a/b@c/d", "example.com", 80, "/a/b@c/d"),
        ("http://example.com/?u=a@b", "example.com", 80, "/?u=a@b"),
        ("http://example.com?u=a@b", "example.com", 80, "/?u=a@b"),
        ("http://example.com:8080?@", "example.com", 8080, "/?@"),
        ("http://example.com#a@b", "example.com", 80, "/"),
        ("http://example.com/p#a@b", "example.com", 80, "/p#a@b"),
        ("http://[2001:db8::1]/a@b", "2001:db8::1", 80, "/a@b"),
        (
            "http://[2001:db8::1]:8080?x@y",
            "2001:db8::1",
            8080,
            "/?x@y",
        ),
        ("http://127.0.0.1:81/@/@", "127.0.0.1", 81, "/@/@"),
    ] {
        let raw = format!("GET {target} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (t, out) = route_both_ways(&raw).unwrap_or_else(|e| panic!("{target}: {e:?}"));
        assert_eq!((t.host.as_str(), t.port), (host, port), "{target}");
        let line = format!("GET {path} HTTP/1.1\r\n");
        assert!(out.starts_with(&line), "{target}: {out}");
    }
}

/// IPv6 literals keep their brackets in the Host header sent upstream, and
/// a userinfo-free IPv6 target routes to the address.
#[test]
fn ipv6_literal_targets_route_to_the_address() {
    let (t, out) =
        route_both_ways("GET http://[2001:db8::1]:8080/x HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
    assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 8080));
    assert!(
        out.starts_with("GET /x HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n"),
        "{out}"
    );
    let (t, out) = route_both_ways("GET http://[::1]/ HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!((t.host.as_str(), t.port), ("::1", 80));
    assert!(out.contains("\r\nHost: [::1]\r\n"), "{out}");
}

/// A percent-encoded `@` is not decoded: it can't make part of the user
/// name into the host, so the target is routed as written.
#[test]
fn percent_encoded_at_sign_is_not_decoded_into_a_host() {
    let (t, _) =
        route_both_ways("GET http://user%40evil.example/ HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
    assert_eq!(t.host, "user%40evil.example");
    assert_ne!(t.host, "evil.example");
}

/// In origin form the Host header is what routes, and userinfo there is
/// refused in every shape.
#[test]
fn userinfo_in_the_host_header_of_an_origin_form_request_is_refused() {
    for host in [
        "user@example.com",
        "user:pass@example.com",
        "u:p@example.com:8080",
        ":@example.com",
        "@example.com",
        "example.com@",
        " user@example.com ",
        "user@[2001:db8::1]:8080",
    ] {
        let raw = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            route_both_ways(&raw).unwrap_err(),
            ForwardError::Userinfo,
            "{host:?}"
        );
    }
    // Without userinfo it routes as before.
    let (t, _) = route_both_ways("GET /x HTTP/1.1\r\nHost: example.com:8080\r\n\r\n").unwrap();
    assert_eq!((t.host.as_str(), t.port), ("example.com", 8080));
}

/// An absolute-form target routes by its URL, so a Host header with
/// userinfo beside it can't steer the request, and isn't sent on.
#[test]
fn host_header_userinfo_beside_an_absolute_form_target_is_dropped() {
    let (t, out) =
        route_both_ways("GET http://example.com/x HTTP/1.1\r\nHost: user@evil.example\r\n\r\n")
            .unwrap();
    assert_eq!((t.host.as_str(), t.port), ("example.com", 80));
    assert!(out.contains("\r\nHost: example.com\r\n"), "{out}");
    assert!(!out.contains("evil"), "{out}");
}

/// A CONNECT authority with userinfo, in any shape, gives no tunnel
/// target; without it the target is parsed as before.
#[test]
fn connect_authority_with_userinfo_has_no_target() {
    for authority in [
        "user@example.com:443",
        "user:pass@example.com:443",
        ":@example.com:443",
        "@example.com:443",
        "user:@example.com:443",
        "example.com:443@other.example:443",
        "user@[2001:db8::1]:443",
        "u%40x@example.com:443",
    ] {
        let raw = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        assert_eq!(parse_connect_target(raw.as_bytes()), None, "{authority}");
        // The forward path hands every CONNECT to the tunnel code.
        assert_eq!(
            route_both_ways(&raw).unwrap_err(),
            ForwardError::IsConnect,
            "{authority}"
        );
    }
    for (authority, host, port) in [
        ("example.com:443", "example.com", 443),
        ("[2001:db8::1]:8443", "2001:db8::1", 8443),
        ("93.184.216.34:22", "93.184.216.34", 22),
    ] {
        let raw = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
        assert_eq!(
            parse_connect_target(raw.as_bytes()),
            Some(Target {
                host: host.into(),
                port
            }),
            "{authority}"
        );
    }
}

/// A backslash before an `@` (which some URL parsers read as a path
/// separator) can't hide userinfo: the request is refused either way.
#[test]
fn backslash_before_an_at_sign_is_not_routed() {
    let raw = "GET http://good.example\\@evil.example/ HTTP/1.1\r\nHost: h\r\n\r\n";
    let req = Bytes::from(raw.as_bytes().to_vec());
    let routed = rewrite_forward_with_metadata(&req, Some(ip()), None);
    assert!(routed.is_err(), "{:?}", routed.map(|(t, _, _)| t));
}

/// The hand-written decimal and IPv4 formatting used for `Host` and
/// `X-Forwarded-For` writes exactly what `Display` does.
#[test]
fn hand_formatted_numbers_and_addresses_match_display() {
    for n in [
        0u32,
        1,
        9,
        10,
        80,
        99,
        100,
        255,
        443,
        1000,
        8080,
        9999,
        10000,
        65535,
        u32::MAX,
    ] {
        let mut out = Vec::new();
        push_decimal(&mut out, n);
        assert_eq!(out, n.to_string().as_bytes(), "{n}");
    }
    let mut seed: u32 = 0x1234_5678;
    let mut addrs: Vec<IpAddr> = vec![
        "0.0.0.0".parse().unwrap(),
        "255.255.255.255".parse().unwrap(),
        "10.0.0.1".parse().unwrap(),
        "192.168.100.9".parse().unwrap(),
        "::1".parse().unwrap(),
        "2001:db8::8:800:200c:417a".parse().unwrap(),
        "::ffff:192.0.2.1".parse().unwrap(),
    ];
    for _ in 0..2000 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        addrs.push(IpAddr::V4(seed.into()));
    }
    for ip in addrs {
        let mut out = Vec::new();
        push_ip(&mut out, ip);
        assert_eq!(out, ip.to_string().as_bytes(), "{ip}");
    }
}
