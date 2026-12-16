//! Review tests: the target the SSRF checks are given is the one the
//! request names, in every request form, with brackets stripped and the
//! host otherwise as written.

use super::*;
use crate::config::SecurityConfig;
use crate::security::is_blocked_target;

fn target_of(req: &str) -> Target {
    rewrite(req).unwrap().0
}

fn t(host: &str, port: u16) -> Target {
    Target {
        host: host.into(),
        port,
    }
}

/// CONNECT targets reach the checks with brackets stripped and the host
/// otherwise untouched (case, trailing dots, scope, numeric names), so
/// nothing is normalised away before the policy sees it.
#[test]
fn connect_targets_are_passed_on_as_written() {
    for (authority, host, port) in [
        ("[::ffff:127.0.0.1]:443", "::ffff:127.0.0.1", 443),
        ("[64:ff9b::a9fe:a9fe]:80", "64:ff9b::a9fe:a9fe", 80),
        ("[fe80::1%25eth0]:22", "fe80::1%25eth0", 22),
        ("[FE80::1%1]:22", "FE80::1%1", 22),
        ("WWW.Evil.Example..:443", "WWW.Evil.Example..", 443),
        ("2130706433:443", "2130706433", 443),
        ("0x7f.1:8080", "0x7f.1", 8080),
    ] {
        let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        assert_eq!(
            parse_connect_target(req.as_bytes()),
            Some(t(host, port)),
            "{authority}"
        );
    }
}

/// A CONNECT with no usable port, or with user information, has no target
/// at all (it is never checked against a default port and let through).
#[test]
fn connect_without_a_usable_target_is_refused() {
    for authority in [
        "[::1]",
        "[::1]:0",
        "[::1]:x",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "user@127.0.0.1:443",
        ":443",
        "[]:443",
    ] {
        let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(parse_connect_target(req.as_bytes()), None, "{authority}");
    }
}

/// In a plain request the target comes from the URL, never from a Host
/// header naming somewhere else; a missing, zero or malformed port becomes
/// 80, and the target is blocked all the same.
#[test]
fn plain_request_targets_come_from_the_url_and_are_checked() {
    let sec = SecurityConfig::default();
    for (req, want) in [
        (
            "GET http://[::ffff:169.254.169.254]/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            t("::ffff:169.254.169.254", 80),
        ),
        (
            "GET http://127.0.0.1:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            t("127.0.0.1", 80),
        ),
        (
            "GET http://[::1]:abc/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            t("::1", 80),
        ),
        (
            "GET http://LOCALHOST.?x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            t("LOCALHOST.", 80),
        ),
        (
            "GET HTTP://[64:FF9B::7F00:1]:8080#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
            t("64:FF9B::7F00:1", 8080),
        ),
        (
            "GET / HTTP/1.1\r\nHost:  [fd00::1]:8443 \r\n\r\n",
            t("fd00::1", 8443),
        ),
    ] {
        let got = target_of(req);
        assert_eq!(got, want, "{req:?}");
        assert!(
            is_blocked_target(&got.host, Some(got.port), &sec).is_some(),
            "{req:?}"
        );
    }
}

/// User information can't be used to make the target look like another
/// host: such requests are refused outright.
#[test]
fn userinfo_cannot_disguise_the_target() {
    for req in [
        "GET http://example.com@127.0.0.1/ HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET http://example.com:80@[::1]/ HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com@127.0.0.1\r\n\r\n",
    ] {
        assert_eq!(rewrite(req).unwrap_err(), ForwardError::Userinfo, "{req:?}");
    }
}
