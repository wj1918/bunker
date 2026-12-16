//! Review tests: how config validation treats `blocked_hosts` entries.

use super::*;

fn validate_hosts(entries: &str) -> Result<(), String> {
    config_from(&format!(
        "proxy:\n  security:\n    blocked_hosts: [{entries}]\n"
    ))
    .validate()
}

/// Every form an operator may legitimately write loads.
#[test]
fn validate_accepts_every_matchable_blocked_hosts_form() {
    for entries in [
        r#""example.com""#,
        r#""EXAMPLE.COM""#,
        r#""example.com.""#,
        r#""*.example.com""#,
        r#""*.example.com.""#,
        r#""xn--bcher-kva.example""#,
        r#""bücher.example""#,
        r#""10.1.2.3""#,
        r#""93.184.216.34""#,
        r#""::1""#,
        r#""2001:db8::1""#,
        r#""fd00::1""#,
        r#""localhost""#,
        r#""*.internal", "evil.com", "fd00::1""#,
    ] {
        assert_eq!(validate_hosts(entries), Ok(()), "{entries}");
    }
    // Unquoted YAML scalars are strings too.
    assert_eq!(validate_hosts("evil.com, 10.1.2.3"), Ok(()));
    // An empty list, and no list at all.
    assert_eq!(validate_hosts(""), Ok(()));
}

/// Each entry that can never match stops startup, with an error naming the
/// setting, the entry as written, and why.
#[test]
fn validate_refuses_each_unmatchable_blocked_hosts_entry_by_name() {
    for (entry, why) in [
        ("metadata.*", "wildcard"),
        ("*internal", "wildcard"),
        ("*.*.internal", "wildcard"),
        ("ev*l.com", "wildcard"),
        ("*", "wildcard"),
        ("", "names no host"),
        (".", "names no host"),
        ("*.", "names no host"),
        ("http://evil.com", "not a host name"),
        ("evil.com/path", "not a host name"),
        ("evil.com:8080", "not a host name"),
        ("10.1.2.3:80", "not a host name"),
        ("[::1]", "not a host name"),
        ("[::1]:443", "not a host name"),
        ("fe80::1%eth0", "not a host name"),
        ("user@evil.com", "not a host name"),
        ("evil .com", "not a host name"),
    ] {
        let err = validate_hosts(&format!("{entry:?}")).unwrap_err();
        assert!(err.contains("blocked_hosts"), "{entry:?}: {err}");
        assert!(err.contains(&format!("{entry:?}")), "{entry:?}: {err}");
        assert!(err.contains(why), "{entry:?}: {err}");
    }
}

/// One bad entry among good ones is still refused, and the error names
/// the bad one, not its neighbours.
#[test]
fn validate_names_the_bad_entry_among_good_ones() {
    let err = validate_hosts(r#""evil.com", "*.internal", "metadata.*", "fd00::1""#).unwrap_err();
    assert!(err.contains("\"metadata.*\""), "{err}");
    assert!(!err.contains("\"evil.com\""), "{err}");
    assert!(!err.contains("\"*.internal\""), "{err}");
}

/// The entries are checked whatever `block_private_ips` says: the
/// blocklist works on its own.
#[test]
fn validate_checks_blocked_hosts_with_block_private_ips_off() {
    let cfg = config_from(
        "proxy:\n  security:\n    block_private_ips: false\n    blocked_hosts: [\"metadata.*\"]\n",
    );
    assert!(cfg.validate().unwrap_err().contains("blocked_hosts"));
}
