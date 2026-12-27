//! Review tests for destination filtering in the engine: what happens to a
//! request whose target is a special address in some spelling, a name that
//! resolves to one, or a `blocked_hosts` entry — end to end through
//! `proxy_forward`, and at `resolve_target`.
//!
//! No test here looks a name up for real: names are answered from a DNS
//! cache filled beforehand, and the only OS lookups are of numeric scoped
//! IPv6 literals, which `getaddrinfo` parses without asking any server.

use super::*;
use crate::dns::wire::{builder, RecordType};
use crate::dns::{CacheKey, DnsCache, DnsClient};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn sec_on() -> SecurityConfig {
    SecurityConfig::default()
}

fn sec_off() -> SecurityConfig {
    SecurityConfig {
        block_private_ips: false,
        ..SecurityConfig::default()
    }
}

/// An OS-resolver client whose cache already answers each of `answers`, so
/// those names are never looked up for real.
fn primed_client(answers: &[(&str, &[IpAddr])]) -> Arc<DnsClient> {
    let mut cache = DnsCache::new(crate::config::DnsCacheConfig {
        enabled: true,
        max_entries: 1000,
        min_ttl_seconds: 3600,
        max_ttl_seconds: 3600,
    });
    for (host, ips) in answers {
        for qtype in [RecordType::A, RecordType::AAAA] {
            let query = builder::build_query(host, qtype, 0);
            let response = builder::build_response_with_ips(&query, ips, qtype, 3600);
            cache.put(CacheKey::for_host(host, qtype).unwrap(), response, 3600);
        }
    }
    Arc::new(DnsClient::new_os(Some(Arc::new(tokio::sync::Mutex::new(
        cache,
    )))))
}

fn resolve(
    host: &str,
    sec: &SecurityConfig,
    dns: &Arc<DnsClient>,
) -> Result<Vec<SocketAddr>, AcquireErr> {
    rt().block_on(resolve_target(host, 443, sec, dns))
}

fn is_blocked(r: &Result<Vec<SocketAddr>, AcquireErr>) -> bool {
    matches!(r, Err(AcquireErr::Blocked(_)))
}

/// Run `proxy_forward` on a tokio runtime (so names can be resolved) for
/// one client sending `requests`, with `cfg`.
fn run_on_tokio(
    requests: Vec<&[u8]>,
    upstreams: &[SharedConn],
    cfg: EngineConfig,
) -> (String, ScriptConnect) {
    let client = SharedConn::new(requests);
    let connector = ScriptConnect::new(upstreams);
    let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
    rt().block_on(proxy_forward(
        client.clone(),
        connector.clone(),
        Arc::new(cfg),
        "10.0.0.7".parse().unwrap(),
        pool,
    ));
    (client.written(), connector)
}

const FORBIDDEN: &str = "HTTP/1.1 403 ";

/// Private and special addresses a name may resolve to, in every family
/// and embedding form.
const SPECIAL: &[&str] = &[
    "0.0.0.0",
    "10.0.0.1",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "192.0.0.8",
    "192.0.2.1",
    "192.168.1.1",
    "198.18.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:0:a9fe:a9fe",
    "::a9fe:a9fe",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::808:808",
    "2002:a9fe:a9fe::1",
    "2001:0:808:808::1",
    "100::1",
    "2001:2::1",
    "2001:10::1",
    "2001:db8::1",
    "fc00::1",
    "fe80::1",
    "fec0::1",
    "ff02::1",
];

/// A name that resolves to any special address is refused at resolution
/// (DNS rebinding), and the same answer is allowed with the policy off.
#[test]
fn names_resolving_to_any_special_address_are_blocked() {
    for bad in SPECIAL {
        let addrs = [ip(bad)];
        let dns = primed_client(&[("rebind.test", &addrs)]);
        assert!(
            is_blocked(&resolve("rebind.test", &sec_on(), &dns)),
            "rebind.test -> {bad}"
        );
        assert!(
            resolve("rebind.test", &sec_off(), &dns).is_ok(),
            "rebind.test -> {bad} with block_private_ips off"
        );
    }
}

/// One special address in a mixed answer blocks it, in either family; an
/// all-public answer, including NAT64/6to4/mapped forms of public IPv4
/// addresses, comes back whole.
#[test]
fn a_mixed_answer_is_blocked_by_its_one_special_address() {
    let public = [
        ip("93.184.216.34"),
        ip("2606:4700:4700::1111"),
        ip("64:ff9b::5db8:d822"),
        ip("2002:5db8:d822::1"),
    ];
    let dns = primed_client(&[("public.test", &public)]);
    let Ok(got) = resolve("public.test", &sec_on(), &dns) else {
        panic!("an all-public answer must not be refused");
    };
    assert!(got.iter().all(|a| a.port() == 443));
    let mut got: Vec<IpAddr> = got.iter().map(|a| a.ip()).collect();
    let mut want = public.to_vec();
    got.sort();
    want.sort();
    assert_eq!(got, want);

    for bad in ["10.0.0.1", "fd00::1", "64:ff9b::7f00:1"] {
        let mut mixed = public.to_vec();
        mixed.push(ip(bad));
        let dns = primed_client(&[("mixed.test", &mixed)]);
        assert!(is_blocked(&resolve("mixed.test", &sec_on(), &dns)), "{bad}");
    }
}

/// Legacy IPv4 spellings are names to the proxy: the literal check does not
/// see them, and they go to the resolver. Where it turns them into an
/// address (glibc and macOS do, as 127.0.0.1; Windows looks them up as
/// names and fails), that address is checked and the request refused
/// before any connection.
#[test]
fn legacy_numeric_ipv4_names_are_blocked_once_resolved() {
    let loopback = [ip("127.0.0.1")];
    let forms = [
        "2130706433",
        "0x7f.1",
        "0x7f000001",
        "017700000001",
        "0177.0.0.1",
        "127.1",
        "127.000.000.001",
    ];
    for form in forms {
        assert!(
            is_blocked_target(form, Some(443), &sec_on()).is_none(),
            "{form} is a name to the literal check"
        );
        let dns = primed_client(&[(form, &loopback)]);
        assert!(is_blocked(&resolve(form, &sec_on(), &dns)), "{form}");

        // End to end: refused, and nothing was connected to.
        let connect = format!("CONNECT {form}:443 HTTP/1.1\r\nHost: {form}:443\r\n\r\n");
        let get = format!("GET http://{form}/ HTTP/1.1\r\nHost: {form}\r\n\r\n");
        for request in [connect, get] {
            let cfg = EngineConfig {
                dns_client: Arc::clone(&dns),
                ..forward_test_engine_config()
            };
            let (client, connector) = run_on_tokio(vec![request.as_bytes()], &[], cfg);
            assert!(client.starts_with(FORBIDDEN), "{request:?}: {client}");
            assert_eq!(connector.connects(), 0, "{request:?}");
        }
    }
}

/// Scoped IPv6 literals (`fe80::1%1`) are not addresses to the literal
/// check either; the OS resolver parses them (no server is asked) and the
/// address that comes back is checked. Whatever the platform makes of the
/// scope, the target is never reached.
#[test]
fn scoped_ipv6_literals_are_never_reached() {
    let dns = Arc::new(DnsClient::new_os(None));
    for host in ["fe80::1%1", "::1%1", "::ffff:127.0.0.1%1", "fd00::1%1"] {
        assert!(host.parse::<IpAddr>().is_err(), "{host}");
        assert!(resolve(host, &sec_on(), &dns).is_err(), "{host}");

        let request = format!("CONNECT [{host}]:443 HTTP/1.1\r\nHost: [{host}]:443\r\n\r\n");
        let cfg = EngineConfig {
            dns_client: Arc::clone(&dns),
            ..forward_test_engine_config()
        };
        let (client, connector) = run_on_tokio(vec![request.as_bytes()], &[], cfg);
        assert!(
            client.starts_with(FORBIDDEN) || client.starts_with("HTTP/1.1 502 "),
            "{host}: {client}"
        );
        assert_eq!(connector.connects(), 0, "{host}");
    }
}

/// Literal special targets in every spelling are refused before any
/// resolution or connection, for CONNECT, absolute-form and Host-header
/// requests.
#[test]
fn literal_special_targets_are_refused_in_every_request_form() {
    let hosts = [
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "[::]",
        "[::1]",
        "[0:0:0:0:0:0:0:1]",
        "[::ffff:127.0.0.1]",
        "[::FFFF:7F00:1]",
        "[::ffff:0:a9fe:a9fe]",
        "[::127.0.0.1]",
        "[64:ff9b::169.254.169.254]",
        "[64:ff9b:1::a00:1]",
        "[2002:a9fe:a9fe::]",
        "[2001::1]",
        "[2001:db8::1]",
        "[100::1]",
        "[FE80::1]",
        "[fd00::1]",
        "[ff02::1]",
        "localhost",
        "LOCALHOST.",
        "metadata.google.internal",
    ];
    for host in hosts {
        let requests = [
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"),
            format!("GET http://{host}/latest/meta-data/ HTTP/1.1\r\nHost: x\r\n\r\n"),
            format!("GET http://{host}:8080/ HTTP/1.1\r\nHost: x\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: {host}:8080\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ];
        for request in requests {
            let (client, connector) = run_forward_cfg(
                SharedConn::new(vec![request.as_bytes()]),
                &[],
                forward_test_config(),
            );
            assert!(client.starts_with(FORBIDDEN), "{request:?}: {client}");
            assert_eq!(connector.connects(), 0, "{request:?}");
        }
    }
}

/// IPv6 forms that carry a public IPv4 address are not over-blocked: the
/// request is forwarded.
#[test]
fn ipv6_forms_of_public_ipv4_addresses_are_forwarded() {
    for host in [
        "[::ffff:93.184.216.34]",
        "[64:ff9b::5db8:d822]",
        "[2002:5db8:d822::1]",
    ] {
        let upstream = SharedConn::new(vec![OK_2]);
        let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (client, connector) = run_forward_cfg(
            SharedConn::new(vec![request.as_bytes()]),
            std::slice::from_ref(&upstream),
            forward_test_config(),
        );
        assert_eq!(client.as_bytes(), OK_2, "{host}");
        assert_eq!(connector.connects(), 1, "{host}");
    }
}

/// `blocked_hosts` entries refuse their hosts in any case and with any
/// number of trailing dots, in every request form, before resolution, with
/// the private-address policy on or off. A host that only shares a suffix
/// is forwarded.
#[test]
fn blocked_hosts_are_refused_end_to_end_and_suffix_lookalikes_are_not() {
    for block_private_ips in [true, false] {
        let security = SecurityConfig {
            block_private_ips,
            blocked_hosts: vec!["*.evil.example".into(), "Bad.Example.".into()],
            ..SecurityConfig::default()
        };
        let cfg = || EngineConfig {
            security: Arc::new(security.clone()),
            // Nothing blocked may get as far as resolution.
            dns_client: primed_client(&[]),
            ..forward_test_engine_config()
        };
        for request in [
            "CONNECT WWW.EVIL.EXAMPLE.:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            "CONNECT evil.example:22 HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET http://Bad.Example../x HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET http://a.b.bad.example:8080/ HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: sub.bad.example:8080\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: EVIL.example.\r\n\r\n",
        ] {
            let (client, connector) = run_on_tokio(vec![request.as_bytes()], &[], cfg());
            assert!(client.starts_with(FORBIDDEN), "{request:?}: {client}");
            assert_eq!(connector.connects(), 0, "{request:?}");
        }

        let public = [ip("93.184.216.34")];
        for host in ["notevil.example", "evil.example.org", "notbad.example"] {
            let upstream = SharedConn::new(vec![OK_2]);
            let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let cfg = EngineConfig {
                dns_client: primed_client(&[(host, &public)]),
                ..cfg()
            };
            let (client, connector) = run_on_tokio(
                vec![request.as_bytes()],
                std::slice::from_ref(&upstream),
                cfg,
            );
            assert_eq!(client.as_bytes(), OK_2, "{host}");
            assert_eq!(connector.connects(), 1, "{host}");
        }
    }
}
