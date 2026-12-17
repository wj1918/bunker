use super::*;

// Tests for the connection admission and lifecycle review fixes: the
// per-client connection cap and its interplay with the global cap and the
// rate limiter, slot release, poisoned locks, the allowlist drop log, the
// shared connect deadline and the tunnel idle limit as `proxy_forward`
// passes it on.

/// What an admission decision amounts to, for compact assertions.
fn outcome(decision: &AdmitDecision) -> &'static str {
    match decision {
        AdmitDecision::Allowed(_) => "allowed",
        AdmitDecision::SilentDrop => "dropped",
        AdmitDecision::Reject(bytes) if *bytes == RESP_429_CLIENT_CONNS => "per-client cap",
        AdmitDecision::Reject(bytes) if *bytes == crate::helpers::ACCEPT_CAPACITY_RESP => {
            "global cap"
        }
        AdmitDecision::Reject(bytes) if *bytes == crate::helpers::ACCEPT_RATELIMIT_RESP => {
            "rate limit"
        }
        AdmitDecision::Reject(_) => "other refusal",
    }
}

fn caps(max_connections: usize, per_client: usize) -> EngineConfig {
    EngineConfig {
        max_connections,
        max_connections_per_client: per_client,
        ..forward_test_engine_config()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Connections the per-client table counts for `client`.
fn held_by(adm: &Admission, client: &str) -> usize {
    adm.per_client
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&ip(client))
        .copied()
        .unwrap_or(0)
}

fn table_is_empty(adm: &Admission) -> bool {
    adm.per_client
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_empty()
}

fn allowed(decision: AdmitDecision) -> ConnGuard {
    match decision {
        AdmitDecision::Allowed(guard) => guard,
        other => panic!(
            "expected the connection to be admitted, got {}",
            outcome(&other)
        ),
    }
}

#[test]
fn per_client_cap_admits_exactly_the_limit_and_refuses_the_next() {
    let cfg = caps(0, 2);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("203.0.113.1");
    let first = allowed(admit(&cfg, &adm, a));
    let second = allowed(admit(&cfg, &adm, a));
    assert_eq!(held_by(&adm, "203.0.113.1"), 2);
    for _ in 0..3 {
        assert_eq!(outcome(&admit(&cfg, &adm, a)), "per-client cap");
    }
    // The refusals took nothing, in total or for the client.
    assert_eq!(adm.open(), 2);
    assert_eq!(held_by(&adm, "203.0.113.1"), 2);
    drop(first);
    assert_eq!(held_by(&adm, "203.0.113.1"), 1);
    let third = allowed(admit(&cfg, &adm, a));
    drop((second, third));
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

#[test]
fn per_client_cap_of_zero_means_unlimited() {
    let cfg = caps(0, 0);
    let adm = Admission::new(RateLimitConfig {
        enabled: false,
        ..RateLimitConfig::default()
    });
    let a = ip("203.0.113.2");
    let guards: Vec<_> = (0..500).map(|_| allowed(admit(&cfg, &adm, a))).collect();
    assert_eq!(adm.open(), 500);
    assert_eq!(held_by(&adm, "203.0.113.2"), 500);
    drop(guards);
    assert_eq!(adm.open(), 0);
    assert!(
        table_is_empty(&adm),
        "an unlimited client must not stay in the table"
    );
}

#[test]
fn global_cap_of_zero_means_unlimited_but_connections_are_still_counted() {
    let cfg = caps(0, 0);
    let adm = Admission::new(RateLimitConfig {
        enabled: false,
        ..RateLimitConfig::default()
    });
    let guards: Vec<_> = (0..300u32)
        .map(|i| {
            allowed(admit(
                &cfg,
                &adm,
                IpAddr::from((0xcb00_7100u32 + i).to_be_bytes()),
            ))
        })
        .collect();
    assert_eq!(adm.open(), 300);
    drop(guards);
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

/// The global cap is checked first: a full proxy answers 503 even to a
/// client that is also at its own cap, and a refusal at the global cap
/// adds nothing to the per-client table.
#[test]
fn global_cap_is_checked_before_the_per_client_cap() {
    let cfg = caps(2, 1);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("203.0.113.10");
    let _a = allowed(admit(&cfg, &adm, a));
    let b = allowed(admit(&cfg, &adm, ip("203.0.113.11")));
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("203.0.113.12"))),
        "global cap"
    );
    assert_eq!(held_by(&adm, "203.0.113.12"), 0);
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "global cap");
    assert_eq!(adm.open(), 2);
    // With room again in total, the client's own cap is what stops it.
    drop(b);
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "per-client cap");
    assert_eq!(adm.open(), 1);
    // ... and anyone else gets in.
    let _c = allowed(admit(&cfg, &adm, ip("203.0.113.12")));
    assert_eq!(adm.open(), 2);
}

/// A per-client cap above the global one never lets a client past the
/// global cap.
#[test]
fn per_client_cap_above_the_global_cap_is_bounded_by_it() {
    let cfg = caps(3, 10);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("203.0.113.13");
    let _held: Vec<_> = (0..3).map(|_| allowed(admit(&cfg, &adm, a))).collect();
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "global cap");
    assert_eq!(held_by(&adm, "203.0.113.13"), 3);
}

#[test]
fn separate_clients_have_independent_caps() {
    let cfg = caps(0, 1);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = allowed(admit(&cfg, &adm, ip("198.51.100.1")));
    let _b = allowed(admit(&cfg, &adm, ip("198.51.100.2")));
    let _v6 = allowed(admit(&cfg, &adm, ip("2001:db8::1")));
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("198.51.100.1"))),
        "per-client cap"
    );
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("198.51.100.2"))),
        "per-client cap"
    );
    // Freeing one client's slot frees only that client.
    drop(a);
    assert_eq!(held_by(&adm, "198.51.100.1"), 0);
    assert_eq!(held_by(&adm, "198.51.100.2"), 1);
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("198.51.100.2"))),
        "per-client cap"
    );
    let _a = allowed(admit(&cfg, &adm, ip("198.51.100.1")));
}

/// An IPv4 client reaching a dual-stack listener appears as `::ffff:a.b.c.d`;
/// both spellings share one count, and its slots are released under the
/// IPv4 key whichever spelling took them.
#[test]
fn ipv4_mapped_clients_share_the_ipv4_count_and_release_it() {
    let cfg = caps(0, 2);
    let adm = Admission::new(cfg.rate_limit.clone());
    let mapped = ip("::ffff:192.0.2.77");
    let plain = ip("192.0.2.77");
    let g1 = allowed(admit(&cfg, &adm, mapped));
    let g2 = allowed(admit(&cfg, &adm, mapped));
    assert_eq!(held_by(&adm, "192.0.2.77"), 2);
    assert_eq!(held_by(&adm, "::ffff:192.0.2.77"), 0);
    assert_eq!(outcome(&admit(&cfg, &adm, plain)), "per-client cap");
    drop(g1);
    let g3 = allowed(admit(&cfg, &adm, plain));
    assert_eq!(outcome(&admit(&cfg, &adm, mapped)), "per-client cap");
    drop((g2, g3));
    assert!(table_is_empty(&adm));
    assert_eq!(adm.open(), 0);
}

/// A connection refused by the rate limiter gives back both the global and
/// the per-client slot it had reserved.
#[test]
fn rate_limited_connection_gives_back_both_slots() {
    let cfg = caps(5, 2);
    let adm = Admission::new(RateLimitConfig {
        enabled: true,
        max_requests: 1,
        window_seconds: 3600,
        ..RateLimitConfig::default()
    });
    let a = ip("203.0.113.20");
    let first = allowed(admit(&cfg, &adm, a));
    for _ in 0..4 {
        assert_eq!(outcome(&admit(&cfg, &adm, a)), "rate limit");
    }
    assert_eq!(adm.open(), 1);
    assert_eq!(held_by(&adm, "203.0.113.20"), 1);
    drop(first);
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "rate limit");
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

/// The per-client cap is checked before the rate limiter, so refusals at
/// the cap do not use up the client's rate-limit allowance.
#[test]
fn per_client_refusals_do_not_spend_the_rate_limit_allowance() {
    let cfg = caps(0, 1);
    let adm = Admission::new(RateLimitConfig {
        enabled: true,
        max_requests: 2,
        window_seconds: 3600,
        ..RateLimitConfig::default()
    });
    let a = ip("203.0.113.21");
    let first = allowed(admit(&cfg, &adm, a));
    for _ in 0..10 {
        assert_eq!(outcome(&admit(&cfg, &adm, a)), "per-client cap");
    }
    drop(first);
    let second = allowed(admit(&cfg, &adm, a));
    drop(second);
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "rate limit");
}

/// A connection task that panics still gives its slots back (the guard is
/// dropped while unwinding), so a panicking request cannot leak capacity.
#[test]
fn slots_are_released_when_the_connection_task_panics() {
    let cfg = caps(2, 1);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("203.0.113.30");
    for _ in 0..5 {
        let guard = allowed(admit(&cfg, &adm, a));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _g = guard;
            panic!("the connection task failed");
        }));
        assert!(result.is_err());
        assert_eq!(adm.open(), 0);
        assert!(table_is_empty(&adm));
    }
}

/// A panic while the per-client table is locked poisons it; admission and
/// release go on working with the counts intact.
#[test]
fn admission_and_release_survive_a_poisoned_per_client_lock() {
    let cfg = caps(10, 2);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("203.0.113.31");
    let held = allowed(admit(&cfg, &adm, a));
    let poisoner = Arc::clone(&adm);
    let _ = std::thread::spawn(move || {
        let _table = poisoner.per_client.lock().unwrap();
        panic!("poison the per-client table");
    })
    .join();
    assert!(adm.per_client.is_poisoned());
    let second = allowed(admit(&cfg, &adm, a));
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "per-client cap");
    assert_eq!(held_by(&adm, "203.0.113.31"), 2);
    drop((held, second));
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

/// The poisoned limiter keeps its state: a client over its rate is still
/// refused after the lock was poisoned.
#[test]
fn a_poisoned_rate_limiter_still_enforces_its_limit() {
    let cfg = caps(0, 0);
    let adm = Admission::new(RateLimitConfig {
        enabled: true,
        max_requests: 1,
        window_seconds: 3600,
        ..RateLimitConfig::default()
    });
    let a = ip("203.0.113.32");
    drop(allowed(admit(&cfg, &adm, a)));
    let poisoner = Arc::clone(&adm);
    let _ = std::thread::spawn(move || {
        let _limiter = poisoner.limiter.lock().unwrap();
        panic!("poison the limiter");
    })
    .join();
    assert!(adm.limiter.is_poisoned());
    assert_eq!(outcome(&admit(&cfg, &adm, a)), "rate limit");
    // Another client is unaffected.
    drop(allowed(admit(&cfg, &adm, ip("203.0.113.33"))));
    assert_eq!(adm.open(), 0);
}

/// Many workers admitting one client at once never let it past its cap.
#[test]
fn concurrent_admissions_never_exceed_the_per_client_cap() {
    let cfg = Arc::new(caps(1000, 10));
    let adm = Admission::new(RateLimitConfig {
        enabled: false,
        ..RateLimitConfig::default()
    });
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let (cfg, adm, barrier) = (Arc::clone(&cfg), Arc::clone(&adm), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                (0..50)
                    .filter_map(|_| match admit(&cfg, &adm, ip("203.0.113.40")) {
                        AdmitDecision::Allowed(guard) => Some(guard),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let guards: Vec<ConnGuard> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    assert_eq!(guards.len(), 10);
    assert_eq!(adm.open(), 10);
    assert_eq!(held_by(&adm, "203.0.113.40"), 10);
    drop(guards);
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

/// Many workers admitting different clients at once never pass the global
/// cap, and a refusal at it leaves no per-client entry behind.
#[test]
fn concurrent_admissions_never_exceed_the_global_cap() {
    let cfg = Arc::new(caps(20, 5));
    let adm = Admission::new(RateLimitConfig {
        enabled: false,
        ..RateLimitConfig::default()
    });
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let workers: Vec<_> = (0..8u32)
        .map(|t| {
            let (cfg, adm, barrier) = (Arc::clone(&cfg), Arc::clone(&adm), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                (0..40u32)
                    .filter_map(|i| {
                        let peer = IpAddr::from((0xc633_6400u32 + t * 64 + i).to_be_bytes());
                        match admit(&cfg, &adm, peer) {
                            AdmitDecision::Allowed(guard) => Some(guard),
                            _ => None,
                        }
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let guards: Vec<ConnGuard> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    assert_eq!(guards.len(), 20);
    assert_eq!(adm.open(), 20);
    assert_eq!(
        adm.per_client.lock().unwrap().values().sum::<usize>(),
        20,
        "only admitted connections are in the per-client table"
    );
    drop(guards);
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
}

/// A client outside the allowlist takes no slot, and its drops between two
/// log lines are counted for the next one.
#[test]
fn allowlist_drops_take_no_slot_and_are_counted_for_the_next_line() {
    let cfg = EngineConfig {
        security: Arc::new(SecurityConfig {
            allowed_source_ips: vec!["10.0.0.0/8".into()],
            ..SecurityConfig::default()
        }),
        ..caps(1, 1)
    };
    let adm = Admission::new(cfg.rate_limit.clone());
    let outsider = ip("203.0.113.50");
    let t0 = std::time::Instant::now();
    for s in 0..4 {
        let decision = admit_at(&cfg, &adm, outsider, t0 + Duration::from_secs(s));
        assert_eq!(outcome(&decision), "dropped");
    }
    assert_eq!(adm.open(), 0);
    assert!(table_is_empty(&adm));
    // The first drop was logged, the other three were counted.
    assert_eq!(
        adm.dropped.should_log(outsider, t0 + DROP_LOG_INTERVAL),
        Some(3)
    );
    // The single slot is still free for an allowed client.
    let _inside = allowed(admit_at(&cfg, &adm, ip("10.1.2.3"), t0));
}

/// An allowlisted IPv4 client arriving as an IPv4-mapped IPv6 address is
/// let in, and counted with its IPv4 address.
#[test]
fn allowlisted_client_arriving_as_mapped_ipv6_is_admitted_and_counted_as_ipv4() {
    let cfg = EngineConfig {
        security: Arc::new(SecurityConfig {
            allowed_source_ips: vec!["10.0.0.0/8".into()],
            ..SecurityConfig::default()
        }),
        ..caps(0, 1)
    };
    let adm = Admission::new(cfg.rate_limit.clone());
    let _g = allowed(admit(&cfg, &adm, ip("::ffff:10.9.8.7")));
    assert_eq!(held_by(&adm, "10.9.8.7"), 1);
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("10.9.8.7"))),
        "per-client cap"
    );
    // A mapped address outside the allowlist is still dropped.
    assert_eq!(
        outcome(&admit(&cfg, &adm, ip("::ffff:203.0.113.9"))),
        "dropped"
    );
}

/// Refusal log lines are throttled per client, with the mapped and plain
/// spellings of one IPv4 client sharing an allowance.
#[test]
fn refusal_log_treats_mapped_and_plain_ipv4_as_one_client() {
    let cfg = caps(0, 1);
    let adm = Admission::new(cfg.rate_limit.clone());
    let plain = ip("198.51.100.60");
    let mapped = ip("::ffff:198.51.100.60");
    let t0 = std::time::Instant::now();
    let at = |s| t0 + Duration::from_secs(s);
    let _held = allowed(admit_at(&cfg, &adm, plain, at(0)));
    // First refusal (mapped) is logged, the next ones (either spelling)
    // are counted against the same client.
    assert_eq!(
        outcome(&admit_at(&cfg, &adm, mapped, at(1))),
        "per-client cap"
    );
    assert_eq!(
        outcome(&admit_at(&cfg, &adm, plain, at(2))),
        "per-client cap"
    );
    assert_eq!(
        outcome(&admit_at(&cfg, &adm, mapped, at(3))),
        "per-client cap"
    );
    let kind = "max_connections_per_client";
    assert_eq!(adm.refusal_to_log(kind, plain, at(30)), None);
    assert_eq!(adm.refusal_to_log(kind, plain, at(61)), Some(3));
}

/// Refusals at the global cap and at the per-client cap are throttled as
/// separate kinds of line: one does not silence the other.
#[test]
fn refusal_kinds_are_throttled_separately() {
    let cfg = caps(2, 1);
    let adm = Admission::new(cfg.rate_limit.clone());
    let a = ip("198.51.100.70");
    let t0 = std::time::Instant::now();
    let at = |s| t0 + Duration::from_secs(s);
    let _a = allowed(admit_at(&cfg, &adm, a, at(0)));
    let b = allowed(admit_at(&cfg, &adm, ip("198.51.100.71"), at(0)));
    assert_eq!(outcome(&admit_at(&cfg, &adm, a, at(1))), "global cap");
    drop(b);
    assert_eq!(outcome(&admit_at(&cfg, &adm, a, at(2))), "per-client cap");
    // Each kind wrote its own first line: nothing was left out of either.
    assert_eq!(adm.refusal_to_log("max_connections", a, at(61)), Some(0));
    assert_eq!(
        adm.refusal_to_log("max_connections_per_client", a, at(62)),
        Some(0)
    );
}

/// An IPv6 client normally owns a whole /64 and can pick a fresh address
/// per connection. With `ipv6_subnet_rate_limit` on (the default) the
/// per-client cap counts the /64, as the rate limiter does, so rotating
/// addresses does not get one client every slot. (It used to count each
/// address.)
#[test]
fn one_ipv6_client_cannot_take_every_slot_by_rotating_addresses() {
    let cfg = caps(10, 2);
    let adm = Admission::new(cfg.rate_limit.clone());
    let mut held = Vec::new();
    for i in 1..=10u16 {
        let peer = IpAddr::from(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, i));
        if let AdmitDecision::Allowed(guard) = admit(&cfg, &adm, peer) {
            held.push(guard);
        }
    }
    assert_eq!(held.len(), 2, "one /64 got {} of 10 slots", held.len());
    // Another /64 has its own allowance, and the slots come back when the
    // connections end.
    let other = IpAddr::from(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1));
    assert!(matches!(
        admit(&cfg, &adm, other),
        AdmitDecision::Allowed(_)
    ));
    drop(held);
    assert!(adm.per_client.lock().unwrap().is_empty());
}

/// With `ipv6_subnet_rate_limit` off (for a LAN whose devices all share one
/// /64) each IPv6 address is a client of its own, for the cap as for the
/// rate limiter; IPv4 clients are counted by address either way.
#[test]
fn without_subnet_grouping_each_ipv6_address_has_its_own_cap() {
    let mut cfg = caps(10, 2);
    cfg.rate_limit.ipv6_subnet_rate_limit = false;
    let adm = Admission::new(cfg.rate_limit.clone());
    let mut held = Vec::new();
    for i in 1..=4u16 {
        let peer = IpAddr::from(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, i));
        for _ in 0..2 {
            match admit(&cfg, &adm, peer) {
                AdmitDecision::Allowed(guard) => held.push(guard),
                _ => panic!("{peer} refused within its own cap"),
            }
        }
        assert_eq!(outcome(&admit(&cfg, &adm, peer)), "per-client cap");
    }
    assert_eq!(held.len(), 8);
}

// ---- DropLog boundaries and growth ----

#[test]
fn drop_log_interval_boundary_is_exact() {
    let log = DropLog::default();
    let a = ip("203.0.113.80");
    let t0 = std::time::Instant::now();
    assert_eq!(log.should_log(a, t0), Some(0));
    let just_before = t0 + DROP_LOG_INTERVAL - Duration::from_nanos(1);
    assert_eq!(log.should_log(a, just_before), None);
    assert_eq!(log.should_log(a, t0 + DROP_LOG_INTERVAL), Some(1));
    // The next interval is counted from that line, not from the first.
    assert_eq!(
        log.should_log(a, t0 + DROP_LOG_INTERVAL + Duration::from_secs(59)),
        None
    );
    assert_eq!(log.should_log(a, t0 + DROP_LOG_INTERVAL * 2), Some(1));
}

#[test]
fn drop_log_cleanup_keeps_recent_addresses_and_forgets_quiet_ones() {
    let log = DropLog::default();
    let a = ip("203.0.113.81");
    let b = ip("203.0.113.82");
    let t0 = std::time::Instant::now();
    assert_eq!(log.should_log(a, t0), Some(0));
    assert_eq!(log.should_log(b, t0 + Duration::from_secs(30)), Some(0));
    log.cleanup(t0 + DROP_LOG_INTERVAL - Duration::from_nanos(1));
    assert_eq!(log.seen.lock().unwrap().len(), 2);
    log.cleanup(t0 + DROP_LOG_INTERVAL);
    assert_eq!(log.seen.lock().unwrap().len(), 1);
    // A forgotten address is logged afresh, its old count gone.
    assert_eq!(log.should_log(a, t0 + DROP_LOG_INTERVAL), Some(0));
    // A `now` before the last line (clock skew) neither panics nor logs.
    assert_eq!(log.should_log(b, t0), None);
}

/// A flood from more addresses than the table holds stays bounded: new
/// addresses are not logged while it is full of recent ones, known ones are
/// still counted, and room is made once the old ones are an interval old.
#[test]
fn drop_log_table_is_bounded_and_recovers_after_an_interval() {
    let log = DropLog::default();
    let t0 = std::time::Instant::now();
    let addr = |i: u32| IpAddr::from((0x0a00_0000u32 + i).to_be_bytes());
    for i in 0..DROP_LOG_MAX_ADDRESSES as u32 {
        assert_eq!(log.should_log(addr(i), t0), Some(0));
    }
    let late = t0 + Duration::from_secs(1);
    for i in 0..100 {
        let fresh = addr(DROP_LOG_MAX_ADDRESSES as u32 + i);
        assert_eq!(log.should_log(fresh, late), None);
    }
    assert_eq!(log.seen.lock().unwrap().len(), DROP_LOG_MAX_ADDRESSES);
    // A known address is still counted while the table is full.
    assert_eq!(log.should_log(addr(0), late), None);
    assert_eq!(log.should_log(addr(0), t0 + DROP_LOG_INTERVAL), Some(1));
    // An interval on, the quiet ones make room for a new address.
    let next = t0 + DROP_LOG_INTERVAL;
    assert_eq!(
        log.should_log(addr(DROP_LOG_MAX_ADDRESSES as u32 + 1000), next),
        Some(0)
    );
    assert!(log.seen.lock().unwrap().len() <= 2);
}

// ---- tunnel idle limit ----

#[test]
fn tunnel_idle_left_counts_down_from_the_last_activity() {
    let idle = Duration::from_secs(30);
    let now = std::time::Instant::now();
    let left = tunnel_idle_left(now, idle).expect("just active");
    assert!(
        left <= idle && left > idle - Duration::from_secs(5),
        "{left:?}"
    );
    if let Some(long_ago) = now.checked_sub(Duration::from_secs(31)) {
        assert_eq!(tunnel_idle_left(long_ago, idle), None);
    }
    if let Some(exactly) = now.checked_sub(idle) {
        // Exactly the limit (or a little past it by now): no time is left.
        assert_eq!(tunnel_idle_left(exactly, idle), None);
    }
    assert_eq!(tunnel_idle_left(now, Duration::ZERO), None);
}

thread_local! {
    /// The idle limit each `RecordTunnel::tunnel` call was given.
    static TUNNEL_IDLE: RefCell<Vec<Option<Duration>>> = const { RefCell::new(Vec::new()) };
}

/// Connects to an empty scripted upstream and records the tunnel's limit.
struct RecordTunnel;
impl Connect for RecordTunnel {
    type Conn = SharedConn;
    async fn connect(&self, _: SocketAddr) -> std::io::Result<SharedConn> {
        Ok(SharedConn::new(vec![]))
    }
    async fn tunnel(_: SharedConn, _: SharedConn, idle: Option<Duration>) {
        TUNNEL_IDLE.with(|t| t.borrow_mut().push(idle));
    }
}

fn run_connect_with_tunnel_idle(tunnel_idle_timeout: Duration) -> (String, Option<Duration>) {
    TUNNEL_IDLE.with(|t| t.borrow_mut().clear());
    let client = SharedConn::new(vec![
        b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
    ]);
    let cfg = Arc::new(EngineConfig {
        tunnel_idle_timeout,
        ..forward_test_engine_config()
    });
    let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
    block_on(proxy_forward(
        client.clone(),
        RecordTunnel,
        cfg,
        ip("10.0.0.7"),
        pool,
    ));
    let recorded = TUNNEL_IDLE.with(|t| t.borrow().clone());
    assert_eq!(recorded.len(), 1, "exactly one tunnel");
    (client.written(), recorded[0])
}

/// `tunnel_idle_timeout_seconds: 0` means "never": the tunnel gets no
/// limit; any other value is passed on unchanged.
#[test]
fn proxy_forward_passes_the_tunnel_idle_limit_only_when_set() {
    let (written, idle) = run_connect_with_tunnel_idle(Duration::ZERO);
    assert!(written.starts_with("HTTP/1.1 200"), "{written}");
    assert_eq!(idle, None);
    let (_, idle) = run_connect_with_tunnel_idle(Duration::from_secs(90));
    assert_eq!(idle, Some(Duration::from_secs(90)));
}

// ---- connect_first_reachable: one deadline for all addresses ----

/// One limited attempt, as `SliceConn::timeout` saw it.
#[derive(Clone, Copy, Debug)]
struct Slice {
    /// When the attempt was given its limit.
    at: std::time::Instant,
    /// The limit it was given.
    limit: Duration,
    /// When it actually ended. A hanging attempt sleeps for its limit in
    /// real time, and on a busy machine a sleep can run long, so the tests
    /// judge the next decision by this rather than by `at + limit`.
    end: std::time::Instant,
}

thread_local! {
    static SLICES: RefCell<Vec<Slice>> = const { RefCell::new(Vec::new()) };
    /// Extra time a hanging attempt's sleep takes, as a busy machine's can.
    static OVERRUN: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

fn slices() -> Vec<Slice> {
    SLICES.with(|s| s.borrow().clone())
}

/// Checks the limits `connect_first_reachable` handed out against the
/// deadline they share, using the times the attempts really started and
/// ended: every limit ends by the deadline, each but the last is half of
/// what was left, and another attempt was made exactly when time was left
/// after the previous one. Returns how many attempts there were.
fn check_shared_deadline(s: &[Slice], deadline: std::time::Instant, addresses: usize) -> usize {
    let tick = Duration::from_millis(1);
    for (i, slice) in s.iter().enumerate() {
        let left = deadline.saturating_duration_since(slice.at);
        assert!(slice.limit <= left + tick, "limit past the deadline: {s:?}");
        let last = i + 1 == addresses.min(MAX_CONNECT_ATTEMPTS);
        if last {
            assert!(
                slice.limit + tick >= left,
                "the last try got less than was left: {s:?}"
            );
        } else {
            assert!(
                slice.limit <= left / 2 + tick,
                "more than half to a non-last try: {s:?}"
            );
        }
        if i + 1 < s.len() {
            assert!(
                slice.end < deadline,
                "a try started after the deadline: {s:?}"
            );
        }
    }
    s.len()
}

/// A connection whose `timeout` records the limit it was given. An attempt
/// that does not finish at once is taken to hang: it uses up its whole
/// limit (in real time) and times out.
struct SliceConn;
impl ProxyIo for SliceConn {
    async fn read_append(&mut self, _: &mut BytesMut) -> std::io::Result<usize> {
        Ok(0)
    }
    async fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    async fn timeout<F: std::future::Future>(dur: Duration, fut: F) -> Option<F::Output> {
        let at = std::time::Instant::now();
        let mut fut = std::pin::pin!(fut);
        let done = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(out) => Some(out),
                std::task::Poll::Pending => None,
            })
        })
        .await;
        if done.is_none() {
            std::thread::sleep(dur + OVERRUN.with(|o| o.get()));
        }
        let end = std::time::Instant::now();
        SLICES.with(|s| {
            s.borrow_mut().push(Slice {
                at,
                limit: dur,
                end,
            })
        });
        done
    }
}

#[derive(Clone, Copy)]
enum Attempt {
    /// Never completes.
    Hang,
    /// Refused at once.
    Fail,
    /// Blocks the thread this long, then fails (time spent outside the
    /// timeout's control).
    SlowFail(Duration),
    Connect,
}

/// Plays one scripted outcome per connection attempt.
struct Plan {
    attempts: RefCell<std::collections::VecDeque<Attempt>>,
    made: std::cell::Cell<usize>,
    budget: Option<Duration>,
}
impl Plan {
    fn new(budget: Option<Duration>, attempts: &[Attempt]) -> Self {
        SLICES.with(|s| s.borrow_mut().clear());
        OVERRUN.with(|o| o.set(Duration::ZERO));
        Plan {
            attempts: RefCell::new(attempts.iter().copied().collect()),
            made: std::cell::Cell::new(0),
            budget,
        }
    }
}
impl Connect for Plan {
    type Conn = SliceConn;
    async fn connect(&self, _: SocketAddr) -> std::io::Result<SliceConn> {
        self.made.set(self.made.get() + 1);
        let next = self.attempts.borrow_mut().pop_front();
        match next.expect("more attempts than scripted") {
            Attempt::Hang => std::future::pending().await,
            Attempt::Fail => Err(std::io::ErrorKind::ConnectionRefused.into()),
            Attempt::SlowFail(d) => {
                std::thread::sleep(d);
                Err(std::io::ErrorKind::TimedOut.into())
            }
            Attempt::Connect => Ok(SliceConn),
        }
    }
    fn connect_timeout(&self) -> Option<Duration> {
        self.budget
    }
    async fn tunnel(_: SliceConn, _: SliceConn, _: Option<Duration>) {}
}

fn addrs(n: u8) -> Vec<SocketAddr> {
    (1..=n)
        .map(|i| SocketAddr::from(([93, 184, 216, i], 443)))
        .collect()
}

/// A first address that hangs gets half the budget, leaving the rest for
/// the next one, which connects. (On a machine so busy that the first
/// try's sleep ran past the whole budget, the second is rightly not made.)
#[test]
fn a_hanging_first_address_leaves_time_for_a_working_one() {
    let budget = Duration::from_millis(200);
    let plan = Plan::new(Some(budget), &[Attempt::Hang, Attempt::Connect]);
    let started = std::time::Instant::now();
    let result = block_on(connect_first_reachable(&plan, addrs(2)));
    let s = slices();
    let deadline = started + budget;
    assert!(s[0].limit <= budget / 2, "{s:?}");
    if s[0].end < deadline {
        assert!(result.is_ok());
        assert_eq!(plan.made.get(), 2);
        // The connecting try, the last, is given all that was left.
        assert_eq!(check_shared_deadline(&s, deadline, 2), 2);
    } else {
        assert!(result.is_err());
        assert_eq!(plan.made.get(), 1);
    }
}

/// Every attempt's limit ends by one deadline shared by all of them: three
/// hanging addresses take the budget once, not three times.
#[test]
fn every_attempt_ends_by_the_shared_deadline() {
    let budget = Duration::from_millis(120);
    let plan = Plan::new(Some(budget), &[Attempt::Hang; 3]);
    let started = std::time::Instant::now();
    assert!(block_on(connect_first_reachable(&plan, addrs(5))).is_err());
    let s = slices();
    let deadline = started + budget;
    let tries = check_shared_deadline(&s, deadline, 5);
    assert_eq!(plan.made.get(), tries);
    let total: Duration = s.iter().map(|slice| slice.limit).sum();
    assert!(total <= budget, "{s:?}");
    // Fewer than three tries only when a sleep ran past the deadline.
    if tries < 3 {
        assert!(s[tries - 1].end >= deadline, "{s:?}");
    }
    assert!(started.elapsed() >= budget - Duration::from_millis(1));
}

/// What happened on a busy CI machine: the first try's wait ran past the
/// whole budget. No further address is tried, and the checks above still
/// hold (they used to expect three tries regardless).
#[test]
fn a_wait_that_runs_long_leaves_no_time_for_another_try() {
    let budget = Duration::from_millis(60);
    let plan = Plan::new(Some(budget), &[Attempt::Hang; 3]);
    OVERRUN.with(|o| o.set(budget));
    let started = std::time::Instant::now();
    assert!(block_on(connect_first_reachable(&plan, addrs(3))).is_err());
    let s = slices();
    assert_eq!(check_shared_deadline(&s, started + budget, 3), 1);
    assert_eq!(plan.made.get(), 1);
}

/// A single address gets the whole budget.
#[test]
fn a_single_address_gets_the_whole_budget() {
    let budget = Duration::from_millis(60);
    let plan = Plan::new(Some(budget), &[Attempt::Hang]);
    let started = std::time::Instant::now();
    assert!(block_on(connect_first_reachable(&plan, addrs(1))).is_err());
    let s = slices();
    assert_eq!(check_shared_deadline(&s, started + budget, 1), 1);
}

/// Once the budget is spent no further address is tried, even if one would
/// have connected.
#[test]
fn no_attempt_starts_once_the_budget_is_spent() {
    let budget = Duration::from_millis(30);
    let plan = Plan::new(
        Some(budget),
        &[
            Attempt::SlowFail(budget + Duration::from_millis(20)),
            Attempt::Connect,
        ],
    );
    assert!(block_on(connect_first_reachable(&plan, addrs(3))).is_err());
    assert_eq!(plan.made.get(), 1);
}

/// Addresses that refuse at once are all tried without waiting for the
/// timeout, and the error comes back at once.
#[test]
fn fast_failures_do_not_wait_for_the_timeout() {
    let plan = Plan::new(Some(Duration::from_secs(60)), &[Attempt::Fail; 3]);
    let started = std::time::Instant::now();
    assert!(block_on(connect_first_reachable(&plan, addrs(3))).is_err());
    assert_eq!(plan.made.get(), 3);
    assert!(started.elapsed() < Duration::from_secs(5));
    // Fast failures do not shorten the later attempts' share much: the
    // last one still gets (nearly) all of the budget.
    let s = slices();
    assert!(s[2].limit > Duration::from_secs(55), "{s:?}");
}

/// Without a connect timeout, attempts are awaited as they are (no limit
/// is applied to any of them).
#[test]
fn without_a_connect_timeout_no_limit_is_applied() {
    let plan = Plan::new(None, &[Attempt::Fail, Attempt::Fail, Attempt::Connect]);
    assert!(block_on(connect_first_reachable(&plan, addrs(3))).is_ok());
    assert_eq!(plan.made.get(), 3);
    assert!(slices().is_empty());
}

#[test]
fn an_empty_address_list_fails_without_an_attempt() {
    let plan = Plan::new(Some(Duration::from_secs(1)), &[]);
    assert!(block_on(connect_first_reachable(&plan, Vec::new())).is_err());
    assert_eq!(plan.made.get(), 0);
}

/// The first address that connects is used; later ones are not touched.
#[test]
fn the_first_address_that_connects_is_used() {
    let plan = Plan::new(Some(Duration::from_secs(1)), &[Attempt::Connect]);
    assert!(block_on(connect_first_reachable(&plan, addrs(3))).is_ok());
    assert_eq!(plan.made.get(), 1);
}

/// The tunnel watchdog never calls a tunnel idle before `idle` has passed
/// since its last activity, and calls it idle within an eighth of the limit
/// after that, whenever the activity fell between samples.
#[test]
fn tunnel_watch_is_never_early_and_at_most_an_eighth_late() {
    let idle = Duration::from_secs(16);
    let t0 = std::time::Instant::now();
    let every = TunnelWatch::new(idle, t0).every();
    assert_eq!(every, Duration::from_secs(1));
    // Activity at every offset within a sample period, then quiet.
    for activity_ms in [0u64, 1, 250, 500, 999] {
        let mut watch = TunnelWatch::new(idle, t0);
        let activity = t0 + Duration::from_secs(5) + Duration::from_millis(activity_ms);
        let mut flagged = false;
        let mut sample = t0;
        let closed_at = loop {
            sample += every;
            // The flag is up at a sample if anything moved since the last.
            let active = !flagged && sample >= activity;
            flagged |= active;
            if watch.idle_out(active, sample) {
                break sample;
            }
            assert!(sample < t0 + Duration::from_secs(60), "never closed");
        };
        let quiet = closed_at.duration_since(activity);
        assert!(quiet >= idle, "closed {quiet:?} after the last activity");
        assert!(
            quiet <= idle + idle / 8,
            "closed {quiet:?} after the last activity"
        );
    }
}

/// A tunnel in steady use is never called idle; one that was never used is
/// called idle once the limit has passed since it opened.
#[test]
fn tunnel_watch_keeps_a_busy_tunnel_and_ends_an_unused_one() {
    let idle = Duration::from_millis(800);
    let t0 = std::time::Instant::now();
    let mut busy = TunnelWatch::new(idle, t0);
    let every = busy.every();
    for i in 1..1000u32 {
        assert!(!busy.idle_out(i % 3 == 0, t0 + every * i));
    }
    let mut unused = TunnelWatch::new(idle, t0);
    let mut sample = t0;
    loop {
        sample += every;
        if unused.idle_out(false, sample) {
            break;
        }
    }
    assert!(sample.duration_since(t0) >= idle);
    assert!(sample.duration_since(t0) <= idle + every);
    // A tiny limit still samples at a sane rate.
    assert_eq!(
        TunnelWatch::new(Duration::from_millis(5), t0).every(),
        Duration::from_millis(1)
    );
}
