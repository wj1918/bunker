use super::*;

// Edge cases of the per-kind, per-client log throttle (also used for the
// proxy's connection refusals): first lines, counts, exact interval
// boundaries, clock skew, cleanup and the bound on its size.

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn client(i: u32) -> IpAddr {
    IpAddr::from((0x0a00_0000u32 + i).to_be_bytes())
}

#[test]
fn the_first_line_of_each_kind_about_each_client_is_written() {
    let throttle = LogThrottle::new(Duration::from_secs(60));
    let now = Instant::now();
    for kind in ["rate", "parse", "refused"] {
        for who in ["192.0.2.1", "192.0.2.2", "2001:db8::1"] {
            assert_eq!(
                throttle.allow_at(kind, ip(who), now),
                Some(0),
                "{kind} {who}"
            );
        }
    }
    assert_eq!(throttle.tracked(), 9);
}

/// The count reported with a line covers only what was left out since the
/// previous line, and is reset by it.
#[test]
fn each_line_reports_only_what_was_left_out_since_the_last_one() {
    let throttle = LogThrottle::new(Duration::from_secs(60));
    let t0 = Instant::now();
    let at = |s| t0 + Duration::from_secs(s);
    let a = ip("192.0.2.10");
    assert_eq!(throttle.allow_at("k", a, at(0)), Some(0));
    for s in 1..=3 {
        assert_eq!(throttle.allow_at("k", a, at(s)), None);
    }
    assert_eq!(throttle.allow_at("k", a, at(60)), Some(3));
    for s in 61..=62 {
        assert_eq!(throttle.allow_at("k", a, at(s)), None);
    }
    assert_eq!(throttle.allow_at("k", a, at(120)), Some(2));
    // Nothing left out since: the next line says so.
    assert_eq!(throttle.allow_at("k", a, at(180)), Some(0));
}

/// The interval runs from the last line written, not from the first line
/// left out, and its end is exact.
#[test]
fn the_interval_boundary_is_exact_and_counts_from_the_last_line() {
    let interval = Duration::from_secs(60);
    let throttle = LogThrottle::new(interval);
    let t0 = Instant::now();
    let a = ip("192.0.2.11");
    assert_eq!(throttle.allow_at("k", a, t0), Some(0));
    let left_out_at = t0 + Duration::from_secs(59);
    assert_eq!(throttle.allow_at("k", a, left_out_at), None);
    assert_eq!(
        throttle.allow_at("k", a, t0 + interval - Duration::from_nanos(1)),
        None
    );
    assert_eq!(throttle.allow_at("k", a, t0 + interval), Some(2));
    // Not 60 s after the line left out at 59 s, but after the line at 60 s.
    assert_eq!(throttle.allow_at("k", a, left_out_at + interval), None);
    assert_eq!(throttle.allow_at("k", a, t0 + interval * 2), Some(1));
}

/// A `now` earlier than the last line (clock skew between callers) is
/// treated as within the interval: no panic, no extra line.
#[test]
fn a_time_before_the_last_line_is_within_the_interval() {
    let throttle = LogThrottle::new(Duration::from_secs(60));
    let t0 = Instant::now();
    let a = ip("192.0.2.12");
    assert_eq!(
        throttle.allow_at("k", a, t0 + Duration::from_secs(10)),
        Some(0)
    );
    assert_eq!(throttle.allow_at("k", a, t0), None);
    throttle.cleanup_at(t0);
    assert_eq!(
        throttle.tracked(),
        1,
        "cleanup with an earlier clock keeps it"
    );
    assert_eq!(
        throttle.allow_at("k", a, t0 + Duration::from_secs(70)),
        Some(1)
    );
}

#[test]
fn cleanup_boundary_is_exact_and_per_kind() {
    let interval = Duration::from_secs(60);
    let throttle = LogThrottle::new(interval);
    let t0 = Instant::now();
    let a = ip("192.0.2.13");
    assert_eq!(throttle.allow_at("old", a, t0), Some(0));
    assert_eq!(
        throttle.allow_at("new", a, t0 + Duration::from_secs(30)),
        Some(0)
    );
    throttle.cleanup_at(t0 + interval - Duration::from_nanos(1));
    assert_eq!(throttle.tracked(), 2);
    throttle.cleanup_at(t0 + interval);
    assert_eq!(throttle.tracked(), 1);
    // The kind that was kept still remembers its line.
    assert_eq!(
        throttle.allow_at("new", a, t0 + interval),
        None,
        "the line at 30 s is not an interval old yet"
    );
    assert_eq!(throttle.allow_at("old", a, t0 + interval), Some(0));
}

/// A client tracked before the table filled keeps its own allowance (and
/// count) while the table is full.
#[test]
fn a_known_client_keeps_its_own_allowance_when_the_table_is_full() {
    let throttle = LogThrottle::new(Duration::from_secs(60));
    let t0 = Instant::now();
    for i in 0..MAX_TRACKED as u32 {
        assert_eq!(throttle.allow_at("k", client(i), t0), Some(0));
    }
    // Others now share the overflow allowance; that takes one entry.
    assert_eq!(
        throttle.allow_at("k", client(1_000_000), t0 + Duration::from_secs(1)),
        Some(0)
    );
    assert_eq!(
        throttle.allow_at("k", client(1_000_001), t0 + Duration::from_secs(1)),
        None
    );
    let known = client(7);
    assert_eq!(
        throttle.allow_at("k", known, t0 + Duration::from_secs(2)),
        None
    );
    assert_eq!(
        throttle.allow_at("k", known, t0 + Duration::from_secs(60)),
        Some(1)
    );
}

/// Once the clients filling the table are an interval old, a new client
/// gets an allowance of its own again, and the table shrinks.
#[test]
fn a_full_table_makes_room_once_its_clients_are_an_interval_old() {
    let interval = Duration::from_secs(60);
    let throttle = LogThrottle::new(interval);
    let t0 = Instant::now();
    for i in 0..MAX_TRACKED as u32 {
        throttle.allow_at("k", client(i), t0);
    }
    let later = t0 + interval;
    let fresh = client(5_000_000);
    assert_eq!(throttle.allow_at("k", fresh, later), Some(0));
    assert_eq!(throttle.tracked(), 1);
    // It has its own allowance, not the shared one.
    assert_eq!(
        throttle.allow_at("k", client(5_000_001), later),
        Some(0),
        "a second new client is not lumped with the first"
    );
}

/// Floods of new clients in several kinds at once stay bounded: at most
/// the tracked clients plus one shared allowance per kind.
#[test]
fn a_flood_in_several_kinds_stays_bounded() {
    let throttle = LogThrottle::new(Duration::from_secs(60));
    let now = Instant::now();
    let kinds = ["a", "b", "c"];
    let mut written = 0;
    for i in 0..(MAX_TRACKED as u32 * 3) {
        for kind in kinds {
            if throttle.allow_at(kind, client(i), now).is_some() {
                written += 1;
            }
        }
    }
    assert!(throttle.tracked() <= MAX_TRACKED + kinds.len());
    // The table is shared by all kinds: once full, each kind gets one more
    // line for all the remaining clients.
    assert_eq!(written, MAX_TRACKED + kinds.len());
}

/// Lines left out for clients sharing the overflow allowance are not
/// reported: the shared entry is always an interval old when the next
/// overflow client comes, and is swept away (with its count) before it
/// can be reported.
#[test]
#[ignore = "BUG: the overflow allowance's left-out count is swept with its entry and never reported"]
fn the_overflow_allowance_reports_what_it_left_out() {
    let interval = Duration::from_secs(60);
    let throttle = LogThrottle::new(interval);
    let t0 = Instant::now();
    // Fill the table; keep its clients fresh so the table stays full.
    for i in 0..MAX_TRACKED as u32 {
        throttle.allow_at("k", client(i), t0);
    }
    let one = t0 + Duration::from_secs(1);
    assert_eq!(throttle.allow_at("k", client(2_000_000), one), Some(0));
    for i in 1..=5 {
        assert_eq!(throttle.allow_at("k", client(2_000_000 + i), one), None);
    }
    // An interval later the original clients are still active...
    let later = one + interval;
    for i in 0..MAX_TRACKED as u32 {
        throttle.allow_at("k", client(i), later);
    }
    // ... so a new client still falls into the overflow allowance, whose
    // line should carry the five left out above.
    assert_eq!(throttle.allow_at("k", client(3_000_000), later), Some(5));
}
