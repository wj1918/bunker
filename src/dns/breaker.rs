//! Circuit breaker for the DNS upstreams as a whole.
//!
//! When no upstream is reachable, every lookup would otherwise wait out the
//! full timeout on each upstream, for each attempt, before failing. This
//! breaker notices the outage and makes lookups fail at once instead (the
//! caller then answers from stale cache or with SERVFAIL), until the
//! upstreams answer again.
//!
//! The pattern's three states map onto [`Mode`]:
//!
//! - **Closed** — lookups go to the upstreams. Three consecutive lookups on
//!   which every upstream failed, inside a sliding window, raise suspicion.
//! - **Checking** — suspicion is being verified. Lookups still go through.
//! - **Open** — the outage is confirmed. Lookups fail fast.
//!
//! "Half-open" is not a state lookups see: the probing is done by this module
//! itself, with a query of its own (`. NS`, the root name-server list, which
//! any recursive resolver answers from memory). That matters for two reasons.
//! Failed lookups alone must not open the breaker, because whoever picks the
//! names can make lookups fail: a name whose authoritative servers are slow
//! on purpose times out here while the upstreams are perfectly reachable. And
//! a client lookup must not be the probe, or the same trick could hold the
//! breaker open. So the breaker opens only if its own query goes unanswered
//! too, and closes when its own query is answered.
//!
//! One exception keeps an unusual upstream from wedging it: a server that
//! ignores `. NS` yet answers ordinary names would never pass the check. Once
//! the wait between checks has reached its ceiling, one client lookup per
//! check is let through as well, and an answer to it closes the breaker.
//!
//! # Sockets
//!
//! A resolver keeps one socket per upstream for as long as it lives (see
//! `UpstreamSocket` for why). A network change can leave such a socket dead
//! while the network itself is fine again: after a Wi-Fi reconnect on
//! Windows, sends on it fail with WSAEINVAL or vanish. Lookups then fail
//! forever, and so would this module's own check if it reused its socket.
//!
//! So every check is the occasion to start over with new sockets: the check
//! goes out on a new one, and each resolver that shares this breaker opens
//! new ones for its next lookup, whatever the check finds. A check follows
//! every run of failed lookups, so dead sockets are replaced after three
//! failures, and a check that comes back unanswered means the network, not
//! the socket.
//!
//! Replacement is never more frequent than [`Timing::socket_floor`], however
//! often checks are provoked. That keeps the reason sockets are long-lived
//! intact: it was opening one per query, thousands a second, that did harm.
//!
//! The sockets are also replaced every [`Timing::socket_rotation`] (a few
//! minutes) while all is well. A socket's port is half of what a forged
//! answer has to guess; one that never changes can be learned and then
//! spent the whole life of the process guessing the rest. A few new sockets
//! every few minutes is still nowhere near churn. This goes through the same
//! generation counter, and the same floor, as the replacement after a check.
//!
//! None of this vocabulary reaches the user: the log says the upstreams are
//! not answering, and later that they are answering again.

use crate::config::DnsSecurityConfig;
use crate::dns::client::random_query_id;
use crate::dns::resolver::{DnsResolver, UdpDnsResolver};
use crate::dns::wire::{builder, RecordType};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// How the breaker is timed. Fixed in production; tests shorten it.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Consecutive failed lookups must all fall inside this to raise suspicion.
    pub failure_window: Duration,
    /// Wait before the first check after opening.
    pub first_wait: Duration,
    /// Ceiling for the wait, which doubles after each failed check.
    pub max_wait: Duration,
    /// How long a check query may take.
    pub check_timeout: Duration,
    /// Least time between two replacements of the upstream sockets. No
    /// longer than `first_wait`, so that every scheduled re-check gets new
    /// sockets.
    pub socket_floor: Duration,
    /// The sockets are also replaced when they have been in use this long,
    /// outage or not. See "Sockets" above.
    pub socket_rotation: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            failure_window: Duration::from_secs(60),
            first_wait: Duration::from_secs(10),
            max_wait: Duration::from_secs(60),
            check_timeout: Duration::from_secs(2),
            socket_floor: Duration::from_secs(10),
            socket_rotation: Duration::from_secs(5 * 60),
        }
    }
}

/// Consecutive failed lookups that raise suspicion.
const FAILURES_TO_CHECK: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Closed,
    Checking,
    Open,
}

/// What a lookup may do, decided before it asks the upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permit {
    /// Ask the upstreams as usual.
    Proceed,
    /// Ask the upstreams, as the one client lookup let through while open.
    Probe,
    /// Do not ask; the upstreams are not answering.
    FailFast,
}

/// What a lookup's result means for the breaker.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Nothing,
    /// Start the check task, tagged with this epoch.
    StartCheck(u64),
    /// The breaker was open and has closed.
    Recovered,
}

/// What the check task does after a check.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// The task is no longer needed.
    Stop,
    /// The breaker was open and has closed; the task is done.
    Recovered,
    /// The breaker has just opened; check again after this long.
    Tripped(Duration),
    /// Still open; check again after this long.
    Wait(Duration),
}

/// The state machine. No I/O and no clock of its own: every method is told
/// the time, so it can be tested by feeding it events.
#[derive(Debug)]
struct State {
    timing: Timing,
    mode: Mode,
    /// When the last few failed lookups ended, oldest first. Cleared by any
    /// upstream answer, so what is here is consecutive.
    recent: [Option<Instant>; FAILURES_TO_CHECK],
    /// Wait before the next check while open.
    wait: Duration,
    /// Identifies the current check task. A task from an earlier episode
    /// finds the epoch moved on and stops.
    epoch: u64,
    /// A client lookup may be let through (the wait is at its ceiling).
    probe_available: bool,
    /// A client lookup is out as a probe.
    probe_out: bool,
    /// When the check task last reported. If that is long ago while open,
    /// the task has died and client lookups take over the probing.
    last_check: Option<Instant>,
    /// When the upstream sockets were last told to be replaced.
    sockets_replaced: Option<Instant>,
    /// Since when the current sockets have been in use, as far as is known:
    /// their last replacement, or the first lookup that asked.
    sockets_in_use_since: Option<Instant>,
}

impl State {
    fn new(timing: Timing) -> Self {
        State {
            timing,
            mode: Mode::Closed,
            recent: [None; FAILURES_TO_CHECK],
            wait: timing.first_wait,
            epoch: 0,
            probe_available: false,
            probe_out: false,
            last_check: None,
            sockets_replaced: None,
            sockets_in_use_since: None,
        }
    }

    /// Whether the sockets may be replaced now. Saying yes starts the floor
    /// again, so this is the one place that limits how often it happens.
    fn may_replace_sockets(&mut self, now: Instant) -> bool {
        let too_soon = self
            .sockets_replaced
            .is_some_and(|at| now.saturating_duration_since(at) < self.timing.socket_floor);
        if too_soon {
            return false;
        }
        self.sockets_replaced = Some(now);
        self.sockets_in_use_since = Some(now);
        true
    }

    /// Whether the sockets have been in use for `socket_rotation` and are to
    /// be replaced now. The first call starts the clock.
    fn rotation_due(&mut self, now: Instant) -> bool {
        let since = *self.sockets_in_use_since.get_or_insert(now);
        now.saturating_duration_since(since) >= self.timing.socket_rotation
            && self.may_replace_sockets(now)
    }

    fn close(&mut self) {
        self.mode = Mode::Closed;
        self.recent = [None; FAILURES_TO_CHECK];
        self.wait = self.timing.first_wait;
        self.probe_available = false;
    }

    /// Whether the check task has gone quiet for far longer than it ever waits.
    fn stalled(&self, now: Instant) -> bool {
        self.last_check
            .is_some_and(|at| now.saturating_duration_since(at) > self.timing.max_wait * 3)
    }

    fn before_lookup(&mut self, now: Instant) -> Permit {
        if self.mode != Mode::Open {
            return Permit::Proceed;
        }
        if !self.probe_out && (self.probe_available || self.stalled(now)) {
            self.probe_available = false;
            self.probe_out = true;
            // One stalled-task probe per stall period, not one per lookup.
            self.last_check = Some(now);
            return Permit::Probe;
        }
        Permit::FailFast
    }

    /// `answered`: an upstream replied (with anything, an error code
    /// included). Not answered: every upstream failed on every attempt.
    fn after_lookup(&mut self, permit: Permit, answered: bool, now: Instant) -> Outcome {
        if permit == Permit::Probe {
            self.probe_out = false;
        }
        if answered {
            let was_open = self.mode == Mode::Open;
            // Also ends a check in progress: the task finds the mode closed.
            self.close();
            return if was_open {
                Outcome::Recovered
            } else {
                Outcome::Nothing
            };
        }
        if self.mode != Mode::Closed {
            return Outcome::Nothing;
        }
        self.recent.rotate_left(1);
        self.recent[FAILURES_TO_CHECK - 1] = Some(now);
        let all_recent = self.recent[0].is_some_and(|oldest| {
            now.saturating_duration_since(oldest) < self.timing.failure_window
        });
        if !all_recent {
            return Outcome::Nothing;
        }
        self.mode = Mode::Checking;
        self.epoch += 1;
        self.last_check = Some(now);
        Outcome::StartCheck(self.epoch)
    }

    /// A probe lookup ended without a result (its caller went away).
    fn release_probe(&mut self) {
        self.probe_out = false;
    }

    /// The check task could not be started: forget the suspicion.
    fn abandon_check(&mut self, epoch: u64) {
        if self.epoch == epoch && self.mode == Mode::Checking {
            self.close();
        }
    }

    /// Whether the check task for `epoch` still has work to do. A client
    /// lookup can end the episode while the task sleeps between checks;
    /// the task must then stop before replacing sockets or sending anything.
    fn check_wanted(&self, epoch: u64) -> bool {
        epoch == self.epoch && self.mode != Mode::Closed
    }

    fn check_result(&mut self, epoch: u64, alive: bool, now: Instant) -> Next {
        if epoch != self.epoch || self.mode == Mode::Closed {
            return Next::Stop;
        }
        self.last_check = Some(now);
        if alive {
            let was_open = self.mode == Mode::Open;
            self.close();
            return if was_open {
                Next::Recovered
            } else {
                // The lookups failed for reasons of their own.
                Next::Stop
            };
        }
        if self.mode == Mode::Checking {
            self.mode = Mode::Open;
            self.wait = self.timing.first_wait;
            return Next::Tripped(self.wait);
        }
        self.wait = (self.wait * 2).min(self.timing.max_wait);
        if self.wait >= self.timing.max_wait {
            self.probe_available = true;
        }
        Next::Wait(self.wait)
    }
}

/// The breaker shared by everything that asks the same set of upstreams: the
/// DNS server over UDP and over TCP, and the proxy's own lookups.
pub struct Breaker {
    state: Mutex<State>,
    upstreams: Vec<SocketAddr>,
    /// Sends the check queries. A resolver of its own, so the check keeps one
    /// long-lived socket per upstream like every other query path does —
    /// opening a socket per query is what `UpstreamSocket` exists to avoid.
    checker: UdpDnsResolver,
    check_timeout: Duration,
    /// Raised when the upstream sockets are to be replaced. A resolver that
    /// finds it has moved since it opened its sockets opens new ones.
    socket_generation: AtomicU64,
    /// Where the check task runs. `None`: on whichever runtime the lookup
    /// that raised suspicion was on.
    runtime: Option<tokio::runtime::Handle>,
}

impl Breaker {
    /// The breaker for `upstreams`.
    ///
    /// `lookup_timeout` is how long a lookup waits on one upstream
    /// (`dns.failover.timeout_ms`). The check waits at least as long: on a
    /// slow link where answers take longer than the check's own 2s, a
    /// shorter check would fail while lookups succeed, and the breaker would
    /// stay open well past the outage.
    ///
    /// `runtime` is where the check task runs: the long-lived DNS runtime,
    /// rather than whatever runtime the lookup that raised suspicion was on
    /// (a proxy worker's, typically).
    pub fn new(
        upstreams: Vec<SocketAddr>,
        security: DnsSecurityConfig,
        lookup_timeout: Duration,
        runtime: tokio::runtime::Handle,
    ) -> Arc<Self> {
        let defaults = Timing::default();
        let timing = Timing {
            check_timeout: defaults.check_timeout.max(lookup_timeout),
            ..defaults
        };
        Self::build(upstreams, security, timing, Some(runtime))
    }

    /// With timings of the caller's choosing, for tests.
    #[cfg(test)]
    pub fn with_timing(
        upstreams: Vec<SocketAddr>,
        security: DnsSecurityConfig,
        timing: Timing,
    ) -> Arc<Self> {
        Self::build(upstreams, security, timing, None)
    }

    fn build(
        upstreams: Vec<SocketAddr>,
        security: DnsSecurityConfig,
        timing: Timing,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Arc<Self> {
        Arc::new(Breaker {
            state: Mutex::new(State::new(timing)),
            upstreams,
            checker: UdpDnsResolver::new(security),
            check_timeout: timing.check_timeout,
            socket_generation: AtomicU64::new(0),
            runtime,
        })
    }

    /// How long a check query may wait for an answer.
    #[cfg(test)]
    fn check_timeout(&self) -> Duration {
        self.check_timeout
    }

    /// Which generation of upstream sockets is current. A resolver compares
    /// this with the one its sockets were opened under, before each query;
    /// if the sockets are due for rotation, asking moves it on.
    pub fn socket_generation(&self) -> u64 {
        let due = self.state().rotation_due(Instant::now());
        if due {
            self.next_socket_generation();
        }
        self.socket_generation.load(Ordering::Relaxed)
    }

    /// Start over with new upstream sockets, unless that was done too
    /// recently: this module's own now, each sharing resolver's at its next
    /// lookup.
    fn replace_sockets(&self) {
        if !self.state().may_replace_sockets(Instant::now()) {
            return;
        }
        self.next_socket_generation();
    }

    fn next_socket_generation(&self) {
        self.socket_generation.fetch_add(1, Ordering::Relaxed);
        self.checker.drop_sockets();
    }

    /// The lock is held only to read or update a few fields, never across a
    /// wait. A panic elsewhere must not take DNS down with it, so a poisoned
    /// lock is used as it is.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether lookups are currently failing fast.
    #[cfg(test)]
    fn is_open(&self) -> bool {
        self.state().mode == Mode::Open
    }

    /// Call before asking the upstreams.
    pub fn before_lookup(&self) -> Permit {
        self.state().before_lookup(Instant::now())
    }

    /// Call with the result of a lookup that was allowed to ask.
    pub fn after_lookup(self: &Arc<Self>, permit: Permit, answered: bool) {
        let outcome = self.state().after_lookup(permit, answered, Instant::now());
        match outcome {
            Outcome::Nothing => {}
            Outcome::Recovered => announce_recovery(),
            Outcome::StartCheck(epoch) => {
                let runtime = self
                    .runtime
                    .clone()
                    .or_else(|| tokio::runtime::Handle::try_current().ok());
                match runtime {
                    Some(runtime) => {
                        runtime.spawn(Arc::clone(self).run_checks(epoch));
                    }
                    // Nowhere to run the check: behave as if there were no breaker.
                    None => self.state().abandon_check(epoch),
                }
            }
        }
    }

    /// Call when a lookup holding `permit` ends without reporting a result.
    pub fn lookup_abandoned(&self, permit: Permit) {
        if permit == Permit::Probe {
            self.state().release_probe();
        }
    }

    /// Whether any upstream replies to a query that is this module's own.
    async fn any_upstream_answers(self: &Arc<Self>) -> bool {
        let query = builder::try_build_query(".", RecordType::NS, random_query_id())
            .expect("the root name is valid");
        let mut checks = tokio::task::JoinSet::new();
        for &upstream in &self.upstreams {
            let me = Arc::clone(self);
            let query = query.clone();
            checks.spawn(async move {
                // Any validated reply means the upstream is reachable, an
                // error code included.
                me.checker
                    .resolve(&query, upstream, me.check_timeout, false)
                    .await
                    .is_ok()
            });
        }
        while let Some(result) = checks.join_next().await {
            if matches!(result, Ok(true)) {
                return true;
            }
        }
        false
    }

    /// The check task: verify the suspicion, then, while open, keep checking
    /// until an upstream answers. Exactly one runs per episode, and none when
    /// all is well.
    async fn run_checks(self: Arc<Self>, epoch: u64) {
        loop {
            // The episode may have ended while this task slept: a client
            // lookup let through as a probe, or one sent before the outage,
            // got an answer. Then there is nothing to check.
            if !self.state().check_wanted(epoch) {
                return;
            }
            // New sockets for the check itself, and for every lookup after
            // it. See "Sockets" at the top of this file.
            self.replace_sockets();
            let alive = self.any_upstream_answers().await;
            let next = self.state().check_result(epoch, alive, Instant::now());
            let wait = match next {
                Next::Stop => return,
                Next::Recovered => {
                    announce_recovery();
                    return;
                }
                Next::Tripped(wait) => {
                    warn!(
                        "DNS upstreams are not answering. Lookups will fail immediately; \
                         trying the upstreams again in {}s.",
                        wait.as_secs()
                    );
                    crate::platform::outbound_block::upstream_failed();
                    wait
                }
                Next::Wait(wait) => wait,
            };
            tokio::time::sleep(wait).await;
        }
    }
}

fn announce_recovery() {
    info!("DNS upstreams are answering again.");
    crate::platform::outbound_block::upstream_succeeded();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timing() -> Timing {
        Timing::default()
    }

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    /// Three failures in quick succession: the third asks for a check.
    fn suspect(state: &mut State, base: Instant, from_secs: u64) -> u64 {
        assert_eq!(
            state.after_lookup(Permit::Proceed, false, at(base, from_secs)),
            Outcome::Nothing
        );
        assert_eq!(
            state.after_lookup(Permit::Proceed, false, at(base, from_secs + 1)),
            Outcome::Nothing
        );
        match state.after_lookup(Permit::Proceed, false, at(base, from_secs + 2)) {
            Outcome::StartCheck(epoch) => epoch,
            other => panic!("expected a check, got {other:?}"),
        }
    }

    /// Suspicion confirmed: the breaker is open.
    fn open(state: &mut State, base: Instant) -> u64 {
        let epoch = suspect(state, base, 0);
        assert_eq!(
            state.check_result(epoch, false, at(base, 4)),
            Next::Tripped(Duration::from_secs(10))
        );
        assert_eq!(state.mode, Mode::Open);
        epoch
    }

    #[test]
    fn two_failures_do_not_raise_suspicion() {
        let base = Instant::now();
        let mut s = State::new(timing());
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 0)),
            Outcome::Nothing
        );
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 1)),
            Outcome::Nothing
        );
        assert_eq!(s.mode, Mode::Closed);
        assert_eq!(s.before_lookup(at(base, 2)), Permit::Proceed);
    }

    #[test]
    fn three_consecutive_failures_within_the_window_start_a_check() {
        let base = Instant::now();
        let mut s = State::new(timing());
        suspect(&mut s, base, 0);
        assert_eq!(s.mode, Mode::Checking);
        // Lookups still go through while the suspicion is being checked.
        assert_eq!(s.before_lookup(at(base, 3)), Permit::Proceed);
        // Further failures do not start a second check.
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 3)),
            Outcome::Nothing
        );
    }

    #[test]
    fn an_answer_in_between_breaks_the_run() {
        let base = Instant::now();
        let mut s = State::new(timing());
        s.after_lookup(Permit::Proceed, false, at(base, 0));
        s.after_lookup(Permit::Proceed, false, at(base, 1));
        s.after_lookup(Permit::Proceed, true, at(base, 2));
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 3)),
            Outcome::Nothing
        );
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 4)),
            Outcome::Nothing
        );
        assert_eq!(s.mode, Mode::Closed);
    }

    #[test]
    fn the_window_slides() {
        let base = Instant::now();
        let mut s = State::new(timing());
        // Each within 60s of the one before, but the first is 100s old at
        // the third: not three inside one window.
        s.after_lookup(Permit::Proceed, false, at(base, 0));
        s.after_lookup(Permit::Proceed, false, at(base, 50));
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 100)),
            Outcome::Nothing
        );
        // The next one makes three inside 60s (50, 100, 105).
        assert!(matches!(
            s.after_lookup(Permit::Proceed, false, at(base, 105)),
            Outcome::StartCheck(_)
        ));
    }

    #[test]
    fn a_successful_check_means_no_outage() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = suspect(&mut s, base, 0);
        // The upstreams answer the breaker's own query: the failures were
        // about those names. Nothing opens and nothing is announced.
        assert_eq!(s.check_result(epoch, true, at(base, 3)), Next::Stop);
        assert_eq!(s.mode, Mode::Closed);
        // And the run starts over.
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 4)),
            Outcome::Nothing
        );
        assert_eq!(
            s.after_lookup(Permit::Proceed, false, at(base, 5)),
            Outcome::Nothing
        );
    }

    #[test]
    fn a_failed_check_opens_and_lookups_fail_fast() {
        let base = Instant::now();
        let mut s = State::new(timing());
        open(&mut s, base);
        assert_eq!(s.before_lookup(at(base, 5)), Permit::FailFast);
        assert_eq!(s.before_lookup(at(base, 6)), Permit::FailFast);
    }

    #[test]
    fn the_wait_doubles_to_the_ceiling() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        let secs = Duration::from_secs;
        assert_eq!(
            s.check_result(epoch, false, at(base, 14)),
            Next::Wait(secs(20))
        );
        assert_eq!(
            s.check_result(epoch, false, at(base, 34)),
            Next::Wait(secs(40))
        );
        assert_eq!(
            s.check_result(epoch, false, at(base, 74)),
            Next::Wait(secs(60))
        );
        assert_eq!(
            s.check_result(epoch, false, at(base, 134)),
            Next::Wait(secs(60))
        );
    }

    #[test]
    fn a_successful_check_closes_and_resets_the_wait() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        s.check_result(epoch, false, at(base, 14));
        assert_eq!(s.check_result(epoch, true, at(base, 34)), Next::Recovered);
        assert_eq!(s.mode, Mode::Closed);
        assert_eq!(s.before_lookup(at(base, 35)), Permit::Proceed);
        // The next outage starts from the first wait again.
        let epoch = suspect(&mut s, base, 40);
        assert_eq!(
            s.check_result(epoch, false, at(base, 44)),
            Next::Tripped(Duration::from_secs(10))
        );
    }

    #[test]
    fn a_late_answer_to_an_earlier_lookup_closes_it() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        // A lookup that set out before the breaker opened gets its answer.
        assert_eq!(
            s.after_lookup(Permit::Proceed, true, at(base, 5)),
            Outcome::Recovered
        );
        assert_eq!(s.mode, Mode::Closed);
        // The check task finds nothing left to do.
        assert_eq!(s.check_result(epoch, false, at(base, 14)), Next::Stop);
        assert_eq!(s.mode, Mode::Closed);
    }

    #[test]
    fn a_check_task_from_an_earlier_episode_stops() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let first = suspect(&mut s, base, 0);
        // An answer ends the suspicion before the first check reports...
        s.after_lookup(Permit::Proceed, true, at(base, 3));
        // ...and a new run of failures starts a second check.
        let second = suspect(&mut s, base, 10);
        assert_ne!(first, second);
        // The first task's late result must not be taken for the second's.
        assert_eq!(s.check_result(first, false, at(base, 13)), Next::Stop);
        assert_eq!(s.mode, Mode::Checking);
        assert_eq!(
            s.check_result(second, false, at(base, 14)),
            Next::Tripped(Duration::from_secs(10))
        );
    }

    #[test]
    fn no_client_probe_before_the_wait_reaches_its_ceiling() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        s.check_result(epoch, false, at(base, 14)); // wait 20
        s.check_result(epoch, false, at(base, 34)); // wait 40
        assert_eq!(s.before_lookup(at(base, 35)), Permit::FailFast);
    }

    #[test]
    fn at_the_ceiling_one_client_lookup_per_check_is_let_through() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        s.check_result(epoch, false, at(base, 14));
        s.check_result(epoch, false, at(base, 34));
        s.check_result(epoch, false, at(base, 74)); // wait 60: the ceiling
        assert_eq!(s.before_lookup(at(base, 75)), Permit::Probe);
        // Only one at a time, and only one per check.
        assert_eq!(s.before_lookup(at(base, 76)), Permit::FailFast);
        assert_eq!(
            s.after_lookup(Permit::Probe, false, at(base, 83)),
            Outcome::Nothing
        );
        assert_eq!(s.before_lookup(at(base, 84)), Permit::FailFast);
        // The next failed check allows the next one.
        s.check_result(epoch, false, at(base, 134));
        assert_eq!(s.before_lookup(at(base, 135)), Permit::Probe);
        // An answer to it closes the breaker: this upstream ignores the
        // check query but resolves names.
        assert_eq!(
            s.after_lookup(Permit::Probe, true, at(base, 136)),
            Outcome::Recovered
        );
        assert_eq!(s.before_lookup(at(base, 137)), Permit::Proceed);
    }

    #[test]
    fn an_abandoned_probe_frees_the_slot() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        s.check_result(epoch, false, at(base, 14));
        s.check_result(epoch, false, at(base, 34));
        s.check_result(epoch, false, at(base, 74));
        assert_eq!(s.before_lookup(at(base, 75)), Permit::Probe);
        s.release_probe();
        s.check_result(epoch, false, at(base, 134));
        assert_eq!(s.before_lookup(at(base, 135)), Permit::Probe);
    }

    #[test]
    fn a_dead_check_task_cannot_leave_it_stuck() {
        let base = Instant::now();
        let mut s = State::new(timing());
        open(&mut s, base); // last check reported at 4s; the task then dies
        assert_eq!(s.before_lookup(at(base, 100)), Permit::FailFast);
        // Far longer than the task ever waits: a client lookup probes.
        assert_eq!(s.before_lookup(at(base, 4 + 181)), Permit::Probe);
        assert_eq!(
            s.after_lookup(Permit::Probe, false, at(base, 190)),
            Outcome::Nothing
        );
        // Not one probe per lookup: the next waits out another stall period.
        assert_eq!(s.before_lookup(at(base, 191)), Permit::FailFast);
        assert_eq!(s.before_lookup(at(base, 4 + 181 + 181)), Permit::Probe);
        assert_eq!(
            s.after_lookup(Permit::Probe, true, at(base, 400)),
            Outcome::Recovered
        );
    }

    // ---- With a resolver and a stand-in upstream ----

    use crate::dns::resolver::handle_dns_query_with_resolver;
    use crate::error::DnsError;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::net::UdpSocket;

    /// A local UDP socket playing an upstream. It records what it receives.
    /// It answers this module's check query while `replying`, and ordinary
    /// names while `answering_names` (after `delay_ms`), by echoing the query
    /// as a response.
    struct Upstream {
        addr: SocketAddr,
        replying: Arc<AtomicBool>,
        answering_names: Arc<AtomicBool>,
        delay_ms: Arc<AtomicU64>,
        received: Arc<AtomicUsize>,
        /// Source port of each datagram, and whether it was a check query.
        seen: Arc<Mutex<Vec<(u16, bool)>>>,
    }

    impl Upstream {
        /// Source ports the ordinary lookups came from, in order.
        fn lookup_ports(&self) -> Vec<u16> {
            let seen = self.seen.lock().unwrap();
            seen.iter()
                .filter(|(_, check)| !check)
                .map(|(p, _)| *p)
                .collect()
        }
    }

    async fn upstream(replying: bool) -> Upstream {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let up = Upstream {
            addr,
            replying: Arc::new(AtomicBool::new(replying)),
            answering_names: Arc::new(AtomicBool::new(replying)),
            delay_ms: Arc::new(AtomicU64::new(0)),
            received: Arc::new(AtomicUsize::new(0)),
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        let (reply, names, delay, count, seen) = (
            Arc::clone(&up.replying),
            Arc::clone(&up.answering_names),
            Arc::clone(&up.delay_ms),
            Arc::clone(&up.received),
            Arc::clone(&up.seen),
        );
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::SeqCst);
                // The check asks for the root: its name is the single zero byte.
                let is_check = len > 12 && buf[12] == 0;
                seen.lock().unwrap().push((from.port(), is_check));
                let answer = if is_check { &reply } else { &names };
                if !answer.load(Ordering::SeqCst) || len <= 2 {
                    continue;
                }
                let mut response = buf[..len].to_vec();
                response[2] |= 0x80; // QR: this is a response
                let wait = if is_check {
                    0
                } else {
                    delay.load(Ordering::SeqCst)
                };
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    let _ = socket.send_to(&response, from).await;
                });
            }
        });
        up
    }

    /// Stands in for client lookups: fails or answers on command, at once,
    /// and counts how often it was asked.
    struct Lookups {
        breaker: Arc<Breaker>,
        answering: AtomicBool,
        asked: AtomicUsize,
    }

    impl DnsResolver for Lookups {
        async fn resolve(
            &self,
            query: &[u8],
            _upstream: SocketAddr,
            _timeout: Duration,
            _enable_logging: bool,
        ) -> Result<Vec<u8>, DnsError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.answering.load(Ordering::SeqCst) {
                let mut response = query.to_vec();
                response[2] |= 0x80;
                Ok(response)
            } else {
                Err(DnsError::Timeout)
            }
        }

        fn breaker(&self) -> Option<&Arc<Breaker>> {
            Some(&self.breaker)
        }
    }

    fn fast(first_wait_ms: u64) -> Timing {
        Timing {
            failure_window: Duration::from_secs(60),
            first_wait: Duration::from_millis(first_wait_ms),
            max_wait: Duration::from_millis(first_wait_ms * 4),
            check_timeout: Duration::from_millis(100),
            socket_floor: Duration::from_secs(10),
            socket_rotation: Duration::from_secs(300),
        }
    }

    fn lookups(upstream: &Upstream, timing: Timing) -> Lookups {
        Lookups {
            breaker: Breaker::with_timing(vec![upstream.addr], Default::default(), timing),
            answering: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
        }
    }

    async fn lookup(lookups: &Lookups, upstream: &Upstream) -> Result<Vec<u8>, DnsError> {
        let query = builder::build_query("example.com", RecordType::A, 7);
        handle_dns_query_with_resolver(
            lookups,
            &query,
            &[upstream.addr],
            Duration::from_millis(50),
            0,
            false,
        )
        .await
    }

    async fn settle(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    #[tokio::test]
    async fn an_outage_opens_it_and_lookups_stop_reaching_the_upstreams() {
        let silent = upstream(false).await;
        let lookups = lookups(&silent, fast(5_000));

        for _ in 0..3 {
            assert!(matches!(
                lookup(&lookups, &silent).await,
                Err(DnsError::UpstreamFailed)
            ));
        }
        assert_eq!(lookups.asked.load(Ordering::SeqCst), 3);
        assert!(!lookups.breaker.is_open(), "not before its own check fails");

        settle(400).await; // the check query times out
        assert!(lookups.breaker.is_open());
        assert_eq!(silent.received.load(Ordering::SeqCst), 1, "one check query");

        for _ in 0..5 {
            assert!(matches!(
                lookup(&lookups, &silent).await,
                Err(DnsError::UpstreamsNotAnswering)
            ));
        }
        assert_eq!(lookups.asked.load(Ordering::SeqCst), 3, "none was asked");
    }

    #[tokio::test]
    async fn failing_lookups_alone_do_not_open_it() {
        // The upstream answers the breaker's own query: whatever made the
        // lookups fail, it was not an outage. This is the case of names
        // chosen to be slow.
        let reachable = upstream(true).await;
        let lookups = lookups(&reachable, fast(5_000));

        for _ in 0..3 {
            assert!(lookup(&lookups, &reachable).await.is_err());
        }
        settle(400).await;
        assert!(!lookups.breaker.is_open());
        assert_eq!(reachable.received.load(Ordering::SeqCst), 1);

        // Lookups keep being asked, however many fail.
        for _ in 0..3 {
            assert!(matches!(
                lookup(&lookups, &reachable).await,
                Err(DnsError::UpstreamFailed)
            ));
        }
        assert_eq!(lookups.asked.load(Ordering::SeqCst), 6);
    }

    #[tokio::test]
    async fn it_closes_by_itself_when_the_upstream_answers_again() {
        let flaky = upstream(false).await;
        let lookups = lookups(&flaky, fast(200));

        for _ in 0..3 {
            assert!(lookup(&lookups, &flaky).await.is_err());
        }
        settle(400).await;
        assert!(lookups.breaker.is_open());

        // The upstream comes back. No client lookup is needed to notice.
        flaky.replying.store(true, Ordering::SeqCst);
        lookups.answering.store(true, Ordering::SeqCst);
        let asked_before = lookups.asked.load(Ordering::SeqCst);
        settle(1_500).await;
        assert!(!lookups.breaker.is_open());
        assert_eq!(lookups.asked.load(Ordering::SeqCst), asked_before);

        assert!(lookup(&lookups, &flaky).await.is_ok());
    }

    #[tokio::test]
    async fn many_failures_at_once_start_one_check() {
        let silent = upstream(false).await;
        let lookups = Arc::new(lookups(&silent, fast(5_000)));

        let mut all = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let lookups = Arc::clone(&lookups);
            let addr = silent.addr;
            all.spawn(async move {
                let query = builder::build_query("example.com", RecordType::A, 7);
                let _ = handle_dns_query_with_resolver(
                    &*lookups,
                    &query,
                    &[addr],
                    Duration::from_millis(50),
                    0,
                    false,
                )
                .await;
            });
        }
        while all.join_next().await.is_some() {}

        settle(400).await;
        assert!(lookups.breaker.is_open());
        assert_eq!(silent.received.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_error_reply_from_an_upstream_counts_as_reachable() {
        // SERVFAIL is an answer: the upstream is there. The run of failures
        // is broken by it and nothing is ever checked.
        struct Refusing(Arc<Breaker>);
        impl DnsResolver for Refusing {
            async fn resolve(
                &self,
                query: &[u8],
                _upstream: SocketAddr,
                _timeout: Duration,
                _enable_logging: bool,
            ) -> Result<Vec<u8>, DnsError> {
                let mut response = query.to_vec();
                response[2] |= 0x80;
                response[3] = 2; // SERVFAIL
                Ok(response)
            }
            fn breaker(&self) -> Option<&Arc<Breaker>> {
                Some(&self.0)
            }
        }

        let silent = upstream(false).await;
        let refusing = Refusing(Breaker::with_timing(
            vec![silent.addr],
            Default::default(),
            fast(5_000),
        ));
        let query = builder::build_query("example.com", RecordType::A, 7);
        for _ in 0..5 {
            let answer = handle_dns_query_with_resolver(
                &refusing,
                &query,
                &[silent.addr],
                Duration::from_millis(50),
                0,
                false,
            )
            .await;
            assert!(answer.is_ok(), "the refusal is passed on");
        }
        settle(300).await;
        assert!(!refusing.0.is_open());
        assert_eq!(silent.received.load(Ordering::SeqCst), 0, "no check sent");
    }

    // ---- Socket replacement ----

    #[test]
    fn sockets_are_replaced_no_more_often_than_the_floor() {
        let base = Instant::now();
        let mut s = State::new(timing());
        assert!(s.may_replace_sockets(at(base, 0)));
        assert!(!s.may_replace_sockets(at(base, 3)));
        assert!(!s.may_replace_sockets(at(base, 9)));
        assert!(s.may_replace_sockets(at(base, 10)));
        // The floor runs from the last replacement, not from the last ask.
        assert!(!s.may_replace_sockets(at(base, 19)));
        assert!(s.may_replace_sockets(at(base, 20)));
    }

    #[test]
    fn sockets_are_rotated_every_few_minutes() {
        let base = Instant::now();
        let mut s = State::new(timing());
        assert!(
            !s.rotation_due(at(base, 0)),
            "the first ask starts the clock"
        );
        assert!(!s.rotation_due(at(base, 299)));
        assert!(s.rotation_due(at(base, 300)));
        assert!(!s.rotation_due(at(base, 301)), "once");
        assert!(s.rotation_due(at(base, 600)));
        // A replacement after a check restarts the clock, and the floor
        // applies to rotation too.
        assert!(s.may_replace_sockets(at(base, 700)));
        assert!(!s.rotation_due(at(base, 900)));
        assert!(s.rotation_due(at(base, 1000)));
    }

    /// Regression: an upstream socket kept its port for the life of the
    /// process unless an outage replaced it, so a forged answer had all that
    /// time to guess the rest.
    #[tokio::test]
    async fn sockets_are_replaced_after_a_while_without_an_outage() {
        let up = upstream(true).await;
        let timing = Timing {
            socket_floor: Duration::from_millis(1),
            socket_rotation: Duration::from_millis(200),
            ..fast(5_000)
        };
        let (resolver, breaker) = resolver(&up, timing);
        assert!(ask(&resolver, &up, 500).await.is_ok());
        assert!(ask(&resolver, &up, 500).await.is_ok());
        settle(300).await;
        assert!(ask(&resolver, &up, 500).await.is_ok());
        let ports = up.lookup_ports();
        assert_eq!(ports[0], ports[1]);
        assert_ne!(ports[1], ports[2], "a new socket after the rotation time");
        assert_eq!(breaker.socket_generation(), 1);
    }

    /// A real resolver, sharing a breaker, pointed at the stand-in upstream.
    fn resolver(upstream: &Upstream, timing: Timing) -> (UdpDnsResolver, Arc<Breaker>) {
        let breaker = Breaker::with_timing(vec![upstream.addr], Default::default(), timing);
        let resolver =
            UdpDnsResolver::new(Default::default()).with_breaker(Some(Arc::clone(&breaker)));
        (resolver, breaker)
    }

    async fn ask(
        resolver: &UdpDnsResolver,
        upstream: &Upstream,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, DnsError> {
        let query = builder::build_query("example.com", RecordType::A, 7);
        handle_dns_query_with_resolver(
            resolver,
            &query,
            &[upstream.addr],
            Duration::from_millis(timeout_ms),
            0,
            false,
        )
        .await
    }

    #[tokio::test]
    async fn sockets_are_kept_while_nothing_is_wrong() {
        let up = upstream(true).await;
        let (resolver, breaker) = resolver(&up, fast(5_000));
        for _ in 0..6 {
            assert!(ask(&resolver, &up, 500).await.is_ok());
        }
        let ports = up.lookup_ports();
        assert_eq!(ports.len(), 6);
        assert!(
            ports.iter().all(|p| *p == ports[0]),
            "one socket: {ports:?}"
        );
        assert_eq!(breaker.socket_generation(), 0);
    }

    #[tokio::test]
    async fn a_check_replaces_the_sockets_even_when_it_passes() {
        // What a dead socket looks like from outside: lookups get nowhere
        // while the upstream is reachable. The check passes, so nothing
        // opens — but the lookups must not go on using that socket.
        let up = upstream(true).await;
        up.answering_names.store(false, Ordering::SeqCst);
        let (resolver, breaker) = resolver(&up, fast(5_000));

        for _ in 0..3 {
            assert!(ask(&resolver, &up, 50).await.is_err());
        }
        settle(400).await;
        assert!(!breaker.is_open());
        assert_eq!(breaker.socket_generation(), 1);

        up.answering_names.store(true, Ordering::SeqCst);
        assert!(ask(&resolver, &up, 500).await.is_ok());
        let ports = up.lookup_ports();
        assert_eq!(ports.len(), 4);
        assert_eq!(ports[0], ports[1]);
        assert_eq!(ports[1], ports[2]);
        assert_ne!(ports[3], ports[0], "the fourth lookup used a new socket");
    }

    #[tokio::test]
    async fn checks_in_quick_succession_replace_the_sockets_once() {
        let up = upstream(true).await;
        up.answering_names.store(false, Ordering::SeqCst);
        // The default floor of 10s: far longer than this test.
        let (resolver, breaker) = resolver(&up, fast(5_000));

        for round in 1..=3 {
            for _ in 0..3 {
                assert!(ask(&resolver, &up, 50).await.is_err());
            }
            settle(300).await;
            assert_eq!(breaker.socket_generation(), 1, "after round {round}");
        }
        // Three checks ran; the sockets changed once, after the first.
        let checks = up.seen.lock().unwrap().iter().filter(|(_, c)| *c).count();
        assert_eq!(checks, 3);
        let ports = up.lookup_ports();
        assert_eq!(ports.len(), 9);
        assert!(ports[3..].iter().all(|p| *p == ports[3]), "{ports:?}");
        assert_ne!(ports[3], ports[0]);
    }

    #[tokio::test]
    async fn once_the_floor_has_passed_the_next_check_replaces_them_again() {
        let up = upstream(true).await;
        up.answering_names.store(false, Ordering::SeqCst);
        let timing = Timing {
            socket_floor: Duration::from_millis(200),
            ..fast(5_000)
        };
        let (resolver, breaker) = resolver(&up, timing);

        for _ in 0..3 {
            assert!(ask(&resolver, &up, 50).await.is_err());
        }
        settle(400).await;
        assert_eq!(breaker.socket_generation(), 1);
        for _ in 0..3 {
            assert!(ask(&resolver, &up, 50).await.is_err());
        }
        settle(300).await;
        assert_eq!(breaker.socket_generation(), 2);
    }

    #[tokio::test]
    async fn a_lookup_in_flight_keeps_its_socket_through_a_replacement() {
        let up = upstream(true).await;
        up.delay_ms.store(300, Ordering::SeqCst);
        let (resolver, breaker) = resolver(&up, fast(5_000));
        let resolver = Arc::new(resolver);

        let early = {
            let resolver = Arc::clone(&resolver);
            let addr = up.addr;
            tokio::spawn(async move {
                // Another name: the same one would wait for this lookup's
                // answer instead of being sent (see `SharedLookups`).
                let query = builder::build_query("early.example.com", RecordType::A, 7);
                handle_dns_query_with_resolver(
                    &*resolver,
                    &query,
                    &[addr],
                    Duration::from_secs(2),
                    0,
                    false,
                )
                .await
            })
        };
        settle(50).await; // the first lookup is out, waiting for its answer
        breaker.replace_sockets();
        // The next lookup makes the resolver drop its sockets and open new.
        assert!(ask(&resolver, &up, 2_000).await.is_ok());
        assert!(early.await.unwrap().is_ok(), "answered on the old socket");

        let ports = up.lookup_ports();
        assert_eq!(ports.len(), 2);
        assert_ne!(ports[0], ports[1]);
    }

    #[test]
    fn a_check_is_no_longer_wanted_once_a_lookup_ends_the_episode() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = open(&mut s, base);
        assert!(s.check_wanted(epoch));
        // A client lookup answers while the check task sleeps.
        s.after_lookup(Permit::Proceed, true, at(base, 20));
        assert!(!s.check_wanted(epoch));
        // Nor does a later episode revive the old task.
        let next = suspect(&mut s, base, 30);
        assert!(!s.check_wanted(epoch));
        assert!(s.check_wanted(next));
    }

    #[tokio::test]
    async fn a_sleeping_check_does_nothing_after_a_lookup_recovered() {
        // The case seen in the field: the breaker is open, the check task is
        // waiting, and a client lookup gets an answer first. When the task
        // wakes it must neither replace sockets nor send a check.
        let silent = upstream(false).await;
        let timing = Timing {
            socket_floor: Duration::from_millis(1),
            ..fast(400)
        };
        let lookups = lookups(&silent, timing);
        for _ in 0..3 {
            assert!(lookup(&lookups, &silent).await.is_err());
        }
        settle(200).await;
        assert!(lookups.breaker.is_open());
        let generation = lookups.breaker.socket_generation();
        let checks = silent.received.load(Ordering::SeqCst);

        // An answer arrives through a lookup before the next check (due 400ms
        // after the trip).
        lookups.breaker.after_lookup(Permit::Proceed, true);
        assert!(!lookups.breaker.is_open());

        settle(700).await; // past the time the task wakes
        assert_eq!(lookups.breaker.socket_generation(), generation);
        assert_eq!(silent.received.load(Ordering::SeqCst), checks);
    }

    #[tokio::test]
    async fn the_check_waits_at_least_as_long_as_a_lookup() {
        let up = vec!["127.0.0.1:1".parse().unwrap()];
        let runtime = tokio::runtime::Handle::current();
        let quick = Breaker::new(
            up.clone(),
            Default::default(),
            Duration::from_millis(500),
            runtime.clone(),
        );
        assert_eq!(quick.check_timeout(), Duration::from_secs(2));
        let slow = Breaker::new(up, Default::default(), Duration::from_secs(5), runtime);
        assert_eq!(slow.check_timeout(), Duration::from_secs(5));
    }

    #[test]
    fn the_check_runs_on_the_runtime_it_was_given() {
        // The lookup that raises suspicion runs on a runtime of its own (as a
        // proxy worker's would); the check must run on the breaker's, and
        // keep running after the lookup's runtime has finished.
        let home = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let silent = home.block_on(upstream(false));
        let breaker = Breaker::build(
            vec![silent.addr],
            Default::default(),
            fast(5_000),
            Some(home.handle().clone()),
        );

        let worker = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        worker.block_on(async {
            for _ in 0..3 {
                breaker.after_lookup(Permit::Proceed, false);
            }
        });
        drop(worker);

        home.block_on(settle(400));
        assert!(breaker.is_open(), "the check ran and failed");
        assert_eq!(silent.received.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn escaped_names_cannot_start_a_log_line() {
        use crate::helpers::Escaped;
        let forged = "x\n1999-01-01T00:00:00Z  INFO FAKE.com.";
        let shown = Escaped(forged).to_string();
        assert!(!shown.contains('\n'));
        assert_eq!(shown, "x\\n1999-01-01T00:00:00Z  INFO FAKE.com.");
        assert_eq!(Escaped("\u{1b}[31mred\r").to_string(), "\\u{1b}[31mred\\r");
        // Ordinary names, international ones included, are unchanged.
        assert_eq!(Escaped("example.com.").to_string(), "example.com.");
        assert_eq!(Escaped("bücher.example.").to_string(), "bücher.example.");
    }

    #[test]
    fn a_check_that_cannot_start_is_forgotten() {
        let base = Instant::now();
        let mut s = State::new(timing());
        let epoch = suspect(&mut s, base, 0);
        s.abandon_check(epoch);
        assert_eq!(s.mode, Mode::Closed);
        assert_eq!(s.before_lookup(at(base, 3)), Permit::Proceed);
    }
}
