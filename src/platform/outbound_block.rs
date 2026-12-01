//! A reminder that outbound traffic is probably blocked by the host firewall.
//!
//! At startup (on Windows) Bunker may find that the firewall blocks outbound
//! traffic by default and nothing lets this executable out. Saying so once is
//! not enough: every query and connection then fails, and the warning scrolls
//! away under the failures within seconds. So the diagnosis is remembered
//! here, and repeated next to the failures — on the first one, then at most
//! once a minute — until an upstream connection succeeds.
//!
//! Nothing sets the diagnosis on other platforms, where the calls below cost
//! one atomic load.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;
use tracing::{info, warn};

/// Least time between two reminders.
pub const REMINDER_INTERVAL_SECS: u64 = 60;

struct Tracker {
    suspected: AtomicBool,
    /// When the last reminder went out, in seconds since start plus one.
    /// Zero means none has yet.
    last_reminder: AtomicU64,
}

impl Tracker {
    const fn new() -> Self {
        Tracker {
            suspected: AtomicBool::new(false),
            last_reminder: AtomicU64::new(0),
        }
    }

    // Only the Windows firewall check makes a diagnosis.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn suspect(&self) {
        self.last_reminder.store(0, Ordering::Relaxed);
        self.suspected.store(true, Ordering::Relaxed);
    }

    /// Whether a failure at `now` (seconds since start) should be followed by
    /// a reminder. At most one caller per interval is told yes.
    fn reminder_due(&self, now: u64) -> bool {
        if !self.suspected.load(Ordering::Relaxed) {
            return false;
        }
        let last = self.last_reminder.load(Ordering::Relaxed);
        if last != 0 && now + 1 < last + REMINDER_INTERVAL_SECS {
            return false;
        }
        self.last_reminder
            .compare_exchange(last, now + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// Drop the diagnosis. Returns whether there was one.
    fn clear(&self) -> bool {
        self.suspected.load(Ordering::Relaxed) && self.suspected.swap(false, Ordering::Relaxed)
    }
}

static TRACKER: Tracker = Tracker::new();
static MESSAGE: OnceLock<String> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();

fn now_secs() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_secs()
}

/// Record that outbound traffic looks blocked. `message` is what the
/// reminders will say. Called by the Windows firewall check; elsewhere
/// nothing makes this diagnosis, and the other calls here do nothing.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn suspect(message: String) {
    let _ = MESSAGE.set(message);
    TRACKER.suspect();
}

/// Call when a DNS query or an upstream connection failed.
pub fn upstream_failed() {
    if TRACKER.reminder_due(now_secs()) {
        if let Some(message) = MESSAGE.get() {
            warn!("{message}");
        }
    }
}

/// Call when an upstream answered or accepted a connection: whatever was
/// blocking outbound traffic is gone, so the reminders stop.
pub fn upstream_succeeded() {
    if TRACKER.clear() {
        info!("Outbound traffic is getting through; the firewall no longer blocks it");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_reminder_without_a_diagnosis() {
        let t = Tracker::new();
        assert!(!t.reminder_due(0));
        assert!(!t.reminder_due(1000));
        assert!(!t.clear());
    }

    #[test]
    fn first_failure_reminds_then_once_a_minute() {
        let t = Tracker::new();
        t.suspect();
        assert!(t.reminder_due(0), "the first failure is reminded at once");
        assert!(!t.reminder_due(0));
        assert!(!t.reminder_due(30));
        assert!(!t.reminder_due(59));
        assert!(t.reminder_due(60));
        assert!(!t.reminder_due(61));
        assert!(!t.reminder_due(119));
        assert!(t.reminder_due(120));
    }

    #[test]
    fn a_late_first_failure_is_still_reminded_at_once() {
        let t = Tracker::new();
        t.suspect();
        assert!(t.reminder_due(500));
        assert!(!t.reminder_due(559));
        assert!(t.reminder_due(560));
    }

    #[test]
    fn success_stops_the_reminders() {
        let t = Tracker::new();
        t.suspect();
        assert!(t.reminder_due(0));
        assert!(t.clear());
        assert!(!t.clear(), "cleared only once");
        assert!(!t.reminder_due(600));
        // A new diagnosis starts over, reminding on the next failure.
        t.suspect();
        assert!(t.reminder_due(601));
    }
}
