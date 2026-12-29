//! How long after a source's events happened they are decoded.
//!
//! Each event's delay is delivery latency plus whatever the event waited behind others. Its
//! minimum over a window is what even the quickest event of that window waited, so one slow
//! event does not show, and a source that has fallen behind does.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const NONE: u64 = u64::MAX;

/// Lock-free minimum-delay tracker, cheap enough to feed from every event.
#[derive(Debug)]
pub struct ClockLagGauge {
    window: Duration,
    /// What the window starts are counted from: the first event ever observed.
    origin: OnceLock<Instant>,
    /// When the open window started, in milliseconds after `origin`.
    window_start_ms: AtomicU64,
    current_min_ms: AtomicU64,
    latest_ms: AtomicU64,
}

impl ClockLagGauge {
    /// A gauge that closes a window every `window`.
    #[must_use]
    pub const fn new(window: Duration) -> Self {
        Self {
            window,
            origin: OnceLock::new(),
            window_start_ms: AtomicU64::new(NONE),
            current_min_ms: AtomicU64::new(NONE),
            latest_ms: AtomicU64::new(NONE),
        }
    }

    /// Starts over, for a restarted source: what the last one measured no longer applies.
    pub fn reset(&self) {
        self.window_start_ms.store(NONE, Ordering::Relaxed);
        self.current_min_ms.store(NONE, Ordering::Relaxed);
        self.latest_ms.store(NONE, Ordering::Relaxed);
    }

    /// Records an event that happened at `event` and was decoded at `now`.
    pub fn observe(&self, event: Instant, now: Instant) {
        let origin = *self.origin.get_or_init(|| now);
        let now_ms = millis(now.saturating_duration_since(origin));
        let start = self.window_start_ms.load(Ordering::Relaxed);
        let start_window = || {
            self.window_start_ms
                .compare_exchange(start, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        };
        if start == NONE {
            start_window();
        } else if now_ms.saturating_sub(start) >= millis(self.window) && start_window() {
            // Only the thread that moved the window closes it.
            let closed = self.current_min_ms.swap(NONE, Ordering::Relaxed);
            self.latest_ms.store(closed, Ordering::Relaxed);
        }
        self.current_min_ms.fetch_min(
            millis(now.saturating_duration_since(event)),
            Ordering::Relaxed,
        );
    }

    /// The smallest delay in the newest completed window, or `None` before one completed.
    #[must_use]
    pub fn latest(&self) -> Option<Duration> {
        Some(self.latest_ms.load(Ordering::Relaxed))
            .filter(|ms| *ms != NONE)
            .map(Duration::from_millis)
    }
}

/// `duration` in whole milliseconds, less than [`NONE`].
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).map_or(NONE - 1, |ms| ms.min(NONE - 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_is_the_least_delay_of_the_last_window_that_closed() {
        let gauge = ClockLagGauge::new(Duration::from_secs(1));
        let start = Instant::now();
        let observe = |happened_ms, decoded_ms| {
            let at = |ms| start + Duration::from_millis(ms);
            gauge.observe(at(happened_ms), at(decoded_ms));
        };
        for (happened, decoded) in [(0, 40), (100, 103), (500, 520)] {
            observe(happened, decoded);
        }
        assert_eq!(gauge.latest(), None, "no window closed yet");
        // Every event of the next window waited 250 ms behind others.
        for (happened, decoded) in [(800, 1_060), (1_000, 1_253), (1_500, 1_900)] {
            observe(happened, decoded);
        }
        assert_eq!(gauge.latest(), Some(Duration::from_millis(3)));
        observe(2_000, 2_300);
        assert_eq!(gauge.latest(), Some(Duration::from_millis(253)));
    }

    #[test]
    fn a_reset_starts_over() {
        let gauge = ClockLagGauge::new(Duration::from_secs(1));
        let start = Instant::now();
        let later = start + Duration::from_secs(2);
        gauge.observe(start, start);
        gauge.observe(later, later);
        assert_eq!(gauge.latest(), Some(Duration::ZERO));
        gauge.reset();
        assert_eq!(gauge.latest(), None);
        gauge.observe(later, later);
        assert_eq!(gauge.latest(), None, "its first window is still open");
    }
}
