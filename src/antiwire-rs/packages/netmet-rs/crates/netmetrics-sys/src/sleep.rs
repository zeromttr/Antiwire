//! Moments on a clock that counts the time the host sleeps.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::endpoint_owner::{ClockSample, clock_now};
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use std::time::Duration;
use std::time::Instant;

/// `at`, a moment up to now, on a clock that also counts the time the host slept, which
/// [`Instant`] leaves out on Linux and macOS. Nothing sets that clock either. The TTL of a
/// DNS answer runs on it.
///
/// It counts the sleeps since this was first called. Two moments the host did not sleep
/// between are as far apart as they were. A sleep is taken to have come right after the last
/// call before it, so a moment between the two is placed after the sleep.
///
/// On Windows [`Instant`] reads `QueryPerformanceCounter`, which counts time in standby and
/// in hibernation, so this is `at`. On Linux it reads `CLOCK_MONOTONIC`, which
/// `clock_gettime(2)` says does not count time suspended, and `CLOCK_BOOTTIME` is the same
/// clock with that time. On macOS it reads `CLOCK_UPTIME_RAW`, which `clock_gettime(3)` says
/// stands still while the system is asleep, and `CLOCK_MONOTONIC` goes on.
#[must_use]
pub fn counting_sleep(at: Instant) -> Instant {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::sync::{Mutex, PoisonError};
        #[cfg(target_os = "linux")]
        const COUNTS_SLEEP: libc::clockid_t = libc::CLOCK_BOOTTIME;
        #[cfg(target_os = "macos")]
        const COUNTS_SLEEP: libc::clockid_t = libc::CLOCK_MONOTONIC;
        static SLEEPS: Mutex<Option<Sleeps>> = Mutex::new(None);

        let mut sleeps = SLEEPS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sample) = ClockSample::paired_with(|| clock_now(COUNTS_SLEEP)) {
            sleeps
                .get_or_insert_with(|| Sleeps::since(sample.now, sample.sampled))
                .note(sample.now, sample.sampled);
        }
        at + sleeps
            .as_ref()
            .map_or(Duration::ZERO, |sleeps| sleeps.by(at))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    at
}

/// The shortest sleep that counts. The two clocks are not read at once and may run a little
/// apart, which is no sleep.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const SHORTEST_SLEEP: Duration = Duration::from_secs(1);
/// How many sleeps are told apart. A moment from before the earliest of them is placed as
/// one right after the sleep before it.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const MAX_SLEEPS: usize = 1_024;

/// When the host slept, told from readings of a clock that counts sleep.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Debug)]
struct Sleeps {
    /// The first reading: the moment, and what the clock read.
    first: (Instant, Duration),
    /// The moment of the last reading.
    last: Instant,
    /// For each sleep, in order, the last reading before it and how long the host had slept
    /// by then.
    before: Vec<(Instant, Duration)>,
    /// How long the host has slept since the first reading.
    total: Duration,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
impl Sleeps {
    /// No sleep yet, as the clock reads `clock` at `now`.
    fn since(now: Instant, clock: Duration) -> Self {
        Self {
            first: (now, clock),
            last: now,
            before: Vec::new(),
            total: Duration::ZERO,
        }
    }

    /// Takes in that the clock reads `clock` at `now`: what it is ahead of the time awake is
    /// time slept.
    fn note(&mut self, now: Instant, clock: Duration) {
        let (first, first_clock) = self.first;
        let slept = clock
            .saturating_sub(first_clock)
            .saturating_sub(now.saturating_duration_since(first));
        if slept >= self.total + SHORTEST_SLEEP {
            if self.before.len() == MAX_SLEEPS {
                self.before.remove(0);
            }
            self.before.push((self.last, self.total));
            self.total = slept;
        }
        self.last = now;
    }

    /// How long the host had slept by `at`.
    fn by(&self, at: Instant) -> Duration {
        let later = self.before.partition_point(|&(last, _)| last < at);
        self.before
            .get(later)
            .map_or(self.total, |&(_, slept)| slept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3_600);
    const MINUTE: Duration = Duration::from_secs(60);

    /// A moment is moved by the sleeps before it and by none after it, however much later it
    /// is asked about.
    #[test]
    fn a_moment_counts_the_sleeps_before_it() {
        let start = Instant::now();
        let mut sleeps = Sleeps::since(start, HOUR);
        sleeps.note(start + MINUTE, HOUR + MINUTE);
        assert_eq!(sleeps.by(start), Duration::ZERO);

        // Ten minutes asleep, then five more.
        let ten = 10 * MINUTE;
        sleeps.note(start + 2 * MINUTE, HOUR + 2 * MINUTE + ten);
        sleeps.note(start + 3 * MINUTE, HOUR + 3 * MINUTE + ten);
        let fifteen = 15 * MINUTE;
        sleeps.note(start + 4 * MINUTE, HOUR + 4 * MINUTE + fifteen);
        for (awake, slept) in [
            (Duration::ZERO, Duration::ZERO),
            (MINUTE, Duration::ZERO),
            (2 * MINUTE, ten),
            (3 * MINUTE, ten),
            (4 * MINUTE, fifteen),
            (5 * MINUTE, fifteen),
        ] {
            assert_eq!(sleeps.by(start + awake), slept, "after {awake:?} awake");
        }
    }

    /// Clocks that run a little apart are no sleep, so two moments stay as far apart as they
    /// were.
    #[test]
    fn clocks_a_little_apart_are_no_sleep() {
        let start = Instant::now();
        let mut sleeps = Sleeps::since(start, HOUR);
        sleeps.note(start + MINUTE, HOUR + MINUTE + SHORTEST_SLEEP / 2);
        sleeps.note(start + 2 * MINUTE, HOUR + MINUTE);
        assert_eq!(sleeps.by(start + 2 * MINUTE), Duration::ZERO);
    }

    /// The sleeps remembered are bounded, and the latest are the ones kept.
    #[test]
    fn the_latest_sleeps_are_kept() {
        let start = Instant::now();
        let mut sleeps = Sleeps::since(start, HOUR);
        let slept = 2 * MAX_SLEEPS;
        for n in (1_u32..).take(slept) {
            // A minute awake, then one asleep.
            sleeps.note(start + n * MINUTE, HOUR + 2 * n * MINUTE);
        }
        assert_eq!(sleeps.before.len(), MAX_SLEEPS);
        let last = u32::try_from(slept).expect("a small count");
        assert_eq!(sleeps.by(start + last * MINUTE), last * MINUTE);
        assert_eq!(sleeps.by(start + (last - 1) * MINUTE), (last - 1) * MINUTE);
    }

    /// Time the host is awake is not counted as sleep, and the clock can be read.
    #[test]
    fn time_awake_is_no_sleep() {
        let before = Instant::now();
        let counted = counting_sleep(before);
        std::thread::sleep(Duration::from_millis(50));
        let after = Instant::now();
        assert_eq!(counting_sleep(after) - counted, after - before);
        #[cfg(target_os = "linux")]
        assert!(clock_now(libc::CLOCK_BOOTTIME).is_some());
        #[cfg(target_os = "macos")]
        assert!(clock_now(libc::CLOCK_MONOTONIC).is_some());
    }
}
