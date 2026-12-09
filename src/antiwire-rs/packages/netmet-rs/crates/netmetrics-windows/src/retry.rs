//! When to try again what failed for a reason that can pass: opening `WinDivert`.

use std::time::{Duration, Instant};

/// How long after the first failure the next attempt is made.
pub(crate) const FIRST_RETRY: Duration = Duration::from_secs(1);
/// The longest wait of the default schedule. An attempt can ask the package's site for the
/// archive, so one that keeps failing asks no more than hourly.
pub(crate) const LONGEST_RETRY: Duration = Duration::from_secs(60 * 60);

/// When to try again: a first wait after the first failure, then twice as long after each
/// further one, up to a longest wait. The default waits [`FIRST_RETRY`], then up to
/// [`LONGEST_RETRY`].
#[derive(Debug)]
pub(crate) struct RetrySchedule {
    at: Option<Instant>,
    delay: Duration,
    longest: Duration,
}

impl Default for RetrySchedule {
    fn default() -> Self {
        Self::new(FIRST_RETRY, LONGEST_RETRY)
    }
}

impl RetrySchedule {
    /// A schedule that waits `first` after the first failure and never more than `longest`.
    pub(crate) const fn new(first: Duration, longest: Duration) -> Self {
        Self {
            at: None,
            delay: first,
            longest,
        }
    }

    /// How long to wait before the next attempt. The wait after it is twice as long, up to
    /// the longest.
    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.delay;
        self.delay = delay.saturating_mul(2).min(self.longest);
        delay
    }

    /// Schedules the next attempt after a failure at `now`.
    pub(crate) fn failed(&mut self, now: Instant) {
        self.at = now.checked_add(self.next_delay());
    }

    /// Whether an attempt is due at `now`. A due attempt is due once.
    pub(crate) fn due(&mut self, now: Instant) -> bool {
        let due = self.at.is_some_and(|at| now >= at);
        if due {
            self.at = None;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failure_doubles_the_wait_up_to_the_longest() {
        let start = Instant::now();
        let mut retry = RetrySchedule::default();
        assert!(!retry.due(start), "nothing is due before a failure");

        retry.failed(start);
        assert!(!retry.due(start));
        assert!(retry.due(start + FIRST_RETRY));
        assert!(!retry.due(start + FIRST_RETRY), "a due start is due once");

        retry.failed(start);
        assert!(!retry.due(start + FIRST_RETRY));
        assert!(retry.due(start + FIRST_RETRY * 2));

        for _ in 0..64 {
            retry.failed(start);
        }
        assert!(!retry.due(start + LONGEST_RETRY / 2));
        assert!(retry.due(start + LONGEST_RETRY));
    }
}
