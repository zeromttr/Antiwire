//! When to try again what failed for a reason that can pass.

use std::time::{Duration, Instant};

/// When to try again: a first wait after the first failure, then twice as long after each
/// further one, up to a longest wait.
#[derive(Debug)]
pub(crate) struct RetrySchedule {
    at: Option<Instant>,
    delay: Duration,
    longest: Duration,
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
        let (first, longest) = (Duration::from_secs(1), Duration::from_secs(60 * 60));
        let mut retry = RetrySchedule::new(first, longest);
        assert!(!retry.due(start), "nothing is due before a failure");

        retry.failed(start);
        assert!(!retry.due(start));
        assert!(retry.due(start + first));
        assert!(!retry.due(start + first), "a due start is due once");

        retry.failed(start);
        assert!(!retry.due(start + first));
        assert!(retry.due(start + first * 2));

        for _ in 0..64 {
            retry.failed(start);
        }
        assert!(!retry.due(start + longest / 2));
        assert!(retry.due(start + longest));
    }
}
