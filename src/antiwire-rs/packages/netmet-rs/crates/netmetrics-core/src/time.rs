//! The clocks shared by every backend.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch, or `0` if the clock reads before it.
#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// How long apart `a` and `b` are, whichever came first.
#[doc(hidden)]
#[must_use]
pub fn time_between(a: Instant, b: Instant) -> Duration {
    a.max(b) - a.min(b)
}

/// A moment, on the clock that orders events and on the one that dates them.
///
/// The system clock can be set, and after it is set back a later moment has an earlier date
/// than one before it. So what came first, and how long apart two moments are, is told by
/// [`Self::at`] alone; [`Self::unix_ms`] is for showing and storing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    /// On the monotonic clock, which nothing sets.
    pub at: Instant,
    /// On the system clock, in Unix epoch milliseconds, as that clock read when the moment
    /// was reported.
    pub unix_ms: u64,
}

impl Timestamp {
    /// This moment.
    #[must_use]
    pub fn now() -> Self {
        Self {
            at: Instant::now(),
            unix_ms: unix_now_ms(),
        }
    }

    /// The moment before this one that `unix_ms` dates, by the clock that gave this one's
    /// date: a date given before that clock was last set is as far off as it was set by. One
    /// later than this moment's, which the clock set back leaves, gives this moment, and one
    /// from before the monotonic clock began gives `None`.
    #[must_use]
    pub fn back_to(self, unix_ms: u64) -> Option<Instant> {
        self.at
            .checked_sub(Duration::from_millis(self.unix_ms.saturating_sub(unix_ms)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A date is placed as long before the moment as it says, and one the clock was set back
    /// past at the moment itself.
    #[test]
    fn a_date_is_placed_by_the_clock_that_dated_the_moment() {
        let now = Timestamp {
            at: Instant::now(),
            unix_ms: 1_000_000,
        };
        assert_eq!(
            now.back_to(999_000),
            now.at.checked_sub(Duration::from_secs(1))
        );
        assert_eq!(now.back_to(1_000_000), Some(now.at));
        assert_eq!(now.back_to(4_600_000), Some(now.at));
    }
}
