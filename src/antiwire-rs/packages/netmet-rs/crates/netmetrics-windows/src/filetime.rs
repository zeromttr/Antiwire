//! Windows `FILETIME` values: 100 ns ticks since 1601-01-01 UTC.

use ferrisetw::parser::Parser;
use netmetrics_core::PROCESS_CLOCK_SKEW;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The Unix epoch as a `FILETIME` tick count.
pub(crate) const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
/// The `FILETIME` ticks in a millisecond.
const TICKS_PER_MS: i64 = 10_000;
/// [`PROCESS_CLOCK_SKEW`] in `FILETIME` ticks: how far an ETW event's time and a time
/// the system clock gave earlier may disagree.
pub(crate) const CLOCK_SKEW: i64 =
    PROCESS_CLOCK_SKEW.as_secs().cast_signed() * 1_000 * TICKS_PER_MS;
/// Unix milliseconds for a `FILETIME`, or `None` when it is before 1970.
pub(crate) fn filetime_to_unix_ms(filetime: u64) -> Option<u64> {
    filetime
        .checked_sub(FILETIME_UNIX_EPOCH)
        .map(|interval| interval / TICKS_PER_MS.cast_unsigned())
}

/// The `FILETIME` an ETW event carries in `field`, whichever integer type its schema gives
/// it.
pub(crate) fn filetime_field(parser: &Parser<'_, '_>, field: &str) -> Option<u64> {
    parser
        .try_parse::<i64>(field)
        .ok()
        .and_then(|value| u64::try_from(value).ok())
        .or_else(|| parser.try_parse::<u64>(field).ok())
}

/// `duration` in `FILETIME` ticks, saturating at `i64::MAX`.
pub(crate) fn filetime_ticks(duration: Duration) -> i64 {
    let ticks_per_second = TICKS_PER_MS * 1_000;
    i64::try_from(duration.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_mul(ticks_per_second)
        .saturating_add(i64::from(duration.subsec_nanos() / 100))
}

/// The `FILETIME` of the time `since_unix_epoch` after 1970, saturating at `i64::MAX`.
pub(crate) fn unix_filetime(since_unix_epoch: Duration) -> i64 {
    FILETIME_UNIX_EPOCH
        .cast_signed()
        .saturating_add(filetime_ticks(since_unix_epoch))
}

/// The current time as a `FILETIME`, 1970 for a clock set before it.
pub(crate) fn filetime_now() -> i64 {
    unix_filetime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_before_unix_epoch_is_rejected() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH + 10_000), Some(1));
    }

    #[test]
    fn durations_are_counted_in_hundreds_of_nanoseconds() {
        assert_eq!(filetime_ticks(Duration::from_millis(1)), TICKS_PER_MS);
        assert_eq!(filetime_ticks(Duration::new(2, 199)), 20_000_001);
        assert_eq!(filetime_ticks(Duration::MAX), i64::MAX);
    }

    #[test]
    fn filetime_now_round_trips_to_the_unix_clock() {
        let now = u64::try_from(filetime_now()).expect("after 1601");
        let unix_ms = filetime_to_unix_ms(now).expect("after 1970");
        assert!(unix_ms.abs_diff(netmetrics_core::unix_now_ms()) < 60_000);
    }
}
