//! Windows `FILETIME` values: 100 ns ticks since 1601-01-01 UTC.

use ferrisetw::parser::Parser;
use netmetrics_sys::endpoint_owner::ClockSample;
use std::time::{Duration, Instant};

/// The Unix epoch as a `FILETIME` tick count.
pub(crate) const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
/// The `FILETIME` ticks in a millisecond.
pub(crate) const TICKS_PER_MS: i64 = 10_000;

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

/// How long `ticks` of a `FILETIME` last: no time for fewer than none.
pub(crate) fn ticks_duration(ticks: i64) -> Duration {
    Duration::from_nanos(u64::try_from(ticks).unwrap_or(0).saturating_mul(100))
}

/// What the system clock, as it reads now, gives for `at`, as a `FILETIME`: 1970 for a clock
/// set before it.
pub(crate) fn system_filetime_at(at: Instant) -> i64 {
    let since_unix_epoch =
        ClockSample::realtime().map_or(Duration::ZERO, |sample| sample.reading_at(at));
    FILETIME_UNIX_EPOCH
        .cast_signed()
        .saturating_add(filetime_ticks(since_unix_epoch))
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
    fn ticks_last_a_hundred_nanoseconds_each() {
        assert_eq!(ticks_duration(TICKS_PER_MS), Duration::from_millis(1));
        assert_eq!(ticks_duration(-1), Duration::ZERO);
    }

    #[test]
    fn the_system_filetime_round_trips_to_the_unix_clock() {
        let now = u64::try_from(system_filetime_at(Instant::now())).expect("after 1601");
        let unix_ms = filetime_to_unix_ms(now).expect("after 1970");
        assert!(unix_ms.abs_diff(netmetrics_core::unix_now_ms()) < 60_000);
    }
}
