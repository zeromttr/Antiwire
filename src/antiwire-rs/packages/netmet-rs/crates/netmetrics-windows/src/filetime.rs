//! Windows `FILETIME` values: 100 ns ticks since 1601-01-01 UTC.

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use netmetrics_core::unix_now_ms;
use netmetrics_core::{ATTRIBUTION, AttributionCounters, PROCESS_CLOCK_SKEW_MS};
use netmetrics_sys::endpoint_owner::ClockSample;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The Unix epoch as a `FILETIME` tick count.
pub(crate) const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// Unix milliseconds for a `FILETIME`, or `None` when it is before 1970.
pub(crate) fn filetime_to_unix_ms(filetime: u64) -> Option<u64> {
    filetime
        .checked_sub(FILETIME_UNIX_EPOCH)
        .map(|interval| interval / 10_000)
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

/// When an ETW event happened, in Unix milliseconds: the time its record carries, or now
/// when that is before 1970.
pub(crate) fn event_unix_ms(record: &EventRecord) -> u64 {
    timestamp_unix_ms(record.raw_timestamp())
}

/// The Unix milliseconds of an ETW event's `FILETIME` timestamp, or now when that is before
/// 1970.
pub(crate) fn timestamp_unix_ms(timestamp: i64) -> u64 {
    u64::try_from(timestamp)
        .ok()
        .and_then(filetime_to_unix_ms)
        .unwrap_or_else(unix_now_ms)
}

/// The current time as a `FILETIME`, saturating at `i64::MAX`.
pub(crate) fn filetime_now() -> i64 {
    let unix_ticks = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos() / 100);
    i64::try_from(u128::from(FILETIME_UNIX_EPOCH).saturating_add(unix_ticks)).unwrap_or(i64::MAX)
}

/// The `Instant` that the `FILETIME` `filetime` names, on the clock endpoint owners are
/// looked up by, mapped through a [`ClockSample`] of the Unix time. Each ETW session
/// stamps its events from a reference of its own, so a session's fresh events can be
/// stamped up to [`PROCESS_CLOCK_SKEW_MS`] after now: they are taken for now. `None`,
/// counted as a clock drop, for a time before 1970, after now by more than that (the clock
/// was set back), or past what a `Duration` holds.
pub(crate) fn filetime_instant(filetime: i64) -> Option<Instant> {
    let skew = Duration::from_millis(PROCESS_CLOCK_SKEW_MS);
    let mapped = u64::try_from(filetime)
        .ok()
        .and_then(|ticks| ticks.checked_sub(FILETIME_UNIX_EPOCH)?.checked_mul(100))
        .and_then(|nanos| {
            ClockSample::realtime()?.event_time_within(Duration::from_nanos(nanos), skew)
        });
    if mapped.is_none() {
        AttributionCounters::count(&ATTRIBUTION.clock_drops);
    }
    mapped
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
    fn a_filetime_names_the_instant_as_far_before_now() {
        let second_ago = filetime_now() - 10_000_000;
        let instant = filetime_instant(second_ago).expect("in the past");
        let age = Instant::now().duration_since(instant);
        assert!(
            age >= Duration::from_secs(1) && age < Duration::from_secs(2),
            "{age:?}"
        );
        assert_eq!(filetime_instant(-1), None);
    }

    /// A time a little after now, from a session whose clock runs ahead, is taken for now;
    /// one further ahead than [`PROCESS_CLOCK_SKEW_MS`], or past what a `Duration` holds,
    /// names nothing.
    #[test]
    fn a_filetime_ahead_of_now_is_now_within_the_skew() {
        let before = Instant::now();
        let ahead = filetime_instant(filetime_now() + 5_000_000).expect("half a second ahead");
        assert!(ahead >= before && ahead <= Instant::now(), "{ahead:?}");
        assert_eq!(filetime_instant(filetime_now() + 20_000_000), None);
        assert_eq!(filetime_instant(i64::MAX), None);
    }

    #[test]
    fn filetime_now_round_trips_to_the_unix_clock() {
        let now = u64::try_from(filetime_now()).expect("after 1601");
        let unix_ms = filetime_to_unix_ms(now).expect("after 1970");
        assert!(unix_ms.abs_diff(unix_now_ms()) < 60_000);
    }
}
