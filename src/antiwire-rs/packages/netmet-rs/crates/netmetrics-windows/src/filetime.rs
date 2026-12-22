//! Windows `FILETIME` values: 100 ns ticks since 1601-01-01 UTC.

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ClockLagGauge, PROCESS_CLOCK_SKEW_MS, unix_now_ms,
};
use netmetrics_sys::endpoint_owner::ClockSample;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The Unix epoch as a `FILETIME` tick count.
pub(crate) const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
/// The `FILETIME` ticks in a millisecond.
const TICKS_PER_MS: i64 = 10_000;
/// [`PROCESS_CLOCK_SKEW_MS`] in `FILETIME` ticks: how far an ETW event's time and a time
/// the system clock gave may disagree.
pub(crate) const CLOCK_SKEW: i64 = PROCESS_CLOCK_SKEW_MS.cast_signed() * TICKS_PER_MS;
/// The most an event's time is believed to lead the system clock, in milliseconds: a day,
/// more than the time zone a hardware clock can be off by at boot, when it is set back once
/// the network answers.
const MAX_LEAD_MS: u64 = 24 * 60 * 60 * 1_000;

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

/// The time `filetime` of an ETW event decoded now, on the system clock, which socket
/// tables and lookups go by. Each session stamps its events from a reference taken when it
/// started, so once the system clock is set back, or drifts, they run ahead of it: `clock`
/// measures by how much, this event's time included. A lead of up to
/// [`PROCESS_CLOCK_SKEW_MS`], which every reader allows for, is left in.
///
/// Only for looking owners up. A flow keeps the time its event carries, which is compared
/// with those of other events.
pub(crate) fn on_system_clock(filetime: i64, clock: &ClockLagGauge) -> i64 {
    let now = unix_now_ms();
    if let Some(event) = u64::try_from(filetime).ok().and_then(filetime_to_unix_ms)
        && event.saturating_sub(now) <= MAX_LEAD_MS
    {
        clock.observe(event, now);
    }
    let ahead = clock.ahead_ms();
    if ahead <= PROCESS_CLOCK_SKEW_MS {
        return filetime;
    }
    filetime.saturating_sub(ahead.cast_signed().saturating_mul(TICKS_PER_MS))
}

/// The `Instant` that the `FILETIME` `filetime` names, on the clock endpoint owners are
/// looked up by, mapped through a [`ClockSample`] of the Unix time. A session's fresh events
/// can be stamped up to [`PROCESS_CLOCK_SKEW_MS`] after now ([`on_system_clock`]): they are
/// taken for now. `None`, counted as a clock drop, for a time before 1970, after now by more
/// than that, or past what a `Duration` holds.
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

    /// The system clock was set back an hour after the session started: its events name
    /// instants again, in their order, and as far apart as they were. A lead every reader
    /// allows for is left in, and a time no clock gives neither moves nor moves others.
    #[test]
    fn events_of_a_session_running_ahead_are_moved_back_to_the_system_clock() {
        const HOUR: i64 = 60 * 60 * 1_000 * TICKS_PER_MS;
        let ms_ago = |filetime: i64| (filetime_now() - filetime) / TICKS_PER_MS;
        let clock = ClockLagGauge::new(60_000);
        clock.reset(unix_now_ms());

        let slightly = filetime_now() + CLOCK_SKEW / 2;
        assert_eq!(on_system_clock(slightly, &clock), slightly);
        assert_eq!(on_system_clock(i64::MAX, &clock), i64::MAX);

        let latest = on_system_clock(filetime_now() + HOUR, &clock);
        assert!(ms_ago(latest).abs() < 1_000, "{}", ms_ago(latest));
        assert!(filetime_instant(latest).is_some());
        let earlier = on_system_clock(filetime_now() + HOUR - 5 * CLOCK_SKEW, &clock);
        assert!(
            (4_000..6_000).contains(&ms_ago(earlier)),
            "{}",
            ms_ago(earlier)
        );
        assert_eq!(filetime_instant(on_system_clock(i64::MAX, &clock)), None);
    }

    #[test]
    fn filetime_now_round_trips_to_the_unix_clock() {
        let now = u64::try_from(filetime_now()).expect("after 1601");
        let unix_ms = filetime_to_unix_ms(now).expect("after 1970");
        assert!(unix_ms.abs_diff(unix_now_ms()) < 60_000);
    }
}
