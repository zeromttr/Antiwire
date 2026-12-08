//! Windows `FILETIME` values: 100 ns ticks since 1601-01-01 UTC.

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use netmetrics_core::unix_now_ms;
use std::time::{SystemTime, UNIX_EPOCH};

/// The Unix epoch as a `FILETIME` tick count.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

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
    u64::try_from(record.raw_timestamp())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_before_unix_epoch_is_rejected() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH + 10_000), Some(1));
    }

    #[test]
    fn filetime_now_round_trips_to_the_unix_clock() {
        let now = u64::try_from(filetime_now()).expect("after 1601");
        let unix_ms = filetime_to_unix_ms(now).expect("after 1970");
        assert!(unix_ms.abs_diff(unix_now_ms()) < 60_000);
    }
}
