//! Times as the event hubs carry them.

use time::OffsetDateTime;

/// Whole seconds since the Unix epoch; a time before it is 0.
pub(crate) fn unix_secs(value: OffsetDateTime) -> u64 {
    u64::try_from(value.unix_timestamp().max(0)).unwrap_or(0)
}

/// Milliseconds since the Unix epoch; a time before it is 0.
#[cfg(test)]
pub(crate) fn unix_ms(value: OffsetDateTime) -> u64 {
    u64::try_from(value.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// The time `ms` milliseconds after the Unix epoch, if it is one `OffsetDateTime` can hold.
pub(crate) fn from_unix_ms(ms: u64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn times_before_the_epoch_are_zero() {
        assert_eq!(unix_secs(datetime!(1970-01-01 00:01 UTC)), 60);
        assert_eq!(unix_secs(datetime!(1969-12-31 23:59 UTC)), 0);
        assert_eq!(unix_ms(datetime!(1970-01-01 00:00:01.5 UTC)), 1_500);
        assert_eq!(unix_ms(datetime!(1969-12-31 23:59 UTC)), 0);
    }

    #[test]
    fn milliseconds_convert_both_ways_until_out_of_range() {
        assert_eq!(
            from_unix_ms(1_500),
            Some(datetime!(1970-01-01 00:00:01.5 UTC))
        );
        assert_eq!(from_unix_ms(1_500).map(unix_ms), Some(1_500));
        assert_eq!(from_unix_ms(u64::MAX), None);
    }
}
