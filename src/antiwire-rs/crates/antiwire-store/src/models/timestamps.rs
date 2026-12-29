//! How times are stored.

use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::error::{Result, StoreError};

pub(crate) fn parse_timestamp(value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| StoreError::InvalidTimestamp(value.to_owned()))
}

/// `value` as connection history stores it: nanoseconds since the Unix epoch. A
/// time outside 1677 to 2262, which these cannot express, becomes the nearest
/// one that they can.
pub(crate) fn to_unix_nanos(value: OffsetDateTime) -> i64 {
    let nanos = value
        .unix_timestamp_nanos()
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX));
    i64::try_from(nanos).unwrap_or(0)
}

/// The time [`to_unix_nanos`] stored as `nanos`.
pub(crate) fn from_unix_nanos(nanos: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Canonical fixed-width UTC timestamp. Text ordering matches chronological
/// ordering, including whole seconds, fractional seconds and non-UTC inputs.
pub(crate) fn format_timestamp(value: OffsetDateTime) -> String {
    const FORMAT: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
    );
    value
        .to_offset(time::UtcOffset::UTC)
        .format(FORMAT)
        .unwrap_or_else(|_| "1970-01-01T00:00:00.000000000Z".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn timestamps_sort_chronologically_and_preserve_nanoseconds() {
        let raw = [
            "2026-10-16T00:00:05Z",
            "2026-10-16T00:00:05.000000001Z",
            "2026-10-15T17:00:05.5-07:00",
            "2026-10-16T00:00:05.999999999Z",
            "2026-10-16T00:00:06Z",
        ];
        let formatted: Vec<_> = raw
            .iter()
            .map(|raw| {
                let parsed = parse_timestamp(raw).unwrap();
                let formatted = format_timestamp(parsed);
                assert_eq!(formatted.len(), 30);
                assert_eq!(parse_timestamp(&formatted).unwrap(), parsed);
                formatted
            })
            .collect();
        assert_eq!(formatted[0], "2026-10-16T00:00:05.000000000Z");
        assert!(formatted.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn unix_nanos_round_trip_and_stop_at_the_ends_of_their_range() {
        for time in [
            datetime!(2026-10-16 00:00:05.999999999 UTC),
            datetime!(1969-12-31 23:59:59.5 UTC),
        ] {
            assert_eq!(from_unix_nanos(to_unix_nanos(time)), time);
        }
        assert_eq!(to_unix_nanos(datetime!(0001-01-01 00:00 UTC)), i64::MIN);
        assert_eq!(to_unix_nanos(datetime!(9999-01-01 00:00 UTC)), i64::MAX);
    }
}
