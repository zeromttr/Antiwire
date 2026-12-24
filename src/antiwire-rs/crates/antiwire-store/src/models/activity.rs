//! Connection activity in 30-minute buckets.

use time::OffsetDateTime;

/// Pre-aggregated connection activity for one 30-minute window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityBucket {
    pub bucket_start: OffsetDateTime,
    pub event_count: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub blocked_count: u64,
}

/// Width of each activity heatmap bucket.
pub const ACTIVITY_BUCKET_SECONDS: i64 = 30 * 60;

/// Floors `timestamp` to the start of its 30-minute bucket (UTC).
#[must_use]
pub fn activity_bucket_start(timestamp: OffsetDateTime) -> OffsetDateTime {
    let unix = timestamp.unix_timestamp();
    let floored = unix - (unix % ACTIVITY_BUCKET_SECONDS);
    OffsetDateTime::from_unix_timestamp(floored).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
