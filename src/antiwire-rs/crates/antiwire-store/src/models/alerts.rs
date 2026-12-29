//! The alert feed.

use time::OffsetDateTime;

/// A notification retained in the daemon's alert feed until the user dismisses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub id: i64,
    pub alert_type: String,
    pub title: String,
    pub message: String,
    pub timestamp: OffsetDateTime,
    pub severity: String,
}

/// Input for inserting an alert without a database-assigned id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAlert {
    pub alert_type: String,
    pub title: String,
    pub message: String,
    pub timestamp: OffsetDateTime,
    pub severity: String,
}
