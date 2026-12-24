//! Applications and their totals.

use time::OffsetDateTime;

/// Known application executable on this host, identified by `app_path`.
///
/// `app_name` is display metadata refreshed from the most recent sighting; a
/// binary that adopts another application's name is a separate row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    pub id: i32,
    pub app_path: String,
    pub app_name: String,
    pub signature_fingerprint: String,
    pub first_seen: OffsetDateTime,
}

/// One location an application has been observed running from.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplicationPathHistoryEntry {
    pub(crate) app_path: String,
    pub(crate) first_seen: OffsetDateTime,
    pub(crate) last_seen: OffsetDateTime,
}

/// Result of recording a live sighting of an application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSighting {
    pub app_id: i32,
    /// A new application row was inserted for this executable path.
    pub is_new_application: bool,
    /// An existing identity's stored location moved to a new path, typically a
    /// version bump inside the same install family.
    pub path_changed: bool,
    /// Another row already carried this name from a different location, so the
    /// new row is a move (or an impersonation) rather than a first sighting.
    /// For an existing identity whose path moved, this is the previous
    /// location of the same row.
    pub previous_path: Option<String>,
}

/// Filters for per-application log summaries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationLogSummaryQuery {
    pub time_filter_seconds: u32,
    pub time_window_start: Option<OffsetDateTime>,
    pub time_window_end: Option<OffsetDateTime>,
    pub action_filter: Option<String>,
}

/// Per-application log aggregation for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationLogSummary {
    pub app_id: i32,
    pub app_name: String,
    pub app_path: String,
    pub connection_count: u64,
    pub blocked_count: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub last_seen: OffsetDateTime,
}
