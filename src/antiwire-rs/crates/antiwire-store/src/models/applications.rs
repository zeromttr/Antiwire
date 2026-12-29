//! Applications and their totals.

use antiwire_policy::AppKind;
use time::OffsetDateTime;

/// An owner connections are filed under: a program of this host, identified by `app_path`,
/// or what `kind` says stands in its place.
///
/// `app_name` is display metadata refreshed from the most recent sighting; a
/// binary that adopts another application's name is a separate row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    pub id: i32,
    pub kind: AppKind,
    pub app_path: String,
    pub app_name: String,
    pub signature_fingerprint: String,
    pub first_seen: OffsetDateTime,
}

/// One location an application has been observed running from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationPathHistoryEntry {
    pub app_path: String,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
}

/// What a check of a program's signature came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    Verified,
    Expired,
    Unsigned,
    AdHoc,
    Invalid,
    Untrusted,
    Distrusted,
}

impl SignatureStatus {
    pub(crate) const ALL: [Self; 7] = [
        Self::Verified,
        Self::Expired,
        Self::Unsigned,
        Self::AdHoc,
        Self::Invalid,
        Self::Untrusted,
        Self::Distrusted,
    ];

    /// The name the database stores this status by.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Expired => "expired",
            Self::Unsigned => "unsigned",
            Self::AdHoc => "ad_hoc",
            Self::Invalid => "invalid",
            Self::Untrusted => "untrusted",
            Self::Distrusted => "distrusted",
        }
    }

    /// The status stored as `name`, or `None` when no status is.
    pub(crate) fn from_stored(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }
}

/// A program's signature, as it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSignature {
    pub status: SignatureStatus,
    /// The signer's key, for a signature that names one.
    pub signer_key: Option<String>,
}

/// A signature the programs of an application carried, from one time to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSignature {
    /// The program it was first seen on.
    pub app_path: String,
    pub signature: RecordedSignature,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
}

/// Result of recording a live sighting of an application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSighting {
    pub app_id: i32,
    /// A new application row was inserted for this executable path.
    pub is_new_application: bool,
    /// For a new row, the location of another one that already carried this name, which
    /// makes the new row a move (or an impersonation) rather than a first sighting. For
    /// a known row whose program moved, typically by a version bump inside the same
    /// install family, the location it had before.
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
