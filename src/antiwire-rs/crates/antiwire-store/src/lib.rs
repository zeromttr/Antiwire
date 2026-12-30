//! Embedded libSQL persistence for the Antiwire daemon.

#![expect(
    clippy::missing_errors_doc,
    reason = "errors are documented on the error type"
)]

mod ai_categories;
mod crypto;
mod db;
mod error;
mod models;
mod remote_name;
mod settings_feed;
mod store;

pub use ai_categories::{
    AiAction, AiCategory, AiCategorySetting, AiCategorySettings, AiConfidence,
};

pub use antiwire_secrets::SecretBytes;
pub use error::{Result, StoreError};
pub use models::normalize_update_channel;
pub use models::{
    ACTIVITY_BUCKET_SECONDS, AcceptedBy, AcceptedSignature, ActivityBucket, Alert, Application,
    ApplicationLogSummary, ApplicationLogSummaryQuery, ApplicationPathHistoryEntry,
    ApplicationSighting, ApplicationSignature, ConnectionLog, ConnectionLogPage,
    ConnectionLogQuery, CountryStatistics, DaemonSetting, DnsBypass, DomainDecision,
    DomainDecisionPage, DomainDecisionQuery, DomainDecisionVerdictFilter, DomainLookup,
    FirewallRule, NetworkDevice, NetworkDeviceWatch, NetworkScanRange, NewAlert, NewConnectionLog,
    NewSignerChange, RecordedChange, RecordedScriptRun, RecordedSignature, RuleSigner, Script,
    ScriptKind, ScriptParent, ScriptRun, ScriptSignatures, SignatureStatus, SignerBlock,
    SignerChange, SignerChangeState, activity_bucket_start, decode_blocklist_names,
    encode_blocklist_names,
};
pub use remote_name::{DomainEvidence, RemoteName};
pub use settings_feed::SettingsFeed;
pub use store::{
    DeletionFence, OutcomeRevision, Resident, ResidentDecision, SeenSubdomain, Store, SyncedData,
    normalize_domain_key,
};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
