//! Embedded libSQL persistence for the Antiwire daemon.

#![expect(
    clippy::missing_errors_doc,
    reason = "errors are documented on the error type"
)]

mod crypto;
mod db;
mod dns_front;
mod error;
mod models;
mod remote_name;
mod store;

pub use dns_front::dns_inference_eligible;

pub use antiwire_secrets::SecretBytes;
pub use error::{Result, StoreError};
pub use models::normalize_update_channel;
pub use models::{
    ACTIVITY_BUCKET_SECONDS, ActivityBucket, Alert, Application, ApplicationLogSummary,
    ApplicationLogSummaryQuery, ApplicationSighting, ConnectionDomainUpgrade, ConnectionLog,
    ConnectionLogAttribution, ConnectionLogPage, ConnectionLogQuery, CountryStatistics,
    DaemonSetting, DnsBypass, DnsCacheEntry, DomainDecision, DomainDecisionPage,
    DomainDecisionQuery, DomainDecisionVerdictFilter, DomainLookup, FirewallRule,
    MIN_AI_CONFIDENCE, NetworkDevice, NetworkDeviceWatch, NetworkScanRange, NewAlert,
    NewConnectionLog, activity_bucket_start, clamp_ai_confidence, decode_blocklist_names,
    encode_blocklist_names,
};
pub use remote_name::{DomainEvidence, RemoteName};
pub use store::{
    DeletionFence, OutcomeRevision, Resident, ResidentDecision, SeenSubdomain, Store,
    normalize_domain_key,
};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
