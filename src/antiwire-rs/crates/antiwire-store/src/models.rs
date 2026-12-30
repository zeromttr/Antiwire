//! Row types and their conversions, one file per table group.

mod activity;
mod alerts;
mod applications;
mod connection_logs;
mod domain_decisions;
mod firewall;
mod network;
mod script_runs;
mod settings;
mod signer_changes;
mod timestamps;

pub use activity::{ACTIVITY_BUCKET_SECONDS, ActivityBucket, activity_bucket_start};
pub use alerts::{Alert, NewAlert};
pub use applications::{
    Application, ApplicationLogSummary, ApplicationLogSummaryQuery, ApplicationPathHistoryEntry,
    ApplicationSighting, ApplicationSignature, RecordedSignature, SignatureStatus,
};
pub use connection_logs::{
    ConnectionLog, ConnectionLogPage, ConnectionLogQuery, CountryStatistics, NewConnectionLog,
    decode_blocklist_names, encode_blocklist_names,
};
pub(crate) use domain_decisions::normalize_scan_tier;
pub use domain_decisions::{
    DomainDecision, DomainDecisionPage, DomainDecisionQuery, DomainDecisionVerdictFilter,
    DomainLookup,
};
pub use firewall::{FirewallRule, RuleSigner};
pub use network::{NetworkDevice, NetworkDeviceWatch, NetworkScanRange};
pub use script_runs::{
    RecordedScriptRun, Script, ScriptKind, ScriptParent, ScriptRun, ScriptSignatures,
};
pub(crate) use settings::normalize_ai_decision_mode;
pub use settings::{DaemonSetting, DnsBypass, normalize_update_channel};
pub use signer_changes::{
    AcceptedBy, AcceptedSignature, NewSignerChange, RecordedChange, SignerBlock, SignerChange,
    SignerChangeState,
};
pub(crate) use timestamps::{format_timestamp, from_unix_nanos, parse_timestamp, to_unix_nanos};
