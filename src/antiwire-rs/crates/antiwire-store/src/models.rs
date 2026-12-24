//! Row types and their conversions, one file per table group.

mod activity;
mod alerts;
mod applications;
mod connection_logs;
mod domain_decisions;
mod firewall;
mod network;
mod settings;
mod timestamps;

pub use activity::{ACTIVITY_BUCKET_SECONDS, ActivityBucket, activity_bucket_start};
pub use alerts::{Alert, NewAlert};
#[cfg(test)]
pub(crate) use applications::ApplicationPathHistoryEntry;
pub use applications::{
    Application, ApplicationLogSummary, ApplicationLogSummaryQuery, ApplicationSighting,
};
pub use connection_logs::{
    ConnectionDomainUpgrade, ConnectionLog, ConnectionLogAttribution, ConnectionLogPage,
    ConnectionLogQuery, CountryStatistics, DnsBlock, NewConnectionLog, decode_blocklist_names,
    encode_blocklist_names,
};
pub(crate) use domain_decisions::normalize_scan_tier;
pub use domain_decisions::{
    DomainDecision, DomainDecisionPage, DomainDecisionQuery, DomainDecisionVerdictFilter,
    DomainLookup,
};
pub use firewall::FirewallRule;
pub use network::{NetworkDevice, NetworkDeviceWatch, NetworkScanRange};
pub use settings::{
    DaemonSetting, DnsBypass, MIN_AI_CONFIDENCE, clamp_ai_confidence, normalize_update_channel,
};
pub(crate) use settings::{normalize_ai_action, normalize_ai_decision_mode};
pub(crate) use timestamps::{format_timestamp, from_unix_nanos, parse_timestamp, to_unix_nanos};
