use antiwire_policy::{RuleDirection, RuleTargetKind, Verdict};
use antiwire_secrets::SecretBytes;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::error::{Result, StoreError};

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

/// Firewall rule targeting an application path, IP/CIDR, or DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: i32,
    pub target_type: RuleTargetKind,
    pub target_value: String,
    pub action: Verdict,
    pub direction: RuleDirection,
    pub created_at: OffsetDateTime,
}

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

/// Persisted connection / flow log row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLog {
    pub id: i32,
    pub timestamp: OffsetDateTime,
    pub app_id: i32,
    /// Executable path this connection ran from, fixed when the row was first
    /// written. Empty for rows the migration could not place and for
    /// unattributed connections; readers fall back to the application's
    /// current path for those.
    pub app_path: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub dst_domain: String,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub action_taken: String,
    pub last_seen: OffsetDateTime,
    pub country_code: String,
    pub isp: String,
    /// Newline-separated blocklist ids the connection matched, if any. A row
    /// can carry them while `action_taken` is `ALLOWED`: policy said block, but
    /// bytes were transferred, so the block was not observed to take effect.
    pub blocklist_names: String,
    /// Tracker-assigned per-connection session id. Together with `conn_pid`
    /// and the connection start (`timestamp`) it identifies the connection a
    /// repeat flush accumulates onto; 0 means legacy/unattributed and never
    /// matches another row.
    pub conn_id: i64,
    /// Pid observed when the connection opened, pinned for the row's lifetime.
    /// The live pid may resolve after the first persist, so the current pid
    /// must not be used: identity has to stay stable across every flush.
    pub conn_pid: i32,
    /// When the connection ended. `None` means no close was observed; this does not
    /// establish that a historical connection is live. A closed row never accumulates further flushes.
    pub closed_at: Option<OffsetDateTime>,
    /// Confirmed open by a tracked-flow write in this store session; never persisted across restart.
    pub is_active: bool,
}

/// Daemon configuration persisted as a singleton row (`id = 1`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the settings table, one column per flag"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSetting {
    pub id: i32,
    pub siem_enabled: bool,
    pub wazuh_transport: String,
    pub wazuh_file_path: String,
    pub wazuh_manager_host: String,
    pub wazuh_manager_port: i32,
    pub wazuh_protocol: String,
    pub siem_file_enabled: bool,
    pub siem_syslog_enabled: bool,
    pub siem_webhook_enabled: bool,
    pub siem_url: String,
    pub siem_auth_token: String,
    pub siem_auth_header: String,
    pub siem_send_allowed: bool,
    pub siem_send_blocked: bool,
    pub siem_send_new_app: bool,
    pub siem_send_new_domain: bool,
    pub siem_send_threats: bool,
    pub ai_enabled: bool,
    /// `TypeSafe` API token. Held in zeroizing memory after [`crate::Store::get_settings`].
    pub ai_api_key: SecretBytes,
    /// `proactive` classifies before answering. `retroactive` answers first,
    /// then blocks the next query when the saved score meets a block action.
    pub ai_decision_mode: String,
    pub ai_confidence_advertising: i32,
    pub ai_confidence_tracking: i32,
    pub ai_confidence_telemetry: i32,
    pub ai_confidence_analytics: i32,
    pub ai_confidence_malicious: i32,
    pub ai_confidence_fraud: i32,
    pub ai_confidence_cryptomining: i32,
    pub ai_confidence_tunnel: i32,
    /// Whether each classification category is considered at all.
    pub ai_advertising_enabled: bool,
    /// `block` enforces the decision; `record` only logs it.
    pub ai_advertising_action: String,
    pub ai_tracking_enabled: bool,
    pub ai_tracking_action: String,
    pub ai_telemetry_enabled: bool,
    pub ai_telemetry_action: String,
    pub ai_analytics_enabled: bool,
    pub ai_analytics_action: String,
    pub ai_malicious_enabled: bool,
    pub ai_malicious_action: String,
    pub ai_fraud_enabled: bool,
    pub ai_fraud_action: String,
    pub ai_cryptomining_enabled: bool,
    pub ai_cryptomining_action: String,
    pub ai_tunnel_enabled: bool,
    pub ai_tunnel_action: String,
    /// When set, an advanced check stores the registration record.
    pub save_domain_lookups: bool,
    pub log_retention_enabled: bool,
    pub log_retention_days: i32,
    pub dns_resolver_enabled: bool,
    pub dns_protocol: String,
    pub doh_blocking_enabled: bool,
    pub doh_provider: String,
    pub doh_custom_url: String,
    pub hosts_blocklist_enabled: bool,
    pub hosts_blocklist_selected_lists: String,
    pub hosts_blocklist_update_frequency: String,
    pub hosts_blocklist_last_updated: OffsetDateTime,
    pub hosts_blocklist_custom_urls: String,
    pub notify_every_connection: bool,
    pub notify_new_connection: bool,
    pub notify_new_app: bool,
    pub notify_threat_detected: bool,
    pub persist_rules_offline: bool,
    pub geoip_enabled: bool,
    pub log_daemon_connections: bool,
    pub power_user_settings_enabled: bool,
    pub dns_block_response_mode: String,
    pub dns_block_custom_ip: String,
    pub dns_rebinding_protection_enabled: bool,
    /// When false, `.local` names are forwarded upstream instead of answered locally.
    pub dns_answer_local_names_enabled: bool,
    /// Blocks domains registered fewer than `dns_new_domain_max_age_days` ago.
    pub dns_new_domain_blocking_enabled: bool,
    /// One of 7, 14, 30 or 90.
    pub dns_new_domain_max_age_days: u32,
    /// `stable`, `beta`, or `nightly`; see [`normalize_update_channel`].
    pub update_channel: String,
    /// Hours between update checks: one of
    /// [`antiwire_tuning::UPDATE_CHECK_INTERVAL_HOURS`].
    pub update_check_interval_hours: u32,
    /// Lets iCloud Private Relay stay on. See [`Self::uses_packet_rules`].
    pub private_relay_compatibility: bool,
    /// Lets the daemon use `WinDivert` on Windows. See [`Self::dns_bypass`].
    ///
    /// Off unless the user turns it on: `WinDivert` is a third-party kernel driver, and
    /// anti-cheat software can treat it as an integrity violation. While it is off the
    /// driver is neither downloaded nor loaded.
    pub windivert_enabled: bool,
    /// On Windows without `WinDivert`, blocks DNS sent past the resolver. See
    /// [`Self::dns_bypass`].
    ///
    /// Off unless the user turns it on: an application that only asks a DNS server of its
    /// own choosing can then resolve nothing, and so reach nothing.
    pub dns_bypass_blocking_enabled: bool,
    pub network_mapping_auto_enabled: bool,
    pub network_mapping_interval_minutes: i32,
    pub network_mapping_baseline_established: bool,
    pub oui_database_last_updated: OffsetDateTime,
    pub geoip_database_last_updated: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

fn default_wazuh_transport() -> String {
    "file".to_owned()
}

fn default_wazuh_port() -> i32 {
    514
}

fn default_wazuh_protocol() -> String {
    "udp".to_owned()
}

pub(crate) fn default_ai_decision_mode() -> String {
    "retroactive".to_owned()
}

pub(crate) fn default_ai_confidence() -> i32 {
    80
}

/// Lowest score a category can require. Below this, classifications are too
/// uncertain to treat as a decision.
pub const MIN_AI_CONFIDENCE: i32 = 60;

pub fn clamp_ai_confidence(value: i32) -> i32 {
    value.clamp(MIN_AI_CONFIDENCE, 100)
}

pub(crate) fn normalize_ai_decision_mode(mode: &str) -> String {
    if mode == "proactive" {
        "proactive".to_owned()
    } else {
        default_ai_decision_mode()
    }
}

pub(crate) fn default_ai_action() -> String {
    "record".to_owned()
}

/// Coerces a stored action to `block` or `record`, defaulting to `record`.
fn default_update_channel() -> String {
    "stable".to_owned()
}

/// The update channel as stored: `beta` or `nightly` when asked for, and
/// `stable` for anything else, including a value from a newer client this
/// daemon does not know.
#[must_use]
pub fn normalize_update_channel(channel: &str) -> String {
    match channel.trim().to_ascii_lowercase().as_str() {
        "beta" => "beta".to_owned(),
        "nightly" => "nightly".to_owned(),
        _ => default_update_channel(),
    }
}

pub(crate) fn normalize_ai_action(action: &str) -> String {
    if action == "block" {
        "block".to_owned()
    } else {
        default_ai_action()
    }
}

fn default_log_retention_days() -> i32 {
    antiwire_tuning::DEFAULT_LOG_RETENTION_DAYS
}

fn default_dns_protocol() -> String {
    "doh".to_owned()
}

fn default_doh_provider() -> String {
    "cloudflare".to_owned()
}

fn default_hosts_lists() -> String {
    "hagezi_light".to_owned()
}

fn default_hosts_frequency() -> String {
    "24hours".to_owned()
}

fn default_dns_block_mode() -> String {
    "sinkhole".to_owned()
}

fn default_new_domain_max_age_days() -> u32 {
    30
}

fn default_mapping_interval() -> i32 {
    30
}

fn default_min_datetime() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}

impl DaemonSetting {
    /// Whether the daemon may load rules into the host's packet filter: the firewall rules
    /// on addresses, applications and countries, the block on public `DoH` resolvers, and
    /// the divert of DNS sent past the resolver.
    ///
    /// False while Private Relay compatibility is on. macOS turns iCloud Private Relay off
    /// for as long as an app applies custom packet filter rules (Apple Support, "Manage
    /// iCloud Private Relay for specific websites, networks, or system settings"), so
    /// leaving every one of them out is the only way to let it run. What remains is the
    /// resolver, reached through the system's DNS settings, and the monitoring.
    #[must_use]
    pub fn uses_packet_rules(&self) -> bool {
        !self.private_relay_compatibility
    }

    /// What these settings ask to become of DNS sent past the resolver, straight to a
    /// server of the application's own choosing.
    ///
    /// Catching it takes a packet rule, so it needs [`Self::uses_packet_rules`]. Windows
    /// can send it to the resolver only through `WinDivert`, a kernel driver. Without
    /// `windivert_enabled` the most it can do is refuse it, which breaks an application
    /// that has no other way to resolve, so it does that only with
    /// `dns_bypass_blocking_enabled`. Whatever this says, the resolver answers every lookup
    /// made through the system's DNS settings.
    #[must_use]
    pub fn dns_bypass(&self) -> DnsBypass {
        if !self.uses_packet_rules() {
            DnsBypass::Open
        } else if !cfg!(windows) || self.windivert_enabled {
            DnsBypass::Redirected
        } else if self.dns_bypass_blocking_enabled {
            DnsBypass::Refused
        } else {
            DnsBypass::Open
        }
    }
}

/// What becomes of DNS sent past the resolver. See [`DaemonSetting::dns_bypass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBypass {
    /// Nothing: it reaches the server it was sent to, unfiltered. The user's choice.
    Open,
    /// It is sent to the resolver, which answers it like any other lookup.
    Redirected,
    /// It is refused, so the application fails to resolve that way.
    Refused,
}

impl Default for DaemonSetting {
    fn default() -> Self {
        Self {
            id: 1,
            siem_enabled: false,
            wazuh_transport: default_wazuh_transport(),
            wazuh_file_path: String::new(),
            wazuh_manager_host: String::new(),
            wazuh_manager_port: default_wazuh_port(),
            wazuh_protocol: default_wazuh_protocol(),
            siem_file_enabled: true,
            siem_syslog_enabled: false,
            siem_webhook_enabled: false,
            siem_url: String::new(),
            siem_auth_token: String::new(),
            siem_auth_header: String::new(),
            siem_send_allowed: false,
            siem_send_blocked: true,
            siem_send_new_app: true,
            siem_send_new_domain: true,
            siem_send_threats: true,
            ai_enabled: false,
            ai_api_key: SecretBytes::default(),
            ai_decision_mode: default_ai_decision_mode(),
            ai_confidence_advertising: default_ai_confidence(),
            ai_confidence_tracking: default_ai_confidence(),
            ai_confidence_telemetry: default_ai_confidence(),
            ai_confidence_analytics: default_ai_confidence(),
            ai_confidence_malicious: default_ai_confidence(),
            ai_confidence_fraud: default_ai_confidence(),
            ai_confidence_cryptomining: default_ai_confidence(),
            ai_confidence_tunnel: default_ai_confidence(),
            ai_advertising_enabled: true,
            ai_advertising_action: default_ai_action(),
            ai_tracking_enabled: true,
            ai_tracking_action: default_ai_action(),
            ai_telemetry_enabled: true,
            ai_telemetry_action: default_ai_action(),
            ai_analytics_enabled: true,
            ai_analytics_action: default_ai_action(),
            ai_malicious_enabled: true,
            ai_malicious_action: default_ai_action(),
            ai_fraud_enabled: true,
            ai_fraud_action: default_ai_action(),
            ai_cryptomining_enabled: true,
            ai_cryptomining_action: default_ai_action(),
            ai_tunnel_enabled: true,
            ai_tunnel_action: default_ai_action(),
            save_domain_lookups: false,
            log_retention_enabled: true,
            log_retention_days: default_log_retention_days(),
            dns_resolver_enabled: true,
            dns_protocol: default_dns_protocol(),
            doh_blocking_enabled: true,
            doh_provider: default_doh_provider(),
            doh_custom_url: String::new(),
            hosts_blocklist_enabled: false,
            hosts_blocklist_selected_lists: default_hosts_lists(),
            hosts_blocklist_update_frequency: default_hosts_frequency(),
            hosts_blocklist_last_updated: default_min_datetime(),
            hosts_blocklist_custom_urls: String::new(),
            notify_every_connection: false,
            notify_new_connection: false,
            notify_new_app: true,
            notify_threat_detected: true,
            persist_rules_offline: false,
            geoip_enabled: false,
            log_daemon_connections: false,
            power_user_settings_enabled: false,
            dns_block_response_mode: default_dns_block_mode(),
            dns_block_custom_ip: String::new(),
            dns_rebinding_protection_enabled: false,
            dns_answer_local_names_enabled: true,
            dns_new_domain_blocking_enabled: false,
            dns_new_domain_max_age_days: default_new_domain_max_age_days(),
            update_channel: default_update_channel(),
            update_check_interval_hours: antiwire_tuning::DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            private_relay_compatibility: false,
            windivert_enabled: false,
            dns_bypass_blocking_enabled: false,
            network_mapping_auto_enabled: false,
            network_mapping_interval_minutes: default_mapping_interval(),
            network_mapping_baseline_established: false,
            oui_database_last_updated: default_min_datetime(),
            geoip_database_last_updated: default_min_datetime(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }
}

/// `TypeSafe` ratings and the applied decision for one classified domain.
///
/// One row per domain: `first_seen` is the original classification time and
/// `updated_at` the most recent. `rating_*` are the raw probabilities (0.0-1.0).
/// `verdict` is `block`, `record`, or empty when no category met its threshold;
/// `top_category` / `top_score` identify the category that drove it.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainDecision {
    pub domain: String,
    pub model: String,
    pub rating_advertising: f64,
    pub rating_tracking: f64,
    pub rating_telemetry: f64,
    pub rating_analytics: f64,
    pub rating_malicious: f64,
    pub rating_fraud: f64,
    pub rating_cryptomining: f64,
    pub rating_tunnel: f64,
    pub rating_newly_registered: f64,
    pub rating_registry_hold: f64,
    pub rating_hidden_registrant: f64,
    pub rating_abusive_registrar: f64,
    pub verdict: String,
    pub top_category: String,
    pub top_score: f64,
    /// `basic` or `advanced`; advanced scans are not implemented yet.
    pub scan_tier: String,
    pub first_seen: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Official registration record saved for one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLookup {
    pub domain: String,
    pub source: String,
    pub registrar: Option<String>,
    pub registrar_id: Option<String>,
    pub statuses: Vec<String>,
    pub nameservers: Vec<String>,
    pub registered_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub registry_updated_at: Option<OffsetDateTime>,
    pub registrant_name: Option<String>,
    pub registrant_organization: Option<String>,
    pub redacted: bool,
    pub dnssec: Option<bool>,
    pub fetched_at: OffsetDateTime,
}

/// Which saved decisions [`crate::Store::query_domain_decisions`] returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DomainDecisionVerdictFilter {
    #[default]
    All,
    Block,
    Record,
    /// Classified domains where no category met its threshold.
    Clean,
}

/// One page of saved decisions, newest `updated_at` first.
#[derive(Debug, Clone, Default)]
pub struct DomainDecisionQuery {
    pub limit: usize,
    pub offset: usize,
    pub verdict: DomainDecisionVerdictFilter,
    /// Case-insensitive substring match on the domain.
    pub search_query: Option<String>,
}

/// Decisions matching a [`DomainDecisionQuery`].
///
/// `total_count` honors every filter. The per-verdict counts honor the search
/// but ignore the verdict filter, so a UI can label each verdict choice.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainDecisionPage {
    pub decisions: Vec<DomainDecision>,
    pub total_count: u64,
    pub block_count: u64,
    pub record_count: u64,
    pub clean_count: u64,
}

pub(crate) fn default_scan_tier() -> String {
    "basic".to_owned()
}

/// Coerces a stored scan tier to `basic` or `advanced`, defaulting to `basic`.
pub(crate) fn normalize_scan_tier(tier: &str) -> String {
    if tier == "advanced" {
        "advanced".to_owned()
    } else {
        default_scan_tier()
    }
}

/// LAN device discovered by network mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDevice {
    pub mac_address: String,
    pub ip_address: String,
    pub manufacturer: String,
    pub mdns_name: String,
    pub adapter_id: String,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub present: bool,
}

/// CIDR range to scan on a given network adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkScanRange {
    pub id: i32,
    pub adapter_id: String,
    pub cidr: String,
}

/// Scheduled presence watch for a specific device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDeviceWatch {
    pub id: i32,
    pub ip_address: String,
    pub mac_address: String,
    pub adapter_id: String,
    pub cidr: String,
    pub interval_minutes: i32,
    pub enabled: bool,
    pub present: bool,
    pub baseline_established: bool,
    pub last_checked: OffsetDateTime,
}

/// Input for inserting a connection log without a database-assigned id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConnectionLog {
    pub timestamp: OffsetDateTime,
    pub app_id: i32,
    /// Executable path the connection ran from, captured at flow resolution.
    /// Written once with the row; later flushes never rewrite it.
    pub app_path: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub dst_domain: String,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub action_taken: String,
    pub last_seen: OffsetDateTime,
    pub country_code: String,
    pub isp: String,
    /// Newline-separated blocklist ids that produced this block, if any.
    pub blocklist_names: String,
    /// Per-connection session id from the tracker. Non-zero values upsert
    /// onto the owning row when `conn_pid` and the connection start match;
    /// 0 always inserts a fresh row.
    pub conn_id: i64,
    /// Pid observed when the connection opened. Must be the pinned open-time
    /// value, not the current pid, so the triple stays stable across flushes.
    pub conn_pid: i32,
    /// Marks this flush as the connection's end. The store records the close
    /// time and the row stops accumulating further flushes.
    pub is_close: bool,
    /// Sets the row's domain to `dst_domain` outright, even where it is
    /// weaker than the row's own or empty. Without it the stronger of the two
    /// is kept, so a confirmed domain is never replaced.
    ///
    /// For a connection whose name was judged again with more known of the
    /// moment it opened, where the earlier answer no longer stands.
    pub replace_domain: bool,
    /// Updates to the connection that this one write stands for, which is what its
    /// activity bucket counts. More than one where earlier updates were put off.
    pub updates: u32,
}

/// Serializes named blocklist ids for `connection_logs.blocklist_names`.
///
/// Labels are joined with a newline, and [`decode_blocklist_names`] splits on
/// it, so a label containing a control character could forge extra catalog ids
/// or inject log lines. Control characters are stripped and each label is
/// capped before encoding.
#[must_use]
pub fn encode_blocklist_names<I, S>(names: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    const MAX_LABEL_CHARS: usize = 128;
    let mut encoded = String::new();
    for name in names {
        let clean: String = name
            .as_ref()
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_LABEL_CHARS)
            .collect();
        if clean.is_empty() {
            continue;
        }
        if !encoded.is_empty() {
            encoded.push('\n');
        }
        encoded.push_str(&clean);
    }
    encoded
}

/// Splits a persisted `blocklist_names` column into catalog ids.
#[must_use]
pub fn decode_blocklist_names(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Identifies a persisted flow whose owning application was resolved after insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogAttribution {
    pub from_app_id: i32,
    pub to_app_id: i32,
    /// Owning connection session id; never 0.
    pub conn_id: i64,
    /// Pid observed when the connection opened (pinned identity component).
    pub conn_pid: i32,
    /// Connection start instant (pinned identity component).
    pub conn_start: OffsetDateTime,
}

/// A domain for a connection whose row is already written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDomainUpgrade {
    /// Owning connection session id; never 0.
    pub conn_id: i64,
    /// Pid observed when the connection opened (pinned identity component).
    pub conn_pid: i32,
    /// Connection start instant (pinned identity component).
    pub conn_start: OffsetDateTime,
    /// The domain to prefer over the row's current one.
    pub dst_domain: String,
    /// Sets the row's domain to `dst_domain` outright, as
    /// [`NewConnectionLog::replace_domain`] does, where the row's own would
    /// otherwise be kept.
    pub replace: bool,
}

/// Filters for paginated connection-log queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogQuery {
    pub offset: u32,
    pub limit: u32,
    /// When zero, no time filter is applied.
    pub time_filter_seconds: u32,
    /// Absolute window start (UTC). When either bound is set, overrides
    /// `time_filter_seconds`.
    pub time_window_start: Option<OffsetDateTime>,
    /// Absolute window end (UTC, exclusive).
    pub time_window_end: Option<OffsetDateTime>,
    pub action_filter: Option<String>,
    pub order_by: Option<String>,
    pub sort_descending: bool,
    pub app_name: Option<String>,
    /// Exact application row id. When set, it narrows (not replaces) the
    /// `app_name` match so one install path can be selected out of several
    /// sharing a name. Absent preserves the legacy name-only match.
    pub app_id: Option<i32>,
    pub search_query: Option<String>,
    pub protocol_filter: Option<String>,
    pub country_code: Option<String>,
    /// Exact destination port.
    pub port: Option<u16>,
    /// Exact destination host: the domain (case-insensitive) or the IP.
    pub host: Option<String>,
}

impl Default for ConnectionLogQuery {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: antiwire_tuning::DEFAULT_LOG_PAGE_SIZE as u32,
            time_filter_seconds: 0,
            time_window_start: None,
            time_window_end: None,
            action_filter: None,
            order_by: None,
            sort_descending: true,
            app_name: None,
            app_id: None,
            search_query: None,
            protocol_filter: None,
            country_code: None,
            port: None,
            host: None,
        }
    }
}

/// Paginated connection-log query result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogPage {
    pub logs: Vec<ConnectionLog>,
    pub total_count: u64,
    pub blocked_count: u64,
    pub unique_domain_count: u64,
}

/// Country counts across every retained connection record, independent of paging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountryStatistics {
    pub country_counts: std::collections::BTreeMap<String, u64>,
    pub total_count: u64,
    pub unknown_count: u64,
}

/// Pre-aggregated connection activity for one 30-minute window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityBucket {
    pub bucket_start: OffsetDateTime,
    pub event_count: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub blocked_count: u64,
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

pub(crate) fn parse_timestamp(value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| StoreError::InvalidTimestamp(value.to_owned()))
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
    use super::{
        decode_blocklist_names, encode_blocklist_names, format_timestamp, from_unix_nanos,
        parse_timestamp, to_unix_nanos,
    };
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

    #[test]
    fn blocklist_name_encoding_round_trips_and_skips_blanks() {
        let encoded = encode_blocklist_names(["hagezi_light", "  ", "hagezi_tif"]);
        assert_eq!(encoded, "hagezi_light\nhagezi_tif");
        assert_eq!(
            decode_blocklist_names(&encoded),
            vec!["hagezi_light".to_owned(), "hagezi_tif".to_owned()]
        );
        assert_eq!(decode_blocklist_names(""), [] as [String; 0]);
        assert_eq!(encode_blocklist_names(Vec::<String>::new()), "");
    }

    #[test]
    fn blocklist_name_encoding_cannot_forge_extra_ids() {
        let encoded = encode_blocklist_names(["evil\ninjected", "good"]);
        assert_eq!(encoded, "evilinjected\ngood");
        assert_eq!(
            decode_blocklist_names(&encoded),
            vec!["evilinjected".to_owned(), "good".to_owned()]
        );
    }

    #[test]
    fn blocklist_name_encoding_caps_label_length() {
        let long = "x".repeat(500);
        let encoded = encode_blocklist_names([long.as_str()]);
        assert_eq!(encoded.chars().count(), 128);
    }
}
