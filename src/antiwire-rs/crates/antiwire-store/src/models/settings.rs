//! The daemon's settings, their defaults and their accepted values.

use antiwire_secrets::SecretBytes;
use time::OffsetDateTime;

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

fn default_ai_decision_mode() -> String {
    "retroactive".to_owned()
}

/// The score a category requires until the user picks another.
const DEFAULT_AI_CONFIDENCE: i32 = 80;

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

fn default_ai_action() -> String {
    "record".to_owned()
}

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

/// Coerces a stored action to `block` or `record`, defaulting to `record`.
pub(crate) fn normalize_ai_action(action: &str) -> String {
    if action == "block" {
        "block".to_owned()
    } else {
        default_ai_action()
    }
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
            wazuh_transport: "file".to_owned(),
            wazuh_file_path: String::new(),
            wazuh_manager_host: String::new(),
            wazuh_manager_port: 514,
            wazuh_protocol: "udp".to_owned(),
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
            ai_confidence_advertising: DEFAULT_AI_CONFIDENCE,
            ai_confidence_tracking: DEFAULT_AI_CONFIDENCE,
            ai_confidence_telemetry: DEFAULT_AI_CONFIDENCE,
            ai_confidence_analytics: DEFAULT_AI_CONFIDENCE,
            ai_confidence_malicious: DEFAULT_AI_CONFIDENCE,
            ai_confidence_fraud: DEFAULT_AI_CONFIDENCE,
            ai_confidence_cryptomining: DEFAULT_AI_CONFIDENCE,
            ai_confidence_tunnel: DEFAULT_AI_CONFIDENCE,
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
            log_retention_days: antiwire_tuning::DEFAULT_LOG_RETENTION_DAYS,
            dns_resolver_enabled: true,
            dns_protocol: "doh".to_owned(),
            doh_blocking_enabled: true,
            doh_provider: "cloudflare".to_owned(),
            doh_custom_url: String::new(),
            hosts_blocklist_enabled: false,
            hosts_blocklist_selected_lists: "hagezi_light".to_owned(),
            hosts_blocklist_update_frequency: "24hours".to_owned(),
            hosts_blocklist_last_updated: OffsetDateTime::UNIX_EPOCH,
            hosts_blocklist_custom_urls: String::new(),
            notify_every_connection: false,
            notify_new_connection: false,
            notify_new_app: true,
            notify_threat_detected: true,
            persist_rules_offline: false,
            geoip_enabled: false,
            log_daemon_connections: false,
            power_user_settings_enabled: false,
            dns_block_response_mode: "sinkhole".to_owned(),
            dns_block_custom_ip: String::new(),
            dns_rebinding_protection_enabled: false,
            dns_answer_local_names_enabled: true,
            dns_new_domain_blocking_enabled: false,
            dns_new_domain_max_age_days: 30,
            update_channel: default_update_channel(),
            update_check_interval_hours: antiwire_tuning::DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            private_relay_compatibility: false,
            windivert_enabled: false,
            dns_bypass_blocking_enabled: false,
            network_mapping_auto_enabled: false,
            network_mapping_interval_minutes: 30,
            network_mapping_baseline_established: false,
            oui_database_last_updated: OffsetDateTime::UNIX_EPOCH,
            geoip_database_last_updated: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::now_utc(),
        }
    }
}
