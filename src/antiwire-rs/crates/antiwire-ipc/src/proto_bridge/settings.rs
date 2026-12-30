//! Settings: store row to response, and merging client updates.

use super::scalars::{i32_to_u32, u32_to_i32};
use super::timestamps::format_timestamp_rfc3339;

use antiwire_proto::{SettingsRequest, SettingsResponse};
use antiwire_store::{AiAction, AiCategory, AiConfidence, DaemonSetting, SecretBytes};
use time::OffsetDateTime;

/// Copies, field by field, the settings the store row, the request and the
/// response share under one name: as they are, or for a count, which the row
/// stores as `i32` and the wire carries as `u32`, through `$count`.
///
/// Everything else is converted by hand: it has another name or type on the
/// wire, the daemon owns it, or a request may leave it out.
macro_rules! copy_shared_settings {
    ($from:ident => $to:ident, counts through $count:ident) => {
        copy_shared_settings!(@copy $from $to $count;
            siem_enabled, siem_url, siem_auth_header, wazuh_file_path,
            wazuh_manager_host, wazuh_protocol, siem_file_enabled, siem_syslog_enabled,
            siem_webhook_enabled, siem_send_allowed, siem_send_blocked, siem_send_new_app,
            siem_send_new_domain, siem_send_threats, ai_enabled, save_domain_lookups,
            log_retention_enabled, dns_resolver_enabled, dns_protocol, doh_blocking_enabled,
            doh_provider, doh_custom_url, hosts_blocklist_enabled,
            hosts_blocklist_selected_lists, hosts_blocklist_update_frequency,
            hosts_blocklist_custom_urls, notify_every_connection, notify_new_connection,
            notify_new_app, notify_threat_detected, persist_rules_offline,
            private_relay_compatibility, dns_bypass_blocking_enabled, log_daemon_connections,
            power_user_settings_enabled, dns_block_response_mode, dns_block_custom_ip,
            dns_rebinding_protection_enabled, dns_answer_local_names_enabled,
            dns_new_domain_blocking_enabled, network_mapping_auto_enabled;
            wazuh_manager_port, log_retention_days, network_mapping_interval_minutes
        );
    };
    (@copy $from:ident $to:ident $count:ident; $($same:ident),*; $($counted:ident),*) => {
        $($to.$same = $from.$same;)*
        $($to.$counted = $count($from.$counted);)*
    };
}

/// Calls `$each!(category, enabled, confidence, action)` for every AI category,
/// with the names of its three fields on the wire.
macro_rules! for_each_ai_category {
    ($each:ident) => {
        $each!(
            Advertising,
            ai_advertising_enabled,
            ai_confidence_advertising,
            ai_advertising_action
        );
        $each!(
            Tracking,
            ai_tracking_enabled,
            ai_confidence_tracking,
            ai_tracking_action
        );
        $each!(
            Telemetry,
            ai_telemetry_enabled,
            ai_confidence_telemetry,
            ai_telemetry_action
        );
        $each!(
            Analytics,
            ai_analytics_enabled,
            ai_confidence_analytics,
            ai_analytics_action
        );
        $each!(
            Malicious,
            ai_malicious_enabled,
            ai_confidence_malicious,
            ai_malicious_action
        );
        $each!(
            Fraud,
            ai_fraud_enabled,
            ai_confidence_fraud,
            ai_fraud_action
        );
        $each!(
            Cryptomining,
            ai_cryptomining_enabled,
            ai_confidence_cryptomining,
            ai_cryptomining_action
        );
        $each!(
            Tunnel,
            ai_tunnel_enabled,
            ai_confidence_tunnel,
            ai_tunnel_action
        );
    };
}

/// `settings` as sent to a client, with when a hosts blocklist was last downloaded.
pub(crate) fn settings_to_proto(
    settings: DaemonSetting,
    hosts_blocklist_synced: Option<OffsetDateTime>,
) -> SettingsResponse {
    // Secrets are write-only over IPC: the response says whether one is
    // stored and leaves its value empty.
    let mut response = SettingsResponse {
        siem_auth_token_set: !settings.siem_auth_token.is_empty(),
        ai_api_key_set: !settings.ai_api_key.expose_secret().is_empty(),
        ai_decision_mode: settings.ai_decision_mode,
        hosts_blocklist_last_updated: hosts_blocklist_synced
            .map(format_timestamp_rfc3339)
            .unwrap_or_default(),
        geo_ip_enabled: settings.geoip_enabled,
        dns_new_domain_max_age_days: settings.dns_new_domain_max_age_days,
        update_channel: settings.update_channel,
        update_check_interval_hours: settings.update_check_interval_hours,
        windivert_enabled: settings.windivert_enabled,
        windivert_supported: antiwire_dns::windivert_supported(),
        notify_signer_change: settings.notify_signer_change,
        block_signer_change: settings.block_signer_change,
        signatures_supported: antiwire_services::SIGNATURES_SUPPORTED,
        ..SettingsResponse::default()
    };
    copy_shared_settings!(settings => response, counts through i32_to_u32);
    macro_rules! category_to_proto {
        ($category:ident, $enabled:ident, $confidence:ident, $action:ident) => {
            let setting = settings.ai_categories[AiCategory::$category];
            response.$enabled = setting.enabled;
            response.$confidence = setting.confidence.percent();
            response.$action = setting.action.as_str().to_owned();
        };
    }
    for_each_ai_category!(category_to_proto);
    response
}

/// The new value of a write-only secret, or `None` to keep the stored one.
///
/// `GetSettings` never returns secrets, so an empty field means "unchanged", not
/// "remove": a client that saves what it loaded must not wipe the stored key.
/// Removal is the explicit `clear` flag, and a non-empty value wins over it.
pub(super) fn merged_secret(value: String, clear: bool) -> Option<String> {
    if !value.is_empty() {
        Some(value)
    } else if clear {
        Some(String::new())
    } else {
        None
    }
}

/// Applies a client settings update on top of the saved settings.
///
/// An older client leaves out what it does not know of, and a secret it was
/// never sent. Either keeps its saved value, where a [`DaemonSetting`] built
/// from the request alone would set it to a default.
pub(crate) fn settings_merge_request(
    previous: &DaemonSetting,
    request: SettingsRequest,
) -> DaemonSetting {
    let mut settings = previous.clone();
    // A legacy client omits the decision mode, which the current client
    // always sends. It also omits the confidence scores, which then decode as
    // zero, so they are applied only with a recognized mode, and raised to
    // the floor.
    let current_client = matches!(
        request.ai_decision_mode.as_str(),
        "proactive" | "retroactive"
    );
    macro_rules! merge_category {
        ($category:ident, $enabled:ident, $confidence:ident, $action:ident) => {
            let setting = &mut settings.ai_categories[AiCategory::$category];
            if current_client {
                setting.confidence = AiConfidence::from_percent(request.$confidence);
            }
            // A recognized action is the signal that the client owns this
            // category's controls. A legacy or partial client sends an empty
            // one, so an old save cannot disable a category it does not
            // know about or wipe its action.
            if let Some(action) = AiAction::from_name(&request.$action) {
                setting.enabled = request.$enabled;
                setting.action = action;
            }
        };
    }
    for_each_ai_category!(merge_category);
    if current_client {
        settings.ai_decision_mode = request.ai_decision_mode;
    }
    if let Some(token) = merged_secret(request.siem_auth_token, request.clear_siem_auth_token) {
        settings.siem_auth_token = token;
    }
    if let Some(key) = merged_secret(request.ai_api_key, request.clear_ai_api_key) {
        settings.ai_api_key = SecretBytes::from_string(key);
    }
    // A client that predates the field sends nothing and keeps the saved channel.
    if !request.update_channel.trim().is_empty() {
        settings.update_channel = antiwire_store::normalize_update_channel(&request.update_channel);
    }
    // A build that cannot use the driver never saves it as allowed, whatever a client
    // sends: the settings would then ask for a redirect that cannot be made.
    settings.windivert_enabled = request.windivert_enabled && antiwire_dns::windivert_supported();
    settings.geoip_enabled = request.geo_ip_enabled;
    // Zero is a client that predates the field; it keeps the saved age. Any
    // other value is taken as asked and refused if the daemon cannot use it.
    if request.dns_new_domain_max_age_days != 0 {
        settings.dns_new_domain_max_age_days = request.dns_new_domain_max_age_days;
    }
    // Likewise for the hours between update checks.
    if request.update_check_interval_hours != 0 {
        settings.update_check_interval_hours = request.update_check_interval_hours;
    }
    if let Some(notify) = request.notify_signer_change {
        settings.notify_signer_change = notify;
    }
    if let Some(block) = request.block_signer_change {
        settings.block_signer_change = block;
    }
    copy_shared_settings!(request => settings, counts through u32_to_i32);
    settings
}
