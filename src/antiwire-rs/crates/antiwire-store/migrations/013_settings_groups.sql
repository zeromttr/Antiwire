-- What to do with a domain rated for one category was three columns of the settings row for
-- each of the eight categories. `confidence` is the lowest score, in percent, that counts,
-- and `action` is `block` or `record`. A category without a row has the default setting.
CREATE TABLE ai_category_settings (
    category TEXT NOT NULL PRIMARY KEY,
    enabled INTEGER NOT NULL,
    confidence INTEGER NOT NULL,
    action TEXT NOT NULL
) WITHOUT ROWID;

INSERT INTO ai_category_settings (category, enabled, confidence, action)
    SELECT 'advertising', ai_advertising_enabled, ai_confidence_advertising, ai_advertising_action FROM daemon_settings
    UNION ALL SELECT 'tracking', ai_tracking_enabled, ai_confidence_tracking, ai_tracking_action FROM daemon_settings
    UNION ALL SELECT 'telemetry', ai_telemetry_enabled, ai_confidence_telemetry, ai_telemetry_action FROM daemon_settings
    UNION ALL SELECT 'analytics', ai_analytics_enabled, ai_confidence_analytics, ai_analytics_action FROM daemon_settings
    UNION ALL SELECT 'malicious', ai_malicious_enabled, ai_confidence_malicious, ai_malicious_action FROM daemon_settings
    UNION ALL SELECT 'fraud', ai_fraud_enabled, ai_confidence_fraud, ai_fraud_action FROM daemon_settings
    UNION ALL SELECT 'cryptomining', ai_cryptomining_enabled, ai_confidence_cryptomining, ai_cryptomining_action FROM daemon_settings
    UNION ALL SELECT 'tunnel', ai_tunnel_enabled, ai_confidence_tunnel, ai_tunnel_action FROM daemon_settings;

-- When the daemon last synced data it downloads. That is no preference: in the settings row,
-- saving preferences wrote it back too. Data without a row was never synced, which the row
-- said with a time in 1970 or before.
CREATE TABLE data_syncs (
    data TEXT NOT NULL PRIMARY KEY,
    synced_at TEXT NOT NULL
) WITHOUT ROWID;

INSERT INTO data_syncs (data, synced_at)
    SELECT 'hosts_blocklists', hosts_blocklist_last_updated FROM daemon_settings
     WHERE hosts_blocklist_last_updated >= '1971'
    UNION ALL SELECT 'geoip_database', geoip_database_last_updated FROM daemon_settings
     WHERE geoip_database_last_updated >= '1971';

-- The settings row without them, and without three columns nothing reads:
-- `oui_database_last_updated`, `network_mapping_baseline_established` and `updated_at`. The
-- table is built anew because SQLite writes a table again for every column it drops.
CREATE TABLE new_daemon_settings (
    id INTEGER PRIMARY KEY,
    siem_enabled INTEGER NOT NULL DEFAULT 0,
    wazuh_file_path TEXT NOT NULL DEFAULT '',
    wazuh_manager_host TEXT NOT NULL DEFAULT '',
    wazuh_manager_port INTEGER NOT NULL DEFAULT 514,
    wazuh_protocol TEXT NOT NULL DEFAULT 'udp',
    siem_file_enabled INTEGER NOT NULL DEFAULT 1,
    siem_syslog_enabled INTEGER NOT NULL DEFAULT 0,
    siem_webhook_enabled INTEGER NOT NULL DEFAULT 0,
    siem_url TEXT NOT NULL DEFAULT '',
    siem_auth_token TEXT NOT NULL DEFAULT '',
    siem_auth_header TEXT NOT NULL DEFAULT '',
    siem_send_allowed INTEGER NOT NULL DEFAULT 0,
    siem_send_blocked INTEGER NOT NULL DEFAULT 1,
    siem_send_new_app INTEGER NOT NULL DEFAULT 1,
    siem_send_new_domain INTEGER NOT NULL DEFAULT 1,
    siem_send_threats INTEGER NOT NULL DEFAULT 1,
    ai_enabled INTEGER NOT NULL DEFAULT 0,
    ai_api_key TEXT NOT NULL DEFAULT '',
    log_retention_enabled INTEGER NOT NULL DEFAULT 1,
    log_retention_days INTEGER NOT NULL DEFAULT 30,
    dns_resolver_enabled INTEGER NOT NULL DEFAULT 1,
    dns_protocol TEXT NOT NULL DEFAULT 'doh',
    doh_blocking_enabled INTEGER NOT NULL DEFAULT 1,
    doh_provider TEXT NOT NULL DEFAULT 'cloudflare',
    doh_custom_url TEXT NOT NULL DEFAULT '',
    hosts_blocklist_enabled INTEGER NOT NULL DEFAULT 0,
    hosts_blocklist_selected_lists TEXT NOT NULL DEFAULT 'hagezi_light',
    hosts_blocklist_update_frequency TEXT NOT NULL DEFAULT '24hours',
    hosts_blocklist_custom_urls TEXT NOT NULL DEFAULT '',
    notify_every_connection INTEGER NOT NULL DEFAULT 0,
    notify_new_connection INTEGER NOT NULL DEFAULT 0,
    notify_new_app INTEGER NOT NULL DEFAULT 1,
    notify_threat_detected INTEGER NOT NULL DEFAULT 1,
    persist_rules_offline INTEGER NOT NULL DEFAULT 0,
    geoip_enabled INTEGER NOT NULL DEFAULT 0,
    log_daemon_connections INTEGER NOT NULL DEFAULT 0,
    power_user_settings_enabled INTEGER NOT NULL DEFAULT 0,
    dns_block_response_mode TEXT NOT NULL DEFAULT 'sinkhole',
    dns_block_custom_ip TEXT NOT NULL DEFAULT '',
    dns_rebinding_protection_enabled INTEGER NOT NULL DEFAULT 0,
    network_mapping_auto_enabled INTEGER NOT NULL DEFAULT 0,
    network_mapping_interval_minutes INTEGER NOT NULL DEFAULT 30,
    ai_decision_mode TEXT NOT NULL DEFAULT 'retroactive',
    save_domain_lookups INTEGER NOT NULL DEFAULT 0,
    dns_answer_local_names_enabled INTEGER NOT NULL DEFAULT 1,
    dns_new_domain_blocking_enabled INTEGER NOT NULL DEFAULT 0,
    dns_new_domain_max_age_days INTEGER NOT NULL DEFAULT 30,
    update_channel TEXT NOT NULL DEFAULT 'stable',
    private_relay_compatibility INTEGER NOT NULL DEFAULT 0,
    windivert_enabled INTEGER NOT NULL DEFAULT 0,
    dns_bypass_blocking_enabled INTEGER NOT NULL DEFAULT 0,
    update_channel_version TEXT NOT NULL DEFAULT '',
    update_check_interval_hours INTEGER NOT NULL DEFAULT 2
);

INSERT INTO new_daemon_settings (
    id, siem_enabled, wazuh_file_path, wazuh_manager_host, wazuh_manager_port, wazuh_protocol,
    siem_file_enabled, siem_syslog_enabled, siem_webhook_enabled, siem_url, siem_auth_token,
    siem_auth_header, siem_send_allowed, siem_send_blocked, siem_send_new_app,
    siem_send_new_domain, siem_send_threats, ai_enabled, ai_api_key, log_retention_enabled,
    log_retention_days, dns_resolver_enabled, dns_protocol, doh_blocking_enabled, doh_provider,
    doh_custom_url, hosts_blocklist_enabled, hosts_blocklist_selected_lists,
    hosts_blocklist_update_frequency, hosts_blocklist_custom_urls, notify_every_connection,
    notify_new_connection, notify_new_app, notify_threat_detected, persist_rules_offline,
    geoip_enabled, log_daemon_connections, power_user_settings_enabled,
    dns_block_response_mode, dns_block_custom_ip, dns_rebinding_protection_enabled,
    network_mapping_auto_enabled, network_mapping_interval_minutes, ai_decision_mode,
    save_domain_lookups, dns_answer_local_names_enabled, dns_new_domain_blocking_enabled,
    dns_new_domain_max_age_days, update_channel, private_relay_compatibility,
    windivert_enabled, dns_bypass_blocking_enabled, update_channel_version,
    update_check_interval_hours
)
SELECT
    id, siem_enabled, wazuh_file_path, wazuh_manager_host, wazuh_manager_port, wazuh_protocol,
    siem_file_enabled, siem_syslog_enabled, siem_webhook_enabled, siem_url, siem_auth_token,
    siem_auth_header, siem_send_allowed, siem_send_blocked, siem_send_new_app,
    siem_send_new_domain, siem_send_threats, ai_enabled, ai_api_key, log_retention_enabled,
    log_retention_days, dns_resolver_enabled, dns_protocol, doh_blocking_enabled, doh_provider,
    doh_custom_url, hosts_blocklist_enabled, hosts_blocklist_selected_lists,
    hosts_blocklist_update_frequency, hosts_blocklist_custom_urls, notify_every_connection,
    notify_new_connection, notify_new_app, notify_threat_detected, persist_rules_offline,
    geoip_enabled, log_daemon_connections, power_user_settings_enabled,
    dns_block_response_mode, dns_block_custom_ip, dns_rebinding_protection_enabled,
    network_mapping_auto_enabled, network_mapping_interval_minutes, ai_decision_mode,
    save_domain_lookups, dns_answer_local_names_enabled, dns_new_domain_blocking_enabled,
    dns_new_domain_max_age_days, update_channel, private_relay_compatibility,
    windivert_enabled, dns_bypass_blocking_enabled, update_channel_version,
    update_check_interval_hours
FROM daemon_settings;

DROP TABLE daemon_settings;
ALTER TABLE new_daemon_settings RENAME TO daemon_settings;
