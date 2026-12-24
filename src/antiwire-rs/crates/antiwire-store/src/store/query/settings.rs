//! Daemon settings queries, including encryption of the stored secrets at rest.

use rusqlite::{Row, ToSql};
use time::OffsetDateTime;

use antiwire_secrets::SecretBytes;

use crate::crypto;
use crate::db::Db;
use crate::error::{Result, StoreError};
use crate::models::{
    DaemonSetting, clamp_ai_confidence, format_timestamp, normalize_ai_action,
    normalize_ai_decision_mode, normalize_update_channel,
};

use crate::store::get_timestamp;

/// Declares every `daemon_settings` column after `id` once: the field it maps
/// to and how its value is read and written. The column order here is the
/// order of the generated `SELECT` list and `UPDATE` parameters.
macro_rules! settings_columns {
    (@read plain, $row:ident, $index:expr) => { $row.get($index)? };
    (@read timestamp, $row:ident, $index:expr) => { get_timestamp($row, $index)? };
    (@read decision_mode, $row:ident, $index:expr) => {
        normalize_ai_decision_mode(&$row.get::<_, String>($index)?)
    };
    (@read confidence, $row:ident, $index:expr) => { clamp_ai_confidence($row.get($index)?) };
    (@read action, $row:ident, $index:expr) => {
        normalize_ai_action(&$row.get::<_, String>($index)?)
    };
    (@read channel, $row:ident, $index:expr) => {
        normalize_update_channel(&$row.get::<_, String>($index)?)
    };
    (@read ai_key, $row:ident, $index:expr) => { SecretBytes::from_string($row.get($index)?) };
    (@read secret, $row:ident, $index:expr) => { $row.get($index)? };

    (@write plain, $value:expr, $key:ident) => { $value };
    (@write timestamp, $value:expr, $key:ident) => { format_timestamp($value) };
    (@write decision_mode, $value:expr, $key:ident) => { normalize_ai_decision_mode(&$value) };
    (@write confidence, $value:expr, $key:ident) => { clamp_ai_confidence($value) };
    (@write action, $value:expr, $key:ident) => { normalize_ai_action(&$value) };
    (@write channel, $value:expr, $key:ident) => { normalize_update_channel(&$value) };
    (@write ai_key, $value:expr, $key:ident) => { stored_ai_api_key(&$value, $key)? };
    (@write secret, $value:expr, $key:ident) => { stored_secret(&$value, $key)? };

    ($($field:ident: $kind:ident),* $(,)?) => {
        const SELECT_SETTINGS: &str = concat!(
            "SELECT id",
            $(", ", stringify!($field),)*
            " FROM daemon_settings WHERE id = 1"
        );

        const UPDATE_SETTINGS: &str = concat!(
            "UPDATE daemon_settings SET id = 1",
            $(", ", stringify!($field), " = ?",)*
            " WHERE id = 1"
        );

        fn map_daemon_setting(row: &Row) -> rusqlite::Result<DaemonSetting> {
            let mut column = 0;
            let mut next = || {
                column += 1;
                column
            };
            Ok(DaemonSetting {
                id: row.get(0)?,
                $($field: settings_columns!(@read $kind, row, next()),)*
            })
        }

        /// Writes every column of `settings`, encrypting its secrets with
        /// `key` when there is one. Returns the number of rows changed.
        fn write_settings_row(
            db: &Db,
            settings: &DaemonSetting,
            key: Option<&SecretBytes>,
        ) -> Result<u64> {
            db.execute(
                UPDATE_SETTINGS,
                &[$(&settings_columns!(@write $kind, settings.$field, key) as &dyn ToSql,)*][..],
            )
        }
    };
}

settings_columns! {
    siem_enabled: plain,
    wazuh_transport: plain,
    wazuh_file_path: plain,
    wazuh_manager_host: plain,
    wazuh_manager_port: plain,
    wazuh_protocol: plain,
    siem_send_allowed: plain,
    siem_send_blocked: plain,
    siem_send_new_app: plain,
    siem_send_new_domain: plain,
    siem_send_threats: plain,
    ai_enabled: plain,
    ai_api_key: ai_key,
    log_retention_enabled: plain,
    log_retention_days: plain,
    dns_resolver_enabled: plain,
    dns_protocol: plain,
    doh_blocking_enabled: plain,
    doh_provider: plain,
    doh_custom_url: plain,
    hosts_blocklist_enabled: plain,
    hosts_blocklist_selected_lists: plain,
    hosts_blocklist_update_frequency: plain,
    hosts_blocklist_last_updated: timestamp,
    hosts_blocklist_custom_urls: plain,
    notify_every_connection: plain,
    notify_new_connection: plain,
    notify_new_app: plain,
    notify_threat_detected: plain,
    persist_rules_offline: plain,
    geoip_enabled: plain,
    log_daemon_connections: plain,
    power_user_settings_enabled: plain,
    dns_block_response_mode: plain,
    dns_block_custom_ip: plain,
    dns_rebinding_protection_enabled: plain,
    network_mapping_auto_enabled: plain,
    network_mapping_interval_minutes: plain,
    network_mapping_baseline_established: plain,
    oui_database_last_updated: timestamp,
    geoip_database_last_updated: timestamp,
    siem_file_enabled: plain,
    siem_syslog_enabled: plain,
    siem_webhook_enabled: plain,
    siem_url: plain,
    siem_auth_token: secret,
    siem_auth_header: plain,
    updated_at: timestamp,
    ai_decision_mode: decision_mode,
    ai_confidence_advertising: confidence,
    ai_confidence_tracking: confidence,
    ai_confidence_telemetry: confidence,
    ai_confidence_analytics: confidence,
    ai_confidence_malicious: confidence,
    ai_confidence_fraud: confidence,
    ai_confidence_cryptomining: confidence,
    ai_confidence_tunnel: confidence,
    ai_advertising_enabled: plain,
    ai_advertising_action: action,
    ai_tracking_enabled: plain,
    ai_tracking_action: action,
    ai_telemetry_enabled: plain,
    ai_telemetry_action: action,
    ai_analytics_enabled: plain,
    ai_analytics_action: action,
    ai_malicious_enabled: plain,
    ai_malicious_action: action,
    ai_fraud_enabled: plain,
    ai_fraud_action: action,
    ai_cryptomining_enabled: plain,
    ai_cryptomining_action: action,
    ai_tunnel_enabled: plain,
    ai_tunnel_action: action,
    save_domain_lookups: plain,
    dns_answer_local_names_enabled: plain,
    dns_new_domain_blocking_enabled: plain,
    dns_new_domain_max_age_days: plain,
    update_channel: channel,
    update_check_interval_hours: plain,
    private_relay_compatibility: plain,
    windivert_enabled: plain,
    dns_bypass_blocking_enabled: plain,
}

impl crate::store::Store {
    /// Recovery needs no secrets or version-specific settings.
    pub fn persist_rules_offline(&self) -> Result<bool> {
        self.db.query_row(
            "SELECT persist_rules_offline FROM daemon_settings WHERE id = 1",
            [],
            |row| row.get(0),
        )
    }

    /// Returns the singleton daemon settings row (`id = 1`).
    pub fn get_settings(&self) -> Result<DaemonSetting> {
        let mut settings = self
            .db
            .query_optional(SELECT_SETTINGS, [], map_daemon_setting)?
            .ok_or(StoreError::SettingsMissing)?;

        if let Some(key) = &self.db_key {
            let encoded = settings
                .ai_api_key
                .as_str()
                .map_err(|_| StoreError::Crypto("ai api key is not utf-8".to_owned()))?;
            let plain = crypto::decrypt_field(encoded, key)?;
            settings.ai_api_key = SecretBytes::from_string(plain);
            settings.siem_auth_token = crypto::decrypt_field(&settings.siem_auth_token, key)?;
        }

        Ok(settings)
    }

    /// Replaces the singleton daemon settings row.
    ///
    /// Every column is written from `settings`, so a copy read earlier
    /// overwrites anything saved since. To change some fields of the current
    /// row use [`Self::modify_settings`] or a single-column setter.
    #[cfg(any(test, feature = "test-support"))]
    pub fn update_settings(&self, settings: &DaemonSetting) -> Result<()> {
        let _guard = self.settings_write_lock.lock();
        self.write_settings(settings)
    }

    /// Reads the settings, lets `merge` derive the new row from them, and
    /// saves it, with no other settings write in between. `merge` may refuse
    /// the change, and then nothing is saved.
    ///
    /// Returns the row as it was and as it was saved.
    ///
    /// # Errors
    ///
    /// What `merge` returned, or a failure reading or writing the row.
    pub fn modify_settings<F>(&self, merge: F) -> Result<(DaemonSetting, DaemonSetting)>
    where
        F: FnOnce(&DaemonSetting) -> Result<DaemonSetting>,
    {
        let _guard = self.settings_write_lock.lock();
        let previous = self.get_settings()?;
        let updated = merge(&previous)?;
        self.write_settings(&updated)?;
        Ok((previous, updated))
    }

    /// Records that `version` is the product version now running. On the
    /// first start of a version, `choose` gets the saved update channel and
    /// returns the one to keep, and both are saved with no other settings
    /// write in between. Later starts of the same version change nothing, so
    /// a channel the user picks while that version runs stays as picked.
    ///
    /// Returns the channel `choose` returned, or `None` when `version` had
    /// already started.
    ///
    /// # Errors
    ///
    /// Fails when the settings row cannot be read or written.
    pub fn record_running_version<F>(&self, version: &str, choose: F) -> Result<Option<String>>
    where
        F: FnOnce(&str) -> String,
    {
        let _guard = self.settings_write_lock.lock();
        self.db.transaction(|tx| {
            let (seen, saved): (String, String) = tx
                .query_row(
                    "SELECT update_channel_version, update_channel
                     FROM daemon_settings WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => StoreError::SettingsMissing,
                    other => other.into(),
                })?;
            if seen == version {
                return Ok(None);
            }
            let saved = normalize_update_channel(&saved);
            let channel = normalize_update_channel(&choose(&saved));
            tx.execute(
                "UPDATE daemon_settings
                 SET update_channel_version = ?1, update_channel = ?2, updated_at = ?3
                 WHERE id = 1",
                rusqlite::params![
                    version,
                    channel,
                    format_timestamp(OffsetDateTime::now_utc())
                ],
            )?;
            Ok(Some(channel))
        })
    }

    /// Records when the hosts blocklists last synced, leaving every other column alone.
    pub fn set_hosts_blocklist_last_updated(&self, at: OffsetDateTime) -> Result<()> {
        self.set_settings_timestamp(
            "UPDATE daemon_settings SET hosts_blocklist_last_updated = ?1, updated_at = ?2
             WHERE id = 1",
            at,
        )
    }

    /// Records when the `GeoIP` database last synced, leaving every other column alone.
    pub fn set_geoip_database_last_updated(&self, at: OffsetDateTime) -> Result<()> {
        self.set_settings_timestamp(
            "UPDATE daemon_settings SET geoip_database_last_updated = ?1, updated_at = ?2
             WHERE id = 1",
            at,
        )
    }

    fn set_settings_timestamp(&self, sql: &str, at: OffsetDateTime) -> Result<()> {
        let _guard = self.settings_write_lock.lock();
        let updated = self.db.execute(
            sql,
            rusqlite::params![
                format_timestamp(at),
                format_timestamp(OffsetDateTime::now_utc())
            ],
        )?;
        if updated == 0 {
            return Err(StoreError::SettingsMissing);
        }
        Ok(())
    }

    fn write_settings(&self, settings: &DaemonSetting) -> Result<()> {
        let mut settings = settings.clone();
        settings.updated_at = OffsetDateTime::now_utc();
        if write_settings_row(&self.db, &settings, self.db_key.as_ref())? == 0 {
            return Err(StoreError::SettingsMissing);
        }
        Ok(())
    }
}

fn stored_ai_api_key(secret: &SecretBytes, key: Option<&SecretBytes>) -> Result<String> {
    let plain = secret
        .as_str()
        .map_err(|_| StoreError::Crypto("ai api key is not utf-8".to_owned()))?;
    stored_secret(plain, key)
}

/// A secret as written to the database: encrypted when the store has a key.
/// A value written before it was encrypted still reads back as plaintext, and
/// is encrypted the next time settings are saved.
fn stored_secret(plain: &str, key: Option<&SecretBytes>) -> Result<String> {
    match key {
        Some(key) => crypto::encrypt_field(plain, key),
        None => Ok(plain.to_owned()),
    }
}
