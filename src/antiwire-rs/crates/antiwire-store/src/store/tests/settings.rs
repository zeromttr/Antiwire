use antiwire_secrets::SecretBytes;
use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::models::{DaemonSetting, DnsBypass};

#[test]
fn ai_endpoint_is_not_persisted() {
    let (_file, store) = temp_store();
    let has_ai_url: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('daemon_settings') WHERE name = 'ai_url'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(has_ai_url, 0);
    let settings = store.get_settings().expect("settings still load");
    store
        .update_settings(&settings)
        .expect("settings still save");
}

#[test]
fn private_relay_compatibility_starts_off_and_saves() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("settings");
    assert!(!settings.private_relay_compatibility);
    assert!(settings.uses_packet_rules());

    settings.private_relay_compatibility = true;
    store.update_settings(&settings).expect("save");

    let saved = store.get_settings().expect("reload");
    assert!(saved.private_relay_compatibility);
    assert!(!saved.uses_packet_rules());
}

#[test]
fn windivert_starts_off_and_saves() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("settings");
    assert!(!settings.windivert_enabled);
    // Windows cannot redirect without the driver, and blocks only when asked to.
    let without_windivert = if cfg!(windows) {
        DnsBypass::Open
    } else {
        DnsBypass::Redirected
    };
    assert_eq!(settings.dns_bypass(), without_windivert);

    settings.windivert_enabled = true;
    store.update_settings(&settings).expect("save");

    let mut saved = store.get_settings().expect("reload");
    assert!(saved.windivert_enabled);
    assert_eq!(saved.dns_bypass(), DnsBypass::Redirected);

    // Catching it is a packet rule, whatever it is made of.
    saved.private_relay_compatibility = true;
    assert_eq!(saved.dns_bypass(), DnsBypass::Open);
}

#[test]
fn dns_bypass_blocking_starts_off_and_saves() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("settings");
    assert!(!settings.dns_bypass_blocking_enabled);

    settings.dns_bypass_blocking_enabled = true;
    store.update_settings(&settings).expect("save");

    let mut saved = store.get_settings().expect("reload");
    assert!(saved.dns_bypass_blocking_enabled);
    // Only Windows blocks, and only where it cannot redirect.
    let blocking = if cfg!(windows) {
        DnsBypass::Refused
    } else {
        DnsBypass::Redirected
    };
    assert_eq!(saved.dns_bypass(), blocking);

    saved.windivert_enabled = true;
    assert_eq!(saved.dns_bypass(), DnsBypass::Redirected);

    saved.private_relay_compatibility = true;
    assert_eq!(saved.dns_bypass(), DnsBypass::Open);
}

#[test]
fn single_column_setters_leave_the_rest_of_the_row_alone() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("get settings");
    settings.siem_url = "https://siem.example".to_owned();
    settings.hosts_blocklist_enabled = true;
    store.update_settings(&settings).expect("update settings");

    let at = datetime!(2026-01-02 03:04:05 UTC);
    store.set_hosts_blocklist_last_updated(at).expect("hosts");
    store.set_geoip_database_last_updated(at).expect("geoip");

    let reloaded = store.get_settings().expect("reload");
    assert_eq!(reloaded.hosts_blocklist_last_updated, at);
    assert_eq!(reloaded.geoip_database_last_updated, at);
    assert_eq!(reloaded.siem_url, "https://siem.example");
    assert!(reloaded.hosts_blocklist_enabled);
}

/// The regression the record's own table guards: a whole-row settings save
/// wrote back the redirect record it had read, so a save that raced a
/// redirect lost the adapters' real DNS servers. Settings saves no longer
/// reach the record at all.
#[test]
fn settings_saves_never_touch_the_dns_redirect_record() {
    let (_file, store) = temp_store();
    let stale = store.get_settings().expect("settings");
    store.set_dns_redirect("saved adapters").expect("record");

    store
        .update_settings(&stale)
        .expect("a whole-row save of an older copy");
    store
        .modify_settings(|previous| Ok(previous.clone()))
        .expect("a merge");

    assert_eq!(
        store.get_dns_redirect().expect("record").as_deref(),
        Some("saved adapters")
    );
}

#[test]
fn the_dns_redirect_record_is_replaced_and_cleared() {
    let (_file, store) = temp_store();
    assert_eq!(store.get_dns_redirect().expect("nothing recorded"), None);

    // Simulate a journal written before the clock moved backwards.
    let future = 4_000_000_000_000_000_000;
    let first = store.save_dns_redirect("wifi", future).unwrap();
    assert_eq!(first, future + 1);
    store.set_dns_redirect("wifi+vpn").expect("replace");
    assert_eq!(
        store.dns_redirect_record().unwrap(),
        Some((first + 1, "wifi+vpn".into()))
    );
    assert_eq!(
        store.get_dns_redirect().expect("record").as_deref(),
        Some("wifi+vpn")
    );

    store.clear_dns_redirect().expect("clear");
    assert_eq!(store.get_dns_redirect().expect("cleared"), None);
    store
        .clear_dns_redirect()
        .expect("clearing again is harmless");
}

#[test]
fn settings_get_and_update() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("get settings");
    assert_eq!(settings.id, 1);
    assert!(settings.dns_resolver_enabled);

    settings.ai_api_key = antiwire_secrets::SecretBytes::from_string("secret-token".to_owned());
    settings.ai_enabled = true;
    settings.ai_decision_mode = "proactive".to_owned();
    settings.ai_confidence_fraud = 140;
    settings.ai_confidence_tunnel = 65;
    settings.ai_confidence_advertising = 40;
    settings.ai_confidence_tracking = 0;
    settings.ai_advertising_enabled = false;
    settings.ai_malicious_action = "block".to_owned();
    settings.ai_tunnel_action = "nonsense".to_owned();
    store.update_settings(&settings).expect("update settings");

    let reloaded = store.get_settings().expect("reload settings");
    assert!(reloaded.ai_enabled);
    assert_eq!(
        reloaded.ai_api_key.expose_secret(),
        b"secret-token".as_slice()
    );
    assert!(!format!("{reloaded:?}").contains("secret-token"));
    assert_eq!(reloaded.ai_decision_mode, "proactive");
    assert_eq!(reloaded.ai_confidence_fraud, 100);
    assert_eq!(reloaded.ai_confidence_tunnel, 65);
    assert_eq!(reloaded.ai_confidence_advertising, 60);
    assert_eq!(reloaded.ai_confidence_tracking, 60);
    assert!(!reloaded.ai_advertising_enabled);
    assert_eq!(reloaded.ai_malicious_action, "block");
    assert_eq!(
        reloaded.ai_tunnel_action, "record",
        "an unrecognized action must normalize to record"
    );
    assert_eq!(reloaded.ai_advertising_action, "record");
    assert!(reloaded.ai_tracking_enabled);
}

#[test]
fn settings_encrypt_api_key_with_keystore() {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let keystore = MemoryKeyStore;
    let store = Store::open_with_keystore(file.path(), &keystore).expect("open with keystore");

    let mut settings = store.get_settings().expect("get settings");
    settings.ai_api_key = antiwire_secrets::SecretBytes::from_string("secret-token".to_owned());
    store.update_settings(&settings).expect("update settings");

    let reloaded = store.get_settings().expect("reload settings");
    assert_eq!(
        reloaded.ai_api_key.expose_secret(),
        b"secret-token".as_slice()
    );
    let stored: String = store
        .db
        .query_row(
            "SELECT ai_api_key FROM daemon_settings WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .expect("raw encrypted setting");
    assert!(stored.starts_with("enc:v2:"));
}

/// The regression this guards: the SIEM auth token sat in the database as
/// plaintext beside the encrypted AI key.
#[test]
fn settings_encrypt_siem_token_and_read_a_legacy_plaintext_one() {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store =
        Store::open_with_keystore(file.path(), &MemoryKeyStore).expect("open with keystore");
    let raw = |store: &Store| -> String {
        store
            .db
            .query_row(
                "SELECT siem_auth_token FROM daemon_settings WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .expect("raw setting")
    };

    // A token written before encryption still reads back.
    store
        .db
        .execute(
            "UPDATE daemon_settings SET siem_auth_token = 'legacy-token' WHERE id = 1",
            [],
        )
        .expect("legacy token");
    let mut settings = store.get_settings().expect("get settings");
    assert_eq!(settings.siem_auth_token, "legacy-token");

    // The next save encrypts it.
    settings.siem_auth_token = "Bearer hunter2".to_owned();
    store.update_settings(&settings).expect("update settings");
    assert!(raw(&store).starts_with("enc:v2:"));
    assert_eq!(
        store.get_settings().expect("reload").siem_auth_token,
        "Bearer hunter2"
    );
}

#[test]
fn legacy_v1_setting_is_rewritten_on_update() {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store =
        Store::open_with_keystore(file.path(), &FixedKeyStore).expect("open with fixed key");
    let key = SecretBytes::new(vec![7; DB_KEY_LEN]);
    let legacy = crate::crypto::encrypt_v1_for_test("legacy-token", &key);
    store
        .db
        .execute(
            "UPDATE daemon_settings SET ai_api_key = ?1 WHERE id = 1",
            [&legacy],
        )
        .expect("insert legacy setting");

    let settings = store.get_settings().expect("read legacy setting");
    assert_eq!(
        settings.ai_api_key.expose_secret(),
        b"legacy-token".as_slice()
    );
    store
        .update_settings(&settings)
        .expect("rewrite legacy setting");

    let stored: String = store
        .db
        .query_row(
            "SELECT ai_api_key FROM daemon_settings WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .expect("raw encrypted setting");
    assert!(stored.starts_with("enc:v2:"));
}

#[test]
fn update_channel_defaults_to_stable_and_round_trips() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("defaults");
    assert_eq!(settings.update_channel, "stable");

    settings.update_channel = "nightly".to_owned();
    store.update_settings(&settings).expect("update");
    assert_eq!(
        store.get_settings().expect("reload").update_channel,
        "nightly"
    );

    // A channel this daemon does not know is stored as stable.
    settings.update_channel = "canary".to_owned();
    store.update_settings(&settings).expect("update");
    assert_eq!(
        store.get_settings().expect("reload").update_channel,
        "stable"
    );
}

#[test]
fn update_checks_default_to_every_two_hours_and_round_trip() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("defaults");
    assert_eq!(settings.update_check_interval_hours, 2);
    assert_eq!(DaemonSetting::default().update_check_interval_hours, 2);

    settings.update_check_interval_hours = 24;
    store.update_settings(&settings).expect("update");
    assert_eq!(
        store
            .get_settings()
            .expect("reload")
            .update_check_interval_hours,
        24
    );
}

#[test]
fn the_channel_is_chosen_once_per_running_version() {
    let (_file, store) = temp_store();
    let choose = |version: &str, expect_saved: &'static str, to: &'static str| {
        store
            .record_running_version(version, |saved| {
                assert_eq!(saved, expect_saved);
                to.to_owned()
            })
            .expect("record")
    };

    // The first start of a version picks the channel.
    assert_eq!(
        choose("0.4.0-beta.1", "stable", "beta"),
        Some("beta".to_owned())
    );
    // A later start of the same version leaves alone what the user picks.
    let mut settings = store.get_settings().expect("settings");
    settings.update_channel = "stable".to_owned();
    store.update_settings(&settings).expect("update");
    assert_eq!(choose("0.4.0-beta.1", "stable", "nightly"), None);
    assert_eq!(
        store.get_settings().expect("reload").update_channel,
        "stable"
    );
    // A new version is offered the saved channel again.
    assert_eq!(
        choose("0.4.0", "stable", "stable"),
        Some("stable".to_owned())
    );
    // An unknown name is stored as stable.
    assert_eq!(
        choose("0.4.1", "stable", "canary"),
        Some("stable".to_owned())
    );
}

#[test]
fn siem_sink_flags_survive_settings_round_trip() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("defaults");
    assert!(settings.siem_file_enabled);
    assert!(!settings.siem_syslog_enabled);

    settings.siem_enabled = true;
    settings.siem_file_enabled = false;
    settings.siem_syslog_enabled = true;
    settings.siem_webhook_enabled = true;
    settings.siem_url = "https://hooks.example/siem".to_owned();
    settings.siem_auth_header = "X-Token".to_owned();
    settings.siem_auth_token = "abc".to_owned();
    store.update_settings(&settings).expect("update");

    let loaded = store.get_settings().expect("reload");
    assert!(!loaded.siem_file_enabled);
    assert!(loaded.siem_syslog_enabled);
    assert!(loaded.siem_webhook_enabled);
    assert_eq!(loaded.siem_url, "https://hooks.example/siem");
    assert_eq!(loaded.siem_auth_header, "X-Token");
    assert_eq!(loaded.siem_auth_token, "abc");
}

#[test]
fn local_name_answering_defaults_on_and_round_trips_off() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("defaults");
    assert!(settings.dns_answer_local_names_enabled);

    settings.dns_answer_local_names_enabled = false;
    store.update_settings(&settings).expect("update");
    assert!(
        !store
            .get_settings()
            .expect("reload")
            .dns_answer_local_names_enabled
    );

    settings.dns_answer_local_names_enabled = true;
    store.update_settings(&settings).expect("update");
    assert!(
        store
            .get_settings()
            .expect("reload")
            .dns_answer_local_names_enabled
    );
}

#[test]
fn new_domain_blocking_defaults_off_for_a_month_and_round_trips() {
    let (_file, store) = temp_store();
    let mut settings = store.get_settings().expect("defaults");
    assert!(!settings.dns_new_domain_blocking_enabled);
    assert_eq!(settings.dns_new_domain_max_age_days, 30);

    settings.dns_new_domain_blocking_enabled = true;
    settings.dns_new_domain_max_age_days = 7;
    store.update_settings(&settings).expect("update");
    let loaded = store.get_settings().expect("reload");
    assert!(loaded.dns_new_domain_blocking_enabled);
    assert_eq!(loaded.dns_new_domain_max_age_days, 7);
}

#[test]
fn open_with_keystore_resolves_key() {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let keystore = MemoryKeyStore;
    let store = Store::open_with_keystore(file.path(), &keystore).expect("open with keystore");
    assert!(store.get_settings().is_ok());
}
