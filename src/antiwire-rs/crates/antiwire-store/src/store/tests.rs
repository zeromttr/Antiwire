//! Tests of [`Store`] through its own methods, one file per area.

use antiwire_secrets::SecretBytes;
use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::models::NewConnectionLog;

mod alerts;
mod applications;
mod connection_attribution;
mod connection_queries;
mod connection_writes;
mod domains;
mod firewall;
mod migrations;
mod network;
mod settings;

struct MemoryKeyStore;

impl KeyStore for MemoryKeyStore {
    fn load_key(
        &self,
    ) -> std::result::Result<Option<SecretBytes>, antiwire_secrets::KeyStoreError> {
        Ok(None)
    }

    fn save_key(&self, key: &[u8]) -> std::result::Result<(), antiwire_secrets::KeyStoreError> {
        assert_eq!(key.len(), DB_KEY_LEN);
        Ok(())
    }
}

struct FixedKeyStore;

impl KeyStore for FixedKeyStore {
    fn load_key(
        &self,
    ) -> std::result::Result<Option<SecretBytes>, antiwire_secrets::KeyStoreError> {
        Ok(Some(SecretBytes::new(vec![7; DB_KEY_LEN])))
    }

    fn save_key(&self, _key: &[u8]) -> std::result::Result<(), antiwire_secrets::KeyStoreError> {
        unreachable!("fixed key is always available")
    }
}

fn temp_store() -> (NamedTempFile, Store) {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store = Store::open(file.path()).expect("open store");
    (file, store)
}

/// A store as a build that knew only `migrations` left it.
fn store_with_migrations(migrations: &[(i64, &str)]) -> (NamedTempFile, Store) {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let db = crate::db::Db::open_local(file.path()).expect("open db");
    let store = Store::from_database(file.path(), db, None);
    store
        .db
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );",
        )
        .expect("migration ledger");
    store
        .apply_new_migrations(migrations)
        .expect("apply migrations");
    (file, store)
}

fn test_log(base: OffsetDateTime) -> NewConnectionLog {
    NewConnectionLog {
        replace_domain: false,
        updates: 1,
        timestamp: base,
        app_id: 1,
        app_path: String::new(),
        protocol: "TCP".to_owned(),
        src_ip: "10.0.0.1".to_owned(),
        src_port: 12345,
        dst_ip: "93.184.216.34".to_owned(),
        dst_port: 443,
        dst_domain: "example.com".to_owned(),
        bytes_sent: 1024,
        bytes_received: 4096,
        action_taken: "ALLOWED".to_owned(),
        last_seen: base,
        country_code: String::new(),
        isp: String::new(),
        blocklist_names: String::new(),
        conn_id: 0,
        conn_pid: 0,
        is_close: false,
    }
}

fn close_test_log(base: OffsetDateTime) -> NewConnectionLog {
    NewConnectionLog {
        conn_id: 11,
        conn_pid: 7100,
        ..test_log(base)
    }
}

fn sample_log(index: usize) -> NewConnectionLog {
    NewConnectionLog {
        // Stable identity triples across batches: re-running the same
        // batch must accumulate onto the same rows.
        conn_id: i64::try_from(index % 250).unwrap_or(0) + 1,
        src_ip: "10.0.0.2".to_owned(),
        src_port: 40_000,
        dst_ip: format!("203.0.113.{}", index % 250),
        dst_domain: String::new(),
        bytes_sent: 10,
        bytes_received: 20,
        last_seen: datetime!(2026-01-01 00:00:01 UTC),
        ..test_log(datetime!(2026-01-01 00:00:00 UTC))
    }
}
