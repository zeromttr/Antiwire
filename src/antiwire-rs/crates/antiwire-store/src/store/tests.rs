//! Tests of [`Store`] through its own methods, one file per area.

use std::sync::atomic::Ordering;

use antiwire_secrets::SecretBytes;
use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::RemoteName;
use crate::models::{ConnectionLog, ConnectionLogQuery, NewConnectionLog};

mod alerts;
mod application_signatures;
mod applications;
mod connection_attribution;
mod connection_queries;
mod connection_writes;
mod domains;
mod firewall;
mod migrations;
mod network;
mod settings;
mod signer_changes;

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

fn temp_store() -> (NamedTempFile, Store) {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store = Store::open(file.path()).expect("open store");
    (file, store)
}

/// A row no other log of this test run has.
fn next_row() -> i64 {
    static NEXT: AtomicI64 = AtomicI64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A store as the build whose newest migration was `version` left it.
fn store_at_schema(version: i64) -> (NamedTempFile, Store) {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store = Store::create_at_schema(file.path(), version).expect("older database");
    (file, store)
}

/// A log of a connection of its own. A copy of it is of the same connection.
fn test_log(base: OffsetDateTime) -> NewConnectionLog {
    NewConnectionLog {
        id: next_row(),
        updates: 1,
        script_run: None,
        timestamp: base,
        app_id: 1,
        app_path: String::new(),
        protocol: "TCP".to_owned(),
        src_ip: "10.0.0.1".to_owned(),
        src_port: 12345,
        dst_ip: "93.184.216.34".to_owned(),
        dst_port: 443,
        dst_domain: RemoteName::confirmed("example.com"),
        bytes_sent: 1024,
        bytes_received: 4096,
        action_taken: "ALLOWED".to_owned(),
        last_seen: base,
        country_code: String::new(),
        isp: String::new(),
        blocklist_names: String::new(),
        is_close: false,
    }
}

/// The row of `log`'s connection.
fn row_of(store: &Store, log: &NewConnectionLog) -> ConnectionLog {
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    let mut logs = page.logs.into_iter();
    logs.find(|row| i64::from(row.id) == log.id).expect("row")
}

fn sample_log(index: usize) -> NewConnectionLog {
    NewConnectionLog {
        // The same rows for the same indexes: re-running a batch must accumulate
        // onto them.
        id: i64::try_from(index % 250).unwrap_or(0) + 1,
        src_ip: "10.0.0.2".to_owned(),
        src_port: 40_000,
        dst_ip: format!("203.0.113.{}", index % 250),
        dst_domain: RemoteName::default(),
        bytes_sent: 10,
        bytes_received: 20,
        last_seen: datetime!(2026-01-01 00:00:01 UTC),
        ..test_log(datetime!(2026-01-01 00:00:00 UTC))
    }
}
