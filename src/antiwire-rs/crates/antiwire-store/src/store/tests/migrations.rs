use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::models::ConnectionLogQuery;

#[test]
fn migrate_is_idempotent() {
    let (_file, store) = temp_store();
    store.migrate().expect("second migrate");
    store.migrate().expect("third migrate");
}

#[test]
fn a_database_stamped_below_the_baseline_is_refused() {
    let (file, store) = temp_store();
    // The ledger should never hold a non-positive version; planting one
    // simulates a file written by something other than this runner.
    store
        .db
        .execute("DELETE FROM schema_migrations", [])
        .expect("clear version ledger");
    store
        .db
        .execute("INSERT INTO schema_migrations (version) VALUES (-1)", [])
        .expect("tamper with version");
    drop(store);

    // No upgrade path exists from before the consolidated baseline:
    // the mismatch is refused with an actionable message instead of
    // silently running against unknown tables.
    let error = Store::open(file.path())
        .err()
        .expect("pre-baseline schema must be refused");
    assert!(
        error.to_string().contains("schema version"),
        "unexpected error: {error}"
    );
}

#[test]
fn a_newer_database_is_refused_until_the_daemon_is_upgraded() {
    let (file, store) = temp_store();
    store
        .db
        .execute("DELETE FROM schema_migrations", [])
        .expect("clear version ledger");
    store
        .db
        .execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [latest_migration_version() + 1],
        )
        .expect("fast-forward version");
    drop(store);

    let error = Store::open(file.path())
        .err()
        .expect("a newer database must be refused");
    assert!(
        error.to_string().contains("only knows up to"),
        "unexpected error: {error}"
    );
}

/// History written as text keeps every time to the nanosecond, and every other
/// column as it was.
#[test]
fn an_upgrade_turns_history_times_into_integers() {
    let (_file, store) = store_with_migrations(&MIGRATIONS[..7]);
    store
        .db
        .execute_batch(
            "INSERT INTO connection_logs VALUES
                (7, '2026-10-16T00:00:05.999999999Z', 3, 'UDP', '10.0.0.1', 50000, '1.1.1.1', 53,
                 'one.example', 11, 12, 'BLOCKED', '2026-10-16T00:00:06.000000001Z', 'US', 'isp',
                 'list', 21, 22, '2026-10-16T00:00:06.000000002Z', 'app.exe'),
                (9, '2026-10-16T00:00:05.000000000Z', 3, 'TCP', '10.0.0.1', 50001, '1.1.1.1', 443,
                 'two.example', 0, 0, 'ALLOWED', '2026-10-16T00:00:04.000000000Z', '', '', '',
                 23, 22, '', '');
             INSERT INTO connection_logs (id, timestamp, last_seen) VALUES (40, '', '');
             DELETE FROM connection_logs WHERE id = 40;
             INSERT INTO seen_domains VALUES ('one.example', '2026-10-16T00:00:05.123456789Z');",
        )
        .expect("history of an earlier build");

    store.migrate().expect("upgrade");

    let mut logs = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs")
        .logs;
    logs.sort_by_key(|log| log.id);
    let [closed, open] = logs.as_slice() else {
        panic!("two rows, not {logs:?}");
    };
    assert_eq!(
        closed.timestamp,
        datetime!(2026-10-16 00:00:05.999999999 UTC)
    );
    assert_eq!(
        closed.last_seen,
        datetime!(2026-10-16 00:00:06.000000001 UTC)
    );
    assert_eq!(
        closed.closed_at,
        Some(datetime!(2026-10-16 00:00:06.000000002 UTC))
    );
    assert_eq!(
        (closed.id, closed.app_id, closed.dst_domain.as_str()),
        (7, 3, "one.example")
    );
    assert_eq!((closed.bytes_sent, closed.bytes_received), (11, 12));
    assert_eq!((closed.conn_id, closed.conn_pid), (21, 22));
    assert_eq!(closed.app_path, "app.exe");
    assert_eq!(open.closed_at, None);
    assert_eq!(
        open.last_seen, open.timestamp,
        "a row a stepped clock ended before its start is corrected"
    );

    let seen = store.seen_subdomains("one.example", 1).expect("sightings");
    assert_eq!(
        seen[0].first_seen,
        Some(datetime!(2026-10-16 00:00:05.123456789 UTC))
    );
    store
        .insert_connection_logs(&[test_log(datetime!(2026-10-17 00:00 UTC))])
        .expect("insert");
    let newest = store
        .query_connection_logs(&ConnectionLogQuery {
            limit: 1,
            ..ConnectionLogQuery::default()
        })
        .expect("newest");
    assert_eq!(
        newest.logs[0].id, 41,
        "the id of a deleted row is not reused"
    );
}

/// Earlier builds saved the address-to-name cache in the database.
#[test]
fn an_upgrade_drops_the_dns_cache() {
    let (_file, store) = store_with_migrations(&MIGRATIONS[..5]);
    let cache_objects = || {
        store
            .db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE tbl_name = 'dns_cache_entries'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("schema")
    };
    store
        .db
        .execute(
            "INSERT INTO dns_cache_entries (id, domain, last_seen)
             VALUES ('192.0.2.1', 'saved.example', '2026-01-01T00:00:00.000000000Z')",
            [],
        )
        .expect("seed cache");
    assert!(cache_objects() > 0);

    store.migrate().expect("upgrade");

    assert_eq!(cache_objects(), 0, "the table and its indexes are gone");
}

#[test]
fn incremental_migrations_apply_once_and_stamp_versions() {
    let (_file, store) = store_with_migrations(&[]);

    let steps: &[(i64, &str)] = &[
        (1, "CREATE TABLE incremental_test (value TEXT NOT NULL);"),
        (
            2,
            "ALTER TABLE incremental_test ADD COLUMN extra TEXT NOT NULL DEFAULT '';",
        ),
    ];
    store.apply_new_migrations(steps).expect("first pass");
    store
        .apply_new_migrations(steps)
        .expect("re-open applies nothing");

    let versions: Vec<i64> = store
        .db
        .query_map(
            "SELECT version FROM schema_migrations WHERE version <= 2 ORDER BY version ASC",
            [],
            |row| row.get(0),
        )
        .expect("versions");
    assert_eq!(
        versions,
        vec![1, 2],
        "each step stamps exactly its own version"
    );

    let columns: Vec<String> = store
        .db
        .query_map("PRAGMA table_info(incremental_test)", [], |row| {
            row.get::<_, String>(1)
        })
        .expect("columns");
    assert_eq!(
        columns,
        vec!["value", "extra"],
        "both steps must have applied"
    );
}

/// A database from before the newer settings existed gains them at their defaults.
#[test]
fn a_database_without_the_newer_settings_gains_their_defaults() {
    let (_file, store) = temp_store();
    for column in [
        "windivert_enabled",
        "dns_bypass_blocking_enabled",
        "update_channel_version",
        "update_check_interval_hours",
    ] {
        store
            .db
            .execute(
                &format!("ALTER TABLE daemon_settings DROP COLUMN {column}"),
                [],
            )
            .expect("drop the column");
    }
    store
        .db
        .execute("DELETE FROM schema_migrations WHERE version > 1", [])
        .expect("forget the migration");

    store.migrate().expect("migrate");

    let settings = store.get_settings().expect("settings");
    assert!(!settings.windivert_enabled);
    assert!(!settings.dns_bypass_blocking_enabled);
    assert_eq!(settings.update_check_interval_hours, 2);
}

#[test]
fn recovery_can_read_an_older_schema_without_migrating_it() {
    let file = NamedTempFile::new().unwrap();
    let conn = rusqlite::Connection::open(file.path()).unwrap();
    conn.execute_batch(
        "CREATE TABLE dns_redirect(id INTEGER PRIMARY KEY, snapshot TEXT);
        INSERT INTO dns_redirect VALUES(1,'vpn');
        CREATE TABLE daemon_settings(id INTEGER PRIMARY KEY,persist_rules_offline INTEGER);
        INSERT INTO daemon_settings VALUES(1,1);",
    )
    .unwrap();
    let recovery = Store::open_for_recovery(file.path()).unwrap();
    assert!(recovery.persist_rules_offline().unwrap());
    assert_eq!(recovery.get_dns_redirect().unwrap().as_deref(), Some("vpn"));
    recovery.clear_dns_redirect().unwrap();
    assert_eq!(recovery.get_dns_redirect().unwrap(), None);
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 2);
}
