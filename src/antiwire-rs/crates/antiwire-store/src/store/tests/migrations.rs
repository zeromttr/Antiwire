use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::models::{ConnectionLogQuery, DaemonSetting, RuleSigner, format_timestamp};
use crate::{AiAction, AiCategory, AiConfidence};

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
    let (_file, store) = store_at_schema(7);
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
        (closed.id, closed.app_id, &closed.dst_domain),
        (7, 3, &RemoteName::confirmed("one.example"))
    );
    assert_eq!((closed.bytes_sent, closed.bytes_received), (11, 12));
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
    assert_eq!(
        store.last_connection_row().expect("last row"),
        40,
        "the id of a deleted row is not reused"
    );
}

/// Earlier builds saved the address-to-name cache in the database.
#[test]
fn an_upgrade_drops_the_dns_cache() {
    let (_file, store) = store_at_schema(5);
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
    let (_file, store) = store_at_schema(0);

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
    let (_file, store) = store_at_schema(1);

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

/// A name used to say itself that it was inferred, which stored one host under two names.
#[test]
fn a_database_that_marked_inferred_names_in_the_text_gains_the_column() {
    let (_file, store) = store_at_schema(9);
    for domain in ["a.example (inferred)", "a.example", ""] {
        store
            .db
            .execute(
                "INSERT INTO connection_logs (timestamp, last_seen, dst_domain) VALUES (0, 0, ?1)",
                [domain],
            )
            .expect("older row");
    }

    store.migrate().expect("migrate");

    let host = |host: Option<&str>| {
        store
            .query_connection_logs(&ConnectionLogQuery {
                host: host.map(str::to_owned),
                order_by: Some("timestamp".to_owned()),
                sort_descending: false,
                ..ConnectionLogQuery::default()
            })
            .expect("query")
            .logs
            .into_iter()
            .map(|log| log.dst_domain)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        host(None),
        [
            RemoteName::inferred("a.example"),
            RemoteName::confirmed("a.example"),
            RemoteName::default(),
        ]
    );
    assert_eq!(
        host(Some("a.example")).len(),
        2,
        "one host, however its name is known"
    );
}

/// What each row stands for was only to be read from its path. Version 0.1.0 also ended
/// every name in `.exe`, on Linux and macOS too, where the names are put right.
#[test]
fn a_database_that_named_the_kind_of_an_application_in_its_path_gains_the_column() {
    let rows = [
        (r"C:\apps\app.exe", "app.exe", "program", "app.exe"),
        ("system", "system", "system", "system"),
        ("Path unavailable", "dig.exe", "name_only", "dig.exe"),
        (
            "System / Elevated Process",
            "old.exe",
            "name_only",
            "old.exe",
        ),
        ("Unknown (Exited)", "unknown.exe", "unidentified", "unknown"),
        (
            "Unknown (Access Denied)",
            "unknown.exe",
            "unidentified",
            "unknown",
        ),
        ("Unknown (No Owner)", "unknown.exe", "no_owner", "unknown"),
        (
            "Unknown (No Owner): mDNS",
            "mDNS (no owner)",
            "no_owner",
            "mDNS (no owner)",
        ),
        (
            "/opt/Unknown (Exited)",
            "Unknown (Exited)",
            "program",
            "Unknown (Exited)",
        ),
        ("/usr/bin/curl", "curl.exe", "program", "curl"),
        ("/usr/bin/mycurl", "curl.exe", "program", "curl.exe"),
        // Its own name ends in `.exe`, as its path shows.
        ("/home/me/.wine/tool.exe", "tool.exe", "program", "tool.exe"),
    ];
    let kinds_and_names = |rows: &[(&str, &str, &str, &str)]| {
        let (_file, store) = store_at_schema(10);
        for (path, name, ..) in rows {
            store
                .db
                .execute(
                    "INSERT INTO applications (app_path, app_name, first_seen, identity_key)
                     VALUES (?1, ?2, ?3, ?1 || ?2)",
                    rusqlite::params![path, name, format_timestamp(OffsetDateTime::UNIX_EPOCH)],
                )
                .expect("insert");
        }
        store.migrate().expect("migrate");
        let mut apps = store.list_applications().expect("applications");
        apps.sort_by_key(|app| app.id);
        apps.into_iter()
            .map(|app| (app.kind.as_str(), app.app_name))
            .collect::<Vec<_>>()
    };
    let expected = rows.map(|(_, _, kind, name)| (kind, name.to_owned()));
    assert_eq!(kinds_and_names(&rows), expected);

    // On Windows, where no path starts with a slash, the suffix belongs.
    let windows = [
        (r"C:\apps\app.exe", "app.exe", "", ""),
        ("Unknown (Exited)", "unknown.exe", "", ""),
    ];
    assert_eq!(
        kinds_and_names(&windows),
        [
            ("program", "app.exe".to_owned()),
            ("unidentified", "unknown.exe".to_owned())
        ]
    );
}

/// Each category was three columns of the settings row, and the sync times were in it too.
#[test]
fn a_database_with_one_wide_settings_row_keeps_what_was_in_it() {
    let (_file, store) = store_at_schema(12);
    store
        .db
        .execute(
            "UPDATE daemon_settings
                SET ai_malicious_action = 'block', ai_confidence_malicious = 95,
                    ai_tunnel_enabled = 0, siem_url = 'https://siem.example',
                    hosts_blocklist_last_updated = '2026-01-02T03:04:05.000000000Z'",
            [],
        )
        .expect("older settings");

    store.migrate().expect("migrate");

    let mut expected = DaemonSetting {
        siem_url: "https://siem.example".to_owned(),
        ..DaemonSetting::default()
    };
    expected.ai_categories[AiCategory::Malicious].action = AiAction::Block;
    expected.ai_categories[AiCategory::Malicious].confidence = AiConfidence::from_percent(95);
    expected.ai_categories[AiCategory::Tunnel].enabled = false;
    assert_eq!(store.get_settings().expect("settings"), expected);
    assert_eq!(
        store
            .last_synced(SyncedData::HostsBlocklists)
            .expect("read"),
        Some(datetime!(2026-01-02 03:04:05 UTC))
    );
    assert_eq!(
        store.last_synced(SyncedData::GeoIpDatabase).expect("read"),
        None,
        "the time that stood for never is not one"
    );
}

/// Whom the rules of an older daemon were given to is not known, which is not the same as
/// knowing that it was nobody.
#[test]
fn rules_from_before_signers_were_recorded_have_none_yet() {
    let (_file, store) = store_at_schema(13);
    store
        .db
        .execute(
            "INSERT INTO firewall_rules (target_type, target_value, action, direction, created_at)
             VALUES ('APPLICATION', 'app.exe', 'ALLOW', 'BOTH', ?1)",
            [format_timestamp(OffsetDateTime::UNIX_EPOCH)],
        )
        .expect("older rule");

    store.migrate().expect("migrate");

    let rules = store.list_rules().expect("rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].signer, RuleSigner::Unchecked);
}

/// It was said of programs that Windows signs in a catalog too, which can be read now.
#[test]
fn a_program_once_found_to_have_no_signer_is_looked_at_again() {
    let (_file, store) = store_at_schema(14);
    for (program, signer) in [("nobody.exe", ""), ("known.exe", "someone")] {
        store
            .db
            .execute(
                "INSERT INTO firewall_rules
                     (target_type, target_value, action, direction, created_at, signer_key)
                 VALUES ('APPLICATION', ?1, 'ALLOW', 'BOTH', ?2, ?3)",
                [
                    program,
                    &format_timestamp(OffsetDateTime::UNIX_EPOCH),
                    signer,
                ],
            )
            .expect("older rule");
    }

    store.migrate().expect("migrate");

    let mut rules = store.list_rules().expect("rules");
    rules.sort_by_key(|rule| rule.id);
    let signers: Vec<_> = rules.into_iter().map(|rule| rule.signer).collect();
    assert_eq!(
        signers,
        [
            RuleSigner::Unchecked,
            RuleSigner::Known("someone".to_owned())
        ]
    );
}

/// Whoever turned desktop notifications off was told that events then stay on the Alerts page.
#[test]
fn a_new_kind_of_notification_keeps_to_what_the_user_chose() {
    for (used, wanted, expected) in [(true, 0, false), (true, 1, true), (false, 0, true)] {
        let (_file, store) = store_at_schema(15);
        store
            .db
            .execute(
                "UPDATE daemon_settings SET notify_every_connection = ?1",
                [wanted],
            )
            .expect("choice");
        if used {
            store
                .db
                .execute(
                    "INSERT INTO applications (app_path, first_seen, kind)
                     VALUES ('app.exe', ?1, 'program')",
                    [format_timestamp(OffsetDateTime::UNIX_EPOCH)],
                )
                .expect("an application");
        }
        store.migrate().expect("migrate");
        assert_eq!(
            store.get_settings().expect("settings").notify_signer_change,
            expected,
            "used: {used}, wanted: {wanted}"
        );
    }
}
