use time::macros::datetime;

use super::*;
use crate::models::{
    ConnectionDomainUpgrade, ConnectionLogAttribution, ConnectionLogQuery, NewConnectionLog,
};

#[test]
fn reattribution_selects_only_newest_open_duplicate() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let log = close_test_log(now);
    store
        .insert_connection_logs(&[NewConnectionLog {
            is_close: true,
            ..log.clone()
        }])
        .unwrap();
    store
        .insert_connection_logs(std::slice::from_ref(&log))
        .unwrap();
    // Also simulate duplicate open rows from an older writer.
    store.db.execute("INSERT INTO connection_logs SELECT NULL, timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port, dst_domain, bytes_sent, bytes_received, action_taken, last_seen, country_code, isp, blocklist_names, conn_id, conn_pid, closed_at, app_path FROM connection_logs WHERE closed_at IS NULL", []).unwrap();
    store
        .reattribute_connection_logs(&[ConnectionLogAttribution {
            from_app_id: 1,
            to_app_id: 2,
            conn_id: log.conn_id,
            conn_pid: log.conn_pid,
            conn_start: now,
        }])
        .unwrap();
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .unwrap();
    let newest = page.logs.iter().max_by_key(|row| row.id).unwrap();
    assert_eq!(newest.app_id, 2);
    assert_eq!(page.logs.iter().filter(|row| row.app_id == 2).count(), 1);
}

/// A batch is all or nothing, so the caller can try its rows again one at a
/// time without applying any of them twice.
#[test]
fn a_batch_of_reattributions_is_applied_whole_or_not_at_all() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let rows: Vec<NewConnectionLog> = (1..=3)
        .map(|conn_id| NewConnectionLog {
            conn_id,
            ..close_test_log(now)
        })
        .collect();
    store.insert_connection_logs(&rows).unwrap();
    let moved = |to_app_id| -> Vec<ConnectionLogAttribution> {
        rows.iter()
            .map(|log| ConnectionLogAttribution {
                from_app_id: 1,
                to_app_id,
                conn_id: log.conn_id,
                conn_pid: log.conn_pid,
                conn_start: now,
            })
            .collect()
    };
    let owners = || {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .unwrap();
        page.logs.iter().map(|log| log.app_id).collect::<Vec<_>>()
    };

    // The database takes the first two and then rejects the last.
    store
        .db
        .execute(
            "CREATE TRIGGER rejects BEFORE UPDATE ON connection_logs WHEN NEW.app_id = 666
              BEGIN SELECT RAISE(ABORT, 'rejected'); END",
            [],
        )
        .unwrap();
    let mut rejected = moved(2);
    rejected[2].to_app_id = 666;
    assert!(store.reattribute_connection_logs(&rejected).is_err());
    assert_eq!(owners(), [1, 1, 1]);

    store.reattribute_connection_logs(&moved(2)).unwrap();
    assert_eq!(owners(), [2, 2, 2]);
}

#[test]
fn reattribution_falls_back_to_the_newest_closed_row() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let log = close_test_log(now);
    store
        .insert_connection_logs(&[NewConnectionLog {
            is_close: true,
            ..log.clone()
        }])
        .unwrap();

    store
        .reattribute_connection_logs(&[ConnectionLogAttribution {
            from_app_id: 1,
            to_app_id: 2,
            conn_id: log.conn_id,
            conn_pid: log.conn_pid,
            conn_start: now,
        }])
        .unwrap();

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .unwrap();
    assert_eq!(page.logs[0].app_id, 2);
    assert_eq!(page.logs[0].closed_at, Some(now));
}

#[test]
fn a_closed_row_takes_a_confirmed_domain_but_keeps_one_it_has() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let inferred = NewConnectionLog {
        dst_domain: "example.com (inferred)".to_owned(),
        is_close: true,
        ..close_test_log(now)
    };
    let confirmed = NewConnectionLog {
        conn_id: 12,
        dst_domain: "kept.example".to_owned(),
        is_close: true,
        ..close_test_log(now)
    };
    store
        .insert_connection_logs(&[inferred.clone(), confirmed.clone()])
        .unwrap();

    let upgrade = |log: &NewConnectionLog, domain: &str| ConnectionDomainUpgrade {
        replace: false,
        conn_id: log.conn_id,
        conn_pid: log.conn_pid,
        conn_start: log.timestamp,
        dst_domain: domain.to_owned(),
    };
    let found = store
        .upgrade_connection_domains(&[
            upgrade(&inferred, "example.com"),
            upgrade(&confirmed, "other.example"),
            ConnectionDomainUpgrade {
                conn_id: 99,
                ..upgrade(&inferred, "unwritten.example")
            },
        ])
        .unwrap();
    assert_eq!(found, [true, true, false]);

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .unwrap();
    let domain_of = |conn_id: i64| {
        page.logs
            .iter()
            .find(|log| log.conn_id == conn_id)
            .map(|log| log.dst_domain.clone())
    };
    assert_eq!(domain_of(11).as_deref(), Some("example.com"));
    assert_eq!(domain_of(12).as_deref(), Some("kept.example"));
}

/// A name judged again from better evidence replaces the row's own, whichever
/// is the stronger: a confirmed name gives way, to a weaker one or to none.
#[test]
fn a_domain_that_replaces_is_stored_over_a_confirmed_one() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let row = |conn_id: i64, closed: bool| NewConnectionLog {
        conn_id,
        dst_domain: "first.example".to_owned(),
        is_close: closed,
        ..close_test_log(now)
    };
    let (open, closed, withdrawn) = (row(21, false), row(22, true), row(23, true));
    store
        .insert_connection_logs(&[open.clone(), closed.clone(), withdrawn.clone()])
        .unwrap();
    let domain_of = |conn_id: i64| {
        store
            .query_connection_logs(&ConnectionLogQuery::default())
            .unwrap()
            .logs
            .into_iter()
            .find(|log| log.conn_id == conn_id)
            .map(|log| log.dst_domain)
    };

    // A later log for an open connection.
    let later = |domain: &str, replace_domain: bool| NewConnectionLog {
        dst_domain: domain.to_owned(),
        replace_domain,
        bytes_sent: 0,
        bytes_received: 0,
        ..open.clone()
    };
    store
        .insert_connection_logs(&[later("second.example", false)])
        .unwrap();
    assert_eq!(
        domain_of(21).as_deref(),
        Some("first.example"),
        "a confirmed domain is kept unless the log says it replaces"
    );
    store
        .insert_connection_logs(&[later("second.example (inferred)", true)])
        .unwrap();
    assert_eq!(domain_of(21).as_deref(), Some("second.example (inferred)"));

    // The same for rows that are closed, which only an upgrade reaches.
    let upgrade = |log: &NewConnectionLog, domain: &str| ConnectionDomainUpgrade {
        conn_id: log.conn_id,
        conn_pid: log.conn_pid,
        conn_start: log.timestamp,
        dst_domain: domain.to_owned(),
        replace: true,
    };
    let found = store
        .upgrade_connection_domains(&[
            upgrade(&closed, "second.example"),
            upgrade(&withdrawn, ""),
            upgrade(&open, "third.example"),
        ])
        .unwrap();
    assert_eq!(
        found,
        [true, true, false],
        "a row waits for the log that closes it, which would undo the upgrade"
    );
    assert_eq!(domain_of(22).as_deref(), Some("second.example"));
    assert_eq!(domain_of(23).as_deref(), Some(""));
    assert_eq!(domain_of(21).as_deref(), Some("second.example (inferred)"));

    // The closing log arrives with the name the connection closed with, and
    // then the upgrade is taken.
    store
        .insert_connection_logs(&[NewConnectionLog {
            is_close: true,
            ..later("second.example (inferred)", false)
        }])
        .unwrap();
    let found = store
        .upgrade_connection_domains(&[upgrade(&open, "third.example")])
        .unwrap();
    assert_eq!(found, [true]);
    assert_eq!(domain_of(21).as_deref(), Some("third.example"));
}

#[test]
fn late_attribution_moves_unknown_connection_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let unknown = NewConnectionLog {
        src_port: 12_345,
        country_code: "US".to_owned(),
        isp: "Example ISP".to_owned(),
        blocklist_names: "hagezi_light".to_owned(),
        conn_id: 5,
        conn_pid: 7100,
        ..test_log(base)
    };
    store
        .insert_connection_logs(std::slice::from_ref(&unknown))
        .expect("insert unknown flow");

    store
        .reattribute_connection_logs(&[ConnectionLogAttribution {
            from_app_id: 1,
            to_app_id: 2,
            conn_id: 5,
            conn_pid: 7100,
            conn_start: base,
        }])
        .expect("reattribute");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].app_id, 2);
    assert_eq!(page.logs[0].bytes_sent, 1024);
    assert_eq!(page.logs[0].bytes_received, 4096);
    assert_eq!(page.logs[0].blocklist_names, "hagezi_light");
}

#[test]
fn a_version_update_keeps_each_records_own_path() {
    let (_file, store) = temp_store();
    let first_seen = datetime!(2026-03-01 00:00:00 UTC);
    let moved_at = datetime!(2026-03-02 00:00:00 UTC);
    let first_path = r"C:\Apps\App-1.0\App.exe";
    let second_path = r"C:\Apps\App-2.0\App.exe";

    let app_id = store
        .record_application_sighting("App.exe", first_path, true, first_seen)
        .expect("first version")
        .app_id;
    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id,
            app_path: first_path.to_owned(),
            conn_id: 1,
            ..close_test_log(first_seen)
        }])
        .expect("first record");

    let updated = store
        .record_application_sighting("App.exe", second_path, true, moved_at)
        .expect("second version");
    assert_eq!(updated.app_id, app_id);
    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id,
            app_path: second_path.to_owned(),
            conn_id: 2,
            ..close_test_log(moved_at)
        }])
        .expect("second record");

    // Each record keeps the version it ran from, under the one application.
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs");
    let mut paths: Vec<&str> = page.logs.iter().map(|log| log.app_path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, vec![first_path, second_path]);

    // The application row and its summary still report the current install.
    assert_eq!(
        store.get_application(app_id).expect("application").app_path,
        second_path
    );
    let summaries = store
        .query_application_log_summaries(&crate::models::ApplicationLogSummaryQuery::default())
        .expect("summaries");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].app_path, second_path);
}

#[test]
fn late_attribution_adopts_the_resolved_applications_path() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let placeholder = store
        .record_application_sighting("unknown.exe", "Unknown (No Owner)", true, base)
        .expect("placeholder row")
        .app_id;
    let real = store
        .record_application_sighting("Real.exe", r"C:\Apps\Real.exe", true, base)
        .expect("real row")
        .app_id;
    assert_ne!(placeholder, real);

    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id: placeholder,
            app_path: "Unknown (No Owner)".to_owned(),
            conn_id: 7,
            conn_pid: 7200,
            ..close_test_log(base)
        }])
        .expect("insert placeholder flow");

    store
        .reattribute_connection_logs(&[ConnectionLogAttribution {
            from_app_id: placeholder,
            to_app_id: real,
            conn_id: 7,
            conn_pid: 7200,
            conn_start: base,
        }])
        .expect("reattribute");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].app_id, real);
    assert_eq!(page.logs[0].app_path, r"C:\Apps\Real.exe");
}

#[test]
fn late_attribution_repoints_only_the_matching_connection() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let unknown = NewConnectionLog {
        src_port: 12_345,
        dst_domain: String::new(),
        blocklist_names: "hagezi_light".to_owned(),
        conn_id: 5,
        conn_pid: 7100,
        ..test_log(base)
    };
    let resolved = NewConnectionLog {
        is_close: false,
        app_id: 2,
        dst_domain: "example.com".to_owned(),
        bytes_sent: 512,
        bytes_received: 256,
        last_seen: base + time::Duration::seconds(30),
        country_code: "US".to_owned(),
        isp: "Example ISP".to_owned(),
        blocklist_names: String::new(),
        conn_id: 6,
        ..unknown.clone()
    };
    store
        .insert_connection_logs(&[unknown.clone(), resolved])
        .expect("insert both rows");

    store
        .reattribute_connection_logs(&[ConnectionLogAttribution {
            from_app_id: 1,
            to_app_id: 2,
            conn_id: 5,
            conn_pid: 7100,
            conn_start: base,
        }])
        .expect("reattribute one connection");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    // Each connection keeps its own row and byte totals; only the
    // re-attributed connection changes owner.
    assert_eq!(page.total_count, 2);
    let mut by_conn: Vec<(i64, i32, i64, i64)> = page
        .logs
        .iter()
        .map(|log| (log.conn_id, log.app_id, log.bytes_sent, log.bytes_received))
        .collect();
    by_conn.sort_unstable();
    assert_eq!(by_conn, vec![(5, 2, 1024, 4096), (6, 2, 512, 256)]);
    assert!(page.logs.iter().any(|log| log.dst_domain == "example.com"));
    assert!(
        page.logs
            .iter()
            .any(|log| log.blocklist_names == "hagezi_light")
    );
}
