use std::sync::{Arc, Barrier};

use tempfile::NamedTempFile;
use time::macros::datetime;

use super::*;
use crate::models::{ConnectionLogQuery, DnsBlock, NewConnectionLog, activity_bucket_start};

/// The time filters read one end of a connection each, so a clock that steps
/// back while it is open must not leave its end before its start.
#[test]
fn a_connection_never_ends_before_it_started() {
    let (_file, store) = temp_store();
    let start = datetime!(2026-02-01 10:00:00 UTC);
    let stepped_back = NewConnectionLog {
        last_seen: start - time::Duration::hours(1),
        ..close_test_log(start)
    };
    let ends = || {
        let page = store
            .query_connection_logs(&ConnectionLogQuery {
                time_window_start: Some(start),
                time_window_end: Some(start + time::Duration::seconds(1)),
                ..ConnectionLogQuery::default()
            })
            .expect("window");
        page.logs
            .iter()
            .map(|log| (log.last_seen, log.closed_at))
            .collect::<Vec<_>>()
    };

    store
        .insert_connection_logs(std::slice::from_ref(&stepped_back))
        .expect("insert");
    assert_eq!(ends(), [(start, None)]);
    store
        .insert_connection_logs(&[NewConnectionLog {
            is_close: true,
            ..stepped_back
        }])
        .expect("update and close");
    assert_eq!(ends(), [(start, Some(start))]);
}

#[test]
fn connection_log_upsert_accumulates_one_connection_and_splits_another() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    let first = NewConnectionLog {
        country_code: "US".to_owned(),
        isp: "Example ISP".to_owned(),
        conn_id: 11,
        conn_pid: 7100,
        ..test_log(base)
    };
    let second = NewConnectionLog {
        is_close: false,
        bytes_sent: 512,
        bytes_received: 256,
        action_taken: "BLOCKED".to_owned(),
        last_seen: base + time::Duration::seconds(30),
        blocklist_names: "hagezi_light".to_owned(),
        ..first.clone()
    };

    store
        .insert_connection_logs(&[first.clone(), second])
        .expect("insert logs");

    // Same connection, two flushes: traffic accumulates onto its row.
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].conn_id, 11);
    assert_eq!(page.logs[0].bytes_sent, 1536);
    assert_eq!(page.logs[0].bytes_received, 4352);
    assert_eq!(page.logs[0].last_seen, base + time::Duration::seconds(30));
    assert_eq!(page.logs[0].action_taken, "BLOCKED");
    assert_eq!(page.logs[0].blocklist_names, "hagezi_light");

    // A later flush for the same connection keeps accumulating.
    let later = NewConnectionLog {
        is_close: false,
        bytes_sent: 1,
        bytes_received: 2,
        action_taken: "BLOCKED".to_owned(),
        last_seen: base + time::Duration::seconds(60),
        blocklist_names: "hagezi_tif".to_owned(),
        ..first.clone()
    };
    store
        .insert_connection_logs(&[later])
        .expect("insert later flush");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query accumulated log");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].bytes_sent, 1537);
    assert_eq!(page.logs[0].bytes_received, 4354);
    assert_eq!(page.logs[0].blocklist_names, "hagezi_tif");

    // The same tuple from a *different* connection starts its own row,
    // so rewind can tell the two apart.
    let other_connection = NewConnectionLog {
        is_close: false,
        timestamp: base + time::Duration::hours(1),
        last_seen: base + time::Duration::hours(1),
        bytes_sent: 7,
        bytes_received: 9,
        action_taken: "ALLOWED".to_owned(),
        blocklist_names: String::new(),
        conn_id: 12,
        ..first.clone()
    };
    store
        .insert_connection_logs(&[other_connection])
        .expect("insert other connection");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query both connections");
    assert_eq!(page.total_count, 2);
    let mut by_conn: Vec<(i64, i64, i64)> = page
        .logs
        .iter()
        .map(|log| (log.conn_id, log.bytes_sent, log.bytes_received))
        .collect();
    by_conn.sort_unstable();
    assert_eq!(by_conn, vec![(11, 1537, 4354), (12, 7, 9)]);
}

#[test]
fn close_marker_records_close_time_and_freezes_the_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    store
        .insert_connection_logs(std::slice::from_ref(&close_test_log(base)))
        .expect("insert connection");

    let closed_at = base + time::Duration::seconds(30);
    let close = NewConnectionLog {
        bytes_sent: 0,
        bytes_received: 0,
        last_seen: closed_at,
        is_close: true,
        ..close_test_log(base)
    };
    store
        .insert_connection_logs(std::slice::from_ref(&close))
        .expect("record close");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query closed row");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].bytes_sent, 1024);
    assert_eq!(page.logs[0].bytes_received, 4096);
    assert_eq!(page.logs[0].closed_at, Some(closed_at));

    // A repeated close never moves the recorded end time.
    let again = NewConnectionLog {
        last_seen: closed_at + time::Duration::seconds(30),
        ..close
    };
    store
        .insert_connection_logs(std::slice::from_ref(&again))
        .expect("repeat close");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query after repeat close");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].closed_at, Some(closed_at));
}

#[test]
fn active_connection_status_requires_current_session_evidence() {
    let (file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let live = close_test_log(base);
    store
        .insert_connection_logs(std::slice::from_ref(&live))
        .expect("open");
    let rows = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    assert!(rows.logs[0].is_active);
    assert!(rows.logs[0].closed_at.is_none());
    drop(store);
    let store = Store::open(file.path()).expect("restart");
    let rows = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query history");
    assert!(
        !rows.logs[0].is_active,
        "an unclosed historical row is not proof of liveness"
    );
    let close = NewConnectionLog {
        is_close: true,
        ..live
    };
    store.insert_connection_logs(&[close]).expect("close");
    let rows = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query closed");
    assert!(!rows.logs[0].is_active);
    assert!(rows.logs[0].closed_at.is_some());
}

#[test]
fn flush_after_close_starts_a_new_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let first = close_test_log(base);
    store
        .insert_connection_logs(std::slice::from_ref(&first))
        .expect("insert connection");

    let closed_at = base + time::Duration::seconds(30);
    store
        .insert_connection_logs(&[NewConnectionLog {
            bytes_sent: 0,
            bytes_received: 0,
            last_seen: closed_at,
            is_close: true,
            ..first.clone()
        }])
        .expect("record close");

    // Traffic arriving after the close (reordered events, a late flush)
    // must not rewrite the finished connection.
    let late = NewConnectionLog {
        bytes_sent: 100,
        bytes_received: 200,
        last_seen: base + time::Duration::seconds(90),
        ..first
    };
    store
        .insert_connection_logs(std::slice::from_ref(&late))
        .expect("late flush");
    store
        .db
        .execute("PRAGMA reverse_unordered_selects = ON", [])
        .unwrap();
    for _ in 0..3 {
        store
            .insert_connection_logs(std::slice::from_ref(&late))
            .expect("subsequent late flush");
    }

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query both rows");
    assert_eq!(page.total_count, 2);
    let mut rows: Vec<(i64, i64, Option<OffsetDateTime>)> = page
        .logs
        .iter()
        .map(|log| (log.bytes_sent, log.bytes_received, log.closed_at))
        .collect();
    rows.sort_unstable();
    assert_eq!(rows, vec![(400, 800, None), (1024, 4096, Some(closed_at))]);
}

#[test]
fn close_of_unknown_connection_inserts_born_closed_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let close = NewConnectionLog {
        last_seen: base + time::Duration::seconds(5),
        is_close: true,
        ..close_test_log(base)
    };
    store
        .insert_connection_logs(std::slice::from_ref(&close))
        .expect("insert born-closed row");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].bytes_sent, 1024);
    assert_eq!(
        page.logs[0].closed_at,
        Some(base + time::Duration::seconds(5))
    );
}

#[test]
fn relaunched_session_id_does_not_adopt_the_old_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let first = NewConnectionLog {
        conn_id: 11,
        conn_pid: 7100,
        ..test_log(base)
    };
    store
        .insert_connection_logs(std::slice::from_ref(&first))
        .expect("insert original connection");

    // A relaunched daemon reusing the session id must not adopt the old
    // row: same conn_id but a different pid and start inserts fresh.
    let restarted = NewConnectionLog {
        is_close: false,
        timestamp: base + time::Duration::days(1),
        last_seen: base + time::Duration::days(1),
        bytes_sent: 3,
        bytes_received: 4,
        conn_pid: 7200,
        ..first.clone()
    };
    store
        .insert_connection_logs(&[restarted])
        .expect("insert restarted connection");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query after restart");
    assert_eq!(page.total_count, 2);
    let mut by_conn: Vec<(i64, i32, i64, i64)> = page
        .logs
        .iter()
        .map(|log| {
            (
                log.conn_id,
                log.conn_pid,
                log.bytes_sent,
                log.bytes_received,
            )
        })
        .collect();
    by_conn.sort_unstable();
    assert_eq!(by_conn, vec![(11, 7100, 1024, 4096), (11, 7200, 3, 4)]);
}

#[test]
fn dns_batch_rolls_back_history_and_activity_together() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    store.db.execute("CREATE TRIGGER reject_activity BEFORE INSERT ON activity_buckets BEGIN SELECT RAISE(ABORT, 'test failure'); END", []).unwrap();
    let rows = vec![
        DnsBlock {
            app_id: 1,
            app_path: String::new(),
            domain: "ads.example".to_owned(),
            timestamp: now,
            blocklist_names: String::new(),
        };
        256
    ];
    assert!(store.insert_dns_block_logs(&rows).is_err());
    assert_eq!(
        store
            .query_connection_logs(&ConnectionLogQuery::default())
            .unwrap()
            .total_count,
        0
    );
    let sightings: i64 = store
        .db
        .query_row("SELECT COUNT(*) FROM seen_domains", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sightings, 0);
    store
        .db
        .execute("DROP TRIGGER reject_activity", [])
        .unwrap();
    let first_sightings = store.insert_dns_block_logs(&rows).unwrap();
    assert_eq!(first_sightings.iter().filter(|&&first| first).count(), 1);
    assert_eq!(
        store
            .query_connection_logs(&ConnectionLogQuery::default())
            .unwrap()
            .total_count,
        256
    );
}

#[test]
fn dns_block_log_appends_each_block_as_its_own_row() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    store
        .insert_dns_block_log(
            1,
            r"C:\Apps\browser.exe",
            "ads.example",
            now,
            "hagezi_light",
        )
        .expect("insert dns block");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].closed_at, Some(now));
    assert_eq!(page.logs[0].protocol, "DNS");
    assert_eq!(page.logs[0].dst_domain, "ads.example");
    assert_eq!(page.logs[0].app_path, r"C:\Apps\browser.exe");
    assert_eq!(page.logs[0].blocklist_names, "hagezi_light");

    let later = now + time::Duration::seconds(30);
    store
        .insert_dns_block_log(
            1,
            r"C:\Apps\browser.exe",
            "ads.example",
            later,
            "hagezi_light\nhagezi_tif",
        )
        .expect("second block is a new row");
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query after second block");
    assert_eq!(page.total_count, 2);

    store
        .insert_dns_block_log(
            1,
            r"C:\Apps\browser.exe",
            "ads.example",
            later + time::Duration::seconds(30),
            "",
        )
        .expect("third block is a new row");
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query after third block");
    assert_eq!(page.total_count, 3);
    // Each block keeps the attribution it was recorded with.
    let mut names: Vec<&str> = page
        .logs
        .iter()
        .map(|log| log.blocklist_names.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["", "hagezi_light", "hagezi_light\nhagezi_tif"]);
}

/// `insert_connection_logs` must hold the connection lock for its whole
/// transaction.
///
/// It used to drive `BEGIN IMMEDIATE`/`COMMIT` through helpers that take the
/// lock per statement, so another thread writing in between either had its write
/// swallowed into this transaction or — if it opened its own — failed with
/// "cannot start a transaction within a transaction". Both threads here hammer
/// the store concurrently; a single error from either side is the regression.
#[test]
fn concurrent_writes_are_not_swallowed_by_a_batch_insert() {
    const ROUNDS: usize = 60;
    const BATCH: usize = 200;

    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store = Arc::new(Store::open(file.path()).expect("open"));

    let barrier = Arc::new(Barrier::new(2));
    let sighting_store = Arc::clone(&store);
    let sighting_barrier = Arc::clone(&barrier);

    // A transaction, standing in for the DNS block recorder
    // resolving an application while a flow flush is in progress.
    let sightings = std::thread::spawn(move || {
        sighting_barrier.wait();
        let mut failures = Vec::new();
        for round in 0..ROUNDS {
            if let Err(error) = sighting_store.record_application_sighting(
                &format!("app{round}.exe"),
                &format!(r"C:\apps\app{round}.exe"),
                true,
                datetime!(2026-01-01 00:00:00 UTC),
            ) {
                failures.push(error.to_string());
            }
        }
        failures
    });

    barrier.wait();
    let mut insert_failures = Vec::new();
    for round in 0..ROUNDS {
        let logs: Vec<NewConnectionLog> = (0..BATCH)
            .map(|index| sample_log(round * BATCH + index))
            .collect();
        if let Err(error) = store.insert_connection_logs(&logs) {
            insert_failures.push(error.to_string());
        }
    }

    let sighting_failures = sightings.join().expect("sighting thread");
    assert!(
        sighting_failures.is_empty(),
        "concurrent transactional writes must not fail: {sighting_failures:?}"
    );
    assert!(
        insert_failures.is_empty(),
        "batch inserts must not fail: {insert_failures:?}"
    );

    // Every sighting is durable, not rolled back with someone else's batch.
    assert_eq!(
        store.list_applications().expect("applications").len(),
        ROUNDS
    );
}

/// Behaviour guard for the per-connection upsert: re-running the same
/// connections must accumulate onto their rows, never fork duplicates.
#[test]
fn repeated_batches_accumulate_onto_the_same_connection_rows() {
    let file = NamedTempFile::with_suffix(".libsql").expect("temp file");
    let store = Store::open(file.path()).expect("open");

    let logs: Vec<NewConnectionLog> = (0..10).map(sample_log).collect();
    store.insert_connection_logs(&logs).expect("first batch");
    store.insert_connection_logs(&logs).expect("second batch");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs");
    assert_eq!(page.total_count, 10, "one row per connection");
    for log in &page.logs {
        assert_eq!(log.bytes_sent, 20, "both batches accumulated");
        assert_eq!(log.bytes_received, 40);
    }
}

#[test]
fn activity_buckets_accumulate_and_purge_with_retention() {
    let (_file, store) = temp_store();
    let bucket_time = datetime!(2026-02-01 10:15:00 UTC);
    let bucket_start = activity_bucket_start(bucket_time);
    store
        .insert_connection_logs(&[NewConnectionLog {
            src_ip: "10.0.0.2".to_owned(),
            src_port: 4444,
            bytes_sent: 5,
            bytes_received: 7,
            updates: 3,
            ..test_log(bucket_time)
        }])
        .expect("insert log");

    let buckets = store
        .query_activity_buckets(bucket_start, bucket_start + time::Duration::minutes(30))
        .expect("query buckets");
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].bucket_start, bucket_start);
    assert_eq!(buckets[0].event_count, 3, "one for each update put off");
    assert_eq!(buckets[0].bytes_sent, 5);
    assert_eq!(buckets[0].bytes_received, 7);

    let buckets_after_purge = |cutoff| {
        store.purge_history_before(cutoff).expect("purge");
        store
            .query_activity_buckets(
                bucket_start - time::Duration::days(1),
                bucket_start + time::Duration::days(1),
            )
            .expect("query after purge")
            .len()
    };
    let bucket_end = bucket_start + time::Duration::minutes(30);
    assert_eq!(
        buckets_after_purge(bucket_end - time::Duration::seconds(1)),
        1,
        "the bucket the cutoff falls in is kept whole"
    );
    assert_eq!(buckets_after_purge(bucket_end), 0);
}
