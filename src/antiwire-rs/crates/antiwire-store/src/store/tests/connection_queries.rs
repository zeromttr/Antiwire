use time::macros::datetime;

use super::*;
use crate::models::{Application, ConnectionLogQuery, NewConnectionLog, to_unix_nanos};

#[test]
fn connection_log_batch_insert_and_paginated_query() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    let logs = vec![
        NewConnectionLog {
            country_code: "US".to_owned(),
            isp: "Example ISP".to_owned(),
            ..test_log(base)
        },
        NewConnectionLog {
            app_id: 2,
            protocol: "UDP".to_owned(),
            src_ip: "10.0.0.2".to_owned(),
            src_port: 53,
            dst_ip: "1.1.1.1".to_owned(),
            dst_port: 53,
            dst_domain: String::new(),
            bytes_sent: 128,
            bytes_received: 64,
            action_taken: "BLOCKED".to_owned(),
            last_seen: base + time::Duration::seconds(5),
            ..test_log(base)
        },
    ];

    store
        .insert_connection_logs(&logs)
        .expect("batch insert logs");

    let page = store
        .query_connection_logs(&ConnectionLogQuery {
            limit: 1,
            sort_descending: true,
            ..ConnectionLogQuery::default()
        })
        .expect("query logs");

    assert_eq!(page.total_count, 2);
    assert_eq!(page.blocked_count, 1);
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].action_taken, "BLOCKED");

    let allowed = store
        .query_connection_logs(&ConnectionLogQuery {
            action_filter: Some("Allowed".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("allowed filter");
    assert_eq!(allowed.total_count, 1);
    assert_eq!(allowed.logs[0].action_taken, "ALLOWED");
}

#[test]
fn connection_log_query_filters_by_application_name() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let chrome_id = store
        .upsert_application(&Application {
            id: 0,
            app_path: "C:\\Chrome\\chrome.exe".to_owned(),
            app_name: "chrome.exe".to_owned(),
            signature_fingerprint: String::new(),
            first_seen: base,
        })
        .expect("chrome app");
    let firefox_id = store
        .upsert_application(&Application {
            id: 0,
            app_path: "C:\\Firefox\\firefox.exe".to_owned(),
            app_name: "firefox.exe".to_owned(),
            signature_fingerprint: String::new(),
            first_seen: base,
        })
        .expect("firefox app");

    store
        .insert_connection_logs(&[
            NewConnectionLog {
                app_id: chrome_id,
                country_code: "US".to_owned(),
                ..test_log(base)
            },
            NewConnectionLog {
                app_id: firefox_id,
                src_ip: "10.0.0.2".to_owned(),
                src_port: 54321,
                dst_ip: "93.184.216.35".to_owned(),
                dst_domain: "mozilla.org".to_owned(),
                bytes_sent: 512,
                bytes_received: 256,
                ..test_log(base)
            },
        ])
        .expect("insert logs");

    let chrome_only = store
        .query_connection_logs(&ConnectionLogQuery {
            app_name: Some("chrome.exe".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("chrome filter");

    assert_eq!(chrome_only.total_count, 1);
    assert_eq!(chrome_only.logs.len(), 1);
    assert_eq!(chrome_only.logs[0].app_id, chrome_id);
    assert_eq!(chrome_only.logs[0].dst_domain, "example.com");
}

#[test]
fn connection_log_query_filters_by_application_id_within_shared_name() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let log_for = |app_id: i32, dst_ip: &str| NewConnectionLog {
        app_id,
        dst_ip: dst_ip.to_owned(),
        dst_domain: String::new(),
        bytes_sent: 10,
        bytes_received: 10,
        ..test_log(base)
    };

    // One name at two install paths forks two application rows by design.
    let first_id = store
        .upsert_application(&Application {
            id: 0,
            app_path: "C:\\Apps\\v1\\tool.exe".to_owned(),
            app_name: "tool.exe".to_owned(),
            signature_fingerprint: String::new(),
            first_seen: base,
        })
        .expect("first path");
    let second_id = store
        .upsert_application(&Application {
            id: 0,
            app_path: "C:\\Apps\\v2\\tool.exe".to_owned(),
            app_name: "tool.exe".to_owned(),
            signature_fingerprint: String::new(),
            first_seen: base,
        })
        .expect("second path");
    assert_ne!(first_id, second_id, "each path keeps its own row");

    store
        .insert_connection_logs(&[
            log_for(first_id, "93.184.216.34"),
            log_for(second_id, "93.184.216.35"),
        ])
        .expect("insert logs");

    // Name-only (legacy) matches both install paths.
    let both = store
        .query_connection_logs(&ConnectionLogQuery {
            app_name: Some("tool.exe".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("name filter");
    assert_eq!(both.total_count, 2);

    // An exact id narrows the name match to one install path.
    let exact = store
        .query_connection_logs(&ConnectionLogQuery {
            app_name: Some("tool.exe".to_owned()),
            app_id: Some(second_id),
            ..ConnectionLogQuery::default()
        })
        .expect("id filter");
    assert_eq!(exact.total_count, 1);
    assert_eq!(exact.logs[0].app_id, second_id);

    // A non-positive id preserves the legacy name-only match for older clients.
    let legacy = store
        .query_connection_logs(&ConnectionLogQuery {
            app_name: Some("tool.exe".to_owned()),
            app_id: Some(0),
            ..ConnectionLogQuery::default()
        })
        .expect("zero id filter");
    assert_eq!(legacy.total_count, 2);

    // Summaries still report one row per install path, each carrying its id
    // so the UI can select exactly the row whose count it shows.
    let summaries = store
        .query_application_log_summaries(&crate::models::ApplicationLogSummaryQuery::default())
        .expect("summaries");
    assert_eq!(summaries.len(), 2);
    for summary in &summaries {
        assert_eq!(summary.connection_count, 1);
        assert!(summary.app_id == first_id || summary.app_id == second_id);
    }
}

#[test]
fn connection_log_query_orders_globally_by_bytes_received() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    for (index, bytes_received) in [(1_i32, 100_i64), (2, 900), (3, 500)] {
        store
            .insert_connection_logs(&[NewConnectionLog {
                app_id: index,
                src_ip: format!("10.0.0.{index}"),
                src_port: 40_000 + index,
                dst_ip: format!("93.184.216.{index}"),
                dst_domain: format!("host{index}.example"),
                bytes_sent: 10,
                bytes_received,
                ..test_log(base + time::Duration::seconds(i64::from(index)))
            }])
            .expect("insert log");
    }

    let page_one = store
        .query_connection_logs(&ConnectionLogQuery {
            limit: 2,
            order_by: Some("bytes_received".to_owned()),
            sort_descending: true,
            ..ConnectionLogQuery::default()
        })
        .expect("page one");
    assert_eq!(page_one.total_count, 3);
    assert_eq!(page_one.logs.len(), 2);
    assert_eq!(page_one.logs[0].bytes_received, 900);
    assert_eq!(page_one.logs[1].bytes_received, 500);

    let page_two = store
        .query_connection_logs(&ConnectionLogQuery {
            limit: 2,
            offset: 2,
            order_by: Some("bytes_received".to_owned()),
            sort_descending: true,
            ..ConnectionLogQuery::default()
        })
        .expect("page two");
    assert_eq!(page_two.logs.len(), 1);
    assert_eq!(page_two.logs[0].bytes_received, 100);
}

#[test]
fn connection_log_query_filters_by_protocol() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    store
        .insert_connection_logs(&[
            test_log(base),
            NewConnectionLog {
                app_id: 2,
                protocol: "UDP".to_owned(),
                src_ip: "10.0.0.2".to_owned(),
                src_port: 53,
                dst_ip: "1.1.1.1".to_owned(),
                dst_port: 53,
                dst_domain: String::new(),
                bytes_sent: 128,
                bytes_received: 64,
                ..test_log(base)
            },
        ])
        .expect("insert logs");

    let udp_only = store
        .query_connection_logs(&ConnectionLogQuery {
            protocol_filter: Some("UDP".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("udp filter");

    assert_eq!(udp_only.total_count, 1);
    assert_eq!(udp_only.logs[0].protocol, "UDP");
}

#[test]
fn connection_log_query_filters_by_country_code() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    store
        .insert_connection_logs(&[
            NewConnectionLog {
                src_port: 12_345,
                country_code: "US".to_owned(),
                ..test_log(base)
            },
            NewConnectionLog {
                src_port: 12_346,
                dst_ip: "198.51.100.1".to_owned(),
                dst_domain: "other.example".to_owned(),
                bytes_sent: 512,
                bytes_received: 256,
                country_code: "PR".to_owned(),
                ..test_log(base)
            },
            NewConnectionLog {
                src_port: 12_347,
                dst_ip: "203.0.113.1".to_owned(),
                dst_domain: "nl.example".to_owned(),
                bytes_sent: 256,
                bytes_received: 128,
                country_code: "NL".to_owned(),
                ..test_log(base)
            },
        ])
        .expect("insert logs");

    let us_only = store
        .query_connection_logs(&ConnectionLogQuery {
            country_code: Some("US".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("us filter");

    assert_eq!(us_only.total_count, 2);
    assert!(
        us_only
            .logs
            .iter()
            .all(|log| log.country_code == "US" || log.country_code == "PR")
    );

    let nl_only = store
        .query_connection_logs(&ConnectionLogQuery {
            country_code: Some("NL".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("nl filter");

    assert_eq!(nl_only.total_count, 1);
    assert_eq!(nl_only.logs[0].country_code, "NL");

    // Host matches the domain case-insensitively, or the exact IP.
    for (host, country) in [("Other.Example", "PR"), ("203.0.113.1", "NL")] {
        let result = store
            .query_connection_logs(&ConnectionLogQuery {
                host: Some(host.to_owned()),
                ..ConnectionLogQuery::default()
            })
            .expect("host filter");
        assert_eq!(result.total_count, 1, "{host}");
        assert_eq!(result.logs[0].country_code, country, "{host}");
    }

    // Filters stack: port 443 and the US group together.
    let stacked = store
        .query_connection_logs(&ConnectionLogQuery {
            port: Some(443),
            country_code: Some("US".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("stacked filters");
    assert_eq!(stacked.total_count, 2);

    let wrong_port = store
        .query_connection_logs(&ConnectionLogQuery {
            port: Some(80),
            ..ConnectionLogQuery::default()
        })
        .expect("port filter");
    assert_eq!(wrong_port.total_count, 0);
}

#[test]
fn country_statistics_include_entire_history_and_normalize_codes() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let make_log = |country: &str, last_seen| NewConnectionLog {
        src_port: 12_345,
        bytes_sent: 0,
        bytes_received: 0,
        last_seen,
        country_code: country.to_owned(),
        ..test_log(base)
    };
    let mut logs: Vec<_> = [
        "IN", " us ", "DE", "GB", "FR", "CA", "AU", "JP", "", "  ", "OTHER", "-", "—",
    ]
    .iter()
    .map(|country| make_log(country, base))
    .collect();
    logs.extend((0..301).map(|_| make_log("US", base + time::Duration::days(1))));
    store.insert_connection_logs(&logs).expect("insert history");

    let sample = store
        .query_connection_logs(&ConnectionLogQuery {
            limit: 300,
            ..ConnectionLogQuery::default()
        })
        .expect("recent sample");
    assert!(sample.logs.iter().all(|log| log.country_code == "US"));

    let statistics = store
        .query_country_statistics()
        .expect("country statistics");
    assert_eq!(statistics.total_count, 314);
    assert_eq!(statistics.unknown_count, 5);
    assert_eq!(statistics.country_counts.len(), 8);
    assert_eq!(statistics.country_counts["US"], 302);
    assert_eq!(statistics.country_counts["IN"], 1);
    assert_eq!(statistics.country_counts.values().sum::<u64>(), 309);
}

#[test]
fn country_statistics_are_empty_for_an_empty_database() {
    let (_file, store) = temp_store();
    let statistics = store
        .query_country_statistics()
        .expect("country statistics");
    assert_eq!(statistics.total_count, 0);
    assert_eq!(statistics.unknown_count, 0);
    assert!(statistics.country_counts.is_empty());
}

#[test]
fn partially_specified_time_windows_filter_returned_rows() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);

    let log = |dst_port: i32, timestamp, last_seen| NewConnectionLog {
        dst_port,
        dst_domain: format!("host-{dst_port}"),
        bytes_sent: 10,
        bytes_received: 10,
        last_seen,
        ..test_log(timestamp)
    };
    // "flow-started-early" began before any window but was last seen
    // during the late one, so a start-only window must still match it
    // through `last_seen`.
    store
        .insert_connection_logs(&[
            log(1, base, base),
            log(
                2,
                base + time::Duration::minutes(10),
                base + time::Duration::minutes(10),
            ),
            log(
                3,
                base + time::Duration::minutes(20),
                base + time::Duration::minutes(20),
            ),
            log(4, base, base + time::Duration::minutes(20)),
        ])
        .expect("insert logs");

    let domains = |page: crate::models::ConnectionLogPage| {
        let mut domains: Vec<String> = page
            .logs
            .iter()
            .map(|entry| entry.dst_domain.clone())
            .collect();
        domains.sort();
        domains
    };

    // Start-only: rows at or after the window start, on either column.
    let start_only = store
        .query_connection_logs(&ConnectionLogQuery {
            time_window_start: Some(base + time::Duration::minutes(5)),
            ..ConnectionLogQuery::default()
        })
        .expect("start-only window");
    assert_eq!(
        domains(start_only),
        vec!["host-2", "host-3", "host-4"],
        "start-only must exclude rows entirely before the window"
    );

    // End-only: rows before the window end, on either column.
    let end_only = store
        .query_connection_logs(&ConnectionLogQuery {
            time_window_end: Some(base + time::Duration::minutes(15)),
            ..ConnectionLogQuery::default()
        })
        .expect("end-only window");
    assert_eq!(
        domains(end_only),
        vec!["host-1", "host-2", "host-4"],
        "end-only must exclude rows entirely at or after the window"
    );

    // A set bound overrides `time_filter_seconds` even when partially
    // specified; otherwise the rolling filter would silently narrow the
    // request to the last hour and return nothing.
    let start_only_with_rolling_filter = store
        .query_connection_logs(&ConnectionLogQuery {
            time_filter_seconds: 3_600,
            time_window_start: Some(base + time::Duration::minutes(5)),
            ..ConnectionLogQuery::default()
        })
        .expect("start-only window with rolling filter");
    assert_eq!(start_only_with_rolling_filter.total_count, 3);

    // The prefixed summary queries share the window helper; verify the
    // same partial window reaches them.
    let summaries = store
        .query_application_log_summaries(&crate::models::ApplicationLogSummaryQuery {
            time_window_start: Some(base + time::Duration::minutes(5)),
            ..crate::models::ApplicationLogSummaryQuery::default()
        })
        .expect("start-only summary window");
    let total: u64 = summaries
        .iter()
        .map(|summary| summary.connection_count)
        .sum();
    assert_eq!(total, 3);
}

#[test]
fn history_uses_exact_subsecond_filter_and_retention_boundaries() {
    let (_file, store) = temp_store();
    let raw = [
        "2026-10-16T00:00:05Z",
        "2026-10-16T00:00:05.000000001Z",
        "2026-10-16T00:00:05.5Z",
    ];
    for text in raw {
        store
            .db
            .execute(
                "INSERT INTO connection_logs(timestamp,last_seen) VALUES (?1,?1)",
                [to_unix_nanos(parse_timestamp(text).unwrap())],
            )
            .unwrap();
    }
    let start = parse_timestamp(raw[0]).unwrap();
    let end = parse_timestamp(raw[2]).unwrap();

    let page = store
        .query_connection_logs(&ConnectionLogQuery {
            time_window_start: Some(start),
            time_window_end: Some(end),
            order_by: Some("timestamp".to_owned()),
            sort_descending: false,
            ..ConnectionLogQuery::default()
        })
        .unwrap();
    assert_eq!(page.total_count, 2);
    assert_eq!(
        page.logs
            .iter()
            .map(|row| row.timestamp)
            .collect::<Vec<OffsetDateTime>>(),
        [start, start + time::Duration::nanoseconds(1)]
    );

    assert_eq!(store.purge_connection_logs_before(Some(end)).unwrap(), 2);
    assert_eq!(
        store
            .query_connection_logs(&ConnectionLogQuery::default())
            .unwrap()
            .logs[0]
            .timestamp,
        end
    );
}

#[test]
fn connection_log_conn_lookup_uses_the_identity_index() {
    let (_file, store) = temp_store();
    // Mirrors the lookup in `insert_connection_logs`: the identity triple
    // must resolve through the composite identity index rather than scanning
    // the table.
    let plan: Vec<String> = store
        .db
        .query_map(
            "EXPLAIN QUERY PLAN
             SELECT id, dst_domain, conn_id, conn_pid, timestamp FROM connection_logs
              WHERE (conn_id, conn_pid, timestamp) IN ((1, 2, 3))",
            [],
            |row| row.get::<_, String>(3),
        )
        .expect("query plan");
    assert!(
        plan.iter()
            .any(|detail| detail.contains("idx_connection_logs_conn_identity")),
        "conn lookup must use the identity index: {plan:?}"
    );
}

fn query_plan(store: &Store, sql: &str) -> Vec<String> {
    store
        .db
        .query_map(&format!("EXPLAIN QUERY PLAN {sql}"), [], |row| {
            row.get::<_, String>(3)
        })
        .expect("query plan")
}

#[test]
fn dropped_indexes_leave_every_filter_on_an_index() {
    let (_file, store) = temp_store();
    let indexes: Vec<String> = store
        .db
        .query_map(
            "SELECT name FROM sqlite_master WHERE type = 'index'",
            [],
            |row| row.get(0),
        )
        .expect("indexes");
    for dropped in [
        "idx_connection_logs_bytes_sent",
        "idx_connection_logs_bytes_received",
        "idx_connection_logs_protocol",
        "idx_connection_logs_action_taken",
        "idx_activity_buckets_start",
        "idx_connection_logs_flow_key",
        "idx_connection_logs_dst_ip",
        "idx_connection_logs_dst_domain",
        "idx_connection_logs_action_taken_lower",
    ] {
        assert!(!indexes.iter().any(|name| name == dropped), "{dropped}");
    }

    for (sql, index) in [
        (
            "SELECT id FROM connection_logs WHERE timestamp >= 1
              ORDER BY bytes_sent DESC LIMIT 50",
            "idx_connection_logs_timestamp",
        ),
        (
            "SELECT id FROM connection_logs WHERE timestamp >= 1
              ORDER BY dst_domain DESC LIMIT 50",
            "idx_connection_logs_timestamp",
        ),
        (
            "SELECT bucket_start FROM activity_buckets
              WHERE bucket_start >= '2030-01-01' AND bucket_start < '2030-02-01'
              ORDER BY bucket_start DESC",
            "sqlite_autoindex_activity_buckets_1",
        ),
    ] {
        let plan = query_plan(&store, sql);
        assert!(
            plan.iter().any(|detail| detail.contains(index)),
            "{sql} must use {index}: {plan:?}"
        );
    }
}
