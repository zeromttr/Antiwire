use rusqlite::{params_from_iter, types::Value};
use time::OffsetDateTime;

use super::filter::{build_log_where_clause, is_blocked_action};
use super::page::{build_log_order_clause, log_counts_sql};
use super::summaries::{application_summaries_sql, blocked_count_sql};
use crate::models::{ApplicationLogSummaryQuery, ConnectionLogQuery, to_unix_nanos};
use crate::store::Store;

fn plan(store: &Store, sql: &str, params: &[Value]) -> String {
    store
        .db
        .query_map(
            &format!("EXPLAIN QUERY PLAN {sql}"),
            params_from_iter(params),
            |row| row.get::<_, String>(3),
        )
        .unwrap()
        .join("; ")
}

/// The dashboard and the Records page repeat these while they are open, so
/// each must read only the rows of its time range.
#[test]
fn recent_history_is_read_through_the_time_indexes() {
    let store = Store::open(":memory:").unwrap();
    let mut params = Vec::new();

    let sql = blocked_count_sql(86_400, &mut params);
    let blocked = plan(&store, &sql, &params);
    assert!(
        blocked.contains("idx_connection_logs_blocked (last_seen>?)"),
        "{blocked}"
    );

    params.clear();
    let query = ApplicationLogSummaryQuery {
        time_filter_seconds: 86_400,
        ..ApplicationLogSummaryQuery::default()
    };
    let sql = application_summaries_sql(&query, &mut params);
    let summaries = plan(&store, &sql, &params);
    assert!(
        summaries.contains("idx_connection_logs_last_seen (last_seen>?)"),
        "{summaries}"
    );

    params.clear();
    let query = ConnectionLogQuery {
        time_filter_seconds: 86_400,
        ..ConnectionLogQuery::default()
    };
    let filter = build_log_where_clause(&query, &mut params);
    let order = build_log_order_clause(&query);
    let page = plan(
        &store,
        &format!("SELECT id FROM connection_logs WHERE {filter} ORDER BY {order} LIMIT 10"),
        &params,
    );
    assert!(
        page.contains("idx_connection_logs_last_seen (last_seen>?)"),
        "{page}"
    );
    assert!(!page.contains("TEMP B-TREE"), "{page}");
}

/// The counts of [`Store::query_connection_logs`], worked out row by row.
fn counts_by_row(store: &Store, query: &ConnectionLogQuery) -> (u64, u64) {
    let nanos = |at: Option<OffsetDateTime>, unset| at.map_or(unset, to_unix_nanos);
    let start = nanos(query.time_window_start, i64::MIN);
    let end = nanos(query.time_window_end, i64::MAX);
    let rows: Vec<(i64, i64, String, u16)> = store
        .db
        .query_map(
            "SELECT timestamp, last_seen, action_taken, dst_port FROM connection_logs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    let mut counts = (0, 0);
    for (opened, seen, action, port) in rows {
        let blocked = is_blocked_action(&action);
        let action_matches = match query.action_filter.as_deref() {
            Some("blocked") => blocked,
            Some("allowed") => !blocked,
            _ => true,
        };
        let port_matches = query.port.is_none_or(|wanted| wanted == port);
        if seen >= start && opened < end && action_matches && port_matches {
            counts.0 += 1;
            counts.1 += u64::from(blocked);
        }
    }
    counts
}

#[test]
fn page_counts_match_the_rows_for_every_time_range_and_action() {
    let store = Store::open(":memory:").unwrap();
    store
        .db
        .execute_batch(
            "INSERT INTO connection_logs (timestamp, last_seen, action_taken, dst_port)
             VALUES (10, 10, 'ALLOWED', 443), (10, 50, 'ALLOWED', 80),
                    (20, 40, 'BLOCKED', 443), (30, 30, 'block', 80),
                    (30, 50, 'BLOCKED', 80), (40, 40, 'ALLOWED', 80);",
        )
        .unwrap();
    let bounds = || {
        [None, Some(10), Some(20), Some(35), Some(40), Some(60)]
            .map(|at| at.map(|at| OffsetDateTime::from_unix_timestamp_nanos(at).unwrap()))
    };
    for time_window_start in bounds() {
        for time_window_end in bounds() {
            for action in [None, Some("all"), Some("allowed"), Some("blocked")] {
                for port in [None, Some(443)] {
                    let query = ConnectionLogQuery {
                        // A window overrides it; without one it reaches back past every row.
                        time_filter_seconds: u32::MAX,
                        time_window_start,
                        time_window_end,
                        action_filter: action.map(str::to_owned),
                        port,
                        ..ConnectionLogQuery::default()
                    };
                    let page = store.query_connection_logs(&query).unwrap();
                    assert_eq!(
                        (page.total_count, page.blocked_count),
                        counts_by_row(&store, &query),
                        "{query:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn page_counts_of_a_time_range_and_an_action_read_no_rows() {
    let store = Store::open(":memory:").unwrap();
    let at = |seconds| Some(OffsetDateTime::from_unix_timestamp(seconds).unwrap());
    let counts_plan = |query: &ConnectionLogQuery| {
        let mut params = Vec::new();
        let filter = build_log_where_clause(query, &mut params);
        plan(&store, &log_counts_sql(query, &filter), &params)
    };
    // The plan does not call a partial index covering, though it reads no
    // rows when the index holds every column the count needs.
    let reads_rows = |steps: &str| {
        steps.split("; ").any(|step| {
            step.contains("connection_logs")
                && !step.contains("COVERING INDEX")
                && !step.contains("idx_connection_logs_blocked")
        })
    };

    for action in [None, Some("allowed"), Some("blocked")] {
        for (start, end) in [(None, None), (at(1), None), (None, at(2)), (at(1), at(2))] {
            let steps = counts_plan(&ConnectionLogQuery {
                time_window_start: start,
                time_window_end: end,
                action_filter: action.map(str::to_owned),
                ..ConnectionLogQuery::default()
            });
            assert!(!reads_rows(&steps), "{action:?} {start:?} {end:?}: {steps}");
        }
    }
}

#[test]
fn all_time_summaries_do_not_read_the_table_in_application_order() {
    let store = Store::open(":memory:").unwrap();
    let mut params = Vec::new();
    let sql = application_summaries_sql(&ApplicationLogSummaryQuery::default(), &mut params);
    let summaries = plan(&store, &sql, &params);
    assert!(
        !summaries.contains("idx_connection_logs_app_id"),
        "{summaries}"
    );
}

#[test]
fn filter_values_do_not_change_the_cached_statement() {
    let build = |text: &str| {
        let mut values = Vec::new();
        let sql = build_log_where_clause(
            &ConnectionLogQuery {
                search_query: Some(text.to_owned()),
                host: Some(text.to_owned()),
                app_name: Some(text.to_owned()),
                country_code: Some("US".into()),
                protocol_filter: Some("tcp".into()),
                port: Some(443),
                ..ConnectionLogQuery::default()
            },
            &mut values,
        );
        (sql, values)
    };
    let (sql, values) = build("O'Brien_%");
    assert!(!sql.contains("O'Brien"));
    assert_eq!(sql, build("other").0);
    assert!(values.contains(&Value::from(r"%O'Brien\_\%%".to_owned())));
}
