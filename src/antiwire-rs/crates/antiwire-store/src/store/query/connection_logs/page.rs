//! One page of connection history, with the counts of what it is a page of.

use antiwire_policy::UNKNOWN_APP_NAME;
use antiwire_tuning::{DEFAULT_LOG_PAGE_SIZE, MAX_LOG_PAGE_SIZE};
use rusqlite::{params_from_iter, types::Value};

use super::super::script_runs::attach_script_runs;
use super::filter::{blocked_clause, build_log_where_clause};
use crate::error::Result;
use crate::models::{ConnectionLog, ConnectionLogPage, ConnectionLogQuery, from_unix_nanos};
use crate::remote_name::RemoteName;
use crate::store::{Store, get_unix_nanos};

impl Store {
    /// Returns a paginated slice of connection logs plus aggregate counts.
    pub fn query_connection_logs(&self, query: &ConnectionLogQuery) -> Result<ConnectionLogPage> {
        let limit = clamp_log_limit(query.limit);
        let offset = clamp_log_offset(query.offset);
        let mut params = Vec::new();
        let where_clause = build_log_where_clause(query, &mut params);
        let order_clause = build_log_order_clause(query);

        let counts_sql = log_counts_sql(query, &where_clause);

        let page_sql = format!(
            "WITH page AS MATERIALIZED (
                SELECT id FROM connection_logs WHERE {where_clause}
                ORDER BY {order_clause} LIMIT ? OFFSET ?
             )
             SELECT id, timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port,
                    dst_domain, bytes_sent, bytes_received, action_taken, last_seen, country_code, isp,
                    blocklist_names, closed_at, app_path, dst_domain_inferred, script_run_id
             FROM connection_logs
             WHERE id IN (SELECT id FROM page)
             ORDER BY {order_clause}"
        );
        let ((total_count, blocked_count), mut logs) = self.db.read_snapshot(|tx| {
            let counts = tx
                .prepare_cached(&counts_sql)?
                .query_row(params_from_iter(&params), |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })?;
            let mut statement = tx.prepare_cached(&page_sql)?;
            params.extend([Value::from(limit), Value::from(offset)]);
            let (mut logs, runs) = statement
                .query_map(params_from_iter(&params), |row| {
                    Ok((map_connection_log(row)?, row.get::<_, Option<i64>>(19)?))
                })?
                .collect::<rusqlite::Result<(Vec<_>, Vec<_>)>>()?;
            attach_script_runs(tx, &mut logs, &runs)?;
            Ok((counts, logs))
        })?;

        for log in &mut logs {
            log.is_active = log.closed_at.is_none() && self.follows_connection(log.id);
        }

        Ok(ConnectionLogPage {
            logs,
            total_count: u64::try_from(total_count).unwrap_or(u64::MAX),
            blocked_count: u64::try_from(blocked_count).unwrap_or(u64::MAX),
        })
    }

    /// Whether the connection of row `id`, which has no close, is one this run of the
    /// daemon follows. An unclosed row of an earlier run proves nothing.
    fn follows_connection(&self, id: i32) -> bool {
        i64::from(id) >= self.connection_rows.first
    }
}

/// Counts the connections `where_clause` selects, and the blocked ones among them.
///
/// For a time range and an action, both come from counts that indexes alone
/// answer, which are far cheaper than a pass over the rows. With any other
/// filter those counts would read some rows twice, so one pass serves both.
pub(super) fn log_counts_sql(query: &ConnectionLogQuery, where_clause: &str) -> String {
    let blocked = blocked_clause("");
    indexed_log_counts_sql(query, where_clause, &blocked).unwrap_or_else(|| {
        format!(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN {blocked} THEN 1 ELSE 0 END), 0)
             FROM connection_logs WHERE {where_clause}"
        )
    })
}

/// `None` when the query filters on more than a time range and an action.
fn indexed_log_counts_sql(
    query: &ConnectionLogQuery,
    where_clause: &str,
    blocked: &str,
) -> Option<String> {
    let mut covered = ConnectionLogQuery {
        time_filter_seconds: query.time_filter_seconds,
        time_window_start: query.time_window_start,
        time_window_end: query.time_window_end,
        action_filter: query.action_filter.clone(),
        ..ConnectionLogQuery::default()
    };
    if where_clause != build_log_where_clause(&covered, &mut Vec::new()) {
        return None;
    }
    covered.action_filter = None;
    let mut params = Vec::new();
    let in_range = build_log_where_clause(&covered, &mut params);
    let count = |clause: &str| format!("(SELECT COUNT(*) FROM connection_logs WHERE {clause})");

    let all = if let Some(end) = query.time_window_end {
        // A connection opened at or after the end was also seen after the
        // start, so taking those away leaves the ones in the range. That does
        // not hold for a range that ends before it starts.
        if query.time_window_start.is_some_and(|start| start > end) {
            return None;
        }
        covered.time_window_end = None;
        covered.time_filter_seconds = 0;
        let since_start = build_log_where_clause(&covered, &mut Vec::new());
        let opened_after = format!("timestamp >= ?{}", params.len());
        format!("{} - {}", count(&since_start), count(&opened_after))
    } else {
        count(&in_range)
    };
    let blocked = count(&format!("{in_range} AND {blocked}"));

    Some(match query.action_filter.as_deref() {
        Some(filter) if filter.eq_ignore_ascii_case("blocked") => {
            format!("SELECT blocked, blocked FROM (SELECT {blocked} AS blocked)")
        }
        Some(filter) if filter.eq_ignore_ascii_case("allowed") => {
            format!("SELECT {all} - {blocked}, 0")
        }
        _ => format!("SELECT {all}, {blocked}"),
    })
}

fn clamp_log_limit(limit: u32) -> i32 {
    if limit == 0 {
        return DEFAULT_LOG_PAGE_SIZE;
    }
    if limit > MAX_LOG_PAGE_SIZE as u32 {
        MAX_LOG_PAGE_SIZE
    } else {
        i32::try_from(limit).unwrap_or(MAX_LOG_PAGE_SIZE)
    }
}

fn clamp_log_offset(offset: u32) -> i32 {
    i32::try_from(offset).unwrap_or(i32::MAX)
}

pub(super) fn build_log_order_clause(query: &ConnectionLogQuery) -> String {
    let descending = query.sort_descending || query.order_by.is_none();
    let direction = if descending { "DESC" } else { "ASC" };

    let order_expr = match query
        .order_by
        .as_deref()
        .unwrap_or("last_seen")
        .to_ascii_lowercase()
        .as_str()
    {
        "app" | "application" => format!(
            "(SELECT COALESCE(NULLIF(a.app_name, ''), '{UNKNOWN_APP_NAME}') FROM applications a WHERE a.id = connection_logs.app_id)"
        ),
        "domain" | "host" => "dst_domain".to_owned(),
        "port" => "dst_port".to_owned(),
        "protocol" | "proto" => "protocol".to_owned(),
        "dst" | "ip" => "dst_ip".to_owned(),
        "src" | "sip" => "src_ip".to_owned(),
        "bytes_sent" | "up" => "bytes_sent".to_owned(),
        "bytes_received" | "down" => "bytes_received".to_owned(),
        "timestamp" => "timestamp".to_owned(),
        "action" | "state" => "action_taken".to_owned(),
        "country" | "geo" | "country_code" => "country_code".to_owned(),
        _ => "last_seen".to_owned(),
    };

    format!("{order_expr} {direction}, id {direction}")
}

/// Reads a `dst_domain` column and its `dst_domain_inferred`.
fn remote_name(
    row: &rusqlite::Row<'_>,
    name: usize,
    inferred: usize,
) -> rusqlite::Result<RemoteName> {
    Ok(RemoteName::new(
        row.get::<_, String>(name)?,
        row.get(inferred)?,
    ))
}

row_mapper!(map_connection_log(row) -> ConnectionLog {
    is_active: (false),
    // The page's rows are given theirs together ([`attach_script_runs`]).
    script_run: (None),
    id: 0,
    timestamp: (get_unix_nanos(row, 1)?),
    app_id: 2, protocol: 3, src_ip: 4, src_port: 5, dst_ip: 6, dst_port: 7,
    dst_domain: (remote_name(row, 8, 18)?),
    bytes_sent: 9, bytes_received: 10, action_taken: 11,
    last_seen: (get_unix_nanos(row, 12)?),
    country_code: 13, isp: 14, blocklist_names: 15,
    closed_at: (row.get::<_, Option<i64>>(16)?.map(from_unix_nanos)),
    app_path: 17,
});
