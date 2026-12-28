//! Connection log queries: per-connection upserts, attribution, filtering, paging.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use antiwire_policy::UNKNOWN_APP_NAME;
use antiwire_tuning::{DEFAULT_LOG_PAGE_SIZE, LOG_RETENTION_PURGE_BATCH_SIZE, MAX_LOG_PAGE_SIZE};
use rusqlite::{ToSql, params_from_iter, types::Value};
use time::OffsetDateTime;

use crate::error::Result;
use crate::models::{
    ApplicationLogSummary, ApplicationLogSummaryQuery, ConnectionDomainUpgrade, ConnectionLog,
    ConnectionLogPage, ConnectionLogQuery, NewConnectionLog, activity_bucket_start,
    format_timestamp, parse_timestamp,
};
use crate::remote_name::RemoteName;

use super::activity::{ActivityDelta, apply_activity_deltas};
use crate::store::Store;
use crate::store::get_timestamp;

impl Store {
    /// The highest id a connection's row has had, its row deleted since or not.
    pub(crate) fn last_connection_row(&self) -> Result<i64> {
        self.db.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'connection_logs'",
            [],
            |row| row.get(0),
        )
    }

    /// Reserves the id of a row for a connection that has just opened. No other
    /// connection is given it, in this run of the daemon or a later one once the row
    /// is written.
    pub fn reserve_connection_row(&self) -> i64 {
        self.connection_rows.next.fetch_add(1, Ordering::Relaxed)
    }

    /// Whether the connection of row `id`, which has no close, is one this run of the
    /// daemon follows. An unclosed row of an earlier run proves nothing.
    fn follows_connection(&self, id: i32) -> bool {
        i64::from(id) >= self.connection_rows.first
    }

    /// Writes connection logs, each to the row whose id it carries: the first creates the
    /// row, and a later one adds its bytes to the row and gives it the rest of what it says.
    /// All in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error when a write fails; nothing is applied.
    pub fn insert_connection_logs(&self, logs: &[NewConnectionLog]) -> Result<()> {
        if logs.is_empty() {
            return Ok(());
        }
        self.db.transaction(|tx| {
            // Two statements prepared once for the batch, and kept in the connection's
            // cache across batches: a periodic flush carries one entry per active
            // connection, which runs to thousands.
            let mut update = tx.prepare_cached(
                "UPDATE connection_logs SET
                    app_id = ?2, app_path = ?3,
                    bytes_sent = bytes_sent + ?4,
                    bytes_received = bytes_received + ?5,
                    last_seen = ?6,
                    action_taken = ?7,
                    dst_domain = ?8, dst_domain_inferred = ?9,
                    country_code = CASE WHEN country_code = '' THEN ?10 ELSE country_code END,
                    isp = CASE WHEN isp = '' THEN ?11 ELSE isp END,
                    blocklist_names = CASE WHEN ?12 = '' THEN blocklist_names ELSE ?12 END,
                    closed_at = ?13
                 WHERE id = ?1",
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO connection_logs (
                    id, app_id, app_path, bytes_sent, bytes_received, last_seen, action_taken,
                    dst_domain, dst_domain_inferred, country_code, isp, blocklist_names,
                    closed_at, timestamp, protocol, src_ip, src_port, dst_ip, dst_port
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19)",
            )?;
            let mut activity = HashMap::<OffsetDateTime, ActivityDelta>::new();
            for log in logs {
                let delta = activity
                    .entry(activity_bucket_start(log.last_seen))
                    .or_default();
                delta.event_count += u64::from(log.updates);
                delta.bytes_sent += u64::try_from(log.bytes_sent).unwrap_or(0);
                delta.bytes_received += u64::try_from(log.bytes_received).unwrap_or(0);

                let last_seen = format_timestamp(log.last_seen);
                let closed_at = if log.is_close { last_seen.as_str() } else { "" };
                let changing: [&dyn ToSql; 13] = [
                    &log.id,
                    &log.app_id,
                    &log.app_path,
                    &log.bytes_sent,
                    &log.bytes_received,
                    &last_seen,
                    &log.action_taken,
                    &log.dst_domain.as_str(),
                    &log.dst_domain.is_inferred(),
                    &log.country_code,
                    &log.isp,
                    &log.blocklist_names,
                    &closed_at,
                ];
                if update.execute(changing.as_slice())? > 0 {
                    continue;
                }
                let start = format_timestamp(log.timestamp);
                let fixed: [&dyn ToSql; 6] = [
                    &start,
                    &log.protocol,
                    &log.src_ip,
                    &log.src_port,
                    &log.dst_ip,
                    &log.dst_port,
                ];
                insert.execute([&changing[..], &fixed[..]].concat().as_slice())?;
                delta.blocked_count += u64::from(is_blocked_action(&log.action_taken));
            }
            apply_activity_deltas(tx, &activity)
        })
    }

    /// Gives closed connections' rows the names judged for them since.
    ///
    /// Returns, per name, whether its connection's row was there to take it. A row
    /// is not until the log that closes it is written. That log carries the name the
    /// connection closed with, and written after a later name it would put the old
    /// one back. The caller tries again later.
    ///
    /// # Errors
    ///
    /// Returns an error when an update fails; nothing is applied.
    pub fn upgrade_connection_domains(
        &self,
        upgrades: &[ConnectionDomainUpgrade],
    ) -> Result<Vec<bool>> {
        if upgrades.is_empty() {
            return Ok(Vec::new());
        }
        self.db.transaction_with(|tx| {
            let mut update = tx.prepare_cached(
                "UPDATE connection_logs SET dst_domain = ?2, dst_domain_inferred = ?3
                  WHERE id = ?1 AND closed_at != ''",
            )?;
            let mut found = Vec::with_capacity(upgrades.len());
            for ConnectionDomainUpgrade { id, dst_domain } in upgrades {
                let rows = update.execute(rusqlite::params![
                    id,
                    dst_domain.as_str(),
                    dst_domain.is_inferred(),
                ])?;
                found.push(rows > 0);
            }
            Ok(found)
        })
    }

    /// Deletes one batch of old connection logs. A missing cutoff disables retention.
    pub fn purge_connection_logs_before(&self, cutoff: Option<OffsetDateTime>) -> Result<u64> {
        let Some(cutoff) = cutoff else {
            return Ok(0);
        };
        self.db.execute(
            "DELETE FROM connection_logs WHERE id IN (
                SELECT id FROM connection_logs WHERE timestamp < ?1 ORDER BY timestamp LIMIT ?2
             )",
            rusqlite::params![format_timestamp(cutoff), LOG_RETENTION_PURGE_BATCH_SIZE],
        )
    }

    /// Returns a paginated slice of connection logs plus aggregate counts.
    pub fn query_connection_logs(&self, query: &ConnectionLogQuery) -> Result<ConnectionLogPage> {
        let limit = clamp_log_limit(query.limit);
        let offset = clamp_log_offset(query.offset);
        let mut params = Vec::new();
        let where_clause = build_log_where_clause(query, &mut params);
        let order_clause = build_log_order_clause(query);

        let stats_sql = format!(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN LOWER(action_taken) IN ('blocked', 'block') THEN 1 ELSE 0 END), 0)
             FROM connection_logs WHERE {where_clause}"
        );

        let page_sql = format!(
            "WITH page AS MATERIALIZED (
                SELECT id FROM connection_logs WHERE {where_clause}
                ORDER BY {order_clause} LIMIT ? OFFSET ?
             )
             SELECT id, timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port,
                    dst_domain, bytes_sent, bytes_received, action_taken, last_seen, country_code, isp,
                    blocklist_names, closed_at, app_path, dst_domain_inferred
             FROM connection_logs
             WHERE id IN (SELECT id FROM page)
             ORDER BY {order_clause}"
        );
        let ((total_count, blocked_count), mut logs) = self.db.read_snapshot(|tx| {
            let counts = tx
                .prepare_cached(&stats_sql)?
                .query_row(params_from_iter(&params), |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })?;
            let mut statement = tx.prepare_cached(&page_sql)?;
            params.extend([Value::from(limit), Value::from(offset)]);
            let logs = statement
                .query_map(params_from_iter(&params), map_connection_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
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

    /// Counts blocked connection logs within a rolling time window.
    pub fn count_blocked_connections(&self, time_filter_seconds: u32) -> Result<u64> {
        let mut clauses = vec!["1 = 1".to_owned()];
        let mut params = Vec::new();
        append_log_time_filters(
            &mut params,
            &mut clauses,
            time_filter_seconds,
            None,
            None,
            "",
        );
        clauses.extend(action_filter_clause("blocked", ""));
        let where_clause = clauses.join(" AND ");
        let sql = format!("SELECT COUNT(*) FROM connection_logs WHERE {where_clause}");
        let count: i64 = self
            .db
            .query_row(&sql, params_from_iter(params), |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    /// Returns per-application connection log aggregates for the UI.
    pub fn query_application_log_summaries(
        &self,
        query: &ApplicationLogSummaryQuery,
    ) -> Result<Vec<ApplicationLogSummary>> {
        let mut where_clauses = vec!["1 = 1".to_owned()];
        let mut params = Vec::new();
        append_log_time_filters(
            &mut params,
            &mut where_clauses,
            query.time_filter_seconds,
            query.time_window_start,
            query.time_window_end,
            "cl",
        );

        where_clauses.extend(
            query
                .action_filter
                .as_deref()
                .and_then(|filter| action_filter_clause(filter, "cl.")),
        );

        let where_sql = where_clauses.join(" AND ");
        let sql = format!(
            "SELECT cl.app_id,
                    COALESCE(NULLIF(a.app_name, ''), '{UNKNOWN_APP_NAME}') AS app_name,
                    COALESCE(a.app_path, '') AS app_path,
                    COUNT(*) AS connection_count,
                    SUM(CASE
                        WHEN LOWER(cl.action_taken) IN ('blocked', 'block') THEN 1
                        ELSE 0
                    END) AS blocked_count,
                    COALESCE(SUM(cl.bytes_sent), 0) AS bytes_sent,
                    COALESCE(SUM(cl.bytes_received), 0) AS bytes_received,
                    MAX(cl.last_seen) AS last_seen
             FROM connection_logs cl
             LEFT JOIN applications a ON a.id = cl.app_id
             WHERE {where_sql}
             GROUP BY cl.app_id
             ORDER BY (COALESCE(SUM(cl.bytes_sent), 0) + COALESCE(SUM(cl.bytes_received), 0)) DESC, app_name ASC"
        );

        self.db
            .query_map(&sql, params_from_iter(params), map_application_log_summary)
    }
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

fn bind(params: &mut Vec<Value>, value: impl Into<Value>) -> String {
    params.push(value.into());
    format!("?{}", params.len())
}

/// ISO alpha-2 codes rolled into United States totals (matches client analytics).
const US_TERRITORY_COUNTRY_CODES: [&str; 8] = ["US", "USA", "PR", "VI", "GU", "AS", "MP", "UM"];

fn country_filter_sql_clauses(raw: &str, params: &mut Vec<Value>) -> Vec<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return vec![];
    }
    if upper.eq_ignore_ascii_case("unknown") {
        return vec!["(country_code = '' OR country_code IS NULL)".to_owned()];
    }

    let codes: Vec<&str> = if upper == "US" || upper == "USA" {
        US_TERRITORY_COUNTRY_CODES.to_vec()
    } else {
        vec![upper.as_str()]
    };

    let literals = codes
        .iter()
        .map(|code| bind(params, (*code).to_owned()))
        .collect::<Vec<_>>()
        .join(", ");
    vec![format!("UPPER(country_code) IN ({literals})")]
}

fn build_log_where_clause(query: &ConnectionLogQuery, params: &mut Vec<Value>) -> String {
    let mut clauses = vec!["1 = 1".to_owned()];
    append_log_time_filters(
        params,
        &mut clauses,
        query.time_filter_seconds,
        query.time_window_start,
        query.time_window_end,
        "",
    );

    clauses.extend(
        query
            .action_filter
            .as_deref()
            .and_then(|filter| action_filter_clause(filter, "")),
    );

    if let Some(app_name) = query.app_name.as_deref().filter(|name| !name.is_empty()) {
        clauses.push(format!(
            "app_id IN (SELECT id FROM applications WHERE LOWER(app_name) = LOWER({}))",
            bind(params, app_name.to_owned())
        ));
    }

    // An exact row id narrows the name match above: one install path out of
    // several sharing a name. Positive ids only; 0/negative means unset and
    // preserves the legacy name-only match for older clients.
    if let Some(app_id) = query.app_id.filter(|id| *id > 0) {
        clauses.push(format!("app_id = {}", bind(params, app_id)));
    }

    if let Some(search_query) = query
        .search_query
        .as_deref()
        .map(str::trim)
        .filter(|query| !query.is_empty())
    {
        let pattern = bind(params, super::like_contains_pattern(search_query));
        clauses.push(format!(
            "(dst_domain LIKE {pattern} ESCAPE '\\'
              OR dst_ip LIKE {pattern} ESCAPE '\\'
              OR src_ip LIKE {pattern} ESCAPE '\\'
              OR protocol LIKE {pattern} ESCAPE '\\'
              OR CAST(dst_port AS TEXT) LIKE {pattern} ESCAPE '\\'
              OR app_path LIKE {pattern} ESCAPE '\\'
              OR app_id IN (
                SELECT id FROM applications
                WHERE app_name LIKE {pattern} ESCAPE '\\'
                   OR app_path LIKE {pattern} ESCAPE '\\'
              ))"
        ));
    }

    if let Some(protocol) = query
        .protocol_filter
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
    {
        clauses.push(format!(
            "UPPER(protocol) = {}",
            bind(params, protocol.to_ascii_uppercase())
        ));
    }

    if let Some(country) = query.country_code.as_deref() {
        clauses.extend(country_filter_sql_clauses(country, params));
    }

    if let Some(port) = query.port {
        clauses.push(format!("dst_port = {}", bind(params, port)));
    }

    if let Some(host) = query
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    {
        let literal = bind(params, host.to_owned());
        clauses.push(format!(
            "(LOWER(dst_domain) = LOWER({literal}) OR dst_ip = {literal})"
        ));
    }

    clauses.join(" AND ")
}

fn is_blocked_action(action: &str) -> bool {
    action.eq_ignore_ascii_case("blocked") || action.eq_ignore_ascii_case("block")
}

/// The clause for an `allowed` or `blocked` filter on `{prefix}action_taken`;
/// `None` for any other filter, which matches every row.
fn action_filter_clause(filter: &str, prefix: &str) -> Option<String> {
    let blocked = format!("LOWER({prefix}action_taken) IN ('blocked', 'block')");
    if filter.eq_ignore_ascii_case("blocked") {
        Some(format!("({blocked})"))
    } else if filter.eq_ignore_ascii_case("allowed") {
        Some(format!("(NOT {blocked})"))
    } else {
        None
    }
}

fn append_log_time_filters(
    params: &mut Vec<Value>,
    clauses: &mut Vec<String>,
    time_filter_seconds: u32,
    time_window_start: Option<OffsetDateTime>,
    time_window_end: Option<OffsetDateTime>,
    table_prefix: &str,
) {
    let prefix = if table_prefix.is_empty() {
        String::new()
    } else {
        format!("{table_prefix}.")
    };
    let last_seen = format!("{prefix}last_seen");
    let timestamp = format!("{prefix}timestamp");

    // A partially specified window still applies: requiring both bounds here
    // would silently widen a start-only or end-only request to all time.
    if time_window_start.is_some() || time_window_end.is_some() {
        if let Some(start) = time_window_start {
            let start = bind(params, format_timestamp(start));
            clauses.push(format!(
                "({last_seen} >= {start} OR {timestamp} >= {start})"
            ));
        }
        if let Some(end) = time_window_end {
            let end = bind(params, format_timestamp(end));
            clauses.push(format!("({last_seen} < {end} OR {timestamp} < {end})"));
        }
        return;
    }

    if time_filter_seconds > 0 {
        let cutoff =
            OffsetDateTime::now_utc() - time::Duration::seconds(i64::from(time_filter_seconds));
        let cutoff = bind(params, format_timestamp(cutoff));
        clauses.push(format!(
            "({last_seen} >= {cutoff} OR {timestamp} >= {cutoff})"
        ));
    }
}

fn build_log_order_clause(query: &ConnectionLogQuery) -> String {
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

row_mapper!(map_connection_log(row) -> ConnectionLog {
    is_active: (false),
    id: 0,
    timestamp: (get_timestamp(row, 1)?),
    app_id: 2, protocol: 3, src_ip: 4, src_port: 5, dst_ip: 6, dst_port: 7,
    dst_domain: (remote_name(row, 8, 18)?),
    bytes_sent: 9, bytes_received: 10, action_taken: 11,
    last_seen: (get_timestamp(row, 12)?),
    country_code: 13, isp: 14, blocklist_names: 15,
    closed_at: ({
        let raw: String = row.get(16)?;
        if raw.is_empty() {
            None
        } else {
            Some(parse_timestamp(&raw).map_err(|_| rusqlite::Error::InvalidColumnIndex(16))?)
        }
    }),
    app_path: 17,
});

row_mapper!(map_application_log_summary(row) -> ApplicationLogSummary {
    app_id: 0, app_name: 1, app_path: 2,
    connection_count: (u64::try_from(row.get::<_, i64>(3)?).unwrap_or(u64::MAX)),
    blocked_count: (u64::try_from(row.get::<_, i64>(4)?).unwrap_or(u64::MAX)),
    bytes_sent: (u64::try_from(row.get::<_, i64>(5)?).unwrap_or(u64::MAX)),
    bytes_received: (u64::try_from(row.get::<_, i64>(6)?).unwrap_or(u64::MAX)),
    last_seen: (get_timestamp(row, 7)?),
});

#[cfg(test)]
mod tests {
    use super::*;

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
}
