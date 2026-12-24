//! Totals over connection history: per application, and of what was blocked.

use antiwire_policy::UNKNOWN_APP_NAME;
use rusqlite::{params_from_iter, types::Value};

use super::filter::{action_filter_clause, append_log_time_filters};
use crate::error::Result;
use crate::models::{ApplicationLogSummary, ApplicationLogSummaryQuery};
use crate::store::{Store, get_unix_nanos};

impl Store {
    /// Counts blocked connection logs within a rolling time window.
    pub fn count_blocked_connections(&self, time_filter_seconds: u32) -> Result<u64> {
        let mut params = Vec::new();
        let sql = blocked_count_sql(time_filter_seconds, &mut params);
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
        let mut params = Vec::new();
        let sql = application_summaries_sql(query, &mut params);
        self.db
            .query_map(&sql, params_from_iter(params), map_application_log_summary)
    }
}

pub(super) fn blocked_count_sql(time_filter_seconds: u32, params: &mut Vec<Value>) -> String {
    let mut clauses = vec!["1 = 1".to_owned()];
    append_log_time_filters(params, &mut clauses, time_filter_seconds, None, None, "");
    clauses.extend(action_filter_clause("blocked", ""));
    let where_clause = clauses.join(" AND ");
    format!("SELECT COUNT(*) FROM connection_logs WHERE {where_clause}")
}

pub(super) fn application_summaries_sql(
    query: &ApplicationLogSummaryQuery,
    params: &mut Vec<Value>,
) -> String {
    let mut clauses = vec!["1 = 1".to_owned()];
    append_log_time_filters(
        params,
        &mut clauses,
        query.time_filter_seconds,
        query.time_window_start,
        query.time_window_end,
        "cl",
    );
    clauses.extend(
        query
            .action_filter
            .as_deref()
            .and_then(|filter| action_filter_clause(filter, "cl.")),
    );
    let where_clause = clauses.join(" AND ");
    // The `+` keeps the grouping off the `app_id` index. Reading the table in
    // that order looks up every row there is, one at a time, whatever the time
    // filter selects.
    format!(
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
         WHERE {where_clause}
         GROUP BY +cl.app_id
         ORDER BY (COALESCE(SUM(cl.bytes_sent), 0) + COALESCE(SUM(cl.bytes_received), 0)) DESC, app_name ASC"
    )
}

row_mapper!(map_application_log_summary(row) -> ApplicationLogSummary {
    app_id: 0, app_name: 1, app_path: 2,
    connection_count: (u64::try_from(row.get::<_, i64>(3)?).unwrap_or(u64::MAX)),
    blocked_count: (u64::try_from(row.get::<_, i64>(4)?).unwrap_or(u64::MAX)),
    bytes_sent: (u64::try_from(row.get::<_, i64>(5)?).unwrap_or(u64::MAX)),
    bytes_received: (u64::try_from(row.get::<_, i64>(6)?).unwrap_or(u64::MAX)),
    last_seen: (get_unix_nanos(row, 7)?),
});
