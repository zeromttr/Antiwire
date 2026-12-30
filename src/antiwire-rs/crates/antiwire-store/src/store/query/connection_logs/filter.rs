//! The conditions connection history is filtered by, as SQL.

use rusqlite::types::Value;
use time::OffsetDateTime;

use super::super::like_contains_pattern;
use crate::models::{ConnectionLogQuery, to_unix_nanos};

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

pub(super) fn build_log_where_clause(
    query: &ConnectionLogQuery,
    params: &mut Vec<Value>,
) -> String {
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
        let pattern = bind(params, like_contains_pattern(search_query));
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
              )
              OR origin_id IN (
                SELECT id FROM origins
                WHERE script_name LIKE {pattern} ESCAPE '\\'
                   OR script_path LIKE {pattern} ESCAPE '\\'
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

pub(super) fn is_blocked_action(action: &str) -> bool {
    action.eq_ignore_ascii_case("blocked") || action.eq_ignore_ascii_case("block")
}

/// The condition of `idx_connection_logs_blocked`, word for word.
pub(super) fn blocked_clause(prefix: &str) -> String {
    format!("LOWER({prefix}action_taken) IN ('blocked', 'block')")
}

/// The clause for an `allowed` or `blocked` filter on `{prefix}action_taken`;
/// `None` for any other filter, which matches every row.
pub(super) fn action_filter_clause(filter: &str, prefix: &str) -> Option<String> {
    let blocked = blocked_clause(prefix);
    if filter.eq_ignore_ascii_case("blocked") {
        Some(format!("({blocked})"))
    } else if filter.eq_ignore_ascii_case("allowed") {
        Some(format!("(NOT {blocked})"))
    } else {
        None
    }
}

/// Keeps the connections that overlap the time asked for: seen at or after its
/// start, and opened before its end. `last_seen` is never before `timestamp`, so
/// one comparison settles each bound, and an index serves it.
pub(super) fn append_log_time_filters(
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
    // A partially specified window still applies: requiring both bounds here
    // would silently widen a start-only or end-only request to all time.
    if time_window_start.is_some() || time_window_end.is_some() {
        if let Some(start) = time_window_start {
            let start = bind(params, to_unix_nanos(start));
            clauses.push(format!("{prefix}last_seen >= {start}"));
        }
        if let Some(end) = time_window_end {
            let end = bind(params, to_unix_nanos(end));
            clauses.push(format!("{prefix}timestamp < {end}"));
        }
        return;
    }

    if time_filter_seconds > 0 {
        let cutoff =
            OffsetDateTime::now_utc() - time::Duration::seconds(i64::from(time_filter_seconds));
        let cutoff = bind(params, to_unix_nanos(cutoff));
        clauses.push(format!("{prefix}last_seen >= {cutoff}"));
    }
}
