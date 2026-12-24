//! Connection log queries: per-connection upserts, attribution, filtering, paging.

use std::collections::HashMap;
use std::sync::LazyLock;

use antiwire_policy::UNKNOWN_APP_NAME;
use antiwire_tuning::{DEFAULT_LOG_PAGE_SIZE, LOG_RETENTION_PURGE_BATCH_SIZE, MAX_LOG_PAGE_SIZE};
use rusqlite::{OptionalExtension, params_from_iter, types::Value};
use time::OffsetDateTime;

use crate::domain_evidence::prefer_dst_domain;
use crate::error::Result;
use crate::models::{
    ApplicationLogSummary, ApplicationLogSummaryQuery, ConnectionDomainUpgrade, ConnectionLog,
    ConnectionLogAttribution, ConnectionLogPage, ConnectionLogQuery, NewConnectionLog,
    activity_bucket_start, from_unix_nanos, to_unix_nanos,
};

use super::activity::{ActivityDelta, apply_activity_deltas};
use crate::store::Store;
use crate::store::{get_unix_nanos, row_id_to_i32};

impl Store {
    /// Inserts new connection logs or advances the rows of their connections.
    ///
    /// Identity is the connection triple (`conn_id`, `conn_pid`, connection
    /// start), not the flow tuple: repeats carrying the same triple accumulate
    /// byte deltas and refresh `last_seen` on that connection's row, while a
    /// new connection — recycled tuple, superseded socket, reopen after close,
    /// or a relaunched daemon reusing session ids — carries a different triple
    /// and starts its own row. A zero `conn_id` (legacy/unattributed) never
    /// matches and always inserts.
    ///
    /// A row with a close time is terminal: further flushes for its triple
    /// start a fresh row instead of accumulating onto it.
    pub fn insert_connection_logs(&self, logs: &[NewConnectionLog]) -> Result<()> {
        if logs.is_empty() {
            return Ok(());
        }

        // The lookup and every write share one transaction, and the connection lock
        // is held for its whole duration.
        //
        // This used to drive `BEGIN IMMEDIATE`/`COMMIT` through [`Db`]'s helpers,
        // each of which takes and releases the connection lock. That left the lock
        // free between statements while a transaction was open, so any other thread
        // writing in that window — the DNS block recorder, a settings update — had
        // its statement silently enrolled into this transaction and destroyed by
        // its rollback, while any thread opening its own transaction failed
        // outright with "cannot start a transaction within a transaction". The lookup also ran before `BEGIN`, so a concurrent insert
        // of the same connection could race the insert-vs-update decision into a
        // duplicate row.
        //
        // The in-memory liveness set (`active_conns`) is updated only after the
        // transaction commits: a rolled-back batch must not mark triples active.
        let pending_liveness = self.db.transaction_with(|tx| {
            // Rows already persisted, plus rows inserted earlier in this batch:
            // two flushes for one connection may arrive in a single call, and
            // the second must advance the first rather than fork a duplicate.
            let mut known = find_connection_logs_by_conn_triples(
                tx,
                logs.iter().filter_map(conn_triple),
            )?;

            // Three statements prepared once for the batch, and kept in the
            // connection's cache across batches: a periodic flush carries one entry
            // per active connection, which runs to thousands. Closes are one
            // row-lifetime event each, so the extra statement is noise.
            let update = tx.prepare_cached(
                "UPDATE connection_logs SET
                    bytes_sent = bytes_sent + ?1,
                    bytes_received = bytes_received + ?2,
                    last_seen = ?3,
                    action_taken = ?4,
                    dst_domain = ?5,
                    country_code = CASE WHEN country_code = '' THEN ?6 ELSE country_code END,
                    isp = CASE WHEN isp = '' THEN ?7 ELSE isp END,
                    blocklist_names = CASE WHEN ?8 = '' THEN blocklist_names ELSE ?8 END
                 WHERE id = ?9",
            )?;
            let insert = tx.prepare_cached(
                "INSERT INTO connection_logs (
                    timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port, dst_domain,
                    bytes_sent, bytes_received, action_taken, last_seen, country_code, isp,
                    blocklist_names, conn_id, conn_pid, app_path
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )?;
            let close = tx.prepare_cached(
                "UPDATE connection_logs SET
                    closed_at = COALESCE(closed_at, ?1)
                 WHERE id = ?2",
            )?;
            let mut statements = ConnectionLogStatements {
                update,
                insert,
                close,
            };
            let mut activity = HashMap::<OffsetDateTime, ActivityDelta>::new();
            // Ordered liveness intents for `active_conns`, applied after commit
            // in log order so a `[open, close]` batch ends inactive and a
            // `[close, reopen]` batch ends active.
            let mut pending_liveness: Vec<(ConnTriple, bool)> = Vec::new();

            for log in logs {
                let bucket = activity_bucket_start(log.last_seen);
                let delta = activity.entry(bucket).or_default();
                delta.event_count += u64::from(log.updates);
                delta.bytes_sent += u64::try_from(log.bytes_sent).unwrap_or(0);
                delta.bytes_received += u64::try_from(log.bytes_received).unwrap_or(0);

                upsert_connection_log(tx, &mut statements, &mut known, delta, log)?;
                // Legacy rows (`conn_id == 0`) are never liveness evidence.
                pending_liveness.extend(conn_triple(log).map(|triple| (triple, log.is_close)));
            }

            drop(statements);
            apply_activity_deltas(tx, &activity)?;
            Ok(pending_liveness)
        })?;

        if !pending_liveness.is_empty() {
            let mut active = self.active_conns.lock();
            for (triple, is_close) in pending_liveness {
                if is_close {
                    active.remove(&triple);
                } else {
                    active.insert(triple);
                }
            }
        }
        Ok(())
    }

    /// Moves persisted connections from a provisional application to their resolved
    /// owners, in order and all in one transaction.
    ///
    /// Each re-points exactly the row whose full identity triple matches. Rows
    /// are never merged or deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when an update fails; nothing is applied.
    pub fn reattribute_connection_logs(
        &self,
        attributions: &[ConnectionLogAttribution],
    ) -> Result<()> {
        if attributions.is_empty() {
            return Ok(());
        }
        self.db.transaction(|tx| {
            let mut by_identity = tx.prepare_cached(
                "UPDATE connection_logs
                  SET app_id = ?1,
                      app_path = COALESCE(
                          (SELECT app_path FROM applications WHERE id = ?1), app_path)
                  WHERE id = (SELECT id FROM connection_logs
                    WHERE conn_id = ?2 AND conn_pid = ?3 AND timestamp = ?4 AND app_id = ?5
                    ORDER BY (closed_at IS NULL) DESC, id DESC LIMIT 1)",
            )?;
            for attribution in attributions {
                by_identity.execute(rusqlite::params![
                    attribution.to_app_id,
                    attribution.conn_id,
                    attribution.conn_pid,
                    to_unix_nanos(attribution.conn_start),
                    attribution.from_app_id,
                ])?;
            }
            Ok(())
        })
    }

    /// Applies domains to closed connections' rows, which no later log for
    /// the connection updates.
    ///
    /// Each domain goes through [`prefer_dst_domain`], so a confirmed domain is
    /// never replaced, unless the upgrade says it replaces the row's own.
    ///
    /// Returns, per upgrade, whether its connection's row was there to take
    /// it. A row is not until the log that closes it is written. That log
    /// carries the name the connection closed with, and written after an
    /// upgrade that replaces the row's name it would put the old one back.
    /// The caller tries again later.
    ///
    /// # Errors
    ///
    /// Returns an error when the lookup or the update fails; nothing is applied.
    pub fn upgrade_connection_domains(
        &self,
        upgrades: &[ConnectionDomainUpgrade],
    ) -> Result<Vec<bool>> {
        if upgrades.is_empty() {
            return Ok(Vec::new());
        }
        self.db.transaction_with(|tx| {
            let mut find = tx.prepare_cached(
                "SELECT id, dst_domain FROM connection_logs
                  WHERE conn_id = ?1 AND conn_pid = ?2 AND timestamp = ?3
                    AND closed_at IS NOT NULL
                  ORDER BY id DESC LIMIT 1",
            )?;
            let mut update =
                tx.prepare_cached("UPDATE connection_logs SET dst_domain = ?1 WHERE id = ?2")?;
            let mut found = Vec::with_capacity(upgrades.len());
            for upgrade in upgrades {
                let row = find
                    .query_row(
                        rusqlite::params![
                            upgrade.conn_id,
                            upgrade.conn_pid,
                            to_unix_nanos(upgrade.conn_start),
                        ],
                        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let Some((id, existing)) = row else {
                    found.push(false);
                    continue;
                };
                let chosen = if upgrade.replace {
                    upgrade.dst_domain.clone()
                } else {
                    prefer_dst_domain(&existing, &upgrade.dst_domain)
                };
                if chosen != existing {
                    update.execute(rusqlite::params![chosen, id])?;
                }
                found.push(true);
            }
            Ok(found)
        })
    }

    /// Deletes one batch of old connection logs. A missing cutoff disables retention.
    pub fn purge_connection_logs_before(&self, cutoff: Option<OffsetDateTime>) -> Result<u64> {
        let Some(cutoff) = cutoff else {
            return Ok(0);
        };
        let cutoff = to_unix_nanos(cutoff);
        let deleted = self.db.execute(
            "DELETE FROM connection_logs WHERE id IN (
                SELECT id FROM connection_logs WHERE timestamp < ?1 ORDER BY timestamp LIMIT ?2
             )",
            rusqlite::params![cutoff, LOG_RETENTION_PURGE_BATCH_SIZE],
        )?;
        // Bound the liveness set: triples whose connection start was purged
        // can never be returned by a query again.
        if deleted < u64::from(LOG_RETENTION_PURGE_BATCH_SIZE) {
            let mut active = self.active_conns.lock();
            // A bounded pass may leave older rows for the next pass. Do not
            // drop their liveness until all old rows have been removed.
            active.retain(|(_, _, start)| *start >= cutoff);
        }
        Ok(deleted)
    }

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
                    blocklist_names, conn_id, conn_pid, closed_at, app_path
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
            let logs = statement
                .query_map(params_from_iter(&params), map_connection_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((counts, logs))
        })?;

        // Overlay session liveness: a row is active only when it is unclosed,
        // carries a real triple, and that triple saw a non-close write in this
        // process lifetime. Closed rows are never active even while their
        // triple lingers for a reopened successor; legacy `conn_id == 0` rows
        // never match and stay inactive.
        let active = self.active_conns.lock();
        for log in &mut logs {
            log.is_active = log.closed_at.is_none()
                && active.contains(&(log.conn_id, log.conn_pid, to_unix_nanos(log.timestamp)));
        }
        drop(active);

        Ok(ConnectionLogPage {
            logs,
            total_count: u64::try_from(total_count).unwrap_or(u64::MAX),
            blocked_count: u64::try_from(blocked_count).unwrap_or(u64::MAX),
        })
    }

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

/// Counts the connections `where_clause` selects, and the blocked ones among them.
///
/// For a time range and an action, both come from counts that indexes alone
/// answer, which are far cheaper than a pass over the rows. With any other
/// filter those counts would read some rows twice, so one pass serves both.
fn log_counts_sql(query: &ConnectionLogQuery, where_clause: &str) -> String {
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

fn blocked_count_sql(time_filter_seconds: u32, params: &mut Vec<Value>) -> String {
    let mut clauses = vec!["1 = 1".to_owned()];
    append_log_time_filters(params, &mut clauses, time_filter_seconds, None, None, "");
    clauses.extend(action_filter_clause("blocked", ""));
    let where_clause = clauses.join(" AND ");
    format!("SELECT COUNT(*) FROM connection_logs WHERE {where_clause}")
}

fn application_summaries_sql(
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

/// Advances one connection log: accumulates onto the row matching its identity
/// triple, or inserts a fresh row when nothing open matches.
///
/// A row that already carries a close time is terminal and never accumulates:
/// the flush starts a new row instead, so traffic that arrived after the close
/// cannot rewrite a finished connection. A flush marked as a close records its
/// time (first close wins) and releases the triple, so any later flush for it
/// also starts fresh.
/// The statements [`Store::insert_connection_logs`] prepares once per batch.
struct ConnectionLogStatements<'a> {
    update: rusqlite::CachedStatement<'a>,
    insert: rusqlite::CachedStatement<'a>,
    close: rusqlite::CachedStatement<'a>,
}

fn upsert_connection_log(
    tx: &rusqlite::Transaction<'_>,
    statements: &mut ConnectionLogStatements<'_>,
    known: &mut HashMap<ConnTriple, ExistingConnection>,
    delta: &mut ActivityDelta,
    log: &NewConnectionLog,
) -> Result<()> {
    let start = to_unix_nanos(log.timestamp);
    // The clock can step back while a connection is open. The time filters read
    // one end of a connection each, so its end must not come before its start.
    let last_seen = to_unix_nanos(log.last_seen).max(start);
    let triple = conn_triple(log);
    if let Some(triple) = &triple {
        match known.get_mut(triple) {
            Some(row) if !row.closed => {
                let dst_domain = if log.replace_domain {
                    log.dst_domain.clone()
                } else {
                    prefer_dst_domain(&row.dst_domain, &log.dst_domain)
                };
                statements.update.execute(rusqlite::params![
                    log.bytes_sent,
                    log.bytes_received,
                    last_seen,
                    log.action_taken,
                    dst_domain,
                    log.country_code,
                    log.isp,
                    log.blocklist_names,
                    row.id,
                ])?;
                if log.is_close {
                    statements
                        .close
                        .execute(rusqlite::params![last_seen, row.id])?;
                }
                row.dst_domain = dst_domain;
                row.closed = log.is_close;
                return Ok(());
            }
            Some(row) if log.is_close => {
                // Duplicate close for an already-closed row: idempotent. The
                // first-wins `CASE` keeps the original close time.
                statements
                    .close
                    .execute(rusqlite::params![last_seen, row.id])?;
                return Ok(());
            }
            // A live flush for a closed triple, or a wholly new triple, starts
            // a fresh row below: finished connections never absorb new traffic.
            _ => {}
        }
    }

    if is_blocked_action(&log.action_taken) {
        delta.blocked_count += 1;
    }
    statements.insert.execute(rusqlite::params![
        start,
        log.app_id,
        log.protocol,
        log.src_ip,
        log.src_port,
        log.dst_ip,
        log.dst_port,
        log.dst_domain,
        log.bytes_sent,
        log.bytes_received,
        log.action_taken,
        last_seen,
        log.country_code,
        log.isp,
        log.blocklist_names,
        log.conn_id,
        log.conn_pid,
        log.app_path,
    ])?;
    // Legacy rows (`conn_id == 0`) never match another row.
    let Some(triple) = triple else {
        return Ok(());
    };
    let row_id = row_id_to_i32(tx.last_insert_rowid())?;
    if log.is_close {
        statements
            .close
            .execute(rusqlite::params![last_seen, row_id])?;
    }
    known.insert(
        triple,
        ExistingConnection {
            id: row_id,
            dst_domain: log.dst_domain.clone(),
            closed: log.is_close,
        },
    );
    Ok(())
}

/// Persisted identity of one connection row, for the insert-vs-update decision.
#[derive(Clone)]
struct ExistingConnection {
    id: i32,
    dst_domain: String,
    closed: bool,
}

/// Connection identity triple: session id, open-time pid, connection start.
///
/// The start is in Unix nanoseconds; tracker flow rows always carry the same
/// `opened_at` instant.
pub(in crate::store) type ConnTriple = (i64, i32, i64);

/// The identity of `log`'s connection; `None` for a legacy row, which has none.
fn conn_triple(log: &NewConnectionLog) -> Option<ConnTriple> {
    (log.conn_id != 0).then(|| (log.conn_id, log.conn_pid, to_unix_nanos(log.timestamp)))
}

/// Looks up the persisted row for each connection triple, chunked to stay
/// inside the `SQLite` bound-parameter limit.
///
/// Takes a connection rather than `&Store` so it can run inside the caller's open
/// transaction. Its result decides insert-versus-update, so running it outside would
/// let a concurrent writer insert the same connection in between and turn one
/// connection into two rows.
fn find_connection_logs_by_conn_triples<I>(
    conn: &rusqlite::Connection,
    triples: I,
) -> Result<HashMap<ConnTriple, ExistingConnection>>
where
    I: IntoIterator<Item = ConnTriple>,
{
    const CHUNK_SIZE: usize = 200;

    // Row-value `IN` keeps one statement shape for every chunk — short tail
    // chunks are padded with an unmatchable `conn_id = -1` triple — so
    // `prepare_cached` reuses a single plan instead of recompiling per chunk
    // length. Live session ids start at one, so the padding never matches.
    static SQL: LazyLock<String> = LazyLock::new(|| {
        let placeholders = vec!["(?, ?, ?)"; CHUNK_SIZE].join(", ");
        format!(
            "SELECT id, dst_domain, conn_id, conn_pid, timestamp, closed_at
              FROM connection_logs
              WHERE (conn_id, conn_pid, timestamp) IN ({placeholders})
              ORDER BY (closed_at IS NULL) ASC, id ASC"
        )
    });

    let triples: Vec<ConnTriple> = triples.into_iter().collect();
    if triples.is_empty() {
        return Ok(HashMap::new());
    }

    let mut found = HashMap::new();
    for chunk in triples.chunks(CHUNK_SIZE) {
        let mut params: Vec<Value> = Vec::with_capacity(CHUNK_SIZE * 3);
        for triple in chunk {
            params.push(Value::Integer(triple.0));
            params.push(Value::Integer(i64::from(triple.1)));
            params.push(Value::Integer(triple.2));
        }
        // Pad the tail with unmatchable triples.
        while params.len() < CHUNK_SIZE * 3 {
            params.push(Value::Integer(-1));
            params.push(Value::Integer(-1));
            params.push(Value::Integer(0));
        }
        let mut statement = conn.prepare_cached(&SQL)?;
        let rows = statement
            .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                Ok((
                    (
                        row.get::<_, i64>(2)?,
                        row.get::<_, i32>(3)?,
                        row.get::<_, i64>(4)?,
                    ),
                    ExistingConnection {
                        id: row.get(0)?,
                        dst_domain: row.get(1)?,
                        closed: row.get::<_, Option<i64>>(5)?.is_some(),
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        // Closed rows are a fallback for idempotent close markers. Open rows
        // sort last, with the newest id winning within each identity.
        found.extend(rows);
    }

    Ok(found)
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

/// The condition of `idx_connection_logs_blocked`, word for word.
fn blocked_clause(prefix: &str) -> String {
    format!("LOWER({prefix}action_taken) IN ('blocked', 'block')")
}

/// The clause for an `allowed` or `blocked` filter on `{prefix}action_taken`;
/// `None` for any other filter, which matches every row.
fn action_filter_clause(filter: &str, prefix: &str) -> Option<String> {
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
    timestamp: (get_unix_nanos(row, 1)?),
    app_id: 2, protocol: 3, src_ip: 4, src_port: 5, dst_ip: 6, dst_port: 7, dst_domain: 8,
    bytes_sent: 9, bytes_received: 10, action_taken: 11,
    last_seen: (get_unix_nanos(row, 12)?),
    country_code: 13, isp: 14, blocklist_names: 15, conn_id: 16, conn_pid: 17,
    closed_at: (row.get::<_, Option<i64>>(18)?.map(from_unix_nanos)),
    app_path: 19,
});

row_mapper!(map_application_log_summary(row) -> ApplicationLogSummary {
    app_id: 0, app_name: 1, app_path: 2,
    connection_count: (u64::try_from(row.get::<_, i64>(3)?).unwrap_or(u64::MAX)),
    blocked_count: (u64::try_from(row.get::<_, i64>(4)?).unwrap_or(u64::MAX)),
    bytes_sent: (u64::try_from(row.get::<_, i64>(5)?).unwrap_or(u64::MAX)),
    bytes_received: (u64::try_from(row.get::<_, i64>(6)?).unwrap_or(u64::MAX)),
    last_seen: (get_unix_nanos(row, 7)?),
});

#[cfg(test)]
mod tests {
    use super::*;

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
}
