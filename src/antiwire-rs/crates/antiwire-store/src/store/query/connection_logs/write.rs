//! Writing connection history: batches of updates, late attribution and
//! domains, and the purge of old rows.

use std::collections::HashMap;
use std::sync::LazyLock;

use antiwire_tuning::LOG_RETENTION_PURGE_BATCH_SIZE;
use rusqlite::{OptionalExtension, types::Value};
use time::OffsetDateTime;

use super::super::activity::{ActivityDelta, apply_activity_deltas};
use super::filter::is_blocked_action;
use crate::domain_evidence::prefer_dst_domain;
use crate::error::Result;
use crate::models::{
    ConnectionDomainUpgrade, ConnectionLogAttribution, NewConnectionLog, activity_bucket_start,
    to_unix_nanos,
};
use crate::store::{Store, row_id_to_i32};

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
}

/// The statements [`Store::insert_connection_logs`] prepares once per batch.
struct ConnectionLogStatements<'a> {
    update: rusqlite::CachedStatement<'a>,
    insert: rusqlite::CachedStatement<'a>,
    close: rusqlite::CachedStatement<'a>,
}

/// Advances one connection log: accumulates onto the row matching its identity
/// triple, or inserts a fresh row when nothing open matches.
///
/// A row that already carries a close time is terminal and never accumulates:
/// the flush starts a new row instead, so traffic that arrived after the close
/// cannot rewrite a finished connection. A flush marked as a close records its
/// time (first close wins) and releases the triple, so any later flush for it
/// also starts fresh.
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
