//! Writing connection history: reserved rows, batches of updates, and names
//! found late.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rusqlite::ToSql;
use time::OffsetDateTime;

use super::super::activity::{ActivityDelta, apply_activity_deltas};
use super::super::origins::origin_id;
use super::filter::is_blocked_action;
use crate::error::Result;
use crate::models::{NewConnectionLog, Origin, activity_bucket_start, to_unix_nanos};
use crate::remote_name::RemoteName;
use crate::store::Store;

impl Store {
    /// The highest id a connection's row has had, its row deleted since or not.
    pub(in crate::store) fn last_connection_row(&self) -> Result<i64> {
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

    /// Writes connection logs, each to the row whose id it carries: the first creates the
    /// row, and a later one adds its bytes to the row and gives it the rest of what it says.
    /// All in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error when a write fails; nothing is applied.
    pub fn insert_connection_logs<'a>(
        &self,
        logs: impl IntoIterator<Item = &'a NewConnectionLog>,
    ) -> Result<()> {
        let mut logs = logs.into_iter().peekable();
        if logs.peek().is_none() {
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
                    closed_at = ?13, origin_id = ?14
                 WHERE id = ?1",
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO connection_logs (
                    id, app_id, app_path, bytes_sent, bytes_received, last_seen, action_taken,
                    dst_domain, dst_domain_inferred, country_code, isp, blocklist_names,
                    closed_at, origin_id, timestamp, protocol, src_ip, src_port, dst_ip,
                    dst_port
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19, ?20)",
            )?;
            let mut activity = HashMap::<OffsetDateTime, ActivityDelta>::new();
            // Those of one process are one value, which is far cheaper to tell than its text.
            let mut origins = HashMap::<*const Origin, i64>::new();
            for log in logs {
                let delta = activity
                    .entry(activity_bucket_start(log.last_seen))
                    .or_default();
                delta.event_count += u64::from(log.updates);
                delta.bytes_sent += u64::try_from(log.bytes_sent).unwrap_or(0);
                delta.bytes_received += u64::try_from(log.bytes_received).unwrap_or(0);

                let start = to_unix_nanos(log.timestamp);
                // The clock can step back while a connection is open. The time filters
                // read one end of a connection each, so its end must not come before
                // its start.
                let last_seen = to_unix_nanos(log.last_seen).max(start);
                let closed_at = log.is_close.then_some(last_seen);
                let origin_id = match &log.origin {
                    None => None,
                    Some(origin) => Some(match origins.entry(Arc::as_ptr(origin)) {
                        Entry::Occupied(entry) => *entry.get(),
                        Entry::Vacant(entry) => *entry.insert(origin_id(tx, origin)?),
                    }),
                };
                let changing: [&dyn ToSql; 14] = [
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
                    &origin_id,
                ];
                if update.execute(changing.as_slice())? > 0 {
                    continue;
                }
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

    /// Gives the rows of connections other names than their last logs said, all in one
    /// transaction. A connection without a row is passed over.
    ///
    /// # Errors
    ///
    /// Returns an error when an update fails; nothing is applied.
    pub fn rename_connections<'a>(
        &self,
        names: impl IntoIterator<Item = (i64, &'a RemoteName)>,
    ) -> Result<()> {
        self.db.transaction(|tx| {
            let mut update = tx.prepare_cached(
                "UPDATE connection_logs SET dst_domain = ?2, dst_domain_inferred = ?3
                  WHERE id = ?1",
            )?;
            for (id, name) in names {
                update.execute(rusqlite::params![id, name.as_str(), name.is_inferred()])?;
            }
            Ok(())
        })
    }
}
