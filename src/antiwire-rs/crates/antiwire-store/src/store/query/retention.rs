//! Bounded retention for disposable history. Active policy and presence watches survive.
//!
//! Two tables are deliberately left out. `seen_domains` is the baseline for
//! "new domain" events, so deleting a row would announce a familiar domain as
//! new; it holds one small row per distinct domain. `domain_decisions` doubles
//! as the AI classification cache and audit trail, and deleting a row would
//! send that domain to the paid classifier again.

use antiwire_tuning::LOG_RETENTION_PURGE_BATCH_SIZE;

use crate::models::{activity_bucket_start, format_timestamp, to_unix_nanos};
use crate::{Store, StoreError};
use rusqlite::ToSql;
use time::OffsetDateTime;

impl Store {
    /// Deletes history from before `cutoff`, at most one batch per table, and
    /// returns the number of rows deleted.
    ///
    /// An activity bucket is a 30-minute total keyed by its start, so the one
    /// that `cutoff` falls in is kept whole.
    ///
    /// The space the rows took stays in the database file for new ones to use,
    /// until [`Self::reclaim_space`] returns it.
    pub fn purge_history_before(&self, cutoff: OffsetDateTime) -> Result<u64, StoreError> {
        let connection_cutoff = to_unix_nanos(cutoff);
        let connections = self.purge_batch(
            "DELETE FROM connection_logs WHERE id IN (
                SELECT id FROM connection_logs WHERE timestamp < ?1 ORDER BY timestamp LIMIT ?2)",
            connection_cutoff,
        )?;
        // Bound the liveness set: a query can never again return a connection
        // whose start was purged. A full batch may leave older rows for the
        // next pass, and those keep their liveness until they are gone.
        if connections < u64::from(LOG_RETENTION_PURGE_BATCH_SIZE) {
            self.active_conns
                .lock()
                .retain(|(_, _, start)| *start >= connection_cutoff);
        }

        let buckets = self.purge_batch(
            "DELETE FROM activity_buckets WHERE bucket_start IN (
                SELECT bucket_start FROM activity_buckets WHERE bucket_start < ?1
                ORDER BY bucket_start LIMIT ?2)",
            format_timestamp(activity_bucket_start(cutoff)),
        )?;

        let mut removed = connections + buckets;
        let cutoff = format_timestamp(cutoff);
        for sql in [
            "DELETE FROM alerts WHERE id IN (SELECT id FROM alerts WHERE timestamp < ?1 ORDER BY timestamp LIMIT ?2)",
            "DELETE FROM domain_lookups WHERE domain IN (SELECT domain FROM domain_lookups WHERE fetched_at < ?1 ORDER BY fetched_at LIMIT ?2)",
            "DELETE FROM network_devices WHERE mac_address IN (
                SELECT d.mac_address FROM network_devices d WHERE d.present = 0 AND d.last_seen < ?1
                AND NOT EXISTS (SELECT 1 FROM network_device_watches w WHERE
                    (w.mac_address <> '' AND LOWER(w.mac_address) = LOWER(d.mac_address)) OR
                    (w.ip_address <> '' AND w.ip_address = d.ip_address))
                ORDER BY d.last_seen LIMIT ?2)",
        ] {
            removed += self.purge_batch(sql, &cutoff)?;
        }
        Ok(removed)
    }

    /// Runs a `DELETE` that takes the cutoff as `?1` and the batch size as `?2`.
    fn purge_batch(&self, sql: &str, cutoff: impl ToSql) -> Result<u64, StoreError> {
        self.db.execute_cached(
            sql,
            rusqlite::params![cutoff, LOG_RETENTION_PURGE_BATCH_SIZE],
        )
    }

    /// Returns one batch of the space deleted rows left to the filesystem, and
    /// says whether more is left. Call it until none is, and let other work
    /// run in between.
    pub fn reclaim_space(&self) -> Result<bool, StoreError> {
        self.db.reclaim_pages()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_deletes_at_most_one_batch_per_table() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("db.sqlite")).unwrap();
        store
            .db
            .execute_batch(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1005)
            INSERT INTO alerts(alert_type,title,message,timestamp,severity)
            SELECT 'test','test','','2000-01-01T00:00:00Z','low' FROM n;
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1005)
            INSERT INTO connection_logs(timestamp,last_seen) SELECT 0, 0 FROM n;",
            )
            .unwrap();
        let cutoff = OffsetDateTime::now_utc();
        assert_eq!(store.purge_history_before(cutoff).unwrap(), 2000);
        assert_eq!(store.list_alerts().unwrap().len(), 5);
        assert_eq!(
            store
                .query_connection_logs(&crate::ConnectionLogQuery::default())
                .unwrap()
                .total_count,
            5
        );
        assert_eq!(store.purge_history_before(cutoff).unwrap(), 10);
        assert_eq!(store.purge_history_before(cutoff).unwrap(), 0);
    }

    #[test]
    fn retention_keeps_ai_decisions_sightings_and_watched_or_online_devices() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("db.sqlite")).unwrap();
        store.db.execute_batch("INSERT INTO domain_decisions(domain, verdict, first_seen, updated_at) VALUES
            ('blocked.test','block','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z'),
            ('old.test','record','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z');
            INSERT INTO network_devices(mac_address, ip_address, first_seen, last_seen, present) VALUES
            ('stale','192.168.1.1','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z',0),
            ('watched','192.168.1.2','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z',0),
            ('online','192.168.1.3','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z',1);
            INSERT INTO network_device_watches(mac_address) VALUES ('watched');
            INSERT INTO seen_domains(domain, first_seen) VALUES ('daily.test', 0);").unwrap();
        assert_eq!(
            store
                .purge_history_before(OffsetDateTime::now_utc())
                .unwrap(),
            1
        );
        assert_eq!(store.list_network_devices().unwrap().len(), 2);
        let count = |table: &str| {
            store
                .db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert_eq!(count("domain_decisions"), 2);
        assert_eq!(count("seen_domains"), 1);
        assert_eq!(
            store
                .db
                .query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
