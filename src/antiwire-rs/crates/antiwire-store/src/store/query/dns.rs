//! DNS-layer persistence: block rows and seen domains.

use time::OffsetDateTime;

use crate::error::Result;
use crate::models::format_timestamp;
use crate::store::Store;

impl Store {
    /// Records a DNS-layer block (`protocol = DNS`) as its own history row.
    ///
    /// Every blocked query appends a row so rewind shows each event; repeats
    /// for the same app and domain are not folded into an earlier row.
    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_dns_block_log(
        &self,
        app_id: i32,
        app_path: &str,
        domain: &str,
        last_seen: OffsetDateTime,
        blocklist_names: &str,
    ) -> Result<()> {
        self.insert_dns_block_logs(&[(
            app_id,
            domain.to_owned(),
            last_seen,
            blocklist_names.to_owned(),
            app_path.to_owned(),
        )])
        .map(|_| ())
    }

    /// Atomically appends a batch of completed DNS events and their activity totals.
    ///
    /// Each entry is `(app_id, domain, timestamp, blocklist_names, app_path)`;
    /// the path is captured at block time so the record keeps the version it
    /// ran from after an update.
    pub fn insert_dns_block_logs(
        &self,
        logs: &[(i32, String, OffsetDateTime, String, String)],
    ) -> Result<Vec<bool>> {
        if logs.is_empty() {
            return Ok(Vec::new());
        }
        self.db.transaction_with(|tx| {
            let mut insert = tx.prepare_cached(
                "INSERT INTO connection_logs (
                timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port, dst_domain,
                bytes_sent, bytes_received, action_taken, last_seen, country_code, isp,
                blocklist_names, closed_at, app_path
             ) VALUES (?1, ?2, 'DNS', '', 0, '', 0, ?3, 0, 0, 'BLOCKED', ?1, '', '', ?4, ?1, ?5)",
            )?;
            let mut sighting = tx.prepare_cached(
                "INSERT OR IGNORE INTO seen_domains (domain, first_seen) VALUES (?1, ?2)",
            )?;
            let mut activity =
                std::collections::HashMap::<_, super::activity::ActivityDelta>::new();
            let mut first_sightings = Vec::with_capacity(logs.len());
            for (app_id, domain, seen, names, app_path) in logs {
                let timestamp = format_timestamp(*seen);
                insert.execute(rusqlite::params![
                    timestamp, app_id, domain, names, app_path
                ])?;
                first_sightings.push(
                    sighting.execute(rusqlite::params![
                        domain.trim().to_ascii_lowercase(),
                        timestamp
                    ])? > 0,
                );
                let delta = activity
                    .entry(crate::models::activity_bucket_start(*seen))
                    .or_default();
                delta.event_count += 1;
                delta.blocked_count += 1;
            }
            super::activity::apply_activity_deltas(tx, &activity)?;
            Ok(first_sightings)
        })
    }

    /// Records a domain sighting. Returns `true` when this is the first time the domain
    /// has been seen (insert succeeded).
    pub fn record_domain_sighting(&self, domain: &str, seen_at: OffsetDateTime) -> Result<bool> {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            return Ok(false);
        }
        let inserted = self.db.execute_cached(
            "INSERT OR IGNORE INTO seen_domains (domain, first_seen) VALUES (?1, ?2)",
            rusqlite::params![domain, format_timestamp(seen_at)],
        )?;
        Ok(inserted > 0)
    }
}
