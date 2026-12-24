//! DNS-layer persistence: block rows and seen domains.

use time::OffsetDateTime;

use crate::error::Result;
use crate::models::{DnsBlock, activity_bucket_start, to_unix_nanos};
use crate::store::Store;

/// Saves a domain the first time it is seen, and changes nothing after that.
const INSERT_SIGHTING: &str =
    "INSERT OR IGNORE INTO seen_domains (domain, first_seen) VALUES (?1, ?2)";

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
        self.insert_dns_block_logs(&[DnsBlock {
            app_id,
            app_path: app_path.to_owned(),
            domain: domain.to_owned(),
            timestamp: last_seen,
            blocklist_names: blocklist_names.to_owned(),
        }])
        .map(|_| ())
    }

    /// Atomically appends a batch of completed DNS events and their activity totals.
    ///
    /// Returns, per block, whether it is the first sighting of its domain.
    pub fn insert_dns_block_logs(&self, blocks: &[DnsBlock]) -> Result<Vec<bool>> {
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        self.db.transaction(|tx| {
            let mut insert = tx.prepare_cached(
                "INSERT INTO connection_logs (
                timestamp, app_id, protocol, src_ip, src_port, dst_ip, dst_port, dst_domain,
                bytes_sent, bytes_received, action_taken, last_seen, country_code, isp,
                blocklist_names, closed_at, app_path
             ) VALUES (?1, ?2, 'DNS', '', 0, '', 0, ?3, 0, 0, 'BLOCKED', ?1, '', '', ?4, ?1, ?5)",
            )?;
            let mut sighting = tx.prepare_cached(INSERT_SIGHTING)?;
            let mut activity =
                std::collections::HashMap::<_, super::activity::ActivityDelta>::new();
            let mut first_sightings = Vec::with_capacity(blocks.len());
            for block in blocks {
                let timestamp = to_unix_nanos(block.timestamp);
                insert.execute(rusqlite::params![
                    timestamp,
                    block.app_id,
                    block.domain,
                    block.blocklist_names,
                    block.app_path,
                ])?;
                first_sightings.push(
                    sighting.execute(rusqlite::params![
                        block.domain.trim().to_ascii_lowercase(),
                        timestamp
                    ])? > 0,
                );
                let delta = activity
                    .entry(activity_bucket_start(block.timestamp))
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
            INSERT_SIGHTING,
            rusqlite::params![domain, to_unix_nanos(seen_at)],
        )?;
        Ok(inserted > 0)
    }
}
