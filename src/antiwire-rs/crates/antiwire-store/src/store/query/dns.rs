//! The domains this machine has looked up.

use time::OffsetDateTime;

use crate::error::Result;
use crate::models::to_unix_nanos;
use crate::store::Store;

impl Store {
    /// Records a domain sighting. Returns `true` when this is the first time the domain
    /// has been seen (insert succeeded).
    pub fn record_domain_sighting(&self, domain: &str, seen_at: OffsetDateTime) -> Result<bool> {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            return Ok(false);
        }
        let inserted = self.db.execute_cached(
            "INSERT OR IGNORE INTO seen_domains (domain, first_seen) VALUES (?1, ?2)",
            rusqlite::params![domain, to_unix_nanos(seen_at)],
        )?;
        Ok(inserted > 0)
    }
}
