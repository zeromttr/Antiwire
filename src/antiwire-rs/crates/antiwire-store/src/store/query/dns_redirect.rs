//! The system DNS redirect record: what restores the host's DNS while it
//! points at Antiwire's resolver. Only `antiwire-dns-redirect` writes it.

use time::OffsetDateTime;

use crate::error::Result;
use crate::models::format_timestamp;

impl crate::store::Store {
    /// The snapshot that restores the redirect in place, or `None` when no
    /// redirect is recorded.
    #[cfg(any(test, feature = "test-support"))]
    pub fn get_dns_redirect(&self) -> Result<Option<String>> {
        Ok(self.dns_redirect_record()?.map(|(_, snapshot)| snapshot))
    }

    /// A single read keeps the snapshot paired with its generation. Older
    /// databases without a recorded timestamp predate versioned journals.
    pub fn dns_redirect_record(&self) -> Result<Option<(i64, String)>> {
        self.db
            .query_optional("SELECT * FROM dns_redirect WHERE id = 1", [], |row| {
                let generation = row
                    .as_ref()
                    .column_index("recorded_at")
                    .ok()
                    .and_then(|index| crate::store::get_timestamp(row, index).ok())
                    .and_then(|stamp| i64::try_from(stamp.unix_timestamp_nanos()).ok())
                    .unwrap_or_default();
                Ok((generation, row.get("snapshot")?))
            })
    }

    /// Records a redirect in place that `snapshot` restores, replacing any
    /// earlier record.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_dns_redirect(&self, snapshot: &str) -> Result<()> {
        self.save_dns_redirect(snapshot, 0).map(|_| ())
    }

    /// Advance beyond both surviving generations, even if the clock moved backwards.
    pub fn save_dns_redirect(&self, snapshot: &str, journal_generation: i64) -> Result<i64> {
        let previous = self
            .dns_redirect_record()?
            .map_or(0, |(generation, _)| generation)
            .max(journal_generation);
        let next = previous
            .checked_add(1)
            .ok_or_else(|| crate::StoreError::InvalidInput("DNS generation exhausted".into()))?;
        let stamp = OffsetDateTime::now_utc().max(
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(next))
                .map_err(|e| crate::StoreError::InvalidInput(e.to_string()))?,
        );
        let generation = i64::try_from(stamp.unix_timestamp_nanos())
            .map_err(|e| crate::StoreError::InvalidInput(e.to_string()))?;
        self.db.execute_durable(
            "INSERT INTO dns_redirect (id, snapshot, recorded_at) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE
             SET snapshot = excluded.snapshot, recorded_at = excluded.recorded_at",
            rusqlite::params![snapshot, format_timestamp(stamp)],
        )?;
        Ok(generation)
    }

    /// Clears the record, once the redirect it describes is restored.
    pub fn clear_dns_redirect(&self) -> Result<()> {
        self.db
            .execute_durable("DELETE FROM dns_redirect WHERE id = 1", [])?;
        Ok(())
    }
}
