//! When the data the daemon downloads was last synced.

use rusqlite::params;
use time::OffsetDateTime;

use crate::error::Result;
use crate::models::format_timestamp;
use crate::store::get_timestamp;

/// Data the daemon downloads, and downloads again once it is old.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncedData {
    HostsBlocklists,
    GeoIpDatabase,
}

impl SyncedData {
    const fn id(self) -> &'static str {
        match self {
            Self::HostsBlocklists => "hosts_blocklists",
            Self::GeoIpDatabase => "geoip_database",
        }
    }
}

impl crate::store::Store {
    /// When `data` was last synced, or `None` if it never was.
    pub fn last_synced(&self, data: SyncedData) -> Result<Option<OffsetDateTime>> {
        self.db.query_optional(
            "SELECT synced_at FROM data_syncs WHERE data = ?1",
            [data.id()],
            |row| get_timestamp(row, 0),
        )
    }

    /// Records that `data` was synced at `at`.
    pub fn record_sync(&self, data: SyncedData, at: OffsetDateTime) -> Result<()> {
        self.db.execute(
            "INSERT INTO data_syncs (data, synced_at) VALUES (?1, ?2)
             ON CONFLICT (data) DO UPDATE SET synced_at = excluded.synced_at",
            params![data.id(), format_timestamp(at)],
        )?;
        Ok(())
    }
}
