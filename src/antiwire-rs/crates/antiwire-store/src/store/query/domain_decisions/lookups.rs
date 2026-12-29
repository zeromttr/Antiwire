//! Saved registration records, one row per domain.

use rusqlite::Transaction;
use time::OffsetDateTime;

use super::{DeletionFence, normalize_domain_key};
use crate::error::Result;
use crate::models::{DomainLookup, format_timestamp, parse_timestamp};
use crate::store::Store;

impl Store {
    /// Replaces a registration record unless the domain was deleted after
    /// `fence`, which is taken before the network lookup begins. Returns
    /// whether the record was saved.
    pub fn upsert_domain_lookup(
        &self,
        lookup: &DomainLookup,
        fence: DeletionFence,
    ) -> Result<bool> {
        let domain = normalize_domain_key(&lookup.domain)?;
        let _write = self.decision_write_lock.lock();
        if self.decision_cache.deleted_after(&domain, fence) {
            return Ok(false);
        }
        self.db.transaction_with(|tx| {
            Self::write_domain_lookup_tx(tx, &domain, lookup)?;
            Ok(())
        })?;
        Ok(true)
    }

    /// The saved registration record, if one was stored.
    pub fn get_domain_lookup(&self, domain: &str) -> Result<Option<DomainLookup>> {
        let domain = normalize_domain_key(domain)?;
        self.db.query_optional(
            "SELECT domain, source, registrar, registrar_id, statuses, nameservers,
                    registered_at, expires_at, registry_updated_at, registrant_name,
                    registrant_organization, redacted, dnssec, fetched_at
             FROM domain_lookups WHERE domain = ?1",
            rusqlite::params![domain],
            map_domain_lookup,
        )
    }

    pub(super) fn write_domain_lookup_tx(
        tx: &Transaction<'_>,
        domain: &str,
        lookup: &DomainLookup,
    ) -> Result<usize> {
        tx.execute(
            "INSERT INTO domain_lookups (
                domain, source, registrar, registrar_id, statuses, nameservers,
                registered_at, expires_at, registry_updated_at, registrant_name,
                registrant_organization, redacted, dnssec, fetched_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(domain) DO UPDATE SET
                source = excluded.source,
                registrar = excluded.registrar,
                registrar_id = excluded.registrar_id,
                statuses = excluded.statuses,
                nameservers = excluded.nameservers,
                registered_at = excluded.registered_at,
                expires_at = excluded.expires_at,
                registry_updated_at = excluded.registry_updated_at,
                registrant_name = excluded.registrant_name,
                registrant_organization = excluded.registrant_organization,
                redacted = excluded.redacted,
                dnssec = excluded.dnssec,
                fetched_at = excluded.fetched_at",
            rusqlite::params![
                domain,
                lookup.source,
                lookup.registrar,
                lookup.registrar_id,
                join_list(&lookup.statuses),
                join_list(&lookup.nameservers),
                lookup.registered_at.map(format_timestamp),
                lookup.expires_at.map(format_timestamp),
                lookup.registry_updated_at.map(format_timestamp),
                lookup.registrant_name,
                lookup.registrant_organization,
                lookup.redacted,
                lookup.dnssec,
                format_timestamp(lookup.fetched_at),
            ],
        )
        .map_err(Into::into)
    }
}

fn join_list(items: &[String]) -> String {
    items.join("\n")
}

fn split_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        Vec::new()
    } else {
        value.split('\n').map(str::to_owned).collect()
    }
}

fn optional_time(value: Option<String>) -> rusqlite::Result<Option<OffsetDateTime>> {
    value
        .map(|text| {
            parse_timestamp(&text).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })
        .transpose()
}

row_mapper!(map_domain_lookup(row) -> DomainLookup {
    domain: 0, source: 1, registrar: 2, registrar_id: 3,
    statuses: (split_list(&row.get::<_, String>(4)?)),
    nameservers: (split_list(&row.get::<_, String>(5)?)),
    registered_at: (optional_time(row.get(6)?)?),
    expires_at: (optional_time(row.get(7)?)?),
    registry_updated_at: (optional_time(row.get(8)?)?),
    registrant_name: 9, registrant_organization: 10, redacted: 11, dnssec: 12,
    fetched_at: (optional_time(Some(row.get(13)?))?.expect("fetched_at")),
});
