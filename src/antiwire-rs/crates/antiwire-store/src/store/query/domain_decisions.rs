//! Persisted `TypeSafe` ratings and the applied decision, one row per domain.

use std::borrow::Cow;

use rusqlite::OptionalExtension;

use crate::error::{Result, StoreError};
use crate::models::{DomainDecision, DomainLookup};
use crate::store::Store;

mod cache;
mod lookups;
mod page;
mod rows;

pub(crate) use cache::DecisionCache;
pub use cache::{DeletionFence, Resident, ResidentDecision};
use rows::{
    DOMAIN_DECISION_COLUMNS, INSERT_DOMAIN_DECISION, SELECT_DOMAIN_DECISION,
    UPSERT_DOMAIN_DECISION, map_domain_decision, write_decision,
};

/// A new applied verdict for a saved domain, worked out from its saved scores.
#[derive(Debug, Clone, Copy)]
pub struct OutcomeRevision<'a> {
    pub domain: &'a str,
    pub verdict: &'a str,
    pub top_category: &'a str,
    pub top_score: f64,
}

impl Store {
    /// Inserts or replaces the decision record for `decision.domain`.
    ///
    /// `first_seen` is preserved across updates; every other column, including
    /// `updated_at`, is replaced with the incoming values.
    pub fn upsert_domain_decision(&self, decision: &DomainDecision) -> Result<()> {
        self.upsert_domain_decision_unless_deleted(decision, None)
            .map(|_| ())
    }

    /// Inserts `decision` only when the row is absent and was not deleted after `fence`.
    ///
    /// An existing row is left unchanged, so a late classification cannot replace
    /// a newer save. Returns whether a row was inserted.
    pub fn insert_domain_decision_if_absent(
        &self,
        decision: &DomainDecision,
        fence: DeletionFence,
    ) -> Result<bool> {
        let domain = normalize_domain_key(&decision.domain)?;
        let _write = self.decision_write_lock.lock();
        if self.decision_cache.deleted_after(&domain, fence) {
            return Ok(false);
        }
        let inserted = self.db.transaction_with(|tx| {
            Ok(write_decision(
                tx,
                INSERT_DOMAIN_DECISION,
                &domain,
                decision,
            )?)
        })?;
        let Some(inserted) = inserted else {
            return Ok(false);
        };
        self.decision_cache.insert(inserted);
        Ok(true)
    }

    /// Replaces the saved decision unless `fence` is set and the domain was
    /// deleted after it. Returns whether the row was written.
    pub fn upsert_domain_decision_unless_deleted(
        &self,
        decision: &DomainDecision,
        fence: Option<DeletionFence>,
    ) -> Result<bool> {
        let domain = normalize_domain_key(&decision.domain)?;
        let _write = self.decision_write_lock.lock();
        if fence.is_some_and(|fence| self.decision_cache.deleted_after(&domain, fence)) {
            return Ok(false);
        }
        let saved = self.db.transaction_with(|tx| {
            Ok(write_decision(
                tx,
                UPSERT_DOMAIN_DECISION,
                &domain,
                decision,
            )?)
        })?;
        self.remember_saved(&domain, saved);
        Ok(true)
    }

    /// Writes the advanced decision and, when `lookup` is set, its registration
    /// row in one transaction. A lookup failure rolls the decision back, so the
    /// caller does not keep a new verdict after reporting failure.
    ///
    /// Returns false, saving nothing, when the decision's domain was deleted
    /// after `fence`. The registration row may belong to a parent domain
    /// (`example.com` for `sub.example.com`). If only that domain was deleted,
    /// the decision is still saved and just the stale registration row is
    /// dropped.
    pub fn save_advanced_check(
        &self,
        decision: &DomainDecision,
        fence: DeletionFence,
        lookup: Option<&DomainLookup>,
    ) -> Result<bool> {
        let domain = normalize_domain_key(&decision.domain)?;
        let lookup_domain = lookup
            .map(|lookup| normalize_domain_key(&lookup.domain))
            .transpose()?;
        let _write = self.decision_write_lock.lock();
        if self.decision_cache.deleted_after(&domain, fence) {
            return Ok(false);
        }
        let lookup_domain = lookup_domain
            .filter(|lookup_domain| !self.decision_cache.deleted_after(lookup_domain, fence));
        let saved = self.db.transaction_with(|tx| {
            let saved = write_decision(tx, UPSERT_DOMAIN_DECISION, &domain, decision)?;
            if let Some((lookup, lookup_domain)) = lookup.zip(lookup_domain.as_ref()) {
                Self::write_domain_lookup_tx(tx, lookup_domain, lookup)?;
            }
            Ok(saved)
        })?;
        self.remember_saved(&domain, saved);
        Ok(true)
    }

    /// Remembers the row a write returned for the normalized `domain`, or
    /// forgets the domain when the write returned none.
    fn remember_saved(&self, domain: &str, saved: Option<DomainDecision>) {
        match saved {
            Some(saved) => self.decision_cache.insert(saved),
            None => self.decision_cache.remove(domain),
        }
    }

    /// Returns a resident saved decision without touching SQLite. A missing
    /// entry means only that the caller must use `get_domain_decision`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn cached_domain_decision(&self, domain: &str) -> Option<DomainDecision> {
        let domain = normalize_domain_key(domain).ok()?;
        self.decision_cache.resident(&domain).decision.saved()
    }

    /// Copy selected fields for an already normalized key without cloning the row.
    #[must_use]
    pub fn project_normalized_decision<T>(
        &self,
        domain: &str,
        read: impl FnOnce(&DomainDecision) -> T,
    ) -> Resident<T> {
        self.decision_cache.project(domain, read)
    }

    /// What memory alone knows about `domain`'s saved decision, without
    /// touching SQLite: the decision, that a recent read found none, or
    /// nothing. Every write in this process replaces what is remembered, so
    /// only another process's write can be missed, and for no longer than
    /// [`DNS_AI_DECISION_CACHE_TTL`].
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn resident_domain_decision(&self, domain: &str) -> Resident {
        normalize_domain_key(domain).map_or(Resident::UNKNOWN, |domain| {
            self.decision_cache.resident(&domain)
        })
    }

    /// Reads `domain`'s decision from SQLite again, whatever memory holds,
    /// and remembers what it finds for a new residency period.
    pub fn reload_domain_decision(&self, domain: &str) -> Result<Option<DomainDecision>> {
        let domain = normalize_domain_key(domain)?;
        let _write = self.decision_write_lock.lock();
        self.read_through(&domain)
    }

    /// Makes what memory holds for `domain` look `age` old.
    #[cfg(any(test, feature = "test-support"))]
    pub fn age_resident_decision(&self, domain: &str, age: std::time::Duration) {
        let Some(read_at) = std::time::Instant::now().checked_sub(age) else {
            return;
        };
        self.decision_cache.backdate(domain, read_at);
    }

    /// Returns the decision record for `domain`, if it has been classified.
    ///
    /// A domain SQLite was recently found not to have is answered from memory too.
    pub fn get_domain_decision(&self, domain: &str) -> Result<Option<DomainDecision>> {
        let domain = normalize_domain_key(domain)?;
        let mut resident = self.decision_cache.resident(&domain).decision;
        if resident == ResidentDecision::Unknown {
            let _write = self.decision_write_lock.lock();
            resident = self.decision_cache.resident(&domain).decision;
            if resident == ResidentDecision::Unknown {
                return self.read_through(&domain);
            }
        }
        Ok(resident.saved())
    }

    /// Reads the row for the normalized `domain` and remembers what it finds.
    /// The caller holds the write lock, so no save in this process falls
    /// between the read and the note of it.
    fn read_through(&self, domain: &str) -> Result<Option<DomainDecision>> {
        let stored = self.db.query_optional(
            SELECT_DOMAIN_DECISION,
            rusqlite::params![domain],
            map_domain_decision,
        )?;
        match &stored {
            Some(decision) => self.decision_cache.insert(decision.clone()),
            None => self.decision_cache.insert_not_saved(domain),
        }
        Ok(stored)
    }

    /// Replaces the applied verdicts in `revisions`, leaving scores and
    /// timestamps, in one transaction. A domain whose row is gone, or already
    /// has its revised verdict, is left alone.
    ///
    /// Returns how many rows changed. The in-memory copies are updated too, so
    /// a later cache hit does not keep a verdict from before this write; one
    /// whose row did not change is forgotten, and read again when next asked
    /// for.
    pub fn revise_domain_decision_outcomes(
        &self,
        revisions: &[OutcomeRevision<'_>],
    ) -> Result<u64> {
        let domains = revisions
            .iter()
            .map(|revision| normalize_domain_key(revision.domain))
            .collect::<Result<Vec<_>>>()?;
        let _write = self.decision_write_lock.lock();
        let revised = self.db.transaction_with(|tx| {
            let mut update = tx.prepare_cached(
                "UPDATE domain_decisions
                 SET verdict = ?2, top_category = ?3, top_score = ?4
                 WHERE domain = ?1
                   AND NOT (verdict = ?2 AND top_category = ?3 AND abs(top_score - ?4) <= ?5)",
            )?;
            revisions
                .iter()
                .zip(&domains)
                .map(|(revision, domain)| {
                    let changed = update.execute(rusqlite::params![
                        domain,
                        revision.verdict,
                        revision.top_category,
                        revision.top_score,
                        f64::EPSILON,
                    ])?;
                    Ok(changed > 0)
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut changed = 0;
        for ((revision, domain), revised) in revisions.iter().zip(&domains).zip(revised) {
            if revised {
                changed += 1;
                self.decision_cache.revise_outcome(
                    domain,
                    revision.verdict,
                    revision.top_category,
                    revision.top_score,
                );
            } else {
                self.decision_cache.remove(domain);
            }
        }
        Ok(changed)
    }

    /// Deletes the saved decision for `domain` from SQLite and the cache.
    ///
    /// Returns the row that was removed, read in the same statement, so the
    /// caller learns the verdict that stopped applying. A missing row still
    /// drops a stale cache entry so a later lookup cannot reuse a decision
    /// that no longer exists. Equivalent names (`Example.COM.`) share one key.
    pub fn delete_domain_decision(&self, domain: &str) -> Result<Option<DomainDecision>> {
        let domain = normalize_domain_key(domain)?;
        let _write = self.decision_write_lock.lock();
        let deleted = self.db.transaction_with(|tx| {
            let deleted = tx
                .query_row(
                    &format!(
                        "DELETE FROM domain_decisions WHERE domain = ?1
                         RETURNING {DOMAIN_DECISION_COLUMNS}"
                    ),
                    rusqlite::params![domain],
                    map_domain_decision,
                )
                .optional()?;
            tx.execute(
                "DELETE FROM domain_lookups WHERE domain = ?1",
                rusqlite::params![domain],
            )?;
            Ok(deleted)
        })?;
        self.decision_cache.remove(&domain);
        // A first lookup or classification may still be running even when
        // there was no decision row to delete.
        self.decision_cache.mark_deleted(&domain);
        Ok(deleted)
    }
}

/// Canonical decision key: lowercase ASCII without a trailing dot.
///
/// Matches DNS (`DomainKey`) and AI (`normalize_domain`) normalization so
/// lookup, classification, persistence, and concurrent-request coordination
/// share one key. Equivalent names (`Example.COM.`, `example.com`) map to the
/// same row, and saved negative classifications suppress new AI calls.
/// Already lowercase keys borrow the input, even when trimming is needed.
pub fn normalize_domain_key(domain: &str) -> Result<Cow<'_, str>> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() {
        return Err(StoreError::InvalidInput("domain is empty".to_owned()));
    }
    Ok(if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    })
}

#[cfg(test)]
mod page_tests;
