//! What memory holds of saved decisions, and of recent deletions.

use std::sync::Arc;
use std::time::{Duration, Instant};

use antiwire_tuning::{DNS_AI_DECISION_CACHE_CAP, DNS_AI_DECISION_CACHE_TTL};
use moka::policy::EvictionPolicy;
use moka::sync::Cache;

use crate::models::DomainDecision;

/// How long a delete suppresses an in-flight classification from saving that domain.
///
/// Background persist retries finish well inside this window. After it, a new
/// classification may save the domain again.
const DECISION_DELETE_GUARD: Duration = Duration::from_secs(180);

/// When work on a domain began, taken before its network calls.
///
/// A save that carries a fence is dropped if the domain was deleted after the
/// fence was taken, so a classification or registry lookup that was already
/// running cannot bring back a row the user just deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeletionFence(Instant);

impl DeletionFence {
    /// A fence at this moment.
    #[must_use]
    pub fn now() -> Self {
        Self(Instant::now())
    }
}

#[derive(Clone)]
struct CacheEntry {
    decision: DomainDecision,
    cached_at: Instant,
}

/// What memory alone knows about a domain's saved decision.
#[derive(Debug, Clone, PartialEq)]
pub enum ResidentDecision<T = DomainDecision> {
    /// The saved decision.
    Saved(T),
    /// SQLite was read within [`DNS_AI_DECISION_CACHE_TTL`]
    /// and has no decision for the domain.
    NotSaved,
    /// Not in memory. Only [`crate::Store::get_domain_decision`] can tell.
    Unknown,
}

impl<T> ResidentDecision<T> {
    /// The saved decision, when memory holds one.
    pub(super) fn saved(self) -> Option<T> {
        match self {
            Self::Saved(decision) => Some(decision),
            Self::NotSaved | Self::Unknown => None,
        }
    }
}

/// A [`ResidentDecision`], and whether it is about to leave memory.
#[derive(Debug, Clone, PartialEq)]
pub struct Resident<T = DomainDecision> {
    pub decision: ResidentDecision<T>,
    /// The entry is within [`antiwire_tuning::DNS_AI_DECISION_REFRESH_LEAD`]
    /// of expiring. A caller that keeps deciding from memory should have
    /// [`crate::Store::reload_domain_decision`] run off its own path.
    pub refresh_due: bool,
}

impl<T> Resident<T> {
    pub(super) const UNKNOWN: Self = Self {
        decision: ResidentDecision::Unknown,
        refresh_due: false,
    };

    /// `decision` as read at `read_at`, or [`Self::UNKNOWN`] once that is
    /// too long ago to rely on.
    fn aged(read_at: Instant, decision: impl FnOnce() -> ResidentDecision<T>) -> Self {
        let ttl = DNS_AI_DECISION_CACHE_TTL;
        let age = read_at.elapsed();
        if age >= ttl {
            return Self::UNKNOWN;
        }
        Self {
            decision: decision(),
            refresh_due: age >= ttl.saturating_sub(antiwire_tuning::DNS_AI_DECISION_REFRESH_LEAD),
        }
    }
}

/// Store serializes fills with commits. Readers check saved decisions first.
pub(crate) struct DecisionCache {
    saved: Cache<String, Arc<CacheEntry>>,
    /// A burst of never-classified names must not evict saved decisions.
    not_saved: Cache<String, Instant>,
    /// Recent deletions suppress older in-flight saves.
    deleted_at: Cache<String, Instant>,
}

impl DecisionCache {
    pub(crate) fn new() -> Self {
        fn bounded<V: Clone + Send + Sync + 'static>(ttl: Duration) -> Cache<String, V> {
            Cache::builder()
                .max_capacity(DNS_AI_DECISION_CACHE_CAP as u64)
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(ttl)
                .build()
        }

        Self {
            saved: bounded(DNS_AI_DECISION_CACHE_TTL),
            not_saved: bounded(DNS_AI_DECISION_CACHE_TTL),
            deleted_at: bounded(DECISION_DELETE_GUARD),
        }
    }

    pub(super) fn mark_deleted(&self, domain: &str) {
        self.deleted_at.insert(domain.to_owned(), Instant::now());
    }

    pub(super) fn deleted_after(&self, domain: &str, fence: DeletionFence) -> bool {
        self.deleted_at
            .get(domain)
            .is_some_and(|at| at > fence.0 && at.elapsed() < DECISION_DELETE_GUARD)
    }

    pub(super) fn resident(&self, domain: &str) -> Resident {
        self.project(domain, Clone::clone)
    }

    pub(super) fn project<T>(
        &self,
        domain: &str,
        read: impl FnOnce(&DomainDecision) -> T,
    ) -> Resident<T> {
        if let Some(entry) = self.saved.get(domain) {
            Resident::aged(entry.cached_at, || {
                ResidentDecision::Saved(read(&entry.decision))
            })
        } else if let Some(read_at) = self.not_saved.get(domain) {
            Resident::aged(read_at, || ResidentDecision::NotSaved)
        } else {
            Resident::UNKNOWN
        }
    }

    pub(super) fn insert(&self, decision: DomainDecision) {
        let entry = Arc::new(CacheEntry {
            decision,
            cached_at: Instant::now(),
        });
        let domain = &entry.decision.domain;
        self.saved.insert(domain.clone(), Arc::clone(&entry));
        self.not_saved.invalidate(domain);
    }

    /// Records that SQLite, read just now, has no decision for `domain`.
    pub(super) fn insert_not_saved(&self, domain: &str) {
        self.saved.invalidate(domain);
        self.not_saved.insert(domain.to_owned(), Instant::now());
    }

    /// Forgets everything about `domain`, so the next read asks SQLite.
    pub(super) fn remove(&self, domain: &str) {
        self.saved.invalidate(domain);
        self.not_saved.invalidate(domain);
    }

    #[cfg(test)]
    pub(super) fn clear(&self) {
        self.saved.invalidate_all();
        self.not_saved.invalidate_all();
    }

    /// Makes what is held for `domain` look as if it was read at `read_at`.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn backdate(&self, domain: &str, read_at: Instant) {
        if let Some(mut entry) = self.saved.get(domain) {
            Arc::make_mut(&mut entry).cached_at = read_at;
            self.saved.insert(domain.to_owned(), entry);
        } else if self.not_saved.contains_key(domain) {
            self.not_saved.insert(domain.to_owned(), read_at);
        }
    }

    /// Updates the verdict fields of a resident entry. A miss leaves the cache
    /// empty so the next read fills it from the row just written.
    pub(super) fn revise_outcome(
        &self,
        domain: &str,
        verdict: &str,
        top_category: &str,
        top_score: f64,
    ) {
        self.not_saved.invalidate(domain);
        let Some(mut entry) = self.saved.get(domain) else {
            return;
        };
        let decision = &mut Arc::make_mut(&mut entry).decision;
        verdict.clone_into(&mut decision.verdict);
        top_category.clone_into(&mut decision.top_category);
        decision.top_score = top_score;
        self.saved.insert(domain.to_owned(), entry);
    }
}

#[cfg(test)]
mod tests;
