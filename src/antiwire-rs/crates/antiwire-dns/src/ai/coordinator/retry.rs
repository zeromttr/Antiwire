//! Background retries: classifying a domain again after a transient
//! failure, and saving a finished classification whose write failed.

use std::sync::Arc;
use std::time::Instant;

use antiwire_store::{DeletionFence, DomainDecision as StoredDecision};
use dashmap::DashMap;
use tokio::sync::OwnedSemaphorePermit;

use super::jobs::{Admission, PersistError};
use super::AiCoordinator;

impl AiCoordinator {
    /// Bounded background retry with backoff for failed classifications.
    pub(super) fn schedule_retry(self: &Arc<Self>, canonical: &str) {
        self.retry_in(canonical, None);
    }

    /// Schedules the next retry of `canonical` in `slot`, or in a retry slot
    /// of its own when `slot` is `None`.
    ///
    /// The attempt count lives only as long as the domain's retries: a domain
    /// they end for, here or in [`Self::retry_now`], is forgotten, or every
    /// domain shed under load would stay in memory.
    fn retry_in(self: &Arc<Self>, canonical: &str, slot: Option<OwnedSemaphorePermit>) {
        // Shutting down clears every count.
        if self.shutdown.is_cancelled() || self.tasks.is_closed() {
            return;
        }
        if !self.can_classify() {
            self.retries.remove(canonical);
            return;
        }
        let Some(claim) = TaskClaim::take(self, |ai| &ai.retry_tasks, canonical) else {
            return;
        };
        let Some(slot) = slot.or_else(|| self.retry_slots.clone().try_acquire_owned().ok()) else {
            self.retries.remove(canonical);
            return;
        };
        let attempts = self
            .retries
            .entry(canonical.to_owned())
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1)
            .to_owned();
        if attempts > antiwire_tuning::DNS_AI_RETRY_MAX_ATTEMPTS {
            self.retries.remove(canonical);
            return;
        }
        let this = Arc::clone(self);
        let domain = canonical.to_owned();
        self.tasks.spawn(async move {
            let delay = antiwire_tuning::DNS_AI_RETRY_BACKOFF.delay(attempts);
            tokio::select! {
                () = this.shutdown.cancelled() => {},
                () = tokio::time::sleep(delay) => this.retry_now(claim, &domain, slot),
            }
        });
    }

    /// Classifies `domain` again, its backoff over. A classification that
    /// starts settles the attempt count when it ends. One that cannot start
    /// yet is retried in the same `slot`: the slot is free to take, and asking
    /// for another while holding it fails whenever the others are taken.
    fn retry_now(self: &Arc<Self>, claim: TaskClaim, domain: &str, slot: OwnedSemaphorePermit) {
        // Released first: the retry scheduled below claims the domain again.
        drop(claim);
        if !self.can_classify() {
            self.retries.remove(domain);
            return;
        }
        match self.start_or_join(domain) {
            Ok(_) => {}
            Err(error) if error.is_retryable() => self.retry_in(domain, Some(slot)),
            Err(_) => {
                self.retries.remove(domain);
            }
        }
    }

    /// Whether a classification could run now: AI is on, with a client.
    fn can_classify(&self) -> bool {
        let config = self.config.read();
        config.policy.enabled && config.classifier.is_some()
    }

    /// Persistence-only retry: saves an already-classified result without a
    /// new AI request. There is at most one persistence chain per domain.
    pub(super) fn schedule_persist_retry(
        self: &Arc<Self>,
        stored: StoredDecision,
        generation: u64,
        fence: DeletionFence,
    ) {
        if self.shutdown.is_cancelled() || self.tasks.is_closed() {
            return;
        }
        let Some(claim) = TaskClaim::take(self, |ai| &ai.persist_tasks, &stored.domain) else {
            return;
        };
        let Ok(slot) = self.retry_slots.clone().try_acquire_owned() else {
            return;
        };
        let this = Arc::clone(self);
        self.tasks.spawn(async move {
            let backoff = antiwire_tuning::DNS_AI_RETRY_BACKOFF;
            let mut delay = backoff.base;
            for _ in 0..antiwire_tuning::DNS_AI_PERSIST_RETRY_MAX_ATTEMPTS {
                tokio::select! {
                    () = this.shutdown.cancelled() => break,
                    () = tokio::time::sleep(delay) => {},
                }
                let Ok(queued) = this.queued.clone().try_acquire_owned() else {
                    delay = backoff.after(delay);
                    continue;
                };
                let mut admission = Admission::new(queued, None);
                let deadline = Instant::now() + this.background_timeout;
                match this
                    .persist_stored_until(&stored, generation, deadline, &mut admission, fence)
                    .await
                {
                    Ok(()) | Err(PersistError::StaleProvider | PersistError::Superseded) => break,
                    Err(PersistError::Failed(_)) => {
                        delay = backoff.after(delay);
                    }
                }
            }
            drop((claim, slot));
        });
    }
}

/// A domain's entry in `retry_tasks` or `persist_tasks`, removed when this is
/// dropped: when its task finishes, is cancelled, or panics, so no domain is
/// left claimed with no task behind it.
struct TaskClaim {
    coordinator: Arc<AiCoordinator>,
    tasks: fn(&AiCoordinator) -> &DashMap<String, ()>,
    domain: String,
}

impl TaskClaim {
    /// Claims `domain` in `tasks`, or `None` when a task already has it.
    fn take(
        coordinator: &Arc<AiCoordinator>,
        tasks: fn(&AiCoordinator) -> &DashMap<String, ()>,
        domain: &str,
    ) -> Option<Self> {
        tasks(coordinator)
            .insert(domain.to_owned(), ())
            .is_none()
            .then(|| Self {
                coordinator: Arc::clone(coordinator),
                tasks,
                domain: domain.to_owned(),
            })
    }
}

impl Drop for TaskClaim {
    fn drop(&mut self) {
        (self.tasks)(&self.coordinator).remove(&self.domain);
    }
}
