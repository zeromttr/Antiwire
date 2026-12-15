//! One classification per domain at a time: later queries for a domain
//! already being classified wait for that answer instead of asking again.

use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use antiwire_store::DeletionFence;
use tokio::sync::watch;

use super::AiCoordinator;
use super::jobs::{Admission, CompletedClassification};
use crate::ai::classifier::ClassifierError;

/// How a classification ended.
type Outcome = Result<CompletedClassification, ClassifierError>;

/// One in-flight classification, published to every waiter for its domain
/// when it ends. `None` until then.
pub(super) type Inflight = watch::Sender<Option<Outcome>>;

/// A waiter's view of an [`Inflight`] classification.
pub(super) type Shared = watch::Receiver<Option<Outcome>>;

/// The owning task's claim on a domain's [`Inflight`] entry.
///
/// A task that ends without finishing (it panicked, or was dropped) still
/// releases the entry: otherwise every later query would join a classification
/// that never completes, and the domain would never be classified again.
struct OwnedInflight {
    coordinator: Arc<AiCoordinator>,
    domain: Option<String>,
}

impl OwnedInflight {
    fn finish(mut self, result: Outcome) {
        if let Some(domain) = self.domain.take() {
            self.coordinator.finish_inflight(&domain, result);
        }
    }
}

impl Drop for OwnedInflight {
    fn drop(&mut self) {
        if let Some(domain) = self.domain.take() {
            self.coordinator.finish_inflight(
                &domain,
                Err(ClassifierError::Transient(
                    "ai classification ended without a result".to_owned(),
                )),
            );
        }
    }
}

impl AiCoordinator {
    #[cfg(test)]
    pub(super) async fn classify_shared(
        self: &Arc<Self>,
        canonical: &str,
        timeout: Duration,
    ) -> Outcome {
        let shared = self.start_or_join(canonical)?;
        Self::wait_shared(shared, Instant::now() + timeout).await
    }

    /// Starts one background-owned job or joins an existing job.
    pub(super) fn start_or_join(
        self: &Arc<Self>,
        canonical: &str,
    ) -> Result<Shared, ClassifierError> {
        if self.shutdown.is_cancelled() {
            return Err(ClassifierError::Transient("shutting down".to_owned()));
        }
        if !self.policy_snapshot().enabled {
            return Err(ClassifierError::Transient("ai disabled".to_owned()));
        }
        if let Some(inflight) = self.inflight.get(canonical) {
            return Ok(inflight.subscribe());
        }
        let queued = self
            .queued
            .clone()
            .try_acquire_owned()
            .map_err(|_| ClassifierError::Transient("ai overloaded".to_owned()))?;
        let inflight = self
            .inflight_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ClassifierError::Transient("ai overloaded".to_owned()))?;
        let (sender, shared) = watch::channel(None);
        match self.inflight.entry(canonical.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => {
                let shared = occupied.get().subscribe();
                drop(occupied);
                drop(queued);
                drop(inflight);
                Ok(shared)
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(sender);
                if self.tasks.is_closed() {
                    self.finish_inflight(
                        canonical,
                        Err(ClassifierError::Transient("shutting down".to_owned())),
                    );
                    return Err(ClassifierError::Transient("shutting down".to_owned()));
                }
                let this = Arc::clone(self);
                let domain = canonical.to_owned();
                let fence = DeletionFence::now();
                self.tasks.spawn(async move {
                    let owned = OwnedInflight {
                        coordinator: Arc::clone(&this),
                        domain: Some(domain.clone()),
                    };
                    let mut admission = Admission::new(queued, Some(inflight));
                    let deadline = Instant::now() + this.background_timeout;
                    let result = tokio::select! {
                        biased;
                        () = this.shutdown.cancelled() => return,
                        result = this.run_owned_job(&domain, deadline, &mut admission, fence) => result,
                    };
                    let retryable = result.as_ref().is_err_and(ClassifierError::is_retryable);
                    owned.finish(result);
                    if retryable {
                        this.schedule_retry(&domain);
                    } else {
                        this.retries.remove(&domain);
                    }
                });
                Ok(shared)
            }
        }
    }

    /// The classification's outcome, or a transient error once `deadline`
    /// passes first.
    pub(super) async fn wait_shared(mut shared: Shared, deadline: Instant) -> Outcome {
        tokio::time::timeout_at(deadline.into(), shared.wait_for(Option::is_some))
            .await
            .ok()
            .and_then(|seen| seen.ok().and_then(|outcome| outcome.clone()))
            .unwrap_or_else(|| Err(ClassifierError::Transient("ai budget expired".to_owned())))
    }

    fn finish_inflight(&self, canonical: &str, result: Outcome) {
        if let Some((_, inflight)) = self.inflight.remove(canonical) {
            inflight.send_replace(Some(result));
        }
    }
}
