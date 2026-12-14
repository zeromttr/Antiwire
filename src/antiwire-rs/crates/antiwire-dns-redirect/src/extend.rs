//! [`RedirectExtender`]: extends a redirect to adapters that come up while the
//! resolver runs, and retries what a start could not do.
//!
//! No adapter changes before its original is on disk and in the record a
//! restore reverses. An extension that cannot capture or persist those
//! originals changes nothing and is retried, rather than redirect an adapter
//! nothing could put back.
//!
//! A redirect that reaches only some of the adapters it tries is in place,
//! and is retried for the rest like one that could not be applied at all:
//! until a retry reaches them, they resolve unfiltered.
//!
//! A start that could redirect nothing, as at boot before any adapter is up,
//! leaves the redirect wanted, and the extender makes it once an adapter can
//! be redirected. A stop cancels that in the same step that checks for a
//! redirect to restore, so one made concurrently is either restored or never
//! written.

use std::future::Future;
use std::sync::Arc;

use antiwire_dns_os::{AppliedRedirect, RedirectCoverage};
use antiwire_store::StoreError;
use tracing::{debug, info, warn};

use crate::RedirectError;
use crate::blocking::blocking_os;
use crate::host::Host;
use crate::restore::restore_locked;
use crate::state::SharedRedirect;

/// Extends a [`DnsRedirect`](crate::DnsRedirect) to adapters that come up
/// after it was made, and retries what it could not do: adapters it did not
/// reach, or the whole redirect when none could be made at start.
///
/// Cheap to clone. It shares the redirect's state, so an extension can never
/// land after the redirect's restore has run.
#[derive(Clone)]
pub struct RedirectExtender {
    shared: Arc<SharedRedirect>,
    host: Host,
    ipv6: bool,
}

impl RedirectExtender {
    /// The extender of the redirect `shared` records, which redirects IPv6
    /// too when `ipv6`.
    pub(crate) const fn new(shared: Arc<SharedRedirect>, host: Host, ipv6: bool) -> Self {
        Self { shared, host, ipv6 }
    }

    /// Whether a retry is due, of an extension or of a redirect not made yet.
    /// Between network transitions, extend only when it is.
    #[must_use]
    pub fn is_due(&self) -> bool {
        self.shared.extension_due()
    }

    /// Redirects adapters added since the redirect was made, after recording
    /// their originals, or makes the redirect a start could not.
    ///
    /// Cancelling the returned future cannot leave a redirect that nothing
    /// records: the OS calls and the record of what they changed run as one
    /// blocking job.
    pub fn extend(&self) -> impl Future<Output = ()> + Send + 'static {
        let backend = self.host.backend;
        let ipv6 = self.ipv6;
        extend_to_new_adapters(
            Arc::clone(&self.shared),
            self.host.clone(),
            move |prior| (backend.plan)(ipv6, prior),
            move |plan| (backend.apply)(ipv6, plan),
        )
    }
}

/// Extends an applied redirect to adapters added since it was applied, after a
/// network transition, and records their originals in the persisted snapshot.
///
/// The OS calls are `plan`, which returns the prior snapshot extended with
/// the originals of new adapters and changes nothing, and `apply`, which
/// redirects the adapters a plan records, and no others, and returns the
/// snapshot restore must reverse and whether it reached all of them. The plan
/// is persisted and recorded between the two, so no adapter changes before
/// its original is on disk and in the record a clean stop restores. The calls
/// and the record of what they changed run as one blocking job, so cancelling
/// this future cannot leave a redirect that nothing records.
///
/// When the plan cannot be captured or persisted, or the redirect does not
/// apply, nothing new changes and the extension is deferred: see
/// [`SharedRedirect::extension_due`]. A redirect that reaches only some
/// adapters is deferred the same way, for the rest.
///
/// With no redirect in place but one wanted, this makes the first one
/// instead, from a fresh capture. `host` restores it if it fails, and arms
/// boot recovery before any adapter changes.
async fn extend_to_new_adapters<P, A>(redirect: Arc<SharedRedirect>, host: Host, plan: P, apply: A)
where
    P: FnOnce(Option<&str>) -> Option<String> + Send + 'static,
    A: FnOnce(&str) -> Option<AppliedRedirect> + Send + 'static,
{
    let _changes = redirect.lock_changes().await;
    let job = Arc::clone(&redirect);
    let undo_redirect = Arc::clone(&redirect);
    let undo_host = host.clone();
    // Undone when the adapters are back, even if the record could not be
    // cleared: the next start restores them again from it.
    let undo = move || {
        !matches!(
            restore_locked(&undo_redirect, &undo_host),
            Err(RedirectError::RestoreNotConfirmed)
        )
    };
    let reader = host.clone();
    let persist = move |snapshot: &str| {
        host.save_record(snapshot)?;
        // Boot recovery restores the recorded snapshot after an unclean
        // shutdown, so it is armed before the adapters it covers change.
        host.arm_boot_recovery();
        Ok(())
    };
    blocking_os(move || {
        if job.wanted() && !job.applied() {
            match reader.load_record() {
                Ok(Some(prior)) => {
                    if !job.claim_snapshot(&prior, true) {
                        return;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(%error,"cannot recover previous DNS before redirect");
                    if error.is_retryable() {
                        job.defer_extension();
                    } else {
                        job.cancel_pending();
                    }
                    return;
                }
            }
        }
        extend_now(&job, persist, plan, apply, undo);
    })
    .await;
}

/// The blocking half of [`extend_to_new_adapters`]. `persist` makes a
/// snapshot durable, and `undo` restores and settles a failed first redirect;
/// it runs under the OS gate this already holds.
fn extend_now<S, P, A, U>(redirect: &SharedRedirect, mut persist: S, plan: P, apply: A, undo: U)
where
    S: FnMut(&str) -> Result<(), StoreError>,
    P: FnOnce(Option<&str>) -> Option<String>,
    A: FnOnce(&str) -> Option<AppliedRedirect>,
    U: FnOnce() -> bool,
{
    let _os = redirect.lock_os();
    let prior = redirect.snapshot();
    let first = prior.is_none();
    if first && !redirect.wanted() {
        return;
    }
    let Some(planned) = plan(prior.as_deref()) else {
        defer_extension(redirect, "adapter DNS could not be captured");
        return;
    };
    // Claim before persisting so a concurrent stop either prevents the write
    // or waits for this job and restores what it changed.
    if first && !redirect.claim(&planned) {
        return;
    }
    let changed = prior.as_deref() != Some(&planned);
    if changed || redirect.needs_commit() {
        if let Err(error) = persist(&planned) {
            warn!(%error, "could not persist adapter DNS before redirecting");
            if first {
                redirect.release();
            }
            defer_extension(redirect, "adapter DNS could not be persisted");
            return;
        }
        if !first {
            redirect.record(planned.clone());
        }
    }
    let Some(applied) = apply(&planned) else {
        // An extension must leave the existing redirect in place. A failed
        // first write may have changed adapters, so undo it under the OS gate.
        if first && !undo() {
            warn!(
                "a failed DNS redirect could not be confirmed undone; adapter DNS will be restored when the resolver stops"
            );
        }
        defer_extension(redirect, "the redirect could not be applied");
        return;
    };
    redirect.settle(applied.coverage);
    if applied.coverage == RedirectCoverage::Partial {
        defer_extension(redirect, "some adapters could not be redirected");
    }
    // The plan already covers the final snapshot if this narrower save fails.
    if applied.snapshot != planned {
        redirect.record(applied.snapshot.clone());
        if let Err(error) = persist(&applied.snapshot) {
            warn!(%error, "failed to persist the final dns redirect state");
        }
    }
    if first {
        info!("OS DNS redirected to the resolver now that adapters can be");
    } else if changed {
        info!("dns redirect extended to adapters added since it was applied");
    }
}

/// Defers an extension that did not finish, logging the first failure in a
/// run of them as a warning and the retries after it quietly.
fn defer_extension(redirect: &SharedRedirect, reason: &'static str) {
    if redirect.defer_extension() {
        warn!(
            reason,
            "dns redirect not extended to new adapters; retrying"
        );
    } else {
        debug!(reason, "dns redirect extension retry did not finish");
    }
}

#[cfg(test)]
mod tests;
