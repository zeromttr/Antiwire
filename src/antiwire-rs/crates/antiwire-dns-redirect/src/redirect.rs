//! [`DnsRedirect`]: one resolver's redirect of system DNS, from its start to
//! its restore.

use std::path::Path;
use std::sync::Arc;

use crate::os::RedirectCoverage;
use antiwire_store::Store;
use tracing::{info, warn};

use crate::RedirectError;
use crate::backend::RedirectBackend;
use crate::blocking::{blocking_os, run_off_runtime};
use crate::extend::{RedirectExtender, redirect_through};
use crate::host::Host;
use crate::restore::{load_outstanding_off_runtime, restore_redirect};
use crate::restore_retry::RestoreRetry;
use crate::state::SharedRedirect;

/// How far [`DnsRedirect::redirect`] pointed system DNS at the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectOutcome {
    /// This process may not change system DNS: it is not running as
    /// administrator or root.
    NotPermitted,
    /// Nothing was redirected. The redirect is retried in the background.
    Failed,
    /// Some adapters were redirected, and the rest are retried.
    Partial,
    /// Every adapter that could be redirected was.
    Complete,
}

/// One resolver's redirect of system DNS to its loopback listener.
///
/// A resolver makes the redirect when it starts, with [`Self::redirect`],
/// hands a [`RedirectExtender`] to whatever watches the network so adapters
/// that come up later are redirected too, and puts system DNS back when it
/// stops, with [`Self::restore`]. A resolver that is disabled at boot, or
/// fails to start, uses [`Self::restore_if_dirty`] to undo what an earlier
/// run left.
///
/// Every change follows the same rules:
///
/// - No adapter changes before its original DNS is on disk, in the database
///   and in the journal beside it, and recorded here for a restore.
/// - The record is cleared only once a restore is confirmed. One that is not
///   stays owed: to a later stop, to the background retry, to the emergency
///   restore when this is dropped, or to the next launch.
/// - Changes to adapter DNS are serialized, and a blocking OS call and the
///   record of what it changed finish together even when the task waiting
///   for them is cancelled. A restore waits for both.
///
/// Dropping a `DnsRedirect` that still has a redirect in place starts a
/// restore off the async runtime, without waiting for it.
pub struct DnsRedirect {
    /// Shared with extensions, retries, and the blocking jobs of both.
    shared: Arc<SharedRedirect>,
    host: Host,
    /// Owed restore after a failed one. Stopped before any new redirect.
    restore_retry: Option<RestoreRetry>,
    /// Startup failed before we could tell whether a prior redirect exists.
    unread_record: bool,
    /// Whether `Drop` should still try an emergency restore. Cleared once
    /// [`Self::finish_failed_restore`] has started its own final attempt,
    /// which runs to completion whether or not it is awaited.
    restore_on_drop: bool,
}

impl DnsRedirect {
    /// A redirect of the host's own DNS, recorded in `store` and in a journal
    /// in `data_dir`, the daemon's data directory, where recovery looks for
    /// it.
    ///
    /// `arm_boot_recovery` arms recovery at the next boot once a redirect is
    /// made, for a daemon that is not a service: nothing stops it cleanly at
    /// shutdown, so it may be killed before it restores.
    #[must_use]
    pub fn new(store: Arc<Store>, data_dir: &Path, arm_boot_recovery: bool) -> Self {
        Self::with_host(Host::new(
            store,
            data_dir,
            RedirectBackend::OS,
            arm_boot_recovery,
        ))
    }

    fn with_host(host: Host) -> Self {
        Self {
            shared: Arc::default(),
            host,
            restore_retry: None,
            unread_record: false,
            restore_on_drop: true,
        }
    }

    /// Whether this redirect arms boot recovery once it is made.
    #[must_use]
    pub const fn arms_boot_recovery(&self) -> bool {
        self.host.arms_boot_recovery()
    }

    /// Whether this process may change system DNS at all.
    fn can_redirect(&self) -> bool {
        (self.host.backend.can_redirect)()
    }

    /// Points system DNS at the resolver, which must already be serving on
    /// loopback: on `127.0.0.1`, and on `::1` too when `ipv6`.
    ///
    /// A background restore still retrying is stopped first, so it cannot
    /// undo this redirect. A redirect an earlier run left recorded is reused
    /// rather than captured again, since the adapters may point at loopback
    /// right now, and it is owed a restore even when nothing is redirected
    /// this time.
    ///
    /// What could not be redirected, an adapter or the whole redirect, is
    /// retried by the [`RedirectExtender`] without waiting for the network to
    /// change.
    ///
    /// # Errors
    ///
    /// [`RedirectError::RecordUnreadable`] when the record of an earlier
    /// redirect could not be read. A transient failure schedules another read before any capture.
    pub async fn redirect(&mut self, ipv6: bool) -> Result<RedirectOutcome, RedirectError> {
        self.stop_restoring().await;
        if !self.can_redirect() {
            // A prior run may still have adapters pointing at loopback.
            let recovered = load_outstanding_off_runtime(&self.shared, &self.host).await;
            self.unread_record = recovered.is_err();
            recovered?;
            warn!("DNS resolver started but OS DNS not redirected — run elevated");
            return Ok(RedirectOutcome::NotPermitted);
        }
        let coverage = self.redirect_os_dns(ipv6).await;
        self.unread_record = coverage.is_err();
        Ok(match coverage? {
            Some(RedirectCoverage::Complete) => RedirectOutcome::Complete,
            Some(RedirectCoverage::Partial) => RedirectOutcome::Partial,
            None => RedirectOutcome::Failed,
        })
    }

    /// Points adapter DNS at the loopback listener, returning how much of it
    /// was, or `None` when none was.
    ///
    /// A start is a redirect that is wanted and must be committed: it goes
    /// through the same blocking job as an extension
    /// ([`redirect_through`]), which reuses a snapshot an earlier run left
    /// recorded, persists the plan before any adapter changes, and undoes a
    /// first redirect that fails. What it could not do is left wanted or
    /// deferred, for the [`RedirectExtender`] to retry.
    async fn redirect_os_dns(&self, ipv6: bool) -> Result<Option<RedirectCoverage>, RedirectError> {
        let redirect = Arc::clone(&self.shared);
        let _changes = redirect.lock_changes().await;
        // A redirect the previous stack was still waiting to make is this
        // start's to make now.
        redirect.cancel_pending();
        redirect.want();
        redirect.require_commit();
        // IPv6 is redirected only when [::1]:53 is actually being served.
        // Pointing adapters at a socket nothing is listening on would turn
        // an IPv6 DNS leak into an IPv6 DNS outage.
        if !ipv6 {
            warn!(
                "IPv6 DNS listener unavailable; adapter IPv6 DNS left pointing upstream \
                 and will not be filtered"
            );
        }
        let coverage = redirect_through(
            Arc::clone(&redirect),
            self.host.clone(),
            self.host.planner(ipv6),
            self.host.applier(ipv6),
        )
        .await?;
        match coverage {
            Some(RedirectCoverage::Complete) if ipv6 => {
                info!("OS DNS redirected to 127.0.0.1 and ::1 on all changed devices");
            }
            Some(RedirectCoverage::Complete) => {
                info!("OS DNS redirected to 127.0.0.1 (IPv4 only) on all changed devices");
            }
            Some(RedirectCoverage::Partial) => {
                warn!(
                    "OS DNS redirected to the loopback stub on some adapters only; \
                     retrying the rest in the background"
                );
            }
            None => {
                warn!("failed to redirect OS DNS to loopback stub; retrying in the background");
            }
        }
        Ok(coverage)
    }

    /// What extends this redirect to adapters that come up later, and retries
    /// what [`Self::redirect`] could not do. `None` when this process may not
    /// change system DNS, so has nothing to extend.
    #[must_use]
    pub fn extender(&self, ipv6: bool) -> Option<RedirectExtender> {
        self.can_redirect()
            .then(|| RedirectExtender::new(Arc::clone(&self.shared), self.host.clone(), ipv6))
    }

    /// Restores system DNS if a redirect is in place or owed.
    ///
    /// A redirect still waiting to be made is cancelled, and one an extension
    /// is still making finishes first and is restored too.
    ///
    /// The restore and its settling are one blocking job. A caller that gives
    /// up waiting, such as a shutdown deadline, does not stop it: it finishes
    /// and settles on its own, and `Drop` then finds nothing left to restore.
    ///
    /// # Errors
    ///
    /// [`RedirectError::RestoreNotConfirmed`] when the restore was not
    /// confirmed: the redirect and its record are kept, for a later
    /// [`Self::restore`], [`Self::keep_restoring`] or
    /// [`Self::finish_failed_restore`]. [`RedirectError::RecordNotCleared`]
    /// when DNS was restored but its record could not be cleared; the next
    /// start restores again from it.
    pub async fn restore(&mut self) -> Result<(), RedirectError> {
        // Nothing may make a redirect the stopping resolver was waiting for.
        self.shared.cancel_pending();
        self.revert(false).await
    }

    /// Restores the redirect when one is in place.
    async fn revert(&mut self, final_attempt: bool) -> Result<(), RedirectError> {
        let redirect = Arc::clone(&self.shared);
        let _changes = redirect.lock_changes().await;
        if self.unread_record {
            load_outstanding_off_runtime(&redirect, &self.host).await?;
            self.unread_record = false;
        }
        if !redirect.applied() {
            return Ok(());
        }
        if final_attempt {
            self.restore_on_drop = false;
        }
        self.restore_off_runtime().await
    }

    /// Undoes a redirect an earlier run left recorded, or this one's own, when
    /// the resolver is not started to take it over: it is disabled, or it
    /// failed to start. Succeeds at once when nothing is recorded.
    ///
    /// # Errors
    ///
    /// [`RedirectError::RecordUnreadable`] when the record cannot be read,
    /// and the errors of [`Self::restore`]. A restore that is not confirmed
    /// is then retried in the background.
    pub async fn restore_if_dirty(&mut self) -> Result<(), RedirectError> {
        self.stop_restoring().await;
        self.unread_record = true;
        let restored = self.revert(false).await;
        if restored.as_ref().is_err_and(RedirectError::is_retryable) {
            self.keep_restoring();
        }
        restored
    }

    /// Keeps retrying a restore that was not confirmed, in the background and
    /// backing off, until one is, or [`Self::stop_restoring`] or a new
    /// [`Self::redirect`] ends it. For when no resolver is left serving the
    /// adapters still pointed at it.
    pub fn keep_restoring(&mut self) {
        self.restore_retry = Some(RestoreRetry::start(
            Arc::clone(&self.shared),
            self.host.clone(),
        ));
    }

    /// Ends the background restore retry, waiting for a restore it is making.
    ///
    /// The retry is kept across a cancelled wait, so the next call still
    /// joins it.
    pub async fn stop_restoring(&mut self) {
        if let Some(retry) = self.restore_retry.as_mut() {
            retry.stop().await;
        }
        self.restore_retry = None;
    }

    /// Makes the last restore attempt after a [`Self::restore`] that failed.
    ///
    /// Without this the attempt would come from `Drop`, detached, and the
    /// caller would report the stop as failed even when that restore landed.
    /// Once the restore job has started, `Drop` does not repeat it: the job
    /// finishes and settles even if this future is cancelled.
    ///
    /// # Errors
    ///
    /// Those of [`Self::restore`].
    pub async fn finish_failed_restore(&mut self) -> Result<(), RedirectError> {
        self.stop_restoring().await;
        self.revert(true).await
    }

    /// Runs [`Self::restore_job`] off the runtime and waits for it. A job that
    /// panicked restored nothing anyone confirmed.
    async fn restore_off_runtime(&self) -> Result<(), RedirectError> {
        blocking_os(self.restore_job())
            .await
            .unwrap_or(Err(RedirectError::RestoreNotConfirmed))
    }

    /// A blocking job that restores and settles the redirect; see
    /// [`restore_redirect`]. It owns what it needs, so it can outlive `self`.
    fn restore_job(&self) -> impl FnOnce() -> Result<(), RedirectError> + Send + 'static {
        let redirect = Arc::clone(&self.shared);
        let host = self.host.clone();
        move || restore_redirect(&redirect, &host)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl DnsRedirect {
    /// A redirect made through `backend`, as a test makes one.
    #[must_use]
    pub fn with_backend(
        store: Arc<Store>,
        data_dir: &Path,
        arm_boot_recovery: bool,
        backend: RedirectBackend,
    ) -> Self {
        Self::with_host(Host::new(store, data_dir, backend, arm_boot_recovery))
    }

    /// Replaces the OS calls, as a test does to fail or observe them. An
    /// extender already handed out keeps the calls it was made with.
    pub fn set_backend(&mut self, backend: RedirectBackend) {
        self.host.backend = backend;
    }

    /// Whether system DNS is, or may still be, pointed at the resolver, and
    /// so is owed a restore.
    #[must_use]
    pub fn is_applied(&self) -> bool {
        self.shared.applied()
    }

    /// Records `snapshot` as a redirect in place, as one an earlier run left,
    /// without changing system DNS.
    pub fn assume_redirected(&mut self, snapshot: impl Into<String>) {
        self.shared.record(snapshot.into());
    }

    /// The snapshot a restore writes back, or `None` while no redirect is in
    /// place.
    #[must_use]
    pub fn snapshot(&self) -> Option<String> {
        self.shared.snapshot()
    }
}

impl Drop for DnsRedirect {
    fn drop(&mut self) {
        self.restore_retry = None;
        // Always try a restore while we still can. A timed-out stop is
        // cancelled mid-flight; this is the last chance before a reboot
        // leaves adapters pointed at loopback. The restore runs off the
        // runtime: inline, it would hold up the worker dropping the timed-out
        // future, and the shutdown deadline with it. Under the OS gate it also
        // waits for an extension or a cancelled restore still in its OS call.
        //
        // Cancelling a wanted redirect and checking for one in place are one
        // step, so a first redirect an aborted extension left writing is
        // either restored here or never written.
        if self.shared.cancel_pending() && self.restore_on_drop {
            let job = self.restore_job();
            // The restore logs what it could not do, and the record keeps it
            // owed to the next launch.
            run_off_runtime(move || {
                let _ = job();
            });
        }
    }
}

#[cfg(test)]
mod tests;
