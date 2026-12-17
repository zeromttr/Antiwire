//! Undoing an install: the previous version goes back in service, and the reason
//! the install failed is recorded.

use semver::Version;

use super::database::{restore_backup, set_aside_backups};
use super::files::remove_dir_if_present;
use super::{InstallTarget, resume};
use crate::service_control::{DaemonService, STOP_TIMEOUT};
use crate::state::{InstallState, PendingInstall};
use crate::{UpdateError, UpdatePaths};

/// The rollback steps that failed.
#[derive(Debug, Default)]
struct Failures {
    reasons: Vec<String>,
    /// One was [`UpdateError::NoRollback`], which no later attempt changes.
    terminal: bool,
}

impl Failures {
    /// Notes `action` if it failed, and returns what it yielded otherwise.
    fn note<T>(&mut self, action: &str, result: Result<T, UpdateError>) -> Option<T> {
        result
            .inspect_err(|error| {
                self.terminal |= matches!(error, UpdateError::NoRollback(_));
                self.reasons.push(format!("{action}: {error}"));
            })
            .ok()
    }
}

/// Puts the previous version back in service and records why the install failed
/// in `state`. The install stays pending when a later attempt may do better.
///
/// # Errors
///
/// The rollback's own failures. The original cause is recorded in
/// `last_error` and is not part of this error.
pub(super) fn roll_back<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    state: &mut InstallState,
    service: &dyn DaemonService,
    cause: &UpdateError,
) -> Result<(), UpdateError> {
    let mut failures = Failures::default();
    undo(target, paths, state, service, cause, &mut failures);
    let Failures {
        reasons: mut failed,
        terminal,
    } = failures;

    let pending = state.pending.clone();
    if failed.is_empty() {
        state.pending = None;
    } else if terminal
        || pending
            .as_ref()
            .is_some_and(PendingInstall::recoveries_spent)
    {
        give_up(paths, state);
    }
    if let Err(error) = store_reason(paths, state, cause, &failed) {
        failed.push(format!("the failure could not be recorded: {error}"));
    } else if let Some(pending) = pending
        && state.pending.is_none()
        && state.current.as_ref() != Some(&pending.version)
    {
        discard_version(paths, &pending.version);
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(UpdateError::Service(format!(
            "rollback failed: {}",
            failed.join("; ")
        )))
    }
}

/// The steps of [`roll_back`]. `None` when one failed that the rest depend on.
///
/// `pending` is marked `rolling_back` first: from then on nothing may take the
/// new version, if it still runs, for a finished install. A database that cannot
/// be restored leaves the service down, as no version may open half of one.
fn undo<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    state: &mut InstallState,
    service: &dyn DaemonService,
    cause: &UpdateError,
    failures: &mut Failures,
) -> Option<()> {
    const RESUME: &str = "could not restart the configured daemon";

    let current = state.current.clone()?;
    let pending = state.pending.as_mut()?;
    pending.rolling_back = true;
    let versioned = pending.previous_image_versioned;
    let version = pending.version.clone();
    let recorded = state.store(&paths.install_state());
    if failures
        .note("the rollback could not be recorded", recorded)
        .is_none()
    {
        return failures.note(RESUME, resume(service));
    }
    failures.note(
        "the service could not be stopped for rollback",
        service.stop(STOP_TIMEOUT),
    )?;
    let Some(stopped) = failures.note("host recovery blocked rollback", service.hold_stopped())
    else {
        return failures.note(RESUME, resume(service));
    };
    failures.note(
        "the database could not be restored",
        restore_backup(paths, &version),
    )?;
    let pointed = failures.note(
        "the previous version could not be pointed at",
        target.point_back(paths, &current, versioned, service),
    );
    // A daemon reads `last_error` only when it starts. `pending` is kept, so a
    // rollback cut short is still recovered.
    if let Err(error) = store_reason(paths, state, cause, &failures.reasons) {
        tracing::warn!(error = %error, "the failure could not be recorded before the restart");
    }
    // The package scripts and the daemon need the lock this holds.
    drop(stopped);
    let reinstalled = failures.note(
        "the previous version could not be reinstalled",
        target.reinstall_previous(paths, &version),
    );
    // Starting a new version that is still installed migrates the database again,
    // and the next attempt needs the copy.
    if (pointed.and(reinstalled).is_some() || failures.terminal)
        && let Err(error) = remove_dir_if_present(&paths.db_backup(&version))
    {
        tracing::warn!(error = %error, "the restored database backup was not removed");
    }
    failures.note("the previous version did not start", resume(service));
    pointed?;
    // Not one of `failures`: the previous version works, and trying again would
    // only restart it. When `version` could not be published either, this client
    // is still in place.
    if let Err(error) = target.publish(paths, &current) {
        tracing::warn!(error = %error, "the previous client was not published");
    }
    Some(())
}

/// Best-effort removal of a version whose install is over. The helper can run from
/// its tree, so the client goes first, and [`prune`](super::prune) removes the rest
/// later.
fn discard_version(paths: &UpdatePaths, version: &Version) {
    let client = paths.client_exe(version);
    for dir in [
        client.parent().unwrap_or(&client),
        &paths.version_root(version),
        &paths.verified(version),
        &paths.incoming(version),
    ] {
        if let Err(error) = remove_dir_if_present(dir) {
            tracing::info!(error = %error, "part of the failed version was left behind");
        }
    }
}

/// Stops trying to roll the install back. A database copy still there was never
/// put back, so it moves to where an uninstall leaves it.
pub(super) fn give_up(paths: &UpdatePaths, state: &mut InstallState) {
    state.pending = None;
    if let Err(error) = set_aside_backups(paths) {
        tracing::warn!(error = %error, "the unrestored database backup was not set aside");
    }
}

/// Stores `cause`, followed by each rollback step that failed, as `last_error`.
fn store_reason(
    paths: &UpdatePaths,
    state: &mut InstallState,
    cause: &UpdateError,
    failures: &[String],
) -> Result<(), UpdateError> {
    let mut reason = cause.to_string();
    for failure in failures {
        reason.push_str("; ");
        reason.push_str(failure);
    }
    state.last_error = Some(reason);
    state.store(&paths.install_state())
}
