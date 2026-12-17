//! The swap, run by the one-shot helper process.
//!
//! Steps, from `tasks/update-plan.md`:
//!
//! 1. Accept only a `pending` request in phase `Requested` with a matching id;
//!    move it to `Swapping` and store before touching the service.
//! 2. Stop the service, wait for the daemon process to exit, and hold the daemon
//!    lock, so that no other Antiwire process opens the database.
//! 3. Copy the database files (`antiwire.libsql` and any `-wal` / `-shm`
//!    beside it) to `db-backup/{version}`.
//! 4. Put a copy of the new daemon where the service runs it, keep the old one
//!    as `{live}.old`, release the lock, and start the service until healthy.
//! 5. Put the new client in place.
//! 6. Success: `current = version`, clear `pending`, and delete the staging and
//!    what older versions left (`prune`).
//! 7. Failure: mark `pending` as rolling back, stop, restore the database copy,
//!    put the previous daemon back, set `last_error`, start, clear `pending`.
//!
//! The daemon that finds a swap cut short starts another helper ([`recover`]),
//! which keeps the new version if it runs and works, and rolls back otherwise.
//! Should that helper die too, a working new daemon records the swap itself
//! (`finalize`). A swap whose rollback has begun is only ever rolled back.

mod database;
mod files;
mod image;
mod rollback;
#[cfg(test)]
mod tests;

use std::path::Path;

use semver::Version;

use crate::service_control::{
    DaemonService, Proof, SETTLE_TIME, START_TIMEOUT, STOP_TIMEOUT, StoppedGuard,
};
use crate::state::{ApplyPhase, InstallState};
use crate::{UpdateError, UpdatePaths};

#[cfg(unix)]
pub(crate) use files::mark_executable;
pub(crate) use files::{clean_staging, remove_dir_if_present, remove_file_if_present, sha256_hex};
pub(crate) use image::{ImageInstall, prune};

pub use database::set_aside_backups;

use database::backup_database;
use rollback::{give_up, roll_back};

/// Applies the requested install.
///
/// # Errors
///
/// [`UpdateError::NoRequest`] when there is no matching request; otherwise the
/// error that made the swap roll back.
pub fn apply(
    paths: &UpdatePaths,
    version: &Version,
    request_id: &str,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    run(&ImageInstall, paths, version, request_id, service)
}

/// Ends a swap, or the rollback of one, left unfinished by a crash, a reboot or
/// a failed step. Does nothing when none is in flight.
///
/// `running` is the version of the daemon that asked for the recovery.
///
/// # Errors
///
/// When the rollback itself fails.
pub fn recover(
    paths: &UpdatePaths,
    running: &Version,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    recover_with(&ImageInstall, paths, running, service)
}

/// One kind of install. [`run`] and [`recover_with`] drive the steps every
/// kind shares: the request check, the stop, the database backup and its
/// restore, the health check, and the record of the outcome.
pub(crate) trait InstallTarget {
    /// What [`Self::stage`] found.
    type Staged;

    /// Checks, before the service is touched, that `version` is staged and can
    /// be installed.
    fn stage(&self, paths: &UpdatePaths, version: &Version) -> Result<Self::Staged, UpdateError>;

    /// Installs `version` while the service is stopped and the database is
    /// backed up. The service is started afterwards. `stopped` holds the lock a
    /// daemon needs.
    fn change(
        &self,
        paths: &UpdatePaths,
        version: &Version,
        staged: &Self::Staged,
        service: &dyn DaemonService,
        stopped: StoppedGuard,
    ) -> Result<(), UpdateError>;

    /// Checks that the healthy service is `version`, without its staged files.
    fn confirm(&self, _version: &Version) -> Result<(), UpdateError> {
        Ok(())
    }

    /// Makes the client of `version` the one the user launches.
    fn publish(&self, _paths: &UpdatePaths, _version: &Version) -> Result<(), UpdateError> {
        Ok(())
    }

    /// Removes what the committed install no longer needs. Failures are
    /// logged, because the install has already committed.
    fn clean_up(&self, paths: &UpdatePaths, version: &Version);

    /// Whether the service runs `current` from its version tree
    /// ([`PendingInstall::previous_image_versioned`](crate::state::PendingInstall)).
    fn previous_image_versioned(&self, _paths: &UpdatePaths, _current: &Version) -> bool {
        false
    }

    /// Points the stopped service back at `current` during a rollback, before
    /// the reason is recorded.
    fn point_back(
        &self,
        _paths: &UpdatePaths,
        _current: &Version,
        _versioned: bool,
        _service: &dyn DaemonService,
    ) -> Result<(), UpdateError> {
        Ok(())
    }

    /// Reinstalls the version `version` replaced. Runs after the reason is
    /// recorded, because a package's own scripts start the daemon.
    fn reinstall_previous(
        &self,
        _paths: &UpdatePaths,
        _version: &Version,
    ) -> Result<(), UpdateError> {
        Ok(())
    }
}

/// Applies the requested install of `target`.
///
/// # Errors
///
/// [`UpdateError::NoRequest`] when there is no matching request; otherwise the
/// error that made the install roll back.
pub(crate) fn run<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    version: &Version,
    request_id: &str,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    let state_path = paths.install_state();
    let mut state = InstallState::load(&state_path)?;
    let requested = state.pending.as_ref().is_some_and(|pending| {
        pending.version == *version
            && pending.request_id == request_id
            && pending.phase == ApplyPhase::Requested
    });
    if !requested {
        return Err(UpdateError::NoRequest);
    }
    let Some(current) = state.current.clone() else {
        return Err(UpdateError::Unsupported(
            "install state has no current version".to_owned(),
        ));
    };

    // Each failure here happens before the service is touched, so there is
    // nothing to roll back; the request is only marked as failed. A backup left
    // by an earlier attempt must not be restored by this one.
    let staged = match target
        .stage(paths, version)
        .and_then(|staged| set_aside_backups(paths).map(|()| staged))
    {
        Ok(staged) => staged,
        Err(error) => return Err(record_failure(&state_path, &mut state, error)),
    };

    if let Some(pending) = state.pending.as_mut() {
        pending.phase = ApplyPhase::Swapping;
        pending.previous_image_versioned = target.previous_image_versioned(paths, &current);
    }
    state.store(&state_path)?;
    tracing::info!(%version, "installing the new version");

    let stopped = prepare_change(paths, &mut state, service)?;
    let changed = backup_database(paths, version)
        .and_then(|()| target.change(paths, version, &staged, service, stopped))
        .and_then(|()| service.start_healthy(Proof::Serving, START_TIMEOUT, SETTLE_TIME))
        .and_then(|()| confirm_and_publish(target, paths, version));
    if let Err(cause) = changed {
        // A rollback failure is already in `last_error`; the install's own
        // error is what the caller needs to see.
        if let Err(rollback) = roll_back(target, paths, &mut state, service, &cause) {
            tracing::error!(error = %rollback, "rollback did not fully succeed");
        }
        return Err(cause);
    }
    commit(target, paths, &mut state, version)
}

/// The last steps that can undo an install. They come before [`commit`], after
/// which the new daemon tells the client to reopen: that has to be the new one.
///
/// # Errors
///
/// [`UpdateError::Unhealthy`] when `version` is not what is installed, or its
/// client cannot be put in place.
fn confirm_and_publish<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    version: &Version,
) -> Result<(), UpdateError> {
    target.confirm(version)?;
    target.publish(paths, version).map_err(|error| {
        UpdateError::Unhealthy(format!("its client could not be put in place: {error}"))
    })
}

/// Records the install of `version`, which [`confirm_and_publish`] accepted.
fn commit<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    state: &mut InstallState,
    version: &Version,
) -> Result<(), UpdateError> {
    state.current = Some(version.clone());
    state.pending = None;
    state.last_error = None;
    state.store(&paths.install_state())?;
    target.clean_up(paths, version);
    tracing::info!(%version, "update installed");
    Ok(())
}

/// Records the install of `version` that its helper left in flight, for the
/// healthy daemon of that version. The caller holds the helper's lock.
///
/// # Errors
///
/// [`UpdateError::NoRequest`] when there is no such install, or its rollback has
/// begun; otherwise as [`confirm_and_publish`].
pub(crate) fn finalize<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    version: &Version,
) -> Result<(), UpdateError> {
    let mut state = InstallState::load(&paths.install_state())?;
    if !state.swapping_to(version) {
        return Err(UpdateError::NoRequest);
    }
    confirm_and_publish(target, paths, version)?;
    commit(target, paths, &mut state, version)
}

/// Ends an install of `target`, or its rollback, that was left unfinished.
///
/// It is finished if `running`, the daemon that asked, is the version being
/// installed and works, and rolled back otherwise. Attempts are counted before
/// they start, so one that keeps being cut short is given up.
///
/// # Errors
///
/// When the rollback itself fails.
pub(crate) fn recover_with<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    running: &Version,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    let state_path = paths.install_state();
    let mut state = InstallState::load(&state_path)?;
    let can_finish = state.swapping_to(running);
    let Some(pending) = state.pending.as_mut() else {
        return Ok(());
    };
    if pending.phase != ApplyPhase::Swapping {
        return Ok(());
    }
    let version = pending.version.clone();
    if pending.recoveries_spent() {
        let error = UpdateError::NoRollback(format!(
            "every attempt to undo the install of {version} failed"
        ));
        give_up(paths, &mut state);
        // The last attempt's own reason says more than this one.
        state.last_error.get_or_insert_with(|| error.to_string());
        state.store(&state_path)?;
        return Err(error);
    }
    pending.recoveries += 1;
    if state.current.is_none() {
        let error = UpdateError::Unsupported("install state has no current version".to_owned());
        return Err(record_failure(&state_path, &mut state, error));
    }
    if let Err(error) = state.store(&state_path) {
        tracing::warn!(error = %error, "the recovery attempt could not be counted");
    }

    if can_finish {
        let works = service
            .start_healthy(Proof::Serving, START_TIMEOUT, SETTLE_TIME)
            .and_then(|()| confirm_and_publish(target, paths, &version));
        match works {
            Ok(()) => return commit(target, paths, &mut state, &version),
            Err(error) => tracing::warn!(error = %error, "the interrupted install does not work"),
        }
    }
    tracing::warn!(%version, "rolling back an interrupted install");
    let cause = UpdateError::Unhealthy(format!("the install of {version} was interrupted"));
    roll_back(target, paths, &mut state, service, &cause)
}

/// At this point the configured image and database are still the original
/// pair. A failed verification must not enter the destructive rollback path.
fn prepare_change(
    paths: &UpdatePaths,
    state: &mut InstallState,
    service: &dyn DaemonService,
) -> Result<StoppedGuard, UpdateError> {
    service
        .stop(STOP_TIMEOUT)
        .and_then(|()| service.hold_stopped())
        .map_err(|error| {
            // Recorded first: a daemon reads the state when it starts.
            let error = record_failure(&paths.install_state(), state, error);
            if let Err(problem) = resume(service) {
                tracing::error!(%problem,"could not resume the original service");
            }
            error
        })
}

/// Starts the configured daemon, which still matches the live database.
fn resume(service: &dyn DaemonService) -> Result<(), UpdateError> {
    service.start_healthy(Proof::Running, START_TIMEOUT, SETTLE_TIME)
}

/// Clears the pending install and records `error` as the reason it failed.
/// For failures before the service was touched.
fn record_failure(state_path: &Path, state: &mut InstallState, error: UpdateError) -> UpdateError {
    state.pending = None;
    state.last_error = Some(error.to_string());
    if let Err(store) = state.store(state_path) {
        tracing::error!(error = %store, "could not record the failed install");
    }
    error
}
