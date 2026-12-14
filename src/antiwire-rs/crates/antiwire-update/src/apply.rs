//! The swap, run by the one-shot helper process.
//!
//! Steps, from `tasks/update-plan.md`:
//!
//! 1. Accept only a `pending` request in phase `Requested` with a matching id;
//!    move it to `Swapping` and store before touching the service.
//! 2. Stop the service and wait for the daemon process to exit. The reaper may
//!    still be reverting host state; the new daemon waits for it on its own.
//! 3. Copy the database files (`antiwire.libsql` and any `-wal` / `-shm`
//!    beside it) to `db-backup/{version}`.
//! 4. Point the service at the new tree and start it until healthy.
//! 5. Success: put the new client in place, then `previous = current`,
//!    `current = version`, clear `pending`, and delete version trees and
//!    staging older than `previous`.
//! 6. Failure: stop, restore the database copy and delete it,
//!    point back at `previous`, set `last_error`, start, clear `pending`.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use antiwire_platform::DataPaths;
use semver::Version;

use crate::service_control::{DaemonService, SETTLE_TIME, START_TIMEOUT, STOP_TIMEOUT};
use crate::state::{ApplyPhase, InstallState};
use crate::{UpdateError, UpdatePaths};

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

/// Rolls back a swap left in phase `Swapping` by a crash or reboot. Does
/// nothing when no swap is pending.
///
/// # Errors
///
/// When the rollback itself fails.
pub fn recover(paths: &UpdatePaths, service: &dyn DaemonService) -> Result<(), UpdateError> {
    recover_with(&ImageInstall, paths, service)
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
    /// backed up. The service is started afterwards.
    fn change(
        &self,
        paths: &UpdatePaths,
        version: &Version,
        staged: &Self::Staged,
        service: &dyn DaemonService,
    ) -> Result<(), UpdateError>;

    /// Checks that the healthy service is `version`.
    fn confirm(&self, _version: &Version, _staged: &Self::Staged) -> Result<(), UpdateError> {
        Ok(())
    }

    /// Runs once `version` is healthy, before it is recorded as current.
    fn publish(&self, _paths: &UpdatePaths, _version: &Version) {}

    /// Removes what the committed install no longer needs. Failures are
    /// logged, because the install has already committed.
    fn clean_up(
        &self,
        paths: &UpdatePaths,
        state: &InstallState,
        version: &Version,
        staged: &Self::Staged,
    );

    /// Points the stopped service back at `current` during a rollback, before
    /// the reason is recorded.
    fn point_back(
        &self,
        _paths: &UpdatePaths,
        _current: &Version,
        _service: &dyn DaemonService,
    ) -> Result<(), UpdateError> {
        Ok(())
    }

    /// Reinstalls the version `version` replaced during a rollback, after the
    /// reason is recorded, for an install whose own scripts start the daemon.
    fn reinstall_previous(
        &self,
        _paths: &UpdatePaths,
        _version: &Version,
        _failures: &mut Vec<String>,
    ) {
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
        .and_then(|staged| discard_backup(paths, version).map(|()| staged))
    {
        Ok(staged) => staged,
        Err(error) => return Err(record_failure(&state_path, &mut state, error)),
    };

    if let Some(pending) = state.pending.as_mut() {
        pending.phase = ApplyPhase::Swapping;
    }
    state.store(&state_path)?;
    tracing::info!(%version, "installing the new version");

    prepare_change(paths, &mut state, service)?;
    let changed = backup_database(paths, version)
        .and_then(|()| target.change(paths, version, &staged, service))
        .and_then(|()| service.start_healthy(START_TIMEOUT, SETTLE_TIME))
        .and_then(|()| target.confirm(version, &staged));
    if let Err(cause) = changed {
        // A rollback failure is already in `last_error`; the install's own
        // error is what the caller needs to see.
        if let Err(rollback) = roll_back(
            target, paths, &mut state, &current, version, service, &cause,
        ) {
            tracing::error!(error = %rollback, "rollback did not fully succeed");
        }
        return Err(cause);
    }

    // Before the install is recorded as finished, which is when the new daemon
    // tells the client to reopen: the reopened client must be the new one.
    target.publish(paths, version);
    state.previous = Some(current);
    state.current = Some(version.clone());
    state.pending = None;
    state.last_error = None;
    state.store(&state_path)?;
    target.clean_up(paths, &state, version, &staged);
    tracing::info!(%version, "update installed");
    Ok(())
}

/// Rolls back an install of `target` left in phase `Swapping` by a crash or
/// reboot. Does nothing when no install is pending.
///
/// # Errors
///
/// When the rollback itself fails.
pub(crate) fn recover_with<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    let state_path = paths.install_state();
    let mut state = InstallState::load(&state_path)?;
    let Some(pending) = state.pending.clone() else {
        return Ok(());
    };
    if pending.phase != ApplyPhase::Swapping {
        return Ok(());
    }
    let Some(current) = state.current.clone() else {
        let error = UpdateError::Unsupported("install state has no current version".to_owned());
        return Err(record_failure(&state_path, &mut state, error));
    };

    tracing::warn!(version = %pending.version, "rolling back an interrupted install");
    let cause = UpdateError::Unhealthy(format!(
        "the install of {} was interrupted",
        pending.version
    ));
    roll_back(
        target,
        paths,
        &mut state,
        &current,
        &pending.version,
        service,
        &cause,
    )
}

/// At this point the configured image and database are still the original
/// pair. A failed verification must not enter the destructive rollback path.
fn prepare_change(
    paths: &UpdatePaths,
    state: &mut InstallState,
    service: &dyn DaemonService,
) -> Result<(), UpdateError> {
    service
        .stop(STOP_TIMEOUT)
        .inspect_err(|error| record_reason_before_restart(paths, state, error, &[]))?;
    if let Err(error) = service.verify_stopped() {
        record_reason_before_restart(paths, state, &error, &[]);
        let mut failures = Vec::new();
        restart_in_place(service, &mut failures);
        if let Err(problem) = finish_rollback(paths, state, &error, failures) {
            tracing::error!(%problem,"could not resume the original service");
        }
        return Err(error);
    }
    Ok(())
}

fn restart_in_place(service: &dyn DaemonService, failures: &mut Vec<String>) {
    record(
        failures,
        "could not restart the configured daemon",
        service.start_healthy(START_TIMEOUT, SETTLE_TIME),
    );
}

/// A blocked rollback keeps its backup and pending phase. Only restart the
/// currently configured image, which still matches the live database.
fn stop_for_rollback(service: &dyn DaemonService, failures: &mut Vec<String>) -> bool {
    if !record(
        failures,
        "the service could not be stopped for rollback",
        service.stop(STOP_TIMEOUT),
    ) {
        return false;
    }
    if !record(
        failures,
        "host recovery blocked rollback",
        service.verify_stopped(),
    ) {
        restart_in_place(service, failures);
        return false;
    }
    true
}

/// The swap of the daemon image: the service is pointed at the new version's
/// tree, on Windows and macOS.
struct ImageInstall;

impl InstallTarget for ImageInstall {
    type Staged = ();

    fn stage(&self, paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
        let new_exe = paths.daemon_exe(version);
        if new_exe.is_file() {
            Ok(())
        } else {
            let missing = io::Error::from(io::ErrorKind::NotFound);
            Err(UpdateError::io("find", &new_exe, missing))
        }
    }

    fn change(
        &self,
        paths: &UpdatePaths,
        version: &Version,
        (): &(),
        service: &dyn DaemonService,
    ) -> Result<(), UpdateError> {
        service.set_image(&paths.daemon_exe(version), paths.data_dir())
    }

    /// Makes the new client the one the user launches.
    ///
    /// Windows repoints the `current` junction the Start Menu shortcut goes
    /// through. macOS replaces `/Applications/Antiwire.app`. A client that is
    /// running keeps its old image until the user reopens it. A failure leaves
    /// the user launching the previous version's client, which keeps working
    /// until a later update removes that tree, so it is logged rather than
    /// undoing a healthy install.
    fn publish(&self, paths: &UpdatePaths, version: &Version) {
        #[cfg(windows)]
        let published = point_current_link(&paths.current_link(), &paths.version_root(version));
        #[cfg(target_os = "macos")]
        let published = publish_app_bundle(&paths.client_exe(version), Path::new(APPLICATIONS_APP));
        #[cfg(not(any(windows, target_os = "macos")))]
        let published: Result<(), UpdateError> = {
            let _ = (paths, version);
            Ok(())
        };
        if let Err(error) = published {
            tracing::warn!(error = %error, "the new client was not published");
        }
    }

    /// Removes the version trees older than `previous`, and the staging.
    fn clean_up(&self, paths: &UpdatePaths, state: &InstallState, version: &Version, (): &()) {
        let keep: Vec<PathBuf> = state
            .current
            .iter()
            .chain(state.previous.iter())
            .map(|kept| paths.version_root(kept))
            .collect();
        for path in child_paths(&paths.versions_dir()) {
            if !keep.contains(&path) {
                remove_entry(&path);
            }
        }
        clean_staging(paths, version);
    }

    fn point_back(
        &self,
        paths: &UpdatePaths,
        current: &Version,
        service: &dyn DaemonService,
    ) -> Result<(), UpdateError> {
        service.set_image(&paths.daemon_exe(current), paths.data_dir())
    }
}

/// Repoints the junction `link` at `target`.
///
/// The new junction is made beside the old one and checked first, so a
/// failure leaves the old one in place. It replaces the old one with a rename,
/// and `link` is missing only between the removal and the rename. Removing a
/// junction removes only the link.
#[cfg(windows)]
fn point_current_link(link: &Path, target: &Path) -> Result<(), UpdateError> {
    let staged = with_suffix(link, ".new");
    remove_link_if_present(&staged)?;
    crate::junction::create(&staged, target)
        .map_err(|error| UpdateError::io("link", &staged, error))?;
    if let Err(error) = remove_link_if_present(link) {
        let _ = fs::remove_dir(&staged);
        return Err(error);
    }
    fs::rename(&staged, link).map_err(|error| UpdateError::io("move", &staged, error))
}

/// Removes the junction or empty directory at `path`, if there is one.
#[cfg(windows)]
fn remove_link_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

/// Where `packaging/macos/install.sh` puts the app.
#[cfg(target_os = "macos")]
const APPLICATIONS_APP: &str = "/Applications/Antiwire.app";

/// Replaces the app bundle at `app` with a copy of `bundle`.
///
/// The copy is made beside `app` with `ditto`, which keeps the bundle's
/// symlinks and code signature, then swapped in with two renames, so `app` is
/// only ever missing between them. A running copy keeps its open files.
#[cfg(target_os = "macos")]
fn publish_app_bundle(bundle: &Path, app: &Path) -> Result<(), UpdateError> {
    let staged = with_suffix(app, ".new");
    let replaced = with_suffix(app, ".old");
    remove_dir_if_present(&staged)?;
    remove_dir_if_present(&replaced)?;
    let status = std::process::Command::new("/usr/bin/ditto")
        .arg(bundle)
        .arg(&staged)
        .status()
        .map_err(|error| UpdateError::io("copy", bundle, error))?;
    if !status.success() {
        let _ = fs::remove_dir_all(&staged);
        return Err(UpdateError::io(
            "copy",
            bundle,
            io::Error::other(format!("ditto exited with {status}")),
        ));
    }
    swap_in(&staged, app, &replaced)
}

/// Puts the bundle at `staged` in place of `app`, keeping the one it replaces
/// at `replaced` until the new one is in place. When that fails, the old one
/// goes back, so `app` is missing only between the two renames.
#[cfg(any(target_os = "macos", test))]
fn swap_in(staged: &Path, app: &Path, replaced: &Path) -> Result<(), UpdateError> {
    let replacing = app.exists();
    if replacing {
        fs::rename(app, replaced).map_err(|error| UpdateError::io("move", app, error))?;
    }
    if let Err(error) = fs::rename(staged, app) {
        if replacing && let Err(restore) = fs::rename(replaced, app) {
            tracing::error!(error = %restore, "the previous app bundle could not be put back");
        }
        return Err(UpdateError::io("move", staged, error));
    }
    if replacing && let Err(error) = fs::remove_dir_all(replaced) {
        tracing::warn!(error = %error, "the replaced app bundle was not removed");
    }
    Ok(())
}

/// Puts `current` back in service and records why the install failed in
/// `state`, before that version starts, so it shows the reason.
///
/// The database copy is restored only when the backup was completed, because
/// the service must be stopped first. Every step is attempted even after an
/// earlier one fails, except that nothing touches the database or the
/// configuration while the old service might still be running.
///
/// # Errors
///
/// The rollback's own failures. The original cause is recorded in
/// `last_error` and is not part of this error.
fn roll_back<T: InstallTarget>(
    target: &T,
    paths: &UpdatePaths,
    state: &mut InstallState,
    current: &Version,
    version: &Version,
    service: &dyn DaemonService,
    cause: &UpdateError,
) -> Result<(), UpdateError> {
    let mut failures = Vec::new();
    if stop_for_rollback(service, &mut failures) {
        restore_backup(paths, version, &mut failures);
        record(
            &mut failures,
            "the previous version could not be pointed at",
            target.point_back(paths, current, service),
        );
        record_reason_before_restart(paths, state, cause, &failures);
        target.reinstall_previous(paths, version, &mut failures);
        record(
            &mut failures,
            "the previous version did not start",
            service.start_healthy(START_TIMEOUT, SETTLE_TIME),
        );
    }
    finish_rollback(paths, state, cause, failures)
}

/// Records why the install failed before a rollback starts the previous
/// version. A daemon reads `last_error` only when it starts, so a reason
/// recorded after the restart would not be shown until the next one.
///
/// `pending` is kept, so a rollback cut short is still recovered.
fn record_reason_before_restart(
    paths: &UpdatePaths,
    state: &mut InstallState,
    cause: &UpdateError,
    failures: &[String],
) {
    if let Err(error) = store_reason(paths, state, cause, failures) {
        tracing::warn!(error = %error, "the failure could not be recorded before the restart");
    }
}

/// Ends a rollback, clearing the pending phase only on success. Records
/// every rollback step in `failures`.
///
/// # Errors
///
/// The rollback's own failures, including a failure to record the reason.
fn finish_rollback(
    paths: &UpdatePaths,
    state: &mut InstallState,
    cause: &UpdateError,
    mut failures: Vec<String>,
) -> Result<(), UpdateError> {
    if failures.is_empty() {
        state.pending = None;
    }
    if let Err(error) = store_reason(paths, state, cause, &failures) {
        failures.push(format!("the failure could not be recorded: {error}"));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(UpdateError::Service(format!(
            "rollback failed: {}",
            failures.join("; ")
        )))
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

/// Notes a failed step in `failures`. Returns whether the step succeeded.
pub(crate) fn record(
    failures: &mut Vec<String>,
    action: &str,
    result: Result<(), UpdateError>,
) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => {
            failures.push(format!("{action}: {error}"));
            false
        }
    }
}

/// File names of the database and its SQLite sidecars.
fn database_files(data_dir: &Path) -> Vec<OsString> {
    let database = DataPaths::new(data_dir).database();
    let base = database.file_name().unwrap_or(database.as_os_str());
    ["", "-wal", "-shm"]
        .iter()
        .map(|suffix| {
            let mut name = base.to_os_string();
            name.push(suffix);
            name
        })
        .collect()
}

/// Copies the database into `db-backup/{version}`.
///
/// The copy is written under a partial name and renamed into place only when
/// complete. The final directory therefore exists only for a whole copy, which
/// is how rollback tells a usable backup from none.
///
/// The directory is restricted to the owner and administrators before anything
/// is copied into it. A copy does not keep the database's own restriction: on
/// Windows it takes what its directory passes on, and the data directory lets
/// every local account read.
fn backup_database(paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
    let target = paths.db_backup(version);
    let partial = with_suffix(&target, ".partial");
    fs::create_dir_all(&partial).map_err(|error| UpdateError::io("create", &partial, error))?;
    let copied = antiwire_secrets::restrict_dir_to_owner_and_admins(&partial)
        .map_err(|error| UpdateError::io("restrict", &partial, error))
        .and_then(|()| copy_database(paths.data_dir(), &partial));
    if let Err(error) = copied {
        let _ = fs::remove_dir_all(&partial);
        return Err(error);
    }
    fs::rename(&partial, &target).map_err(|error| UpdateError::io("rename", &partial, error))
}

fn copy_database(data_dir: &Path, dest: &Path) -> Result<(), UpdateError> {
    for name in database_files(data_dir) {
        let source = data_dir.join(&name);
        if let Err(error) = fs::copy(&source, dest.join(&name)) {
            // A sidecar that does not exist is simply not part of the copy.
            if error.kind() != io::ErrorKind::NotFound {
                return Err(UpdateError::io("copy", &source, error));
            }
        }
    }
    Ok(())
}

/// Puts the database back from the copy taken before the swap, then deletes
/// the copy. A copy that could not be put back is kept, and the failure is
/// added to `failures`.
fn restore_backup(paths: &UpdatePaths, version: &Version, failures: &mut Vec<String>) {
    let backup = paths.db_backup(version);
    if !backup.is_dir() {
        return;
    }
    let restored = record(
        failures,
        "the database could not be restored",
        restore_database(paths.data_dir(), &backup),
    );
    if restored && let Err(error) = discard_backup(paths, version) {
        tracing::warn!(error = %error, "the restored database backup was not removed");
    }
}

/// Puts the database back exactly as the backup holds it. A file the backup
/// lacks did not exist before the swap, so it is removed.
///
/// A file this creates takes the data directory's DACL, which every local
/// account can read, so the database is restricted again afterwards.
fn restore_database(data_dir: &Path, backup: &Path) -> Result<(), UpdateError> {
    let restored = database_files(data_dir).iter().try_for_each(|name| {
        let saved = backup.join(name);
        let live = data_dir.join(name);
        match fs::copy(&saved, &live) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => remove_file_if_present(&live),
            Err(error) => Err(UpdateError::io("restore", &saved, error)),
        }
    });
    DataPaths::new(data_dir).secure_database();
    restored
}

/// Removes the backup for `version`, complete or partial.
fn discard_backup(paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
    let target = paths.db_backup(version);
    remove_dir_if_present(&with_suffix(&target, ".partial"))?;
    remove_dir_if_present(&target)
}

/// Best-effort removal of every download, verified copy, and database backup
/// once an install has committed.
pub(crate) fn clean_staging(paths: &UpdatePaths, version: &Version) {
    for staging in [
        paths.incoming(version),
        paths.verified(version),
        paths.db_backup(version),
    ] {
        if let Some(parent) = staging.parent() {
            for path in child_paths(parent) {
                remove_entry(&path);
            }
        }
    }
}

fn child_paths(dir: &Path) -> Vec<PathBuf> {
    match fs::read_dir(dir) {
        Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
        Err(error) => {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(dir = %dir.display(), error = %error, "could not list update files");
            }
            Vec::new()
        }
    }
}

fn remove_entry(path: &Path) {
    let removed = if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    if let Err(error) = removed {
        tracing::warn!(path = %path.display(), error = %error, "could not remove an old update file");
    }
}

/// Removes a file, treating one that is already gone as success.
pub(crate) fn remove_file_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

/// Removes a directory tree, treating one that is already gone as success.
pub(crate) fn remove_dir_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::*;
    use crate::state::PendingInstall;

    const DB: &str = "antiwire.libsql";
    const WAL: &str = "antiwire.libsql-wal";

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Stop,
        SetImage(PathBuf),
        Start(PathBuf),
    }

    /// Records every call. Starting the `failing` image first migrates the
    /// database, as a new daemon does, and then fails.
    struct FakeDaemonService {
        data_dir: PathBuf,
        image: RefCell<PathBuf>,
        failing: Option<PathBuf>,
        verification_fails: bool,
        calls: RefCell<Vec<Call>>,
        state_path: PathBuf,
        /// The install state each started daemon read, as a daemon reads it
        /// once when it starts.
        read_at_start: RefCell<Vec<InstallState>>,
    }

    impl FakeDaemonService {
        fn new(paths: &UpdatePaths, running: &Version) -> Self {
            Self {
                data_dir: paths.data_dir().to_path_buf(),
                state_path: paths.install_state(),
                image: RefCell::new(paths.daemon_exe(running)),
                failing: None,
                verification_fails: false,
                calls: RefCell::new(Vec::new()),
                read_at_start: RefCell::new(Vec::new()),
            }
        }
    }

    impl DaemonService for FakeDaemonService {
        fn stop(&self, _timeout: Duration) -> Result<(), UpdateError> {
            self.calls.borrow_mut().push(Call::Stop);
            Ok(())
        }

        fn verify_stopped(&self) -> Result<(), UpdateError> {
            if self.verification_fails {
                return Err(UpdateError::Service("DNS recovery blocked".into()));
            }
            Ok(())
        }

        fn set_image(&self, daemon_exe: &Path, _data_dir: &Path) -> Result<(), UpdateError> {
            *self.image.borrow_mut() = daemon_exe.to_path_buf();
            self.calls
                .borrow_mut()
                .push(Call::SetImage(daemon_exe.to_path_buf()));
            Ok(())
        }

        fn start_healthy(&self, _start: Duration, _settle: Duration) -> Result<(), UpdateError> {
            let image = self.image.borrow().clone();
            self.calls.borrow_mut().push(Call::Start(image.clone()));
            self.read_at_start
                .borrow_mut()
                .push(InstallState::load(&self.state_path).expect("read state at start"));
            if self.failing.as_ref() == Some(&image) {
                fs::write(self.data_dir.join(DB), b"migrated").expect("migrate db");
                fs::write(self.data_dir.join(WAL), b"wal").expect("write wal");
                return Err(UpdateError::Unhealthy("the new daemon exited".to_owned()));
            }
            Ok(())
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        paths: UpdatePaths,
    }

    fn version(text: &str) -> Version {
        Version::parse(text).expect("test version")
    }

    fn old() -> Version {
        version("1.0.0")
    }

    fn new() -> Version {
        version("1.1.0")
    }

    fn add_daemon(paths: &UpdatePaths, version: &Version) {
        let exe = paths.daemon_exe(version);
        fs::create_dir_all(exe.parent().expect("daemon dir")).expect("daemon dir");
        fs::write(exe, b"daemon").expect("daemon exe");
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("temp dir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data dir");
        let paths = UpdatePaths::new(&data, dir.path().join("install"));
        add_daemon(&paths, &old());
        add_daemon(&paths, &new());
        fs::write(data.join(DB), b"schema-1").expect("db");
        Fixture { _dir: dir, paths }
    }

    fn pending(phase: ApplyPhase) -> PendingInstall {
        PendingInstall {
            version: new(),
            request_id: "req-1".to_owned(),
            phase,
        }
    }

    fn save(paths: &UpdatePaths, state: &InstallState) {
        state.store(&paths.install_state()).expect("save state");
    }

    fn load(paths: &UpdatePaths) -> InstallState {
        InstallState::load(&paths.install_state()).expect("load state")
    }

    #[test]
    fn success_commits_state_and_removes_stale_trees() {
        let fx = fixture();
        let paths = &fx.paths;
        add_daemon(paths, &version("0.9.0"));
        fs::create_dir_all(paths.incoming(&new())).expect("incoming");
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Requested)),
                last_error: Some("an earlier failure".to_owned()),
            },
        );
        let service = FakeDaemonService::new(paths, &old());

        apply(paths, &new(), "req-1", &service).expect("apply");

        assert_eq!(
            *service.calls.borrow(),
            vec![
                Call::Stop,
                Call::SetImage(paths.daemon_exe(&new())),
                Call::Start(paths.daemon_exe(&new())),
            ]
        );
        // The new daemon reads the state while the swap is still in flight.
        assert!(service.read_at_start.borrow()[0].names_installed(&new()));
        assert_eq!(
            load(paths),
            InstallState {
                current: Some(new()),
                previous: Some(old()),
                pending: None,
                last_error: None,
            }
        );
        assert!(!paths.version_root(&version("0.9.0")).exists());
        assert!(paths.version_root(&old()).exists());
        assert!(!paths.incoming(&new()).exists());
        assert!(!paths.db_backup(&new()).exists());
        // The shortcut's link now leads into the new tree.
        #[cfg(windows)]
        assert_eq!(
            fs::canonicalize(paths.current_link()).expect("link resolves"),
            fs::canonicalize(paths.version_root(&new())).expect("new tree")
        );
    }

    /// The new daemon tells the client to reopen once the swap is recorded as
    /// finished, so the new client has to be in place by then. Recording is
    /// made to fail here to show which came first.
    #[cfg(windows)]
    #[test]
    fn the_new_client_is_in_place_before_the_swap_is_recorded() {
        struct RecordBlocked<'a> {
            inner: &'a FakeDaemonService,
            state_path: PathBuf,
        }

        impl DaemonService for RecordBlocked<'_> {
            fn stop(&self, timeout: Duration) -> Result<(), UpdateError> {
                self.inner.stop(timeout)
            }

            fn set_image(&self, daemon_exe: &Path, data_dir: &Path) -> Result<(), UpdateError> {
                self.inner.set_image(daemon_exe, data_dir)
            }

            fn start_healthy(&self, start: Duration, settle: Duration) -> Result<(), UpdateError> {
                self.inner.start_healthy(start, settle)?;
                fs::remove_file(&self.state_path).expect("remove state");
                fs::create_dir(&self.state_path).expect("block the state file");
                Ok(())
            }
        }

        let fx = fixture();
        let paths = &fx.paths;
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Requested)),
                last_error: None,
            },
        );
        let fake = FakeDaemonService::new(paths, &old());
        let service = RecordBlocked {
            inner: &fake,
            state_path: paths.install_state(),
        };

        apply(paths, &new(), "req-1", &service).expect_err("the record cannot be written");

        assert_eq!(
            fs::canonicalize(paths.current_link()).expect("link resolves"),
            fs::canonicalize(paths.version_root(&new())).expect("new tree")
        );
    }

    #[test]
    fn mismatched_request_id_is_refused_without_touching_the_service() {
        let fx = fixture();
        let paths = &fx.paths;
        let state = InstallState {
            current: Some(old()),
            previous: None,
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: None,
        };
        save(paths, &state);
        let service = FakeDaemonService::new(paths, &old());

        let error = apply(paths, &new(), "not-the-request", &service).expect_err("refused");

        assert!(matches!(error, UpdateError::NoRequest));
        assert!(service.calls.borrow().is_empty());
        assert_eq!(load(paths), state);
    }

    #[test]
    fn a_request_already_swapping_is_not_applied_again() {
        let fx = fixture();
        let paths = &fx.paths;
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Swapping)),
                last_error: None,
            },
        );
        let service = FakeDaemonService::new(paths, &old());

        let error = apply(paths, &new(), "req-1", &service).expect_err("refused");

        assert!(matches!(error, UpdateError::NoRequest));
        assert!(service.calls.borrow().is_empty());
    }

    #[test]
    fn blocked_verification_restarts_without_replacing_the_database() {
        let fx = fixture();
        let paths = &fx.paths;
        let service = FakeDaemonService {
            verification_fails: true,
            ..FakeDaemonService::new(paths, &old())
        };
        let mut state = InstallState {
            current: Some(old()),
            previous: None,
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: None,
        };
        save(paths, &state);
        assert!(apply(paths, &new(), "req-1", &service).is_err());
        assert_eq!(
            *service.calls.borrow(),
            [Call::Stop, Call::Start(paths.daemon_exe(&old()))]
        );
        assert!(
            InstallState::load(&paths.install_state())
                .unwrap()
                .pending
                .is_none()
        );
        state.pending = Some(pending(ApplyPhase::Swapping));
        save(paths, &state);
        backup_database(paths, &new()).unwrap();
        fs::write(paths.data_dir().join(DB), b"live").unwrap();
        assert!(recover(paths, &service).is_err());
        assert!(
            InstallState::load(&paths.install_state())
                .unwrap()
                .pending
                .is_some()
        );
        assert!(paths.db_backup(&new()).exists());
        assert_eq!(fs::read(paths.data_dir().join(DB)).unwrap(), b"live");
    }

    #[test]
    fn failed_start_restores_database_and_previous_image() {
        let fx = fixture();
        let paths = &fx.paths;
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Requested)),
                last_error: None,
            },
        );
        let service = FakeDaemonService {
            failing: Some(paths.daemon_exe(&new())),
            ..FakeDaemonService::new(paths, &old())
        };

        let error = apply(paths, &new(), "req-1", &service).expect_err("start fails");

        assert!(matches!(error, UpdateError::Unhealthy(_)));
        assert_eq!(
            *service.calls.borrow(),
            vec![
                Call::Stop,
                Call::SetImage(paths.daemon_exe(&new())),
                Call::Start(paths.daemon_exe(&new())),
                Call::Stop,
                Call::SetImage(paths.daemon_exe(&old())),
                Call::Start(paths.daemon_exe(&old())),
            ]
        );
        let data = paths.data_dir();
        assert_eq!(fs::read(data.join(DB)).expect("db"), b"schema-1");
        assert!(
            !paths.db_backup(&new()).exists(),
            "the restored backup is deleted"
        );
        assert!(
            !data.join(WAL).exists(),
            "wal absent before the swap must go"
        );
        let state = load(paths);
        assert_eq!(state.current, Some(old()));
        assert_eq!(state.previous, None);
        assert_eq!(state.pending, None);
        assert_eq!(
            state.last_error.as_deref(),
            Some("the new version did not start correctly: the new daemon exited")
        );
        // The previous version reads why when it starts, and a rollback cut
        // short after that is still recovered.
        let read_at_start = service.read_at_start.borrow();
        let restarted = read_at_start.last().expect("the previous version started");
        assert_eq!(restarted.last_error, state.last_error);
        assert_eq!(
            restarted.pending.as_ref().map(|pending| pending.phase),
            Some(ApplyPhase::Swapping)
        );
    }

    #[test]
    fn missing_daemon_exe_fails_before_the_service_is_touched() {
        let fx = fixture();
        let paths = &fx.paths;
        fs::remove_file(paths.daemon_exe(&new())).expect("remove exe");
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Requested)),
                last_error: None,
            },
        );
        let service = FakeDaemonService::new(paths, &old());

        let error = apply(paths, &new(), "req-1", &service).expect_err("missing exe");

        assert!(matches!(error, UpdateError::Io { .. }));
        assert!(service.calls.borrow().is_empty());
        let state = load(paths);
        assert_eq!(state.pending, None);
        assert!(state.last_error.is_some());
    }

    #[test]
    fn recover_with_a_swap_in_progress_rolls_back() {
        let fx = fixture();
        let paths = &fx.paths;
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Swapping)),
                last_error: None,
            },
        );
        let backup = paths.db_backup(&new());
        fs::create_dir_all(&backup).expect("backup");
        fs::write(backup.join(DB), b"schema-1").expect("backup db");
        fs::write(paths.data_dir().join(DB), b"migrated").expect("migrated db");
        // The interrupted swap had already pointed the service at the new tree.
        let service = FakeDaemonService::new(paths, &new());

        recover(paths, &service).expect("recover");

        assert_eq!(
            *service.calls.borrow(),
            vec![
                Call::Stop,
                Call::SetImage(paths.daemon_exe(&old())),
                Call::Start(paths.daemon_exe(&old())),
            ]
        );
        assert_eq!(
            fs::read(paths.data_dir().join(DB)).expect("db"),
            b"schema-1"
        );
        assert!(!backup.exists(), "the restored backup is deleted");
        let state = load(paths);
        assert_eq!(state.current, Some(old()));
        assert_eq!(state.pending, None);
    }

    /// A version tree at `dir/name` whose client holds `content`.
    #[cfg(windows)]
    fn tree(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::create_dir_all(&path).expect("tree");
        fs::write(path.join("antiwire.exe"), content).expect("tree file");
        path
    }

    #[cfg(windows)]
    #[test]
    fn repointing_the_current_link_keeps_the_trees() {
        let dir = tempfile::tempdir().expect("temp dir");
        let old_tree = tree(dir.path(), "1.0.0", b"old");
        let new_tree = tree(dir.path(), "1.1.0", b"new");
        let link = dir.path().join("current");

        point_current_link(&link, &old_tree).expect("first link");
        point_current_link(&link, &new_tree).expect("repoint");

        assert_eq!(
            fs::read(link.join("antiwire.exe")).expect("through"),
            b"new"
        );
        assert_eq!(
            fs::read(old_tree.join("antiwire.exe")).expect("old"),
            b"old"
        );
        assert!(fs::symlink_metadata(with_suffix(&link, ".new")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_failed_repoint_keeps_the_current_link() {
        let dir = tempfile::tempdir().expect("temp dir");
        let old_tree = tree(dir.path(), "1.0.0", b"old");
        let link = dir.path().join("current");
        point_current_link(&link, &old_tree).expect("first link");

        point_current_link(&link, &dir.path().join("absent")).expect_err("no tree");

        assert_eq!(
            fs::read(link.join("antiwire.exe")).expect("through"),
            b"old"
        );
        assert!(fs::symlink_metadata(with_suffix(&link, ".new")).is_err());
    }

    /// A bundle at `dir/name` holding one file with `content`.
    fn bundle(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::create_dir_all(&path).expect("bundle");
        fs::write(path.join("Info.plist"), content).expect("bundle file");
        path
    }

    #[test]
    fn swapping_in_a_bundle_replaces_the_app() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = bundle(dir.path(), "Antiwire.app", b"old");
        let staged = bundle(dir.path(), "Antiwire.app.new", b"new");
        let replaced = dir.path().join("Antiwire.app.old");

        swap_in(&staged, &app, &replaced).expect("swap");

        assert_eq!(fs::read(app.join("Info.plist")).expect("app"), b"new");
        assert!(!staged.exists());
        assert!(!replaced.exists());
    }

    #[test]
    fn swapping_in_a_bundle_where_none_was_installs_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = dir.path().join("Antiwire.app");
        let staged = bundle(dir.path(), "Antiwire.app.new", b"new");

        swap_in(&staged, &app, &dir.path().join("Antiwire.app.old")).expect("swap");

        assert_eq!(fs::read(app.join("Info.plist")).expect("app"), b"new");
    }

    #[test]
    fn a_failed_swap_puts_the_old_app_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = bundle(dir.path(), "Antiwire.app", b"old");
        // Nothing staged, so moving it into place fails.
        let staged = dir.path().join("Antiwire.app.new");
        let replaced = dir.path().join("Antiwire.app.old");

        swap_in(&staged, &app, &replaced).expect_err("nothing to move");

        assert_eq!(fs::read(app.join("Info.plist")).expect("app"), b"old");
        assert!(!replaced.exists());
    }

    #[test]
    fn recover_without_a_backup_leaves_the_database_alone() {
        let fx = fixture();
        let paths = &fx.paths;
        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Swapping)),
                last_error: None,
            },
        );
        let service = FakeDaemonService::new(paths, &old());

        recover(paths, &service).expect("recover");

        assert_eq!(
            fs::read(paths.data_dir().join(DB)).expect("db"),
            b"schema-1"
        );
        assert_eq!(load(paths).pending, None);
    }

    #[test]
    fn recover_with_nothing_to_roll_back_makes_no_service_calls() {
        let fx = fixture();
        let paths = &fx.paths;
        let service = FakeDaemonService::new(paths, &old());

        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: None,
                last_error: None,
            },
        );
        recover(paths, &service).expect("no pending");

        save(
            paths,
            &InstallState {
                current: Some(old()),
                previous: None,
                pending: Some(pending(ApplyPhase::Requested)),
                last_error: None,
            },
        );
        recover(paths, &service).expect("requested but not started");

        assert!(service.calls.borrow().is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn publishing_replaces_the_app_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = |name: &str, marker: &str| {
            let path = dir.path().join(name).join("Antiwire.app");
            fs::create_dir_all(path.join("Contents")).expect("bundle");
            fs::write(path.join("Contents").join("marker"), marker).expect("marker");
            path
        };
        let app = dir.path().join("Applications").join("Antiwire.app");
        fs::create_dir_all(app.parent().expect("parent")).expect("applications");

        publish_app_bundle(&bundle("v1", "one"), &app).expect("first publish");
        publish_app_bundle(&bundle("v2", "two"), &app).expect("second publish");

        let marker = fs::read_to_string(app.join("Contents").join("marker")).expect("marker");
        assert_eq!(marker, "two");
        assert!(!with_suffix(&app, ".new").exists());
        assert!(!with_suffix(&app, ".old").exists());
    }
}
