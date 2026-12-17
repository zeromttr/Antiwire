//! `--prepare-install`: what `installer.iss` and the `install.sh` and
//! `uninstall.sh` of `packaging/macos` run before they replace or remove the
//! daemon's files.

use std::path::Path;

use antiwire_platform::DataPaths;
use antiwire_update::apply::set_aside_backups;
use antiwire_update::service::update_interrupted;
use antiwire_update::service_control::{DaemonService, STOP_TIMEOUT};
use antiwire_update::{UpdateError, UpdatePaths};
use anyhow::{Result, anyhow};

use crate::update_helper::{RecoveryService, wait_for_helper_lock};

/// Why a manual install or uninstall must not go on. The values are exit codes:
/// the installers match them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Refusal {
    /// An update helper is at work. Nothing was touched.
    HelperBusy = 3,
    /// An update was cut short, and the caller did not ask to replace it.
    Interrupted = 4,
    /// The daemon is still running.
    NotStopped = 5,
    /// The daemon stopped, but its DNS redirect may still be in place.
    DnsNotRestored = 6,
    /// The daemon stopped, but a database backup an update left is still in
    /// `updates/`, which an uninstall deletes.
    BackupNotKept = 7,
}

/// Readies the host for a manual install or uninstall: refuses beside an update
/// helper, stops the daemon, confirms that DNS is restored, and moves the database
/// backups an update left to where neither deletes them. The exit code is zero, or
/// why not ([`Refusal`]).
pub(crate) fn run(data_dir: &Path, replace: bool) -> std::process::ExitCode {
    let service = RecoveryService::new(data_dir);
    let installed = || service.inner.is_installed();
    match prepare_with(wait_for_helper_lock, installed, &service, data_dir, replace) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err((refusal, error)) => {
            tracing::error!(%error, "the install cannot go on");
            (refusal as u8).into()
        }
    }
}

fn prepare_with<L>(
    acquire: impl FnOnce() -> Result<Option<L>>,
    installed: impl FnOnce() -> Result<bool, UpdateError>,
    service: &dyn DaemonService,
    data_dir: &Path,
    replace_interrupted: bool,
) -> Result<(), (Refusal, anyhow::Error)> {
    let _lock = acquire()
        .and_then(|lock| lock.ok_or_else(|| anyhow!("an update helper is running")))
        .map_err(|error| (Refusal::HelperBusy, error))?;
    if !replace_interrupted && update_interrupted(data_dir) {
        let error = anyhow!("an update was interrupted");
        return Err((Refusal::Interrupted, error));
    }
    let installed = installed().map_err(|error| (Refusal::NotStopped, error.into()))?;
    if installed {
        service
            .stop(STOP_TIMEOUT)
            .map_err(|error| (Refusal::NotStopped, error.into()))?;
    }
    // On a first install no daemon ran here, so there is no DNS to restore.
    let _stopped = if installed || DataPaths::new(data_dir).database().exists() {
        let stopped = service
            .hold_stopped()
            .map_err(|error| (Refusal::DnsNotRestored, error.into()))?;
        Some(stopped)
    } else {
        None
    };
    // Last, because the daemon that a refusal leaves in place may need the backup
    // to roll the interrupted update back.
    set_aside_backups(&UpdatePaths::new(data_dir, data_dir))
        .map_err(|error| (Refusal::BackupNotKept, error.into()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use antiwire_update::service_control::{Proof, StoppedGuard};

    use super::*;

    /// Records the calls of a `prepare_with` run, and fails the one named.
    struct FakeService<'a> {
        fails: &'static str,
        calls: &'a RefCell<Vec<&'static str>>,
    }

    impl FakeService<'_> {
        fn call(&self, name: &'static str) -> Result<(), UpdateError> {
            self.calls.borrow_mut().push(name);
            if self.fails == name {
                return Err(UpdateError::Service(format!("{name} failed")));
            }
            Ok(())
        }
    }

    impl DaemonService for FakeService<'_> {
        fn stop(&self, _timeout: Duration) -> Result<(), UpdateError> {
            self.call("stop")
        }
        fn hold_stopped(&self) -> Result<StoppedGuard, UpdateError> {
            self.call("dns").map(|()| -> StoppedGuard { Box::new(()) })
        }
        fn set_image(&self, _exe: &Path, _data: &Path) -> Result<(), UpdateError> {
            unreachable!("an installer replaces the files itself")
        }
        fn start_healthy(
            &self,
            _proof: Proof,
            _timeout: Duration,
            _settle: Duration,
        ) -> Result<(), UpdateError> {
            unreachable!("an installer starts the daemon itself")
        }
    }

    #[test]
    fn an_install_goes_on_only_over_a_stopped_daemon_and_restored_dns() {
        let dirs = [(); 3].map(|()| tempfile::tempdir().expect("tempdir"));
        let [fresh, used, mid_swap] = dirs.each_ref().map(tempfile::TempDir::path);
        std::fs::write(DataPaths::new(used).database(), b"db").expect("database");
        std::fs::write(
            mid_swap.join("install-state.json"),
            r#"{"current":"1.0.0","pending":{"version":"1.1.0","request_id":"r","phase":"swapping"}}"#,
        )
        .expect("install state");

        let free = Some(Some(()));
        let busy = Some(None);
        let broken = None;
        // The lock, whether a daemon is installed, the step that fails, the data
        // directory, whether to replace an interrupted update; then the exit
        // code the installers match, and the steps taken.
        for (lock, installed, fails, dir, replace, code, calls) in [
            (busy, true, "", used, true, 3, ""),
            (broken, true, "", used, true, 3, ""),
            (free, true, "", mid_swap, false, 4, ""),
            (free, true, "", mid_swap, true, 0, "stop dns"),
            (free, true, "", used, false, 0, "stop dns"),
            (free, true, "stop", used, false, 5, "stop"),
            (free, true, "dns", used, false, 6, "stop dns"),
            // An install over the data an uninstall kept, then a first install.
            (free, false, "", used, false, 0, "dns"),
            (free, false, "dns", fresh, false, 0, ""),
        ] {
            let calls_made = RefCell::default();
            let service = FakeService {
                fails,
                calls: &calls_made,
            };
            let acquire = || lock.ok_or_else(|| anyhow!("no lock"));
            let prepared = prepare_with(acquire, || Ok(installed), &service, dir, replace);
            let got = prepared.map_or_else(|(refusal, _)| refusal as u8, |()| 0);
            assert_eq!((got, calls_made.take().join(" ")), (code, calls.to_owned()));
        }
    }

    #[test]
    fn a_backup_an_update_left_is_kept_before_its_folder_may_be_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let updates = dir.path().join("updates");
        let backup = updates.join("db-backup").join("1.1.0");
        std::fs::create_dir_all(&backup).expect("backup");
        std::fs::write(backup.join("antiwire.libsql"), b"intact").expect("backup db");
        let recovery = dir.path().join("db-recovery");
        let prepare = |installed, fails| {
            let calls = RefCell::default();
            let service = FakeService {
                fails,
                calls: &calls,
            };
            let acquire = || Ok(Some(()));
            prepare_with(acquire, || Ok(installed), &service, dir.path(), true)
                .map_err(|(refusal, _)| refusal)
        };

        // A refused install leaves it where a rollback looks for it.
        for fails in ["stop", "dns"] {
            prepare(true, fails).expect_err("refused");
            assert!(backup.exists());
        }
        std::fs::write(&recovery, b"in the way").expect("block the recovery folder");
        for installed in [true, false] {
            assert_eq!(prepare(installed, ""), Err(Refusal::BackupNotKept));
            assert!(backup.exists());
        }

        std::fs::remove_file(&recovery).expect("unblock the recovery folder");
        prepare(true, "").expect("prepared");
        std::fs::remove_dir_all(&updates).expect("uninstall");
        let kept = recovery.join("1.1.0.unrestored-1").join("antiwire.libsql");
        assert_eq!(std::fs::read(kept).expect("kept"), b"intact");
    }
}
