//! The Linux install, run by the one-shot helper process.
//!
//! The helper runs in its own transient systemd unit (see
//! [`crate::launcher`]), so stopping `antiwire-daemon.service`, which the
//! package's own scripts do during the upgrade, does not stop the install.
//!
//! 1. Accept only a `pending` request in phase `Requested` with a matching id,
//!    and move it to `Swapping` before touching the service.
//! 2. Stop the service, take the daemon lock, and copy the database to
//!    `db-backup/{version}`.
//! 3. Release the lock, which the package's scripts take, and install the new
//!    package with the package manager.
//! 4. Start the service until healthy, and check that the package manager
//!    reports the new version installed.
//! 5. Success: `current = version`, clear `pending`, keep the package for the
//!    next rollback, remove the staging files.
//! 6. Failure: mark `pending` as rolling back, stop, restore the database, set
//!    `last_error`, reinstall the previous version's package, delete the
//!    database copy, start, clear `pending`.

use std::path::{Path, PathBuf};

use semver::Version;

use crate::apply::{InstallTarget, clean_staging, recover_with, remove_dir_if_present, run};
use crate::package::{INSTALLED_RECORD_FILE, PackageFormat, PackagePlan};
use crate::package_install::PackageInstaller;
use crate::service_control::{DaemonService, StoppedGuard};
use crate::{UpdateError, UpdatePaths};

/// Applies the requested package install.
///
/// # Errors
///
/// [`UpdateError::NoRequest`] when there is no matching request; otherwise the
/// error that made the install roll back.
pub fn apply(
    paths: &UpdatePaths,
    version: &Version,
    request_id: &str,
    service: &dyn DaemonService,
    installer: &dyn PackageInstaller,
) -> Result<(), UpdateError> {
    // Without a plan there is nothing to install either, and `run` says so.
    let format = PackagePlan::load(&paths.verified(version))
        .ok()
        .map(|plan| plan.format);
    run(
        &PackageInstall { installer, format },
        paths,
        version,
        request_id,
        service,
    )
}

/// Ends an install, or the rollback of one, left unfinished by a crash, a
/// reboot or a failed step. Does nothing when none is in flight.
///
/// `running` is the version of the daemon that asked for the recovery, and
/// `format` that of the package that owns it, if one does.
///
/// # Errors
///
/// When the rollback itself fails.
pub fn recover(
    paths: &UpdatePaths,
    running: &Version,
    format: Option<PackageFormat>,
    service: &dyn DaemonService,
    installer: &dyn PackageInstaller,
) -> Result<(), UpdateError> {
    recover_with(
        &PackageInstall { installer, format },
        paths,
        running,
        service,
    )
}

/// The install of a Linux package through the package manager.
pub(crate) struct PackageInstall<'a> {
    pub installer: &'a dyn PackageInstaller,
    /// The package manager to ask what is installed. The staged files, which
    /// name it too, can be gone when an install is recorded late.
    pub format: Option<PackageFormat>,
}

/// The staged package and its format.
pub(crate) struct StagedPackage {
    format: PackageFormat,
    package: PathBuf,
}

impl InstallTarget for PackageInstall<'_> {
    type Staged = StagedPackage;

    fn stage(&self, paths: &UpdatePaths, version: &Version) -> Result<StagedPackage, UpdateError> {
        let staged = paths.verified(version);
        let plan = PackagePlan::load(&staged)?;
        let package = staged.join(&plan.package);
        if !package.is_file() {
            let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
            return Err(UpdateError::io("find", &package, missing));
        }
        Ok(StagedPackage {
            format: plan.format,
            package,
        })
    }

    fn change(
        &self,
        _paths: &UpdatePaths,
        _version: &Version,
        staged: &StagedPackage,
        _service: &dyn DaemonService,
        stopped: StoppedGuard,
    ) -> Result<(), UpdateError> {
        // The package's scripts run the daemon, which takes this lock.
        drop(stopped);
        tracing::info!(format = %staged.format, "installing the new package");
        self.installer
            .install(staged.format, &staged.package, false)
    }

    /// The package manager, not only the service, must report the new version.
    fn confirm(&self, version: &Version) -> Result<(), UpdateError> {
        let installed =
            (self.format).map_or(Ok(None), |format| self.installer.installed_version(format))?;
        match installed {
            Some(found) if found == *version => Ok(()),
            Some(found) => Err(UpdateError::Unhealthy(format!(
                "the package manager reports {found} installed, not {version}"
            ))),
            None => Err(UpdateError::Unhealthy(
                "the package manager does not report antiwire as fully installed".to_owned(),
            )),
        }
    }

    /// Keeps the installed package for the next rollback, then removes the
    /// staging. Without the copy the next update downloads this package again.
    fn clean_up(&self, paths: &UpdatePaths, version: &Version) {
        let kept = self
            .stage(paths, version)
            .and_then(|staged| keep_installed_package(paths, &staged.package));
        if let Err(error) = kept {
            tracing::warn!(error = %error, "the installed package was not kept for rollback");
        }
        clean_staging(paths, version);
    }

    /// The package's post-install script starts the daemon, so this runs after
    /// the reason is recorded.
    fn reinstall_previous(
        &self,
        paths: &UpdatePaths,
        version: &Version,
    ) -> Result<(), UpdateError> {
        let staged = paths.verified(version);
        let plan = PackagePlan::load(&staged).map_err(lasting)?;
        let Some(previous) = plan.rollback else {
            return Err(UpdateError::NoRollback(
                "no package of the previous version was available".to_owned(),
            ));
        };
        let package = staged.join(previous);
        package
            .metadata()
            .map_err(|error| lasting(UpdateError::io("find", &package, error)))?;
        self.installer.install(plan.format, &package, true)
    }
}

/// What a rollback needs is missing or malformed, which no later attempt changes,
/// unless it only could not be read.
fn lasting(error: UpdateError) -> UpdateError {
    match &error {
        UpdateError::Io { source, .. } if source.kind() != std::io::ErrorKind::NotFound => error,
        _ => UpdateError::NoRollback(error.to_string()),
    }
}

/// Moves `package`, and the record the daemon wrote beside it, into
/// `updates/installed`, replacing what was there.
fn keep_installed_package(paths: &UpdatePaths, package: &Path) -> Result<(), UpdateError> {
    let (Some(name), Some(staged)) = (package.file_name(), package.parent()) else {
        return Ok(());
    };
    let kept = paths.installed_packages();
    remove_dir_if_present(&kept)?;
    std::fs::create_dir_all(&kept).map_err(|error| UpdateError::io("create", &kept, error))?;
    let moves = [
        (package.to_path_buf(), kept.join(name)),
        (
            staged.join(INSTALLED_RECORD_FILE),
            kept.join(INSTALLED_RECORD_FILE),
        ),
    ];
    for (from, to) in moves {
        std::fs::rename(&from, &to).map_err(|error| UpdateError::io("move", &from, error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::*;
    use crate::package::{InstalledPackage, PackageFile};
    use crate::service_control::Proof;
    use crate::state::{ApplyPhase, InstallState, PendingInstall};

    const REQUEST: &str = "request-1";

    /// Records what the swap asked of the service and package manager. The
    /// installed version follows the installs, as a real package manager's would.
    struct Fake {
        log: RefCell<Vec<String>>,
        installed: RefCell<Option<Version>>,
        /// The version each package file installs, by file name.
        versions: Vec<(&'static str, Version)>,
        fail_install: bool,
        fail_rollback: bool,
        fail_healthy_once: RefCell<bool>,
    }

    impl Fake {
        fn new(installed: Version) -> Self {
            Self {
                log: RefCell::new(Vec::new()),
                installed: RefCell::new(Some(installed)),
                versions: vec![
                    ("new.deb", Version::new(0, 3, 0)),
                    ("old.deb", Version::new(0, 2, 0)),
                ],
                fail_install: false,
                fail_rollback: false,
                fail_healthy_once: RefCell::new(false),
            }
        }

        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }
    }

    /// [`super::recover`] for a daemon a package owns.
    fn recover(paths: &UpdatePaths, running: &Version, fake: &Fake) -> Result<(), UpdateError> {
        super::recover(paths, running, Some(PackageFormat::Deb), fake, fake)
    }

    fn finalize(paths: &UpdatePaths, version: &Version, fake: &Fake) -> Result<(), UpdateError> {
        let package = PackageInstall {
            installer: fake,
            format: Some(PackageFormat::Deb),
        };
        crate::apply::finalize(&package, paths, version)
    }

    impl DaemonService for Fake {
        fn stop(&self, _timeout: Duration) -> Result<(), UpdateError> {
            self.log.borrow_mut().push("stop".to_owned());
            Ok(())
        }

        fn set_image(&self, _daemon_exe: &Path, _data_dir: &Path) -> Result<(), UpdateError> {
            unreachable!("the package flow never repoints the unit")
        }

        fn start_healthy(
            &self,
            _proof: Proof,
            _start: Duration,
            _settle: Duration,
        ) -> Result<(), UpdateError> {
            self.log.borrow_mut().push("start".to_owned());
            if self.fail_healthy_once.replace(false) {
                return Err(UpdateError::Unhealthy("crashed".to_owned()));
            }
            Ok(())
        }
    }

    impl PackageInstaller for Fake {
        fn installed_version(
            &self,
            _format: PackageFormat,
        ) -> Result<Option<Version>, UpdateError> {
            Ok(self.installed.borrow().clone())
        }

        fn install(
            &self,
            _format: PackageFormat,
            package: &Path,
            rollback: bool,
        ) -> Result<(), UpdateError> {
            let name = package
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
            self.log.borrow_mut().push(format!(
                "install {name}{}",
                if rollback { " (rollback)" } else { "" }
            ));
            if (self.fail_install && !rollback) || (self.fail_rollback && rollback) {
                return Err(UpdateError::Service("dpkg exploded".to_owned()));
            }
            let version = self
                .versions
                .iter()
                .find(|(file, _)| *file == name)
                .map(|(_, version)| version.clone());
            *self.installed.borrow_mut() = version;
            Ok(())
        }
    }

    fn staged(rollback: Option<&str>) -> (tempfile::TempDir, UpdatePaths) {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = UpdatePaths::for_package(dir.path());
        let version = Version::new(0, 3, 0);
        let verified = paths.verified(&version);
        std::fs::create_dir_all(&verified).expect("verified dir");
        std::fs::write(verified.join("new.deb"), b"new").expect("new package");
        if let Some(name) = rollback {
            std::fs::write(verified.join(name), b"old").expect("old package");
        }
        PackagePlan {
            format: PackageFormat::Deb,
            package: "new.deb".to_owned(),
            rollback: rollback.map(str::to_owned),
        }
        .store(&verified)
        .expect("plan");
        InstalledPackage {
            version: version.clone(),
            file: PackageFile {
                platform: "linux-x86_64".to_owned(),
                format: PackageFormat::Deb,
                name: "new.deb".to_owned(),
                sha256: "0".repeat(64),
                size: 3,
            },
        }
        .store(&verified)
        .expect("record");
        std::fs::write(dir.path().join("antiwire.libsql"), b"before").expect("database");
        InstallState {
            current: Some(Version::new(0, 2, 0)),
            pending: Some(PendingInstall {
                request_id: REQUEST.to_owned(),
                ..PendingInstall::requested(version)
            }),
            last_error: None,
        }
        .store(&paths.install_state())
        .expect("state");
        (dir, paths)
    }

    use crate::test_support::load as state;

    /// An install that its helper took and did not finish.
    fn interrupted() -> (tempfile::TempDir, UpdatePaths) {
        let (dir, paths) = staged(Some("old.deb"));
        let mut interrupted = state(&paths);
        interrupted.pending.as_mut().expect("pending").phase = ApplyPhase::Swapping;
        interrupted.store(&paths.install_state()).expect("state");
        (dir, paths)
    }

    #[test]
    fn installs_and_keeps_the_package() {
        let (_dir, paths) = staged(Some("old.deb"));
        let fake = Fake::new(Version::new(0, 2, 0));
        apply(&paths, &Version::new(0, 3, 0), REQUEST, &fake, &fake).expect("installed");

        assert_eq!(fake.log(), ["stop", "install new.deb", "start"]);
        let state = state(&paths);
        assert_eq!(state.current, Some(Version::new(0, 3, 0)));
        assert_eq!(state.pending, None);
        assert!(paths.installed_packages().join("new.deb").is_file());
        assert!(
            paths
                .installed_packages()
                .join(INSTALLED_RECORD_FILE)
                .is_file()
        );
        assert!(!paths.verified(&Version::new(0, 3, 0)).exists());
    }

    #[test]
    fn an_unhealthy_daemon_reinstalls_the_previous_package() {
        let (dir, paths) = staged(Some("old.deb"));
        let fake = Fake::new(Version::new(0, 2, 0));
        *fake.fail_healthy_once.borrow_mut() = true;
        // The new daemon writes to the database before it crashes.
        let database = dir.path().join("antiwire.libsql");
        let installer = ReadsStateOnRollback {
            inner: &fake,
            state_path: paths.install_state(),
            read: RefCell::new(None),
        };
        let result = {
            let service = crate::test_support::OnStart {
                inner: &fake,
                start: |proof, start, settle| {
                    if *fake.installed.borrow() == Some(Version::new(0, 3, 0)) {
                        std::fs::write(&database, b"migrated").expect("write database");
                    }
                    fake.start_healthy(proof, start, settle)
                },
            };
            apply(
                &paths,
                &Version::new(0, 3, 0),
                REQUEST,
                &service,
                &installer,
            )
        };

        assert!(matches!(result, Err(UpdateError::Unhealthy(_))));
        assert_eq!(
            fake.log(),
            [
                "stop",
                "install new.deb",
                "start",
                "stop",
                "install old.deb (rollback)",
                "start"
            ]
        );
        let state = state(&paths);
        assert_eq!(state.current, Some(Version::new(0, 2, 0)));
        assert_eq!(state.pending, None);
        assert!(
            state
                .last_error
                .is_some_and(|error| error.contains("crashed"))
        );
        assert_eq!(std::fs::read(&database).expect("database"), b"before");
        assert!(
            !paths.db_backup(&Version::new(0, 3, 0)).exists(),
            "the restored backup is deleted"
        );
        assert_eq!(*fake.installed.borrow(), Some(Version::new(0, 2, 0)));
        // The daemon the reinstall starts reads why, and a rollback cut short
        // after that is still recovered.
        let restarted = installer
            .read
            .take()
            .expect("the previous package was reinstalled");
        assert!(
            restarted
                .last_error
                .is_some_and(|error| error.contains("crashed"))
        );
        assert!(
            restarted
                .pending
                .is_some_and(|it| it.rolling_back && it.phase == ApplyPhase::Swapping)
        );
    }

    #[test]
    fn a_failed_install_without_a_rollback_package_says_so() {
        let (_dir, paths) = staged(None);
        let mut fake = Fake::new(Version::new(0, 2, 0));
        fake.fail_install = true;
        let result = apply(&paths, &Version::new(0, 3, 0), REQUEST, &fake, &fake);

        assert!(matches!(result, Err(UpdateError::Service(_))));
        assert_eq!(fake.log(), ["stop", "install new.deb", "stop", "start"]);
        let error = state(&paths).last_error.expect("recorded");
        assert!(error.contains("dpkg exploded"));
        assert!(error.contains("no package of the previous version"));
        assert_eq!(state(&paths).pending, None, "no later attempt can help");
    }

    /// Without this the daemon would hand the same rollback to a helper, and be
    /// restarted by it, for ever.
    #[test]
    fn an_interrupted_install_that_cannot_be_undone_is_given_up_at_once() {
        for missing in [crate::package::PLAN_FILE, "old.deb"] {
            let (_dir, paths) = interrupted();
            let verified = paths.verified(&Version::new(0, 3, 0));
            std::fs::remove_file(verified.join(missing)).expect("remove");
            let fake = Fake::new(Version::new(0, 3, 0));

            recover(&paths, &Version::new(0, 2, 0), &fake).expect_err("nothing to reinstall");

            assert_eq!(fake.log(), ["stop", "start"], "{missing}");
            let state = state(&paths);
            assert_eq!(state.pending, None, "{missing}");
            assert!(state.last_error.expect("recorded").contains(missing));
        }
    }

    /// Starting the daemon of a half-finished rollback migrates the restored
    /// database again, so the next attempt needs the copy. The version that did
    /// not work may look healthy then, and is still not recorded.
    #[test]
    fn a_failed_downgrade_is_tried_again_and_never_recorded_as_finished() {
        let (dir, paths) = staged(Some("old.deb"));
        let database = dir.path().join("antiwire.libsql");
        let version = Version::new(0, 3, 0);
        let mut fake = Fake::new(Version::new(0, 2, 0));
        *fake.fail_healthy_once.borrow_mut() = true;
        fake.fail_rollback = true;
        apply(&paths, &version, REQUEST, &fake, &fake).expect_err("crashed");

        for fail_rollback in [true, false] {
            let failed = state(&paths);
            assert_eq!(failed.current, Some(Version::new(0, 2, 0)));
            assert!(failed.in_flight() && failed.pending.is_some_and(|it| it.rolling_back));
            assert!(paths.db_backup(&version).is_dir(), "the copy is kept");
            assert_eq!(*fake.installed.borrow(), Some(version.clone()));
            let recorded = finalize(&paths, &version, &fake);
            assert!(matches!(recorded, Err(UpdateError::NoRequest)));

            std::fs::write(&database, b"migrated").expect("write database");
            fake.fail_rollback = fail_rollback;
            let recovered = recover(&paths, &version, &fake);
            assert_eq!(recovered.is_err(), fail_rollback);
        }
        assert_eq!(*fake.installed.borrow(), Some(Version::new(0, 2, 0)));
        assert_eq!(std::fs::read(&database).expect("database"), b"before");
        assert!(!paths.db_backup(&version).exists());
        assert_eq!(state(&paths).pending, None);
    }

    /// The service runs, but its package can be another version, or half
    /// configured. The staged files say nothing about that.
    #[test]
    fn an_interrupted_install_is_finished_only_if_the_package_manager_agrees() {
        let version = Version::new(0, 3, 0);
        for (installed, finished) in [
            (Some(version.clone()), true),
            (Some(Version::new(0, 2, 9)), false),
            (None, false),
        ] {
            for staging in [true, false] {
                let (_dir, paths) = interrupted();
                if !staging {
                    std::fs::remove_dir_all(paths.verified(&version)).expect("remove staging");
                }
                let before = state(&paths);
                let fake = Fake::new(Version::new(0, 2, 0));
                *fake.installed.borrow_mut() = installed.clone();

                let recorded = finalize(&paths, &version, &fake);
                if finished {
                    recorded.expect("finalize");
                    let kept = paths.installed_packages().join("new.deb");
                    assert_eq!(kept.is_file(), staging);
                    before.store(&paths.install_state()).expect("state");
                } else {
                    assert!(matches!(recorded, Err(UpdateError::Unhealthy(_))));
                    assert_eq!(state(&paths), before, "nothing was changed");
                }

                let recovered = recover(&paths, &version, &fake);
                assert_eq!(recovered.is_ok(), finished || staging);
                let state = state(&paths);
                assert_eq!(state.pending, None);
                assert_eq!(state.current == Some(version.clone()), finished);
            }
        }
        // A daemon no package owns cannot ask, and one no helper took is not its.
        let (_dir, paths) = interrupted();
        let fake = Fake::new(version.clone());
        super::recover(&paths, &version, None, &fake, &fake).expect("rolled back");
        assert_eq!(state(&paths).current, Some(Version::new(0, 2, 0)));
        let (_dir, paths) = staged(None);
        let recorded = finalize(&paths, &version, &fake);
        assert!(matches!(recorded, Err(UpdateError::NoRequest)));
    }

    #[test]
    fn a_wrong_installed_version_rolls_back() {
        let (_dir, paths) = staged(Some("old.deb"));
        let mut fake = Fake::new(Version::new(0, 2, 0));
        // The package file claims to be 0.3.0 but installs something else.
        fake.versions[0].1 = Version::new(0, 2, 9);
        let result = apply(&paths, &Version::new(0, 3, 0), REQUEST, &fake, &fake);

        assert!(
            matches!(result, Err(UpdateError::Unhealthy(message)) if message.contains("0.2.9"))
        );
        assert_eq!(state(&paths).current, Some(Version::new(0, 2, 0)));
    }

    #[test]
    fn refuses_a_request_it_was_not_given() {
        let (_dir, paths) = staged(Some("old.deb"));
        let fake = Fake::new(Version::new(0, 2, 0));
        assert!(matches!(
            apply(&paths, &Version::new(0, 3, 0), "other", &fake, &fake),
            Err(UpdateError::NoRequest)
        ));
        assert_eq!(fake.log(), [] as [String; 0]);
    }

    #[test]
    fn recovers_an_interrupted_install() {
        let (_dir, paths) = interrupted();

        let fake = Fake::new(Version::new(0, 3, 0));
        recover(&paths, &Version::new(0, 2, 0), &fake).expect("recovered");
        assert_eq!(fake.log(), ["stop", "install old.deb (rollback)", "start"]);
        let state = state(&paths);
        assert_eq!(state.pending, None);
        assert_eq!(state.current, Some(Version::new(0, 2, 0)));
    }

    /// Wraps the fake package manager to read the install state when it
    /// reinstalls the previous version, whose post-install script starts the
    /// daemon.
    struct ReadsStateOnRollback<'a> {
        inner: &'a Fake,
        state_path: PathBuf,
        read: RefCell<Option<InstallState>>,
    }

    impl PackageInstaller for ReadsStateOnRollback<'_> {
        fn installed_version(&self, format: PackageFormat) -> Result<Option<Version>, UpdateError> {
            self.inner.installed_version(format)
        }

        fn install(
            &self,
            format: PackageFormat,
            package: &Path,
            rollback: bool,
        ) -> Result<(), UpdateError> {
            self.inner.install(format, package, rollback)?;
            if rollback {
                let state = InstallState::load(&self.state_path).expect("read state");
                self.read.replace(Some(state));
            }
            Ok(())
        }
    }
}
