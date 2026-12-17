//! The one-shot helper that runs an install swap.
//!
//! On Windows and macOS the daemon starts this process from the new version's
//! tree with `--apply-update` or `--recover-update`. It is detached, so stopping
//! the daemon service does not stop it. The swap itself is in
//! [`antiwire_update::apply`].
//!
//! On Linux the daemon starts it from its own executable, in a transient
//! systemd unit, and it installs the new package with the package manager
//! ([`antiwire_update::package_apply`]).
//!
//! It has no console, so its log goes to `update.log` in the data directory.

use std::path::Path;

use antiwire_update::UpdateError;
#[cfg(any(windows, target_os = "macos"))]
use antiwire_update::apply as installer;
use antiwire_update::service::HelperLock;
use antiwire_update::service_control::{self, Proof, StoppedGuard};
#[cfg(target_os = "linux")]
use antiwire_update::{
    package_apply as installer,
    package_install::{SystemPackageInstaller, owner_format},
};
use anyhow::Result;

/// Log file the helper appends to, in the data directory.
pub const LOG_FILE: &str = "update.log";

/// Runs the swap that the client requested. Refuses to run while another helper
/// holds the lock.
///
/// # Errors
///
/// When the helper is not in an install, another helper is running, or
/// the swap fails (after any rollback).
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn run_apply(data_dir: &Path, version: &str, request_id: &str) -> Result<()> {
    let version = parse_version(version)?;
    #[cfg(any(windows, target_os = "macos"))]
    let paths = update_paths(data_dir)?;
    #[cfg(target_os = "linux")]
    let paths = antiwire_update::UpdatePaths::for_package(data_dir);
    with_helper_lock(IfBusy::Fail, || {
        tracing::info!(%version, "apply helper started");
        installer::apply(
            &paths,
            &version,
            request_id,
            &RecoveryService::new(data_dir),
            #[cfg(target_os = "linux")]
            &SystemPackageInstaller,
        )?;
        Ok(())
    })
}

/// Finishes or rolls back an interrupted swap. Does nothing while an apply holds
/// the lock, because that apply owns the swap.
///
/// # Errors
///
/// When the helper is not in an install or the rollback fails.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn run_recover(data_dir: &Path) -> Result<()> {
    #[cfg(any(windows, target_os = "macos"))]
    let paths = update_paths(data_dir)?;
    #[cfg(target_os = "linux")]
    let paths = antiwire_update::UpdatePaths::for_package(data_dir);
    with_helper_lock(IfBusy::Skip, || {
        installer::recover(
            &paths,
            &antiwire_update::version::product_version(),
            #[cfg(target_os = "linux")]
            std::env::current_exe()
                .ok()
                .and_then(|exe| owner_format(&exe)),
            &RecoveryService::new(data_dir),
            #[cfg(target_os = "linux")]
            &SystemPackageInstaller,
        )?;
        Ok(())
    })
}
/// Runs the swap that the client requested.
///
/// # Errors
///
/// Always: the helper runs only on Windows, macOS, and Linux.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn run_apply(_data_dir: &Path, _version: &str, _request_id: &str) -> Result<()> {
    Err(anyhow::anyhow!(UNSUPPORTED))
}

/// Rolls back an interrupted swap.
///
/// # Errors
///
/// Always: the helper runs only on Windows, macOS, and Linux.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn run_recover(_data_dir: &Path) -> Result<()> {
    Err(anyhow::anyhow!(UNSUPPORTED))
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
const UNSUPPORTED: &str = "the update helper runs only on Windows, macOS, and Linux";

/// The service manager the daemon runs under on this platform.
#[cfg(windows)]
type DaemonService = service_control::WindowsDaemonService;
#[cfg(target_os = "macos")]
type DaemonService = service_control::LaunchdDaemonService;
#[cfg(target_os = "linux")]
type DaemonService = service_control::SystemdDaemonService;

/// Every backup and rollback follows a service stop. Gate the stop result
/// on DNS recovery so neither can overwrite the only usable record. The daemon
/// lock held from then on keeps a reaper out of the database.
pub(crate) struct RecoveryService<'a> {
    pub(crate) inner: DaemonService,
    data_dir: &'a Path,
}

impl<'a> RecoveryService<'a> {
    pub(crate) fn new(data_dir: &'a Path) -> Self {
        Self {
            #[cfg(windows)]
            inner: DaemonService::default(),
            #[cfg(unix)]
            inner: DaemonService::new(data_dir),
            data_dir,
        }
    }
}

impl service_control::DaemonService for RecoveryService<'_> {
    fn stop(&self, timeout: std::time::Duration) -> Result<(), UpdateError> {
        self.inner.stop(timeout)
    }
    fn hold_stopped(&self) -> Result<StoppedGuard, UpdateError> {
        let lock = crate::heal::verify_stopped_dns(self.data_dir)
            .map_err(|error| UpdateError::Service(format!("DNS recovery failed: {error:#}")))?;
        Ok(Box::new(lock))
    }
    fn set_image(&self, exe: &Path, data: &Path) -> Result<(), UpdateError> {
        self.inner.set_image(exe, data)
    }
    fn start_healthy(
        &self,
        proof: Proof,
        timeout: std::time::Duration,
        settle: std::time::Duration,
    ) -> Result<(), UpdateError> {
        self.inner.start_healthy(proof, timeout, settle)
    }
}

/// Lock shared by apply and recover, so the two never run together.
#[cfg(windows)]
const LOCK_NAME: &str = "Global\\AntiwireUpdateHelper";
#[cfg(any(target_os = "macos", target_os = "linux"))]
const LOCK_NAME: &str = "antiwire-update-helper";

/// The helper lock, or `None` while another helper holds it.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn helper_lock() -> Result<Option<crate::process_lock::ProcessLock>> {
    use anyhow::Context;

    crate::process_lock::ProcessLock::try_acquire(LOCK_NAME).context("create update helper lock")
}

/// The helper lock, for a starting helper: waits out a daemon that only looks
/// whether the lock is free, which it does for a moment.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub(crate) fn wait_for_helper_lock() -> Result<Option<crate::process_lock::ProcessLock>> {
    poll_lock(helper_lock, std::thread::sleep)
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn poll_lock<L>(
    mut acquire: impl FnMut() -> Result<Option<L>>,
    mut sleep: impl FnMut(std::time::Duration),
) -> Result<Option<L>> {
    for _ in 0..40 {
        if let Some(lock) = acquire()? {
            return Ok(Some(lock));
        }
        sleep(std::time::Duration::from_millis(50));
    }
    Ok(None)
}

/// Takes the helper lock for the daemon's update service. Not being able to tell
/// counts as a helper at work.
pub(crate) fn helper_lock_probe() -> HelperLock {
    std::sync::Arc::new(|| {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        match helper_lock() {
            Ok(lock) => lock.map(|lock| -> Box<dyn std::any::Any> { Box::new(lock) }),
            Err(error) => {
                tracing::warn!(error = %error, "the update helper's lock could not be checked");
                None
            }
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        Some(Box::new(()))
    })
}

/// What to do when another helper already holds the lock.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
#[derive(Clone, Copy)]
enum IfBusy {
    /// Fail: an apply must not run beside another helper.
    Fail,
    /// Do nothing and succeed: the helper holding it owns the swap, and a
    /// recovery would undo it.
    Skip,
}

/// Runs `body` while holding the helper lock, so apply and recover never
/// run together. The lock is held until `body` returns.
///
/// # Errors
///
/// When the lock cannot be created, when it is busy and `if_busy` is
/// [`IfBusy::Fail`], or when `body` fails.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn with_helper_lock(if_busy: IfBusy, body: impl FnOnce() -> Result<()>) -> Result<()> {
    with_lock(wait_for_helper_lock, if_busy, body)
}

/// Runs `body` while holding the lock `acquire` takes, or, while it is busy,
/// does what `if_busy` says without running `body`.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn with_lock<L>(
    acquire: impl FnOnce() -> Result<Option<L>>,
    if_busy: IfBusy,
    body: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Some(lock) = acquire()? else {
        return match if_busy {
            IfBusy::Fail => Err(anyhow::anyhow!("another update helper is already running")),
            IfBusy::Skip => {
                tracing::info!("an update is in progress; leaving recovery to it");
                Ok(())
            }
        };
    };
    let result = body();
    drop(lock);
    result
}

/// The version the client asked for, parsed before any lock is taken.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn parse_version(version: &str) -> Result<semver::Version> {
    use anyhow::Context;

    semver::Version::parse(version).with_context(|| format!("parse update version {version}"))
}

/// Paths for the install this helper belongs to, taken from its own location.
///
/// # Errors
///
/// When the helper runs from neither place an install keeps a daemon.
#[cfg(any(windows, target_os = "macos"))]
fn update_paths(data_dir: &Path) -> Result<antiwire_update::UpdatePaths> {
    use anyhow::Context;

    let exe = std::env::current_exe().context("locate the helper executable")?;
    antiwire_update::UpdatePaths::from_daemon_exe(data_dir, &exe).ok_or_else(|| {
        anyhow::anyhow!(
            "the update helper must run from an installed daemon, not {}",
            exe.display()
        )
    })
}

#[cfg(all(test, any(windows, target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    /// Another process holding the lock is what makes it busy; that the
    /// lock excludes other processes is tested in `process_lock`.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "stands in for taking the lock, which can fail"
    )]
    fn busy() -> Result<Option<()>> {
        Ok(None)
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "stands in for taking the lock, which can fail"
    )]
    fn free() -> Result<Option<()>> {
        Ok(Some(()))
    }

    #[test]
    fn a_busy_lock_fails_an_apply_and_skips_a_recovery() {
        let applied = with_lock(busy, IfBusy::Fail, || panic!("must not run while busy"));
        assert!(applied.is_err());
        let recovered = with_lock(busy, IfBusy::Skip, || panic!("must not run while busy"));
        assert!(recovered.is_ok());
    }

    #[test]
    fn a_free_lock_runs_the_body_and_returns_its_result() {
        let mut ran = false;
        with_lock(free, IfBusy::Fail, || {
            ran = true;
            Ok(())
        })
        .expect("free lock");
        assert!(ran);
        let failed = with_lock(free, IfBusy::Skip, || Err(anyhow::anyhow!("swap failed")));
        assert!(failed.is_err(), "the body's failure is returned");
    }

    #[test]
    fn a_lock_that_cannot_be_created_fails_either_way() {
        let broken = || -> Result<Option<()>> { Err(anyhow::anyhow!("no lock")) };
        assert!(with_lock(broken, IfBusy::Fail, || panic!("must not run")).is_err());
        assert!(with_lock(broken, IfBusy::Skip, || panic!("must not run")).is_err());
    }

    #[test]
    fn a_helper_waits_out_a_moment_the_lock_is_looked_at() {
        let mut free = [None, None, Some(())].into_iter();
        let lock = poll_lock(|| Ok(free.next().flatten()), |_| {});
        assert_eq!(lock.expect("no failure"), Some(()));

        let mut waited = std::time::Duration::ZERO;
        let lock = poll_lock(busy, |pause| waited += pause);
        assert_eq!(lock.expect("busy"), None);
        assert_eq!(waited.as_secs(), 2);
    }

    #[test]
    fn the_real_helper_lock_can_be_taken_and_released() {
        let mut ran = false;
        with_helper_lock(IfBusy::Fail, || {
            ran = true;
            Ok(())
        })
        .expect("no other helper runs in tests");
        assert!(ran);
    }

    #[test]
    fn a_bad_version_is_rejected() {
        assert!(parse_version("1.2.3").is_ok());
        assert!(parse_version("not-a-version").is_err());
    }
}
