//! Looking after a swap another process runs: following it, finishing or handing
//! on one whose helper died, and removing old versions once there is none.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use semver::Version;
use tracing::{info, warn};

use super::{INSTALL_STATE_LOCK, Inner, UpdateService, UpdateSupport, read_state};
use crate::apply::{self, ImageInstall};
use crate::launcher::HelperLauncher;
use crate::package_apply::PackageInstall;
use crate::package_install::SystemPackageInstaller;
use crate::service_control::SETTLE_TIME;
use crate::state::{ApplyPhase, InstallState};
use crate::version::product_version;
use crate::{UpdateError, UpdatePaths, readiness};

/// How often a swap in flight is looked at, in case its helper died.
pub(super) const SWAP_POLL: Duration = Duration::from_secs(5);

/// Time between attempts to end a swap its helper left: enough for a recovery
/// helper to start and take its lock.
pub(super) const SWAP_RETRY: Duration = Duration::from_secs(60);

/// Removing old versions is tried on this many [`SWAP_POLL`]s after a swap, as
/// the old client exits a few seconds after it, then once in [`PRUNE_EVERY`].
const PRUNE_FIRST: u32 = 4;
pub(super) const PRUNE_EVERY: u32 = 120;

/// What [`UpdateService::follow_swap`] remembers of the swap in flight.
#[derive(Default)]
pub(super) struct SwapWatch {
    /// Since when this daemon has been seen serving its clients.
    serving_since: Option<Instant>,
    /// When the next attempt to end the swap may be made.
    retry_at: Option<Instant>,
    /// Polls that found no swap in flight since the last that did.
    idle: u32,
}

impl SwapWatch {
    pub(super) fn prune_due(&self) -> bool {
        match self.idle {
            0 => false,
            1..=PRUNE_FIRST => true,
            idle => idle.is_multiple_of(PRUNE_EVERY),
        }
    }
}

impl UpdateService {
    /// Whether the swap this daemon started during is still in flight. Reads the
    /// install state until it shows the swap ended, then keeps the reason the
    /// helper recorded, if the swap failed. A swap whose state cannot be read is
    /// still followed.
    pub(super) fn swap_in_flight(&self, inner: &mut Inner) -> bool {
        let Some(paths) = self.paths().filter(|_| inner.swapping) else {
            return false;
        };
        let state = read_state(&paths.install_state());
        inner.swapping = state.as_ref().is_none_or(InstallState::in_flight);
        if !inner.swapping {
            inner.last_error = state.and_then(|state| state.last_error);
        }
        inner.swapping
    }

    /// Looks after the swap in flight, and removes old versions once there is
    /// none, until dropped.
    pub(super) async fn watch_swaps(self: &Arc<Self>) {
        let mut watch = SwapWatch::default();
        loop {
            tokio::time::sleep(SWAP_POLL).await;
            let service = Arc::clone(self);
            // It reads and writes files, and may start a process.
            let followed = tokio::task::spawn_blocking(move || {
                service.follow_swap(&mut watch, Instant::now());
                if watch.prune_due() {
                    service.prune_old_versions();
                }
                watch
            });
            watch = followed.await.unwrap_or_else(|error| {
                warn!(%error, "the update in flight could not be followed");
                SwapWatch::default()
            });
        }
    }

    fn serves_clients(paths: &UpdatePaths) -> bool {
        readiness::announced(paths.data_dir()) == Some(std::process::id())
    }

    /// Removes what earlier versions left, once this one is recorded as installed
    /// and serves its clients, and no install, helper or installer is at work. A
    /// client of the previous version can keep its tree in use, so this is
    /// repeated until everything is gone.
    pub(super) fn prune_old_versions(&self) {
        let UpdateSupport::Supported { paths, .. } = &self.support else {
            return;
        };
        // An install asked for from here on waits until this is done.
        let _writing = INSTALL_STATE_LOCK.lock();
        {
            let inner = self.inner.lock();
            if inner.pruned || inner.installing || inner.swapping {
                return;
            }
        }
        if !Self::serves_clients(paths) {
            return;
        }
        let Some(_helper) = (self.helper_lock)() else {
            return;
        };
        let running = product_version();
        let settled = read_state(&paths.install_state()).is_some_and(|state| {
            state.pending.is_none() && state.current.as_ref() == Some(&running)
        });
        if settled {
            let exe = std::env::current_exe().ok();
            self.inner.lock().pruned = apply::prune(paths, &running, exe.as_deref());
        }
    }

    /// Ends a swap whose helper died before it recorded the outcome.
    ///
    /// If this daemon is the version being installed and has served its clients
    /// for as long as a helper would have waited, the install is recorded.
    /// Otherwise a recovery helper rolls it back, since that stops this daemon.
    pub(super) fn follow_swap(&self, watch: &mut SwapWatch, now: Instant) {
        let in_flight = self.swap_in_flight(&mut self.inner.lock());
        let Some(paths) = self.paths().filter(|_| in_flight) else {
            *watch = SwapWatch {
                idle: watch.idle.wrapping_add(1),
                ..SwapWatch::default()
            };
            return;
        };
        watch.idle = 0;
        watch.serving_since =
            Self::serves_clients(paths).then(|| watch.serving_since.unwrap_or(now));
        if watch.retry_at.is_some_and(|retry_at| now < retry_at) {
            return;
        }
        let Some(state) = read_state(&paths.install_state()) else {
            return;
        };
        // While a helper holds its lock the swap is that helper's.
        let Some(lock) = (self.helper_lock)() else {
            return;
        };
        let running = product_version();
        if !state.swapping_to(&running) {
            // The recovery helper takes the lock itself. One was already started
            // when this daemon learned of the swap.
            drop(lock);
            if watch.retry_at.replace(now + SWAP_RETRY).is_some() {
                recover_interrupted_install(paths.data_dir(), self.launcher.as_ref());
            }
            return;
        }
        if watch
            .serving_since
            .is_none_or(|since| now.duration_since(since) < SETTLE_TIME)
        {
            return;
        }
        watch.retry_at = Some(now + SWAP_RETRY);
        info!(version = %running, "finishing the update its helper did not record");
        if let Err(error) = self.finalize(paths, &running) {
            warn!(%error, "the finished update could not be recorded");
            // Something else is installed, or the client cannot be put in place.
            if matches!(error, UpdateError::Unhealthy(_)) {
                drop(lock);
                recover_interrupted_install(paths.data_dir(), self.launcher.as_ref());
            }
        }
    }

    fn finalize(&self, paths: &UpdatePaths, running: &Version) -> Result<(), UpdateError> {
        let _writing = INSTALL_STATE_LOCK.lock();
        let UpdateSupport::Package { format, .. } = &self.support else {
            return apply::finalize(&ImageInstall, paths, running);
        };
        let package = PackageInstall {
            installer: &SystemPackageInstaller,
            format: Some(*format),
        };
        apply::finalize(&package, paths, running)
    }
}

/// Starts the recovery helper when the install state shows a swap in flight.
///
/// The daemon calls this first at start-up, before anything that can fail. A
/// version that a reboot left mid-swap may fail before it builds its update
/// service, and would otherwise be left in place, broken, with nothing to roll
/// it back. While the swap's own helper is still running, the recovery helper
/// finds its lock held and leaves the swap to it, so starting one without
/// checking is safe.
pub fn recover_interrupted_install(data_dir: &Path, launcher: &dyn HelperLauncher) {
    if !update_interrupted(data_dir) {
        return;
    }
    match std::env::current_exe() {
        Ok(exe) => {
            let exe = recovery_helper(data_dir, exe);
            if let Err(error) = launcher.launch_recover(&exe, data_dir) {
                warn!(error = %error, "could not start the update recovery helper");
            }
        }
        Err(error) => warn!(error = %error, "could not find the daemon executable"),
    }
}

/// Whether an update was cut short. A state that cannot be read shows none.
pub fn update_interrupted(data_dir: &Path) -> bool {
    read_state(&UpdatePaths::install_state_in(data_dir)).is_some_and(|state| state.in_flight())
}

/// This version's copy in its tree, if there is one, because the helper may have
/// to replace `running`.
pub(super) fn recovery_helper(data_dir: &Path, running: PathBuf) -> PathBuf {
    UpdatePaths::from_daemon_exe(data_dir, &running)
        .map(|paths| paths.daemon_exe(&product_version()))
        .filter(|staged| staged.is_file())
        .unwrap_or(running)
}

/// Picks up an install that the previous daemon left behind. A swap in flight
/// was handed to the recovery helper by [`recover_interrupted_install`].
pub(super) fn recover_install_state(paths: &UpdatePaths, inner: &mut Inner) {
    let path = paths.install_state();
    let _writing = INSTALL_STATE_LOCK.lock();
    let mut state = match InstallState::load(&path) {
        Ok(state) => state,
        Err(error) => {
            warn!(error = %error, "install state could not be read");
            inner.last_error = Some(error.to_string());
            return;
        }
    };
    inner.last_error.clone_from(&state.last_error);

    match state.pending.as_ref().map(|pending| pending.phase) {
        Some(ApplyPhase::Swapping) => {
            inner.swapping = true;
        }
        Some(ApplyPhase::Requested) => {
            let message =
                "the daemon stopped before the update started; press Install to try again"
                    .to_owned();
            state.pending = None;
            state.last_error = Some(message.clone());
            inner.last_error = Some(message);
            if let Err(error) = state.store(&path) {
                warn!(error = %error, "install state could not be cleared");
            }
        }
        None => {}
    }
}
