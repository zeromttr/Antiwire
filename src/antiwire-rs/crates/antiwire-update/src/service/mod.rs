//! The daemon-side updater: checks the feed, reports status, and stages an
//! install when the client asks for one.
//!
//! Checking runs on a timer and fetches only the manifest and its signature.
//! [`UpdateService::request_install`] is the only path that downloads release
//! files or starts the helper, and the gRPC `InstallUpdate` handler is its only
//! caller.

mod check;
mod install;
mod package;
mod stage;
mod support;
mod swap;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use antiwire_downloader::DownloadClient;
use futures_util::future::join;
use parking_lot::Mutex;
use semver::Version;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::channel::Channel;
use crate::launcher::HelperLauncher;
use crate::manifest::Manifest;
use crate::package::PackageManifest;
use crate::state::InstallState;
use crate::status::{AvailableRelease, InstallStage, UpdateState, UpdateStatus};
use crate::trust::Trust;
use crate::version::product_version;
use crate::{UpdateError, UpdatePaths};

pub use support::UpdateSupport;
pub use swap::{recover_interrupted_install, update_interrupted};

use swap::recover_install_state;

/// Held across each read-modify-write of the install state by this daemon, so
/// two writers cannot both load the old state and the later store drop the
/// earlier change, and while old versions are removed. Never taken while holding
/// a service's `inner` lock.
static INSTALL_STATE_LOCK: Mutex<()> = Mutex::new(());

/// Reads the update channel the user chose, at each check.
pub type ChannelSource = Arc<dyn Fn() -> Channel + Send + Sync>;

/// Takes the lock an update helper works under, so none starts until the result
/// is dropped. `None` while a helper holds it, or when that cannot be told.
pub type HelperLock = Arc<dyn Fn() -> Option<Box<dyn std::any::Any>> + Send + Sync>;

/// A [`HelperLock`] for a daemon no update helper ever runs beside.
#[must_use]
pub fn no_helper() -> HelperLock {
    Arc::new(|| Some(Box::new(())))
}

/// Shared by the gRPC handlers and the background checker.
pub struct UpdateService {
    support: UpdateSupport,
    launcher: Arc<dyn HelperLauncher>,
    helper_lock: HelperLock,
    download: DownloadClient,
    channel: ChannelSource,
    inner: Mutex<Inner>,
    /// Held for the whole of a check, so a manual check and the timer never
    /// run at once and a second click waits for the first result.
    check_lock: tokio::sync::Mutex<()>,
    /// Cancelled when the daemon shuts down, which stops an install in
    /// progress. Follows the token given to [`Self::spawn_checker`].
    stopping: CancellationToken,
}

/// A verified release newer than the running version, from whichever
/// manifest this platform reads.
#[derive(Debug, Clone)]
enum Release {
    Tree(Manifest),
    Package(PackageManifest),
}

impl Release {
    fn version(&self) -> &Version {
        match self {
            Self::Tree(manifest) => &manifest.version,
            Self::Package(manifest) => &manifest.version,
        }
    }

    fn notes(&self) -> &str {
        match self {
            Self::Tree(manifest) => &manifest.notes,
            Self::Package(manifest) => &manifest.notes,
        }
    }
}

impl PartialEq for Release {
    fn eq(&self, other: &Self) -> bool {
        self.version() == other.version()
    }
}

impl Eq for Release {}

/// Mutable state, guarded by the service's mutex.
#[derive(Default)]
struct Inner {
    /// A verified release naming a version newer than the running one.
    available: Option<Release>,
    /// An install has been accepted and has not failed yet.
    installing: bool,
    /// What the install is doing. `Downloading` only as long as [`install`]
    /// holds its guard.
    stage: InstallStage,
    /// Set when this daemon started during a swap, as the version being swapped
    /// in or the one a rollback put back, or when a swap it handed to the helper
    /// was still in flight after the handoff. Until the install state shows the
    /// swap ended, the daemon reports `Installing` and refuses installs: the
    /// swap is not decided yet, and the new client is not in place.
    swapping: bool,
    /// Cached from the install state, which `status` reads only while a swap
    /// is in flight.
    last_error: Option<String>,
    /// The channel `available` and `checked` were found on. A result from
    /// another channel is not shown or installed.
    checked_channel: Option<Channel>,
    /// When the last check finished, successfully or not.
    last_checked: Option<SystemTime>,
    /// Why the last check could not read the feeds, until one succeeds.
    check_error: Option<String>,
    /// The channel `last_checked` and `check_error` are about. Unlike
    /// `checked_channel`, it moves with a check that read no feed.
    last_check_channel: Option<Channel>,
    /// Nothing of an earlier version is left in the install directory.
    pruned: bool,
}

impl UpdateService {
    /// A service on the stable channel, where no update helper ever runs.
    #[cfg(test)]
    fn new(support: UpdateSupport, launcher: Arc<dyn HelperLauncher>) -> Arc<Self> {
        Self::with_channel(support, launcher, no_helper(), Arc::new(|| Channel::Stable))
    }

    /// A service that reads the update channel from `channel` at each check.
    #[must_use]
    pub fn with_channel(
        support: UpdateSupport,
        launcher: Arc<dyn HelperLauncher>,
        helper_lock: HelperLock,
        channel: ChannelSource,
    ) -> Arc<Self> {
        let mut inner = Inner::default();
        if let UpdateSupport::Supported { paths, .. } | UpdateSupport::Package { paths, .. } =
            &support
        {
            recover_install_state(paths, &mut inner);
        }
        Arc::new(Self {
            support,
            launcher,
            helper_lock,
            download: DownloadClient::public_only(),
            channel,
            inner: Mutex::new(inner),
            check_lock: tokio::sync::Mutex::new(()),
            stopping: CancellationToken::new(),
        })
    }

    /// Starts the periodic manifest check and the watch over a swap in flight.
    /// The first check runs shortly after start-up, and each one after it
    /// `interval` after the last, or sooner when that one failed. `interval` is
    /// read again while waiting, so a change applies to the wait in progress. The
    /// task ends when `shutdown` is cancelled, and stops any install in progress.
    pub fn spawn_checker(
        self: &Arc<Self>,
        interval: impl Fn() -> Duration + Send + Sync + 'static,
        shutdown: CancellationToken,
    ) {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = join(service.run_checks(interval), service.watch_swaps()) => {}
                () = shutdown.cancelled() => {}
            }
            service.stopping.cancel();
        });
    }

    /// The current status. Never blocks on the network.
    ///
    /// Until the user's current channel has been checked, no release is shown:
    /// one found on the previous channel may not belong to this one.
    #[must_use]
    pub fn status(&self) -> UpdateStatus {
        let channel = (self.channel)();
        let mut inner = self.inner.lock();
        let swapping = self.swap_in_flight(&mut inner);
        let fresh = inner.checked_channel == Some(channel);
        let checked_this_channel = inner.last_check_channel == Some(channel);
        let available =
            inner
                .available
                .as_ref()
                .filter(|_| fresh)
                .map(|release| AvailableRelease {
                    version: release.version().clone(),
                    notes: release.notes().to_owned(),
                });
        let (state, detail) = match &self.support {
            UpdateSupport::Unsupported { reason, .. } => (UpdateState::Unsupported, reason.clone()),
            UpdateSupport::Supported { .. } | UpdateSupport::Package { .. } => {
                if inner.installing || swapping {
                    (UpdateState::Installing, String::new())
                } else if let Some(error) = &inner.last_error {
                    (UpdateState::Failed, error.clone())
                } else if available.is_some() {
                    (UpdateState::Available, String::new())
                } else if fresh {
                    (UpdateState::UpToDate, String::new())
                } else {
                    (UpdateState::Unknown, String::new())
                }
            }
        };
        UpdateStatus {
            state,
            stage: (state == UpdateState::Installing).then_some(inner.stage),
            current_version: product_version(),
            available,
            detail,
            channel,
            // A check of the channel the user left says nothing about this one.
            last_checked: inner.last_checked.filter(|_| checked_this_channel),
            check_error: inner
                .check_error
                .clone()
                .filter(|_| checked_this_channel)
                .unwrap_or_default(),
        }
    }

    /// Where this install keeps its state, when it can update itself.
    fn paths(&self) -> Option<&UpdatePaths> {
        match &self.support {
            UpdateSupport::Supported { paths, .. } | UpdateSupport::Package { paths, .. } => {
                Some(paths)
            }
            UpdateSupport::Unsupported { .. } => None,
        }
    }

    fn trust(&self) -> Option<&Trust> {
        match &self.support {
            UpdateSupport::Supported { trust, .. } | UpdateSupport::Package { trust, .. } => {
                Some(trust)
            }
            UpdateSupport::Unsupported { trust, .. } => trust.as_ref(),
        }
    }
}

/// The install state, or `None`, logged, when it cannot be read.
fn read_state(path: &Path) -> Option<InstallState> {
    InstallState::load(path)
        .inspect_err(|error| warn!(%error, "install state could not be read"))
        .ok()
}

fn update_install_state(
    path: &Path,
    change: impl FnOnce(&mut InstallState),
) -> Result<(), UpdateError> {
    let _writing = INSTALL_STATE_LOCK.lock();
    let mut state = InstallState::load(path)?;
    change(&mut state);
    state.store(path)
}

/// Runs `work` on Tokio's blocking pool and returns its result.
///
/// Staging an update hashes, copies and unpacks files of a hundred megabytes or
/// more, and waits on `tar`, `ditto` or `systemd-run`. On a runtime worker that
/// would hold up the daemon's other tasks for as long. `path` names the work in
/// the error when it panics or the runtime shuts down under it.
async fn off_runtime<T: Send + 'static>(
    path: PathBuf,
    work: impl FnOnce() -> Result<T, UpdateError> + Send + 'static,
) -> Result<T, UpdateError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| UpdateError::io("stage", path, std::io::Error::other(error)))?
}
