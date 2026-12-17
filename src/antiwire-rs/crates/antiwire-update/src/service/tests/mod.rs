//! Tests of the daemon-side updater, by concern, over a launcher that records
//! what it was asked to start.

mod check;
mod install;
mod package;
mod stage;
mod status;
mod support;
mod swap;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use parking_lot::Mutex;
use semver::Version;
use sha2::{Digest as _, Sha256};

use super::swap::{SWAP_POLL, SwapWatch};
use super::{Release, UpdateService, UpdateSupport, no_helper};
use crate::channel::Channel;
use crate::launcher::HelperLauncher;
use crate::manifest::{self, FileRole, Manifest, ManifestFile};
use crate::package::{PackageFile, PackageFormat, PackageManifest};
use crate::state::{ApplyPhase, InstallState, PendingInstall};
use crate::status::UpdateState;
use crate::test_support::load;
use crate::trust::Trust;
use crate::{UpdatePaths, readiness};

/// Public key of the signing key used in `manifest` tests. Any valid point works.
const KEY: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const RELEASES: &str = "https://github.com/example/antiwire/releases";

#[derive(Default)]
struct RecordingLauncher {
    applies: Mutex<Vec<(PathBuf, PathBuf, Version, String)>>,
    recovers: Mutex<usize>,
    fail: bool,
}

impl HelperLauncher for RecordingLauncher {
    fn launch_apply(
        &self,
        daemon_exe: &Path,
        data_dir: &Path,
        version: &Version,
        request_id: &str,
    ) -> std::io::Result<()> {
        self.applies.lock().push((
            daemon_exe.to_path_buf(),
            data_dir.to_path_buf(),
            version.clone(),
            request_id.to_owned(),
        ));
        if self.fail {
            Err(std::io::Error::other("refused"))
        } else {
            Ok(())
        }
    }

    fn launch_recover(&self, _daemon_exe: &Path, _data_dir: &Path) -> std::io::Result<()> {
        *self.recovers.lock() += 1;
        Ok(())
    }
}

/// A service that serves its clients, and whose helper lock is free when the
/// flag says so.
struct Serving {
    service: Arc<UpdateService>,
    launcher: Arc<RecordingLauncher>,
    lock_free: Arc<Mutex<bool>>,
    announced: Option<readiness::Announcement>,
}

impl Serving {
    fn new(paths: &UpdatePaths) -> Self {
        let launcher = Arc::new(RecordingLauncher::default());
        let lock_free = Arc::new(Mutex::new(true));
        let probed = Arc::clone(&lock_free);
        Self {
            service: UpdateService::with_channel(
                supported(paths),
                launcher.clone(),
                Arc::new(move || no_helper()().filter(|_| *probed.lock())),
                Arc::new(|| Channel::Stable),
            ),
            launcher,
            lock_free,
            announced: readiness::Announcement::publish(paths.data_dir()).ok(),
        }
    }

    /// Follows the swap for `time`, as the daemon does. Returns how many
    /// recovery helpers were started so far.
    fn follow_for(&self, time: Duration) -> usize {
        let mut watch = SwapWatch::default();
        let (start, mut passed) = (Instant::now(), Duration::ZERO);
        while passed <= time {
            self.service.follow_swap(&mut watch, start + passed);
            passed += SWAP_POLL;
        }
        *self.launcher.recovers.lock()
    }

    fn installing(&self) -> bool {
        self.service.status().state == UpdateState::Installing
    }
}

fn test_trust() -> Trust {
    Trust::new(RELEASES, KEY).expect("test feed")
}

fn temp_paths() -> (tempfile::TempDir, UpdatePaths) {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = UpdatePaths::new(dir.path().join("data"), dir.path().join("install"));
    std::fs::create_dir_all(paths.data_dir()).expect("data dir");
    (dir, paths)
}

fn supported(paths: &UpdatePaths) -> UpdateSupport {
    UpdateSupport::Supported {
        paths: paths.clone(),
        trust: test_trust(),
    }
}

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

fn manifest_for(version: &Version, daemon: &[u8], client: &[u8]) -> Manifest {
    let platform = manifest::current_platform();
    Manifest {
        version: version.clone(),
        notes: "Fixes a crash.".to_owned(),
        files: vec![
            ManifestFile {
                role: FileRole::Daemon,
                platform: platform.clone(),
                name: "antiwire-daemon.exe".to_owned(),
                sha256: hex(daemon),
                size: daemon.len() as u64,
            },
            ManifestFile {
                role: FileRole::Client,
                platform,
                name: "antiwire.exe".to_owned(),
                sha256: hex(client),
                size: client.len() as u64,
            },
        ],
    }
}

fn package_manifest(version: Version, formats: &[PackageFormat]) -> PackageManifest {
    PackageManifest {
        version,
        notes: "Fixes a crash.".to_owned(),
        packages: formats
            .iter()
            .map(|format| PackageFile {
                platform: "linux-x86_64".to_owned(),
                format: *format,
                name: format!("antiwire.{format}"),
                sha256: hex(b"package"),
                size: 7,
            })
            .collect(),
    }
}

fn tree_release(version: &str) -> Release {
    Release::Tree(manifest_for(
        &Version::parse(version).expect("version"),
        b"a",
        b"b",
    ))
}

fn offer(service: &UpdateService, version: &str) {
    let mut inner = service.inner.lock();
    inner.available = Some(tree_release(version));
    inner.checked_channel = Some(Channel::Stable);
}

fn store_state(paths: &UpdatePaths, state: &InstallState) {
    state.store(&paths.install_state()).expect("store state");
}

fn store_pending(paths: &UpdatePaths, phase: ApplyPhase) {
    let pending = PendingInstall {
        phase,
        ..PendingInstall::requested(Version::new(0, 3, 0))
    };
    store_state(
        paths,
        &InstallState {
            pending: Some(pending),
            ..InstallState::installed(Version::new(0, 0, 1))
        },
    );
}

fn store_swap(paths: &UpdatePaths, version: Version, rolling_back: bool) {
    store_pending(paths, ApplyPhase::Swapping);
    let mut state = load(paths);
    let pending = state.pending.as_mut().expect("pending");
    (pending.version, pending.rolling_back) = (version, rolling_back);
    store_state(paths, &state);
}
