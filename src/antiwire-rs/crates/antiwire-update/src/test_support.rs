//! Test hooks for the daemon restart during an image or package swap.
use crate::service_control::{DaemonService, Proof, StoppedGuard};
use crate::{UpdateError, UpdatePaths, state::InstallState};
use std::{path::Path, time::Duration};

pub(crate) fn load(paths: &UpdatePaths) -> InstallState {
    InstallState::load(&paths.install_state()).expect("load state")
}

/// Adds the client of `version` to its tree, as far as publishing it needs one.
pub(crate) fn add_client(paths: &UpdatePaths, version: &semver::Version) {
    let client = paths.client_exe(version);
    let bundle = cfg!(target_os = "macos").then_some(client.as_path());
    let dir = bundle.or(client.parent()).expect("client dir");
    std::fs::create_dir_all(dir).expect("client");
}

pub(crate) struct OnStart<'a, F> {
    pub inner: &'a dyn DaemonService,
    pub start: F,
}
impl<F: Fn(Proof, Duration, Duration) -> Result<(), UpdateError>> DaemonService for OnStart<'_, F> {
    fn stop(&self, timeout: Duration) -> Result<(), UpdateError> {
        self.inner.stop(timeout)
    }
    fn set_image(&self, daemon_exe: &Path, data_dir: &Path) -> Result<(), UpdateError> {
        self.inner.set_image(daemon_exe, data_dir)
    }
    fn hold_stopped(&self) -> Result<StoppedGuard, UpdateError> {
        self.inner.hold_stopped()
    }
    fn start_healthy(
        &self,
        proof: Proof,
        start: Duration,
        settle: Duration,
    ) -> Result<(), UpdateError> {
        (self.start)(proof, start, settle)
    }
}
