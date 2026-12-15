//! Test hooks for the daemon restart during an image or package swap.
use crate::{UpdateError, UpdatePaths, service_control::DaemonService, state::InstallState};
use std::{path::Path, time::Duration};

pub(crate) fn load(paths: &UpdatePaths) -> InstallState {
    InstallState::load(&paths.install_state()).expect("load state")
}

pub(crate) struct OnStart<'a, F> {
    pub inner: &'a dyn DaemonService,
    pub start: F,
}
impl<F: Fn(Duration, Duration) -> Result<(), UpdateError>> DaemonService for OnStart<'_, F> {
    fn stop(&self, timeout: Duration) -> Result<(), UpdateError> {
        self.inner.stop(timeout)
    }
    fn set_image(&self, daemon_exe: &Path, data_dir: &Path) -> Result<(), UpdateError> {
        self.inner.set_image(daemon_exe, data_dir)
    }
    fn start_healthy(&self, start: Duration, settle: Duration) -> Result<(), UpdateError> {
        (self.start)(start, settle)
    }
}
