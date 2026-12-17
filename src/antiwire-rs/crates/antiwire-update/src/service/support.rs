//! Whether the running daemon can update itself.

use std::path::Path;

use super::read_state;
use crate::UpdatePaths;
use crate::package::PackageFormat;
use crate::package_install;
use crate::trust::Trust;
use crate::version::product_version;

/// Whether this daemon can update itself, decided once at start-up.
#[derive(Debug, Clone)]
pub enum UpdateSupport {
    /// Windows and macOS: versioned install trees the helper swaps between.
    Supported { paths: UpdatePaths, trust: Trust },
    /// Linux: the package manager installed this daemon from a package in
    /// `format`, and an update installs the next release's package
    /// ([`crate::package`]).
    Package {
        paths: UpdatePaths,
        trust: Trust,
        format: PackageFormat,
    },
    /// Checks still run when a feed is known, so the client can say a newer
    /// version exists, but installs are refused with this reason.
    Unsupported {
        reason: String,
        trust: Option<Trust>,
    },
}

/// The facts [`decide`] needs about the running daemon.
pub(super) struct Environment {
    pub(super) release_build: bool,
    pub(super) is_service: bool,
    pub(super) platform_supported: bool,
}

impl UpdateSupport {
    /// Decides support for the running daemon.
    ///
    /// On Windows and macOS, supported only when all hold: a release build,
    /// running as the platform service (`is_service`), a compiled-in signing
    /// key, and `daemon_exe` at the live path or in a version's tree
    /// ([`UpdatePaths::from_daemon_exe`]). On Linux the last requirement is
    /// instead that a `.deb` or `.rpm` owns `daemon_exe`.
    #[must_use]
    pub fn detect(data_dir: &Path, daemon_exe: &Path, is_service: bool) -> Self {
        let environment = Environment {
            release_build: !cfg!(debug_assertions),
            is_service,
            platform_supported: cfg!(any(windows, target_os = "macos", target_os = "linux")),
        };
        if cfg!(target_os = "linux") {
            // Asking the package database is skipped where it cannot matter.
            let format = (environment.release_build && environment.is_service)
                .then(|| package_install::owner_format(daemon_exe))
                .flatten();
            return decide_package(&environment, Trust::compiled(), data_dir, format);
        }
        let layout = UpdatePaths::from_daemon_exe(data_dir, daemon_exe);
        let recorded = layout.as_ref().is_some_and(recorded_as_installed);
        decide(&environment, Trust::compiled(), layout, recorded)
    }
}

impl Environment {
    /// The requirements every platform shares, checked first.
    fn checks(&self) -> [(bool, &'static str); 2] {
        [
            (self.release_build, "this is a development build"),
            (self.is_service, "Antiwire is not running as a service"),
        ]
    }
}

/// Picks the first failing requirement, or [`UpdateSupport::Supported`] when
/// none fails. Pure, so each reason can be tested without touching the build.
pub(super) fn decide(
    environment: &Environment,
    trust: Option<Trust>,
    layout: Option<UpdatePaths>,
    recorded: bool,
) -> UpdateSupport {
    let checks = environment.checks().into_iter().chain([
        (
            environment.platform_supported,
            "updates are only installed on Windows, macOS, and Linux",
        ),
        (trust.is_some(), NO_SIGNING_KEY),
        (
            layout.is_some(),
            "Antiwire was not installed in the versioned layout",
        ),
        (
            recorded,
            "the install state does not record this version as installed",
        ),
    ]);
    supported_unless(checks, trust, layout, |trust, paths| {
        UpdateSupport::Supported { paths, trust }
    })
}

/// [`decide`] for a Linux install, where the package manager owns the files.
pub(super) fn decide_package(
    environment: &Environment,
    trust: Option<Trust>,
    data_dir: &Path,
    format: Option<PackageFormat>,
) -> UpdateSupport {
    let checks = environment.checks().into_iter().chain([
        (trust.is_some(), NO_SIGNING_KEY),
        (
            format.is_some(),
            "Antiwire was not installed from its .deb or .rpm package; \
             update it the way it was installed",
        ),
    ]);
    supported_unless(checks, trust, format, |trust, format| {
        UpdateSupport::Package {
            paths: UpdatePaths::for_package(data_dir),
            trust,
            format,
        }
    })
}

const NO_SIGNING_KEY: &str = "this build has no release signing key";

/// `supported` when every check passes, otherwise
/// [`UpdateSupport::Unsupported`] with the first failing check's reason.
fn supported_unless<T>(
    mut checks: impl Iterator<Item = (bool, &'static str)>,
    trust: Option<Trust>,
    install: Option<T>,
    supported: impl FnOnce(Trust, T) -> UpdateSupport,
) -> UpdateSupport {
    let blocker = checks.find_map(|(passed, reason)| (!passed).then_some(reason));
    match (blocker, trust, install) {
        (None, Some(trust), Some(install)) => supported(trust, install),
        (blocker, trust, _) => UpdateSupport::Unsupported {
            reason: blocker
                .unwrap_or("Antiwire cannot update itself")
                .to_owned(),
            trust,
        },
    }
}

/// Read once, at start-up. A daemon an update helper started is still in the
/// swap at that point, so it must count as installed: otherwise it refuses
/// installs until it next restarts, and does not recover a swap that a reboot
/// interrupted.
fn recorded_as_installed(paths: &UpdatePaths) -> bool {
    read_state(&paths.install_state())
        .is_some_and(|state| state.names_installed(&product_version()))
}
