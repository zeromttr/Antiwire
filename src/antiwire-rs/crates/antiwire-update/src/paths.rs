//! Where versions are installed and where updates are staged.
//!
//! ```text
//! {install}/antiwire-daemon[.exe]          what the service runs, at the same path in every version
//! {install}/versions/{version}/daemon/antiwire-daemon[.exe]  staged copy; runs the update helper
//! {install}/versions/{version}/ui/antiwire.exe    Windows client
//! {install}/versions/{version}/ui/Antiwire.app    macOS client bundle
//! {install}/current -> versions/{version}  Windows junction the Start Menu shortcut uses
//! {data}/updates/incoming/{version}/     partial download, discarded on failure
//! {data}/updates/verified/{version}/     signature and hashes checked
//! {data}/updates/db-backup/{version}/    database copy taken before the swap
//! {data}/db-recovery/                    database copies that were never restored
//! {data}/updates/installed/              Linux: the installed version's package and its record, for rollback
//! {data}/install-state.json              current, pending, last error
//! ```
//!
//! Uninstalling deletes `updates/`, so what the user may still need is outside it.
//!
//! Up to 0.1.2-beta.5 the service ran from its version's tree. The operating
//! system, and Antiwire's history, identify a program by its path, so each update
//! looked like a new one.
//!
//! Linux has no version trees: the package manager owns the installed files.

use std::path::{Path, PathBuf};

use semver::Version;

const DAEMON_EXE: &str = if cfg!(windows) {
    "antiwire-daemon.exe"
} else {
    "antiwire-daemon"
};
const CLIENT_EXE: &str = if cfg!(windows) {
    "antiwire.exe"
} else if cfg!(target_os = "macos") {
    "Antiwire.app"
} else {
    "antiwire"
};

/// Paths for one installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePaths {
    data_dir: PathBuf,
    install_root: PathBuf,
}

impl UpdatePaths {
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>, install_root: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            install_root: install_root.into(),
        }
    }

    /// Paths for a daemon running from [`Self::live_daemon_exe`], or from
    /// `{install}/versions/{version}/daemon/`.
    ///
    /// `None` when `daemon_exe` is not in that layout: a development build, an
    /// install from before versioned trees, or a package-managed binary.
    #[must_use]
    pub fn from_daemon_exe(data_dir: impl Into<PathBuf>, daemon_exe: &Path) -> Option<Self> {
        let daemon_dir = daemon_exe.parent()?;
        // Any directory, such as Cargo's `target/release`, can hold a file of that
        // name, so the version trees have to be beside it.
        if daemon_exe.file_name()? == DAEMON_EXE && daemon_dir.join("versions").is_dir() {
            return Some(Self::new(data_dir, daemon_dir));
        }
        if daemon_dir.file_name()? != "daemon" {
            return None;
        }
        let version_dir = daemon_dir.parent()?;
        Version::parse(version_dir.file_name()?.to_str()?).ok()?;
        let versions = version_dir.parent()?;
        if versions.file_name()? != "versions" {
            return None;
        }
        Some(Self::new(data_dir, versions.parent()?))
    }

    /// Paths for a package-managed Linux install. There are no version trees,
    /// so the install root is the data directory itself: nothing that names a
    /// tree can point outside it.
    #[must_use]
    pub fn for_package(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        Self::new(data_dir.clone(), data_dir)
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    #[must_use]
    pub fn install_state(&self) -> PathBuf {
        Self::install_state_in(&self.data_dir)
    }

    /// The install state in `data_dir`, for a caller that does not know the
    /// install's layout yet.
    #[must_use]
    pub fn install_state_in(data_dir: &Path) -> PathBuf {
        data_dir.join("install-state.json")
    }

    #[must_use]
    pub fn incoming(&self, version: &Version) -> PathBuf {
        self.updates_dir()
            .join("incoming")
            .join(version.to_string())
    }

    #[must_use]
    pub fn verified(&self, version: &Version) -> PathBuf {
        self.updates_dir()
            .join("verified")
            .join(version.to_string())
    }

    #[must_use]
    pub fn db_backup(&self, version: &Version) -> PathBuf {
        self.db_backups().join(version.to_string())
    }

    pub(crate) fn db_backups(&self) -> PathBuf {
        self.updates_dir().join("db-backup")
    }

    /// Database copies that were never restored. Each can be the only intact one,
    /// so neither an update nor an uninstall removes them.
    #[must_use]
    pub fn db_recovery(&self) -> PathBuf {
        self.data_dir.join("db-recovery")
    }

    #[must_use]
    pub fn versions_dir(&self) -> PathBuf {
        self.install_root.join("versions")
    }

    /// Junction to the current version's tree. The Start Menu shortcut and the
    /// uninstall icon go through it, so a swap repoints it rather than editing them.
    #[cfg(windows)]
    #[must_use]
    pub fn current_link(&self) -> PathBuf {
        self.install_root.join("current")
    }

    #[must_use]
    pub fn version_root(&self, version: &Version) -> PathBuf {
        self.versions_dir().join(version.to_string())
    }

    /// The executable the service runs. An update keeps its path.
    #[must_use]
    pub fn live_daemon_exe(&self) -> PathBuf {
        self.install_root.join(DAEMON_EXE)
    }

    /// The daemon in `version`'s tree. An update runs its helper from it, so that
    /// the helper never holds the live executable open.
    #[must_use]
    pub fn daemon_exe(&self, version: &Version) -> PathBuf {
        self.version_root(version).join("daemon").join(DAEMON_EXE)
    }

    /// The client executable, or on macOS the `Antiwire.app` bundle directory.
    #[must_use]
    pub fn client_exe(&self, version: &Version) -> PathBuf {
        self.version_root(version).join("ui").join(CLIENT_EXE)
    }

    /// The app bundle the user opens, where `packaging/macos/install.sh` puts it.
    /// The tests swap whole installs, which have to stay in their directory.
    #[cfg(target_os = "macos")]
    pub(crate) fn published_app(&self) -> PathBuf {
        if cfg!(test) {
            self.install_root.join(CLIENT_EXE)
        } else {
            PathBuf::from("/Applications/Antiwire.app")
        }
    }

    /// Linux: holds the package of the version installed now, so the next
    /// update can roll back to it without downloading it again.
    #[must_use]
    pub fn installed_packages(&self) -> PathBuf {
        self.updates_dir().join("installed")
    }

    fn updates_dir(&self) -> PathBuf {
        self.data_dir.join("updates")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_install_root_from_the_live_daemon() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join(DAEMON_EXE);
        assert!(
            UpdatePaths::from_daemon_exe("/data", &exe).is_none(),
            "a build directory has no version trees"
        );

        std::fs::create_dir(dir.path().join("versions")).expect("versions");
        let paths = UpdatePaths::from_daemon_exe("/data", &exe).expect("live layout");
        assert_eq!(paths.install_root, dir.path());
        assert_eq!(paths.live_daemon_exe(), exe);
        let other = dir.path().join("antiwire-reaper");
        assert!(UpdatePaths::from_daemon_exe("/data", &other).is_none());
    }

    #[test]
    fn finds_install_root_from_versioned_daemon() {
        let exe = Path::new("/opt/aw/versions/1.2.3/daemon").join(DAEMON_EXE);
        let paths = UpdatePaths::from_daemon_exe("/data", &exe).expect("versioned layout");
        assert_eq!(paths.install_root, Path::new("/opt/aw"));
        assert_eq!(paths.daemon_exe(&Version::new(1, 2, 3)), exe);
    }

    /// `installer.iss` and `packaging/macos/uninstall.sh` delete `updates`.
    #[test]
    fn unrestored_databases_are_kept_outside_what_an_uninstall_deletes() {
        let paths = UpdatePaths::new("/data", "/install");
        assert!(paths.db_recovery().starts_with(paths.data_dir()));
        assert!(!paths.db_recovery().starts_with(paths.updates_dir()));
    }

    #[test]
    fn rejects_unversioned_daemon() {
        let exe = Path::new("/opt/aw/Daemon").join(DAEMON_EXE);
        assert!(UpdatePaths::from_daemon_exe("/data", &exe).is_none());
    }

    #[test]
    fn rejects_non_semver_directory() {
        let exe = Path::new("/opt/aw/versions/latest/daemon").join(DAEMON_EXE);
        assert!(UpdatePaths::from_daemon_exe("/data", &exe).is_none());
    }
}
