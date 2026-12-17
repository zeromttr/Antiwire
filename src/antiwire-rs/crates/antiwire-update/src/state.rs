//! `install-state.json`: which version is installed and what is in flight.
//!
//! The daemon writes `pending` in phase [`ApplyPhase::Requested`] when the client
//! asks for an install. The helper accepts only a request whose id matches and
//! moves it to [`ApplyPhase::Swapping`] before touching the service, so the same
//! request can never be applied twice. The file lives in the data directory,
//! which only SYSTEM/root and administrators can write.

use std::io::Write;
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::UpdateError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    /// The version the daemon service points at. `None` before the first
    /// versioned install recorded it.
    pub current: Option<Version>,
    pub pending: Option<PendingInstall>,
    /// Why the last install failed, shown until the next install request.
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInstall {
    pub version: Version,
    pub request_id: String,
    pub phase: ApplyPhase,
    /// How many times a rollback of this install was cut short.
    #[serde(default)]
    pub recoveries: u32,
    /// Set before a rollback touches anything, so an install that was partly
    /// undone is never taken for one that worked. Not a phase of its own: the
    /// daemon a rollback returns to may be too old to read that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rolling_back: bool,
    /// The service ran the previous version from its own tree, which a rollback
    /// has to restore: such a daemon recognizes only that path as an install.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub previous_image_versioned: bool,
}

impl PendingInstall {
    /// Each attempt to roll back restarts the daemon, so it cannot go on for ever.
    const MAX_RECOVERIES: u32 = 5;

    pub(crate) fn requested(version: Version) -> Self {
        Self {
            version,
            request_id: new_request_id(),
            phase: ApplyPhase::Requested,
            recoveries: 0,
            rolling_back: false,
            previous_image_versioned: false,
        }
    }

    pub(crate) fn recoveries_spent(&self) -> bool {
        self.recoveries >= Self::MAX_RECOVERIES
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPhase {
    /// Files are verified and in the version tree; the helper has not started.
    Requested,
    /// The helper accepted the request and may have stopped the service. A
    /// leftover `Swapping` after a crash or reboot is finished if the new
    /// version works, and rolled back otherwise.
    Swapping,
}

impl InstallState {
    /// Reads the state file. A missing file is an empty state.
    ///
    /// # Errors
    ///
    /// Fails when the file exists but cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self, UpdateError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                UpdateError::io(
                    "parse",
                    path,
                    std::io::Error::new(std::io::ErrorKind::InvalidData, error),
                )
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(UpdateError::io("read", path, error)),
        }
    }

    /// Replaces the state file atomically and durably.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be written or committed.
    pub fn store(&self, path: &Path) -> Result<(), UpdateError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| {
            UpdateError::io(
                "serialize",
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, error),
            )
        })?;
        let mut file = atomic_write_file::AtomicWriteFile::options()
            .open(path)
            .map_err(|error| UpdateError::io("open", path, error))?;
        file.write_all(&bytes)
            .map_err(|error| UpdateError::io("write", path, error))?;
        file.commit()
            .map_err(|error| UpdateError::io("commit", path, error))
    }

    /// The install a helper has accepted and neither finished nor undone.
    fn accepted(&self) -> Option<&PendingInstall> {
        self.pending
            .as_ref()
            .filter(|pending| pending.phase == ApplyPhase::Swapping)
    }

    /// Whether a helper has accepted a request and not finished it: `pending`
    /// in phase [`ApplyPhase::Swapping`].
    #[must_use]
    pub fn in_flight(&self) -> bool {
        self.accepted().is_some()
    }

    /// Whether `version` is being installed, and its rollback has not begun.
    pub(crate) fn swapping_to(&self, version: &Version) -> bool {
        self.accepted()
            .is_some_and(|pending| !pending.rolling_back && pending.version == *version)
    }

    /// Whether `version` is the installed version: `current`, or the version a
    /// helper is swapping in (`pending` in phase [`ApplyPhase::Swapping`]).
    ///
    /// The helper starts the new daemon and waits for it to stay healthy before
    /// it records the version as `current`, so that daemon finds itself in
    /// `pending`. The helper then either records it or stops it and rolls back.
    /// A failed rollback can leave that daemon running, to have it tried again.
    #[must_use]
    pub fn names_installed(&self, version: &Version) -> bool {
        self.current.as_ref() == Some(version)
            || self
                .accepted()
                .is_some_and(|pending| pending.version == *version)
    }
}

#[cfg(test)]
impl InstallState {
    pub(crate) fn installed(current: Version) -> Self {
        Self {
            current: Some(current),
            ..Self::default()
        }
    }
}

/// A fresh id for one install request.
///
/// The id is not a secret: anyone who can read it can already write the data
/// directory. It only has to be unique, so a request cannot be replayed.
#[must_use]
pub fn new_request_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos:x}-{:x}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_empty_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = InstallState::load(&dir.path().join("install-state.json")).expect("load");
        assert_eq!(state, InstallState::default());
    }

    #[test]
    fn round_trips_pending_install() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("install-state.json");
        let state = InstallState {
            current: Some(Version::new(0, 2, 0)),
            pending: Some(PendingInstall {
                previous_image_versioned: true,
                ..pending(Version::new(0, 3, 0), ApplyPhase::Swapping)
            }),
            last_error: None,
        };
        state.store(&path).expect("store");
        assert_eq!(InstallState::load(&path).expect("load"), state);
    }

    fn pending(version: Version, phase: ApplyPhase) -> PendingInstall {
        PendingInstall {
            phase,
            ..PendingInstall::requested(version)
        }
    }

    /// Versions up to 0.1.2-beta.5 recorded the version `current` replaced, and
    /// none of the fields added since. They refuse a phase they do not know.
    #[test]
    fn older_versions_and_this_one_read_each_others_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("install-state.json");
        let old = r#"{"current":"0.2.0","previous":"0.1.0","last_error":null,
            "pending":{"version":"0.3.0","request_id":"a","phase":"swapping"}}"#;
        std::fs::write(&path, old).expect("write");
        let state = InstallState::load(&path).expect("load");
        assert_eq!(state.current, Some(Version::new(0, 2, 0)));
        let mut entry = state.pending.expect("pending");
        assert!(!entry.recoveries_spent());
        assert!(!entry.rolling_back && !entry.previous_image_versioned);

        entry.rolling_back = true;
        let stored = serde_json::to_value(&entry).expect("serialize");
        assert_eq!(stored["phase"], "swapping");
        assert_eq!(stored["rolling_back"], true);
        assert_eq!(stored.get("previous_image_versioned"), None);
    }

    #[test]
    fn names_the_current_version_installed() {
        let state = InstallState {
            current: Some(Version::new(0, 2, 0)),
            ..InstallState::default()
        };
        assert!(state.names_installed(&Version::new(0, 2, 0)));
        assert!(!state.names_installed(&Version::new(0, 3, 0)));
        assert!(!InstallState::default().names_installed(&Version::new(0, 2, 0)));
    }

    #[test]
    fn a_rollback_is_in_flight_but_can_no_longer_be_finished() {
        let version = Version::new(0, 3, 0);
        for (phase, rolling_back, in_flight, can_finish) in [
            (ApplyPhase::Requested, false, false, false),
            (ApplyPhase::Swapping, false, true, true),
            (ApplyPhase::Swapping, true, true, false),
        ] {
            let mut state = InstallState::installed(Version::new(0, 2, 0));
            state.pending = Some(PendingInstall {
                rolling_back,
                ..pending(version.clone(), phase)
            });
            let case = format!("{phase:?}/{rolling_back}");
            assert_eq!(state.in_flight(), in_flight, "{case}");
            assert_eq!(state.swapping_to(&version), can_finish, "{case}");
            assert!(!state.swapping_to(&Version::new(0, 2, 0)), "{case}");
            assert_eq!(state.names_installed(&version), in_flight, "{case}");
            assert!(state.names_installed(&Version::new(0, 2, 0)), "{case}");
        }
    }

    #[test]
    fn does_not_name_a_version_the_helper_has_not_accepted() {
        let requested = InstallState {
            current: Some(Version::new(0, 2, 0)),
            pending: Some(pending(Version::new(0, 3, 0), ApplyPhase::Requested)),
            ..InstallState::default()
        };
        assert!(!requested.names_installed(&Version::new(0, 3, 0)));
    }
}
