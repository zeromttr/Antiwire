//! Whether this process may use `WinDivert`, and where its package is kept. It may not use
//! it until the application says so.
//!
//! `WinDivert` is a third-party kernel driver that captures packets. Anti-cheat software
//! can treat a loaded packet-capture driver as an integrity violation and refuse to start
//! a game, or ban the account. So the switch starts off, and while it is off nothing asks
//! the package's site for the archive, nothing loads the DLL, and nothing opens the
//! driver: [`refuse_unless_enabled`] stands in front of all three.
//!
//! The switch is one per process because the driver is one per machine: the FLOW listener
//! and the port-53 divert both open it. Turning it on names the directory the package is
//! kept under, so both load the same files.

use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{PoisonError, RwLock};

#[cfg(target_arch = "x86_64")]
use crate::divert_error::DivertError;

/// The directory the package is kept under while `WinDivert` is allowed, and `None` while
/// it is forbidden.
static PACKAGE_DIRECTORY: RwLock<Option<PathBuf>> = RwLock::new(None);

/// What the errors call the directory [`enable_windivert`] is given.
const ROLE: &str = "WinDivert package directory";

/// Allows `WinDivert` for this process, and says where its package is kept. It is forbidden
/// until this is called.
///
/// Allowing it lets a running collector start its FLOW listener, which downloads the
/// official package on first use, and makes the next port-53 divert a redirect.
///
/// The DLL and the signed driver are written to a directory of this version's own under
/// `package_directory`, and loaded from there, so a package already there is used and not
/// downloaded again. Both files are checked against pinned hashes before each load and held
/// open against replacement while loaded, but nothing checks who may write to the
/// directory: name one that only administrators can write to.
///
/// # Errors
///
/// When `package_directory` is not a path the DLL can be loaded from ([`loader_path`]): not
/// absolute, or holding a `/` or a NUL. Also when it does not start with a drive letter:
/// see [`require_drive_letter`]. `WinDivert` is then left as it was.
pub fn enable_windivert(package_directory: &Path) -> Result<(), String> {
    loader_path(package_directory, ROLE)?;
    require_drive_letter(package_directory)?;
    *PACKAGE_DIRECTORY
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Some(package_directory.to_path_buf());
    Ok(())
}

/// `path` as the NUL-terminated string `LoadLibraryExW` takes, when it can only name the one
/// file to load. `role` is what the error calls the path.
///
/// [`LoadLibraryExW`](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)
/// "searches only that path for the module" when the string "specifies a fully qualified
/// path". For "a module name without a path" or "a module name with a relative path" it
/// "searches for the specified module", in directories this process did not choose. It asks for backslashes: "When specifying a
/// path, be sure to use backslashes (\), not forward slashes (/)." And the string ends at
/// its first NUL, so one inside the path would name another file than `path` does.
///
/// The package directory is held to it when `WinDivert` is turned on, so a directory the
/// DLL cannot be loaded from is refused before the package is downloaded into it.
///
/// # Errors
///
/// When `path` is not absolute, or holds a `/` or a NUL.
pub(crate) fn loader_path(path: &Path, role: &str) -> Result<Vec<u16>, String> {
    netmetrics_sys::require_absolute(path, role)?;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    for (unit, name) in [(0, "a NUL"), (u16::from(b'/'), "a `/`")] {
        if wide.contains(&unit) {
            return Err(format!("the {role} `{}` holds {name}", path.display()));
        }
    }
    wide.push(0);
    Ok(wide)
}

/// Refuses an absolute `package_directory` that does not start with a drive letter
/// (`C:\..`, or `\\?\C:\..`).
///
/// Windows takes more than that as absolute: a network share (`\\server\share\..`,
/// `\\?\UNC\server\share\..`), the device namespace (`\\.\..`), and a verbatim path that
/// names no drive letter (`\\?\Volume{..}\..`). A share is refused because its server answers
/// every open for itself: it can give the hash check one file and the loader another, which
/// the lock on the verified files does not prevent, and reaching it sends this process's
/// credentials off the machine. The other forms are refused because nothing needs them.
///
/// Only the form of the path is checked: a drive letter that is mapped to a share is not
/// told apart from a disk.
fn require_drive_letter(package_directory: &Path) -> Result<(), String> {
    let starts_with_a_drive_letter = matches!(
        package_directory.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    if starts_with_a_drive_letter {
        Ok(())
    } else {
        Err(format!(
            "the {ROLE} must start with a drive letter, which `{}` does not",
            package_directory.display()
        ))
    }
}

/// Forbids `WinDivert` for this process again.
///
/// It stops a running collector's FLOW listener within one poll and refuses every later
/// open. A port-53 divert that is already installed keeps its form until it is dropped.
///
/// Closing the last handle does not unload the driver. The `WinDivert` manual
/// (<https://reqrypt.org/windivert-doc.html>, "Driver Installation") says a running
/// driver is uninstalled at the next reboot, or by hand with `sc stop WinDivert`.
pub fn disable_windivert() {
    *PACKAGE_DIRECTORY
        .write()
        .unwrap_or_else(PoisonError::into_inner) = None;
}

/// Whether this build can use `WinDivert` at all. The official 2.2.2 package has x86 and
/// x64 drivers only, so every other architecture is built without it, and allowing it
/// there changes nothing.
#[must_use]
pub const fn windivert_supported() -> bool {
    cfg!(target_arch = "x86_64")
}

/// Whether `WinDivert` is allowed for this process. See [`enable_windivert`].
///
/// It says what the switch says, on every architecture: where [`windivert_supported`] is
/// false it can be true, and nothing uses the driver.
#[must_use]
pub fn windivert_enabled() -> bool {
    PACKAGE_DIRECTORY
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some()
}

/// Refuses while `WinDivert` is forbidden. While it is allowed, returns the directory its
/// package is kept under.
///
/// # Errors
///
/// [`DivertError::turned_off`], which lasts: nothing on this side changes it, only
/// [`enable_windivert`].
#[cfg(target_arch = "x86_64")]
pub(crate) fn refuse_unless_enabled() -> Result<PathBuf, DivertError> {
    PACKAGE_DIRECTORY
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or_else(DivertError::turned_off)
}

/// The switch is one per process, and tests run side by side in one. Tests that need
/// `WinDivert` allowed share it; a test that changes it has it alone.
#[cfg(test)]
pub(crate) mod testing {
    use super::{disable_windivert, enable_windivert};
    use std::path::PathBuf;
    #[cfg(target_arch = "x86_64")]
    use std::sync::RwLockReadGuard;
    use std::sync::{PoisonError, RwLock, RwLockWriteGuard};

    static SWITCH: RwLock<()> = RwLock::new(());

    /// The package directory every test turns `WinDivert` on with: `netmetrics\windivert` in
    /// the local application data of the account that runs the tests.
    ///
    /// The tests that open the driver need the package, and one an earlier run left there
    /// is used again instead of downloaded. It is a directory of this library's own: no
    /// application keeps its package there.
    pub(crate) fn package_directory() -> PathBuf {
        let local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA is set");
        PathBuf::from(local).join("netmetrics").join("windivert")
    }

    /// Allows `WinDivert`. For a test that holds the switch [`alone`].
    pub(crate) fn turn_on() {
        enable_windivert(&package_directory()).expect("an absolute package directory");
    }

    /// Allows `WinDivert` for as long as the guard is held.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn allowed() -> RwLockReadGuard<'static, ()> {
        let guard = SWITCH.read().unwrap_or_else(PoisonError::into_inner);
        turn_on();
        guard
    }

    /// The switch, held alone: its holder may change it, with [`turn_on`] and
    /// [`disable_windivert`]. It starts forbidden and is left forbidden.
    pub(crate) struct Alone {
        _guard: RwLockWriteGuard<'static, ()>,
    }

    /// Takes the switch alone, forbidden.
    pub(crate) fn alone() -> Alone {
        let guard = SWITCH.write().unwrap_or_else(PoisonError::into_inner);
        disable_windivert();
        Alone { _guard: guard }
    }

    impl Drop for Alone {
        fn drop(&mut self) {
            disable_windivert();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_full_path_with_backslashes_is_passed_on_with_its_nul() {
        let path = r"C:\ProgramData\netmet\2.2.2\WinDivert.dll";
        let mut terminated = wide(path);
        terminated.push(0);
        assert_eq!(loader_path(Path::new(path), "library path"), Ok(terminated));
    }

    /// Each of these would let `LoadLibraryExW` load another file than the one named.
    #[test]
    fn a_path_the_loader_could_take_for_another_file_is_refused() {
        for (path, reason) in [
            ("WinDivert.dll", "must be an absolute path"),
            (r"netmet\WinDivert.dll", "must be an absolute path"),
            (r"\netmet\WinDivert.dll", "must be an absolute path"),
            (r"C:netmet\WinDivert.dll", "must be an absolute path"),
            ("C:/netmet/WinDivert.dll", "holds a `/`"),
            (r"C:\netmet/WinDivert.dll", "holds a `/`"),
            ("C:\\netmet\\WinDivert.dll\0.txt", "holds a NUL"),
        ] {
            let path = OsString::from_wide(&wide(path));
            let error =
                loader_path(Path::new(&path), "library path").expect_err("a path that is refused");
            assert!(error.contains(reason), "{error}");
        }
    }

    /// The DLL could not be loaded from under these, so they are refused before anything
    /// is downloaded into them.
    #[test]
    fn a_package_directory_the_dll_cannot_be_loaded_from_is_refused_and_changes_nothing() {
        let _switch = testing::alone();
        for (path, holds) in [
            ("C:/ProgramData/windivert", "a `/`"),
            (r"C:\ProgramData/windivert", "a `/`"),
            ("C:\\ProgramData\\windivert\0", "a NUL"),
        ] {
            let refused = enable_windivert(Path::new(path)).expect_err(path);
            assert_eq!(
                refused,
                format!(
                    "the WinDivert package directory `{}` holds {holds}",
                    Path::new(path).display()
                )
            );
            assert!(!windivert_enabled(), "{path:?} turned WinDivert on");
        }

        testing::turn_on();
        enable_windivert(Path::new("C:/ProgramData/windivert")).expect_err("a `/`");
        assert!(
            windivert_enabled(),
            "a refused directory turned WinDivert off"
        );
    }

    #[test]
    fn a_package_directory_that_is_not_absolute_is_refused_and_changes_nothing() {
        let _switch = testing::alone();
        for path in [
            "",
            "windivert",
            r"..\windivert",
            "C:windivert",
            r"\windivert",
        ] {
            let refused = enable_windivert(Path::new(path)).expect_err(path);
            assert!(refused.contains("WinDivert package directory"), "{refused}");
            assert!(!windivert_enabled(), "{path:?} turned WinDivert on");
        }

        testing::turn_on();
        enable_windivert(Path::new("windivert")).expect_err("a relative directory");
        assert!(
            windivert_enabled(),
            "a refused directory turned WinDivert off"
        );
    }

    /// Each of these is an absolute path to Windows, so the first check passes it. A share's
    /// server would be asked for the files, and could answer the hash check and the loader
    /// differently.
    #[test]
    fn a_package_directory_on_a_share_or_a_device_is_refused_and_changes_nothing() {
        let _switch = testing::alone();
        for path in [
            r"\\server\share\windivert",
            r"\\?\UNC\server\share\windivert",
            r"\\.\windivert",
            r"\\.\C:\windivert",
            r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\windivert",
            r"\\?\windivert",
        ] {
            assert!(Path::new(path).is_absolute(), "{path:?} is absolute");
            let refused = enable_windivert(Path::new(path)).expect_err(path);
            assert_eq!(
                refused,
                format!(
                    "the WinDivert package directory must start with a drive letter, \
                     which `{path}` does not"
                )
            );
            assert!(!windivert_enabled(), "{path:?} turned WinDivert on");
        }

        testing::turn_on();
        enable_windivert(Path::new(r"\\server\share\windivert")).expect_err("a share");
        assert!(
            windivert_enabled(),
            "a refused directory turned WinDivert off"
        );
    }

    /// The two forms that name a drive letter, with and without the verbatim prefix. The
    /// directory is the tests' own, in both forms, so nothing that follows the switch
    /// meanwhile keeps a package anywhere else.
    #[test]
    fn a_package_directory_that_starts_with_a_drive_letter_is_taken() {
        let _switch = testing::alone();
        let plain = testing::package_directory();
        let verbatim = PathBuf::from(format!(r"\\?\{}", plain.display()));
        for directory in [&plain, &verbatim] {
            enable_windivert(directory).expect("a directory on a lettered drive");
            assert!(windivert_enabled(), "{directory:?}");
            disable_windivert();
        }

        require_drive_letter(Path::new(r"C:\windivert")).expect("a drive letter");
        require_drive_letter(Path::new(r"\\?\C:\windivert")).expect("a verbatim drive letter");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn windivert_is_refused_until_it_is_allowed() {
        let _switch = testing::alone();
        assert!(!windivert_enabled());
        let refused = refuse_unless_enabled().expect_err("forbidden");
        assert!(refused.is_turned_off());
        assert!(!refused.passes(), "nothing on this side changes it");

        testing::turn_on();
        assert!(windivert_enabled());
        assert_eq!(
            refuse_unless_enabled().expect("allowed"),
            testing::package_directory(),
            "the package is kept under the directory it was turned on with"
        );

        disable_windivert();
        assert!(refuse_unless_enabled().is_err());
    }

    /// Opening the driver is refused before anything is fetched or loaded: the refusal
    /// is the switch's own, not a failed download.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn opening_the_driver_is_refused_while_windivert_is_off() {
        let _switch = testing::alone();
        let Err(refused) = crate::windivert_handle::Divert::open("true", 2, 0x0005) else {
            panic!("WinDivert opened while it was turned off");
        };
        assert!(refused.is_turned_off(), "{refused}");
    }
}
