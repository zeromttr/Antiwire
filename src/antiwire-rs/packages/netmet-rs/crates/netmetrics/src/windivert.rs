//! Opting in to `WinDivert`, the third-party kernel driver the Windows backend can use.
//!
//! `WinDivert` is off until `enable` turns it on. While it is off, nothing is
//! downloaded, loaded or run for it: the collector takes flow owners from kernel ETW and
//! the socket tables alone, [`crate::endpoint_owner`] reports
//! [`EndpointOwner::Unavailable`](crate::endpoint_owner::EndpointOwner::Unavailable), and
//! [`crate::dns_divert::start`] refuses DNS that bypasses the stub, with the Windows
//! Filtering Platform, where `WinDivert` would send it to the stub.
//!
//! It is off by default because a loaded packet-capture driver is something anti-cheat
//! software can treat as an integrity violation: a game may refuse to start, or ban the
//! account. Turn it on only when the user asked for it.
//!
//! Turning it on gives the Windows collector connect-time flow owners and lets the
//! port-53 divert redirect. The first use downloads the official package from
//! <https://reqrypt.org/download/WinDivert-2.2.2-A.zip> into the directory the application
//! names: this library chooses none.
//!
//! The switch, `enable` and `disable`, and `is_enabled`, which reads it, exist only on
//! Windows. [`is_supported`] says, on every platform, whether this build can use
//! `WinDivert`: on a Windows architecture it has no driver for, the switch changes nothing.

/// Turns `WinDivert` on for this process, and names the directory its package is kept
/// under. It is off until this is called.
///
/// A running collector follows the switch within one poll: it starts its FLOW listener.
/// A [`DnsDivert`](crate::dns_divert::DnsDivert) that is already running keeps the form it
/// started in, so drop it and start it again after turning `WinDivert` on.
///
/// The official DLL and signed driver are written to a subdirectory of `package_directory`
/// named for the pinned version (`2.2.2-A`), and loaded from there. A package already there
/// is used, and not downloaded again. Calling this again with another directory moves every
/// later load there.
///
/// **Name a directory that only administrators can write to.** Code is loaded from it into
/// a privileged process, and a kernel driver is installed from it. Both files are checked
/// against pinned hashes before each load and held open against replacement while loaded,
/// but this library does not check who may write to the directory.
///
/// # Errors
///
/// When `package_directory` is not an absolute path: it is empty, or relative to the
/// working directory, to a drive's working directory (`C:package`) or to the current drive
/// (`\package`).
///
/// Also when it is absolute but does not start with a drive letter, as `C:\package` and
/// `\\?\C:\package` do: a network share (`\\server\share\package`,
/// `\\?\UNC\server\share\package`), the device namespace (`\\.\package`) and a verbatim path
/// without a drive letter (`\\?\Volume{..}\package`) are refused. A share's server could give
/// the hash check one file and the loader another, and reaching it sends this process's
/// credentials off the machine. Only the form of the path is checked, so a drive letter
/// mapped to a share is not refused: do not name one.
///
/// Also when it holds a `/` or a NUL: the DLL is loaded only by a path the loader cannot
/// take for another file, so write it with backslashes.
///
/// `WinDivert` is left as it was in each case.
#[cfg(windows)]
pub fn enable(package_directory: &std::path::Path) -> Result<(), String> {
    netmetrics_windows::enable_windivert(package_directory)
}

/// Turns `WinDivert` off for this process again.
///
/// A running collector follows the switch within one poll: it closes its FLOW listener.
/// A [`DnsDivert`](crate::dns_divert::DnsDivert) that is already running keeps the form it
/// started in, so drop it and start it again after turning `WinDivert` off.
///
/// Turning it off closes the handles but does not unload the driver: `WinDivert` leaves
/// a running driver loaded until the next reboot, or until `sc stop WinDivert`.
#[cfg(windows)]
pub fn disable() {
    netmetrics_windows::disable_windivert();
}

/// Whether `WinDivert` is turned on for this process: whether [`enable`] has succeeded, and
/// [`disable`] has not been called since.
///
/// It is what the library goes by. A [`DnsDivert`](crate::dns_divert::DnsDivert) started
/// while this and [`is_supported`] are both true redirects, and one started otherwise
/// blocks. So an application that would rather install nothing than a block can ask before
/// it calls [`crate::dns_divert::start`].
///
/// It reports the switch alone. On a Windows architecture `WinDivert` has no driver for,
/// [`enable`] still succeeds and this is then true, while nothing uses the driver.
#[cfg(windows)]
#[must_use]
pub fn is_enabled() -> bool {
    netmetrics_windows::windivert_enabled()
}

/// Whether this build can use `WinDivert`: only the Windows backend on `x86_64` can, as
/// the official package has no driver for another architecture. Where it cannot, do not
/// offer the user the choice: on Windows `enable` changes nothing there, and elsewhere
/// there is no switch.
#[must_use]
pub const fn is_supported() -> bool {
    #[cfg(windows)]
    {
        netmetrics_windows::windivert_supported()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::path::Path;

    /// Only the refusal is driven here: turning `WinDivert` on would turn it on for every
    /// collector the tests beside this one start. So nothing in this process turns it on,
    /// and it is off whenever these tests look.
    #[test]
    fn a_package_directory_that_is_not_absolute_does_not_turn_windivert_on() {
        for path in [
            "",
            "windivert",
            r"..\windivert",
            "C:windivert",
            r"\windivert",
        ] {
            let refused = super::enable(Path::new(path)).expect_err(path);
            assert!(refused.contains("WinDivert package directory"), "{refused}");
            assert!(!super::is_enabled(), "{path:?} turned WinDivert on");
        }
    }

    /// The DLL could not be loaded from under these, so they are refused before anything is
    /// downloaded into them.
    #[test]
    fn a_package_directory_with_a_slash_or_a_nul_does_not_turn_windivert_on() {
        for path in ["C:/ProgramData/windivert", "C:\\ProgramData\\windivert\0"] {
            let refused = super::enable(Path::new(path)).expect_err(path);
            assert!(refused.contains(" holds a "), "{refused}");
            assert!(!super::is_enabled(), "{path:?} turned WinDivert on");
        }
    }

    /// These are absolute, and would have a privileged process ask another machine, or a
    /// device, for the code it loads.
    #[test]
    fn a_package_directory_on_a_share_or_a_device_does_not_turn_windivert_on() {
        for path in [
            r"\\server\share\windivert",
            r"\\?\UNC\server\share\windivert",
            r"\\.\windivert",
        ] {
            let refused = super::enable(Path::new(path)).expect_err(path);
            assert!(
                refused.contains("must start with a drive letter"),
                "{refused}"
            );
            assert!(!super::is_enabled(), "{path:?} turned WinDivert on");
        }
    }
}
