//! Turning `WinDivert` on and off in `netmetrics`, and where its package is kept.

use std::ffi::OsStr;
use std::path::PathBuf;

/// The directory `netmetrics` keeps the `WinDivert` package under, and loads the DLL and
/// the driver from: `antiwire\windivert` in the local application data of the account the
/// daemon runs as, which `local_app_data` names. `netmetrics` adds a directory of its own
/// for the version it pins.
///
/// It is where `netmetrics` kept the package while it chose the directory itself, so a
/// package an earlier daemon installed is found and not downloaded again.
///
/// `netmetrics` loads code from here and asks for a directory only administrators can
/// write to. That holds for the service: it runs as `LocalSystem`, whose profile is under
/// the system directory. It does not hold for a daemon an administrator starts from their
/// own session, whose local application data their other programs can write to. There the
/// files are protected by what `netmetrics` checks at each load, their pinned hashes and
/// the lock it holds on them, and by nothing else.
fn package_directory(local_app_data: &OsStr) -> PathBuf {
    PathBuf::from(local_app_data)
        .join("antiwire")
        .join("windivert")
}

/// Turns `WinDivert` on in `netmetrics`, with its package in [`package_directory`], or
/// off.
///
/// # Errors
///
/// When it was to be turned on and could not be: see [`turn_on`]. It is then as it was,
/// which is off unless an earlier call turned it on.
///
/// So the switch does not always follow the settings, and nothing here remembers which
/// way it went: `netmetrics::windivert::is_enabled` says, and the resolver asks it before
/// it installs the port 53 divert (`port53_divert::can_redirect`).
pub(crate) fn apply(enabled: bool) -> Result<(), String> {
    if enabled {
        turn_on(std::env::var_os("LOCALAPPDATA").as_deref())?;
    } else {
        netmetrics::windivert::disable();
    }
    Ok(())
}

/// Turns `WinDivert` on in `netmetrics`, with its package under `local_app_data`, the
/// value of `LOCALAPPDATA`.
///
/// # Errors
///
/// When the variable is not set, so the package has no place, and when `netmetrics`
/// refuses the directory: it is not absolute, or names no drive letter. `netmetrics`
/// changes nothing then.
fn turn_on(local_app_data: Option<&OsStr>) -> Result<(), String> {
    let local_app_data = local_app_data
        .ok_or("LOCALAPPDATA is not set, so the WinDivert package has no directory")?;
    netmetrics::windivert::enable(&package_directory(local_app_data))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// The directory is the one `netmetrics` computed from the same variable before it took
    /// the directory from its caller, less the `2.2.2-A` it still adds itself. Moving it
    /// would make every installed daemon download the package again and leave the old copy
    /// behind.
    #[test]
    fn the_package_is_kept_where_netmetrics_used_to_keep_it() {
        assert_eq!(
            package_directory(OsStr::new(
                r"C:\Windows\System32\config\systemprofile\AppData\Local"
            )),
            Path::new(r"C:\Windows\System32\config\systemprofile\AppData\Local\antiwire\windivert")
        );
    }

    /// `netmetrics` refuses a directory that is not absolute. A relative `LOCALAPPDATA` must
    /// reach it as one, not resolved against wherever the daemon was started.
    #[test]
    fn a_relative_local_application_data_is_not_made_absolute() {
        assert!(!package_directory(OsStr::new(r"AppData\Local")).is_absolute());
    }

    /// Each of these leaves `netmetrics` as it was, so they can run beside any other test.
    /// Turning `WinDivert` on for real is not tried here: it would stay on for the tests
    /// that share this process. So it is off each time this looks, which is what the
    /// resolver goes by when it installs no block for settings that did not choose one.
    #[test]
    fn windivert_is_not_turned_on_without_a_directory_netmetrics_takes() {
        let unset = turn_on(None).expect_err("no LOCALAPPDATA");
        assert!(unset.contains("LOCALAPPDATA is not set"), "{unset}");
        assert!(!netmetrics::windivert::is_enabled());

        let relative = turn_on(Some(OsStr::new(r"AppData\Local"))).expect_err("relative");
        assert!(relative.contains("absolute"), "{relative}");
        assert!(!netmetrics::windivert::is_enabled());

        let share =
            turn_on(Some(OsStr::new(r"\\server\profiles\AppData\Local"))).expect_err("on a share");
        assert!(share.contains("drive letter"), "{share}");
        assert!(!netmetrics::windivert::is_enabled());
    }
}
