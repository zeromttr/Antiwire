//! Which programs may be blocked for not being signed as expected.

use std::path::Path;

use antiwire_policy::is_app_path_below;

/// Tells which programs may be blocked. Tests script one.
pub(super) trait Programs: Send + Sync {
    /// Whether `path` is that of a program that can be blocked, where the firewall can.
    fn can_block(&self, path: &str) -> bool;

    /// Why the program at `path` is only blocked when the user asks, as the end of a sentence.
    /// `None` when it may be blocked without.
    fn why_spared(&self, path: &str) -> Option<&'static str>;
}

/// The programs on this computer.
pub(super) struct InstalledPrograms;

impl Programs for InstalledPrograms {
    fn can_block(&self, path: &str) -> bool {
        // What names no file, such as a service within its host, is not for the firewall to tell.
        Path::new(path).is_absolute() && !path.contains("::") && !is_antiwire(path)
    }

    #[cfg(windows)]
    fn why_spared(&self, path: &str) -> Option<&'static str> {
        windows::why_spared(path)
    }

    #[cfg(target_os = "macos")]
    fn why_spared(&self, path: &str) -> Option<&'static str> {
        macos::why_spared(path)
    }

    /// Programs carry no signature here, so none is ever due to be blocked.
    #[cfg(not(any(windows, target_os = "macos")))]
    fn why_spared(&self, _path: &str) -> Option<&'static str> {
        None
    }
}

/// Whether `path` is in the folder Antiwire is installed to.
fn is_antiwire(path: &str) -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|daemon| daemon.parent()?.to_str().map(ToOwned::to_owned))
        .is_some_and(|folder| is_app_path_below(path, &folder))
}

/// Why a program that other programs may need is spared.
#[cfg(any(windows, target_os = "macos"))]
const RUNS_AS_SERVICE: &str = "it runs as a service that other programs may need";

/// Whether `is_of_system` says so of a process that runs the program at `path`.
#[cfg(any(windows, target_os = "macos"))]
fn runs_in(
    path: &str,
    refresh: sysinfo::ProcessRefreshKind,
    is_of_system: impl Fn(&sysinfo::Process) -> bool,
) -> bool {
    let refresh = refresh.with_exe(sysinfo::UpdateKind::Always);
    let system = sysinfo::System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_processes(refresh),
    );
    system.processes().values().any(|process| {
        process
            .exe()
            .is_some_and(|program| antiwire_policy::same_app_path(&program.to_string_lossy(), path))
            && is_of_system(process)
    })
}

#[cfg(target_os = "macos")]
mod macos {
    use antiwire_policy::is_app_path_below;
    use sysinfo::{ProcessRefreshKind, UpdateKind};

    use super::{RUNS_AS_SERVICE, runs_in};

    pub(super) fn why_spared(path: &str) -> Option<&'static str> {
        if is_part_of_macos(path) {
            Some("it is part of macOS")
        } else if runs_without_a_user(path) {
            Some(RUNS_AS_SERVICE)
        } else {
            None
        }
    }

    /// Whether System Integrity Protection covers `path`, so that only Apple puts programs there.
    ///
    /// <https://support.apple.com/102149>
    fn is_part_of_macos(path: &str) -> bool {
        ["/System", "/usr", "/bin", "/sbin"]
            .iter()
            .any(|folder| is_app_path_below(path, folder))
            && !is_app_path_below(path, "/usr/local")
    }

    /// Whether root or another account of the system runs the program at `path`. The accounts
    /// of people have IDs from 501 on.
    fn runs_without_a_user(path: &str) -> bool {
        let refresh = ProcessRefreshKind::nothing().with_user(UpdateKind::Always);
        runs_in(path, refresh, |process| {
            process.user_id().is_none_or(|user| **user < 500)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_program_of_macos_is_spared() {
            assert!(why_spared("/usr/bin/curl").is_some());
            assert!(why_spared("/System/Library/CoreServices/Finder.app/Finder").is_some());
            assert_eq!(why_spared("/usr/local/bin/curl"), None);
            assert_eq!(why_spared("/Applications/App.app/Contents/MacOS/App"), None);
        }

        #[test]
        fn a_program_that_nobody_runs_is_no_service() {
            assert!(!runs_without_a_user("/nowhere/app"));
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::path::Path;

    use antiwire_policy::is_app_path_below;
    use sysinfo::{Pid, ProcessRefreshKind};
    use windows_registry::LOCAL_MACHINE;

    use super::{RUNS_AS_SERVICE, runs_in};

    pub(super) fn why_spared(path: &str) -> Option<&'static str> {
        if is_part_of_windows(path) {
            Some("it is part of Windows")
        } else if antiwire_code_signing::is_in_app_package(Path::new(path)) {
            Some("it is an app from a package")
        } else if is_service(path) || runs_without_a_user(path) {
            Some(RUNS_AS_SERVICE)
        } else {
            None
        }
    }

    /// Counts a program as part of Windows when that cannot be told.
    fn is_part_of_windows(path: &str) -> bool {
        antiwire_system_program::system_directory().map_or(true, |system| {
            system
                .parent()
                .and_then(Path::to_str)
                .is_none_or(|windows| is_app_path_below(path, windows))
        })
    }

    /// Whether an installed service runs the program at `path`. Counts every program as one
    /// when the services cannot be listed.
    fn is_service(path: &str) -> bool {
        match service_images() {
            Ok(images) => images.iter().any(|image| runs(image, path)),
            Err(error) => {
                tracing::warn!(%error, "could not list the installed services");
                true
            }
        }
    }

    /// The command line of every installed service and driver.
    ///
    /// <https://learn.microsoft.com/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree>
    fn service_images() -> windows_registry::Result<Vec<String>> {
        let services = LOCAL_MACHINE.open(r"SYSTEM\CurrentControlSet\Services")?;
        // Some have none, as they only hold settings.
        let images = services.keys()?.filter_map(|name| {
            let service = services.open(name).ok()?;
            service.get_string("ImagePath").ok()
        });
        Ok(images.collect())
    }

    /// Whether the command line `image` runs the program at `path`.
    ///
    /// Without quotes, where a path with spaces ends is ambiguous, so any command line with
    /// the path in it counts.
    pub(super) fn runs(image: &str, path: &str) -> bool {
        let image = expand(image);
        if image.to_lowercase().contains(&path.to_lowercase()) {
            return true;
        }
        // A short name such as `PROGRA~1` stands for the real one, which only the disk knows.
        let program = match image.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next(),
            None => image.split(' ').next(),
        };
        program
            .filter(|program| program.contains('~'))
            .and_then(|program| Path::new(program).canonicalize().ok())
            .is_some_and(|program| Path::new(path).canonicalize().is_ok_and(|it| it == program))
    }

    /// `text` with each `%VARIABLE%` that this process has replaced by its value.
    fn expand(text: &str) -> String {
        let mut expanded = String::with_capacity(text.len());
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('%') {
            expanded.push_str(before);
            let known = after
                .split_once('%')
                .and_then(|(name, after)| Some((std::env::var(name).ok()?, after)));
            if let Some((value, after)) = known {
                expanded.push_str(&value);
                rest = after;
            } else {
                expanded.push('%');
                rest = after;
            }
        }
        expanded.push_str(rest);
        expanded
    }

    /// Whether the program at `path` runs in session 0, which is for services and what they
    /// start.
    ///
    /// <https://learn.microsoft.com/windows/win32/services/service-changes-for-windows-vista>
    fn runs_without_a_user(path: &str) -> bool {
        runs_in(path, ProcessRefreshKind::nothing(), |process| {
            process.session_id() == Some(Pid::from_u32(0))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_command_line_runs_the_program_it_names_however_it_is_written() {
            let programs = std::env::var("ProgramFiles").expect("ProgramFiles");
            let path = format!(r"{programs}\Contoso VPN\vpn.exe").to_lowercase();
            for (image, expected) in [
                (
                    format!(r#""{programs}\Contoso VPN\vpn.exe" --service"#),
                    true,
                ),
                (format!(r"{programs}\Contoso VPN\vpn.exe --service"), true),
                (r"\??\%ProgramFiles%\Contoso VPN\vpn.exe".to_owned(), true),
                (r"%ProgramFiles%\Contoso VPN\other.exe".to_owned(), false),
                (r"%NoSuchVariable%\100%\vpn.exe".to_owned(), false),
                (String::new(), false),
            ] {
                assert_eq!(runs(&image, &path), expected, "{image}");
            }
        }

        /// Whether a disk has short names is up to it, so this looks for one.
        #[test]
        fn a_short_name_is_resolved() {
            let programs = std::env::var("ProgramFiles").expect("ProgramFiles");
            let short = Path::new(&programs).with_file_name("PROGRA~1");
            if short.canonicalize().ok() != Path::new(&programs).canonicalize().ok() {
                eprintln!("skipped: this disk has no short names");
                return;
            }
            let program = |folder: &Path| folder.join("Windows Defender").join("MpCmdRun.exe");
            let path = program(Path::new(&programs));
            if !path.is_file() {
                eprintln!("skipped: no {}", path.display());
                return;
            }
            let image = format!(r#""{}" -x"#, program(&short).display());
            assert!(runs(&image, &path.to_string_lossy()));
        }

        #[test]
        fn the_services_of_this_computer_are_known() {
            let images = service_images().expect("services");
            let hosts = images
                .iter()
                .filter(|image| runs(image, &windows_program("svchost.exe")));
            assert!(hosts.count() > 10);
            assert!(is_service(&windows_program("svchost.exe")));
            assert!(!is_service(r"c:\nowhere\app.exe"));
            assert!(!runs_without_a_user(r"c:\nowhere\app.exe"));
        }

        #[test]
        fn a_program_of_windows_is_spared() {
            assert!(why_spared(&windows_program("notepad.exe")).is_some());
            assert_eq!(why_spared(r"c:\nowhere\app.exe"), None);
        }

        /// The path of a program of Windows, in lower case as rules have it.
        fn windows_program(name: &str) -> String {
            let system = antiwire_system_program::system_directory().expect("system directory");
            system.join(name).to_string_lossy().to_lowercase()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_program_that_the_firewall_knows_by_its_path_can_be_blocked() {
        let own = std::env::current_exe().expect("this program");
        let program = if cfg!(windows) {
            r"c:\apps\app.exe"
        } else {
            "/opt/app/app"
        };
        for (path, expected) in [
            (program, true),
            (r"c:\windows\system32\svchost.exe::Dnscache", false),
            ("System", false),
            ("", false),
            (own.to_str().expect("a path"), false),
        ] {
            assert_eq!(InstalledPrograms.can_block(path), expected, "{path}");
        }
    }
}
