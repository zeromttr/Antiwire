//! Path normalization helpers for process identity resolution.

use crate::sanitize;

/// Returns true when `path` ends with `suffix`, compared case-insensitively for ASCII.
///
/// Compares raw bytes rather than `&str` slices: an executable path containing
/// multi-byte characters can put `path.len() - suffix.len()` in the middle of a
/// character, and slicing a `&str` there panics.
#[cfg(any(windows, test))]
pub fn path_ends_with_ignore_ascii_case(path: &str, suffix: &str) -> bool {
    let (path, suffix) = (path.as_bytes(), suffix.as_bytes());
    path.len() >= suffix.len() && path[path.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Returns true when `path` is exactly the `file` image in the Windows system
/// directory: `<SystemRoot>\System32\<file>` or `<SystemRoot>\SysWOW64\<file>`.
///
/// This is the one canonical-image check shared by the svchost and rundll32
/// hosts and by the system-service classifier. It is strict on purpose: the
/// comparison is ASCII case-insensitive (Windows paths are), but nothing else is
/// normalized. A `\\?\` device prefix, forward slashes, a different parent, a
/// subdirectory, or a `..` segment all fail, so only the spelling of the real
/// host verifies. The system root is read once per process, so a mid-run
/// environment change cannot flip verdicts.
#[cfg(any(windows, test))]
pub fn is_system_host_binary(path: &str, file: &str) -> bool {
    is_system_host_binary_under(path, file, system_root())
}

#[cfg(any(windows, test))]
fn is_system_host_binary_under(path: &str, file: &str, root: &str) -> bool {
    // `{root}\{System32|SysWOW64}\{file}`, compared in pieces rather than built.
    let Some(rest) = strip_prefix_ignore_case(path, root).and_then(|rest| rest.strip_prefix('\\'))
    else {
        return false;
    };
    ["System32", "SysWOW64"].iter().any(|dir| {
        strip_prefix_ignore_case(rest, dir)
            .and_then(|rest| rest.strip_prefix('\\'))
            .is_some_and(|name| name.eq_ignore_ascii_case(file))
    })
}

/// `text` after `prefix`, compared ignoring ASCII case.
#[cfg(any(windows, test))]
fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Windows system root, read once. Trailing separators are removed and forward
/// slashes become backslashes, so `C:\Windows\` and `C:/Windows` both name
/// the same directory as `C:\Windows`.
#[cfg(any(windows, test))]
fn system_root() -> &'static str {
    static ROOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| normalize_system_root(&std::env::var("SystemRoot").unwrap_or_default()))
}

#[cfg(any(windows, test))]
fn normalize_system_root(raw: &str) -> String {
    let raw = if raw.is_empty() { r"C:\Windows" } else { raw };
    raw.trim_end_matches(['\\', '/']).replace('/', "\\")
}

/// Extracts the file name component from an executable path.
pub fn executable_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned()
}

/// Returns true when `path` is an absolute executable location acceptable from
/// untrusted metadata (`ProcessIdentity`), rather than a path-shaped display string.
///
/// The producer today is netmet, but `ProcessIdentity` is a plain struct with public
/// fields, which any code can build. Anything that later feeds metadata from
/// an IPC or plugin boundary must not be able to claim a relative name, a
/// synthetic identity, or a string carrying control characters. A path that
/// fails this check names no executable.
pub fn is_trusted_process_path(path: &str) -> bool {
    if path.is_empty()
        || path.chars().count() > sanitize::MAX_PATH_CHARS
        || sanitize::has_control_chars(path)
    {
        return false;
    }
    is_absolute_path(path)
}

/// Windows executable paths are absolute when they name a DOS drive or a UNC
/// or device namespace. netmet gives no NT device path (`\Device\...`).
#[cfg(windows)]
fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let unc_or_device = path.starts_with(r"\\");
    let drive_absolute = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    unc_or_device || drive_absolute
}

/// On Unix an obtainable executable path is always rooted.
#[cfg(not(windows))]
fn is_absolute_path(path: &str) -> bool {
    path.starts_with('/')
}

/// Gives a Windows process name its `.exe` suffix when the source left it off, so one
/// program has one name whichever source reported it.
#[cfg(windows)]
pub fn normalize_process_name(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    if name
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("exe"))
    {
        return name.to_owned();
    }
    format!("{name}.exe")
}

/// Off Windows a process name is already whole: programs there have no suffix to add.
#[cfg(not(windows))]
pub fn normalize_process_name(name: &str) -> String {
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use antiwire_policy::AppIdentity;

    use super::*;

    #[test]
    fn path_ends_with_ignore_ascii_case_matches_exe_suffix() {
        assert!(path_ends_with_ignore_ascii_case(
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe"
        ));
        assert!(path_ends_with_ignore_ascii_case(
            r"C:\Windows\System32\SVCHOST.EXE",
            "svchost.exe"
        ));
        assert!(!path_ends_with_ignore_ascii_case(
            r"C:\Windows\System32\curl.exe",
            "svchost.exe"
        ));
    }

    #[test]
    fn path_ends_with_ignore_ascii_case_handles_multibyte_paths() {
        // Five three-byte characters: 15 bytes, with a boundary at every third
        // byte, so `15 - "svchost.exe".len()` (4) falls inside a character.
        let path = "€€€€€";
        assert_eq!(path.len(), 15);
        assert!(!path.is_char_boundary(path.len() - "svchost.exe".len()));
        assert!(!path_ends_with_ignore_ascii_case(path, "svchost.exe"));

        assert!(path_ends_with_ignore_ascii_case(
            "€svchost.exe",
            "svchost.exe"
        ));
    }

    #[test]
    fn executable_name_handles_both_path_separator_styles() {
        assert_eq!(
            executable_name(r"C:\Windows\System32\svchost.exe"),
            "svchost.exe"
        );
        assert_eq!(executable_name("/usr/bin/curl"), "curl");
    }

    #[test]
    fn trusted_process_paths_reject_labels_and_control_characters() {
        assert!(!is_trusted_process_path(""));
        assert!(!is_trusted_process_path("chrome.exe"));
        for label in [
            AppIdentity::system(),
            AppIdentity::name_only("curl"),
            AppIdentity::unidentified(),
            AppIdentity::no_owner(),
            AppIdentity::unowned_protocol("mDNS"),
        ] {
            assert!(!is_trusted_process_path(&label.path), "{label:?}");
        }
        assert!(!is_trusted_process_path("evil\u{0}.exe"));
        assert!(!is_trusted_process_path("evil\npath\\tool.exe"));
        assert!(!is_trusted_process_path(
            &"a".repeat(sanitize::MAX_PATH_CHARS + 1)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_process_paths_require_an_absolute_form() {
        assert!(is_trusted_process_path(r"C:\Windows\System32\svchost.exe"));
        assert!(is_trusted_process_path(r"c:/windows/system32/svchost.exe"));
        assert!(is_trusted_process_path(
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows\svchost.exe"
        ));
        assert!(!is_trusted_process_path(
            r"\Device\HarddiskVolume3\Windows\svchost.exe"
        ));
        assert!(is_trusted_process_path(r"\\?\C:\Windows\svchost.exe"));
        assert!(is_trusted_process_path(r"\\server\share\tool.exe"));
        assert!(!is_trusted_process_path(r"\Windows\System32\svchost.exe"));
        assert!(!is_trusted_process_path(r"Windows\System32\svchost.exe"));
        assert!(!is_trusted_process_path(r"C:relative\tool.exe"));
    }

    #[test]
    fn system_host_binary_accepts_only_the_exact_system_image() {
        let root = r"C:\Windows";
        assert!(is_system_host_binary_under(
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe",
            root
        ));
        assert!(is_system_host_binary_under(
            r"c:\windows\syswow64\SVCHOST.EXE",
            "svchost.exe",
            root
        ));
        assert!(is_system_host_binary_under(
            r"D:\WinSys\System32\rundll32.exe",
            "rundll32.exe",
            r"D:\WinSys"
        ));
        for path in [
            r"C:\Users\me\AppData\Local\Temp\svchost.exe",
            r"C:\Windows\System32\drivers\svchost.exe",
            r"C:\Windows\System32\..\Temp\svchost.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\svchost.exe.exe",
            r"\\?\C:\Windows\System32\svchost.exe",
            r"C:/Windows/System32/svchost.exe",
            r"C:\Windows\System32\\svchost.exe",
            r"D:\Windows\System32\svchost.exe",
            "svchost.exe",
        ] {
            assert!(
                !is_system_host_binary_under(path, "svchost.exe", root),
                "{path} must not verify as the system svchost"
            );
        }
    }

    #[test]
    fn system_root_is_normalized_before_comparison() {
        assert_eq!(normalize_system_root(r"C:\Windows"), r"C:\Windows");
        assert_eq!(normalize_system_root(r"C:\Windows\"), r"C:\Windows");
        assert_eq!(normalize_system_root("C:/Windows/"), r"C:\Windows");
        assert_eq!(normalize_system_root(""), r"C:\Windows");
        assert!(is_system_host_binary_under(
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe",
            &normalize_system_root("C:/Windows/")
        ));
    }

    #[test]
    fn system_host_binary_matches_the_live_system_root() {
        let root = normalize_system_root(&std::env::var("SystemRoot").unwrap_or_default());
        assert!(is_system_host_binary(
            &format!(r"{root}\System32\svchost.exe"),
            "svchost.exe"
        ));
        assert!(!is_system_host_binary(
            &format!(r"{root}\System32\svchost.exe.bak"),
            "svchost.exe"
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn trusted_unix_process_paths_require_a_root() {
        assert!(is_trusted_process_path("/usr/bin/curl"));
        assert!(!is_trusted_process_path("usr/bin/curl"));
    }
}
