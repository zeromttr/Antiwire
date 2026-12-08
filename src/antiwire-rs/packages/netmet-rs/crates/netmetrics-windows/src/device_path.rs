//! Win32 paths for the NT device paths Kernel-Process names images by.
//!
//! An image comes as `\Device\HarddiskVolume3\dir\app.exe`. A consumer keys an application by
//! its path, and every other source spells it `C:\dir\app.exe`, so the device is replaced by
//! the drive letter that names it. The letters are read with `QueryDosDeviceW`, which is a
//! system call per letter, so the map is kept and read again only when it is a minute old,
//! or, at most once a second, after a path it did not know.

use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::core::PCWSTR;

/// How old the map may grow before a conversion reads the drive letters again.
const MAX_AGE: Duration = Duration::from_secs(60);
/// The shortest time between two reads forced by paths the map does not know, so a burst
/// of them reads the drive letters once.
const MISS_REBUILD: Duration = Duration::from_secs(1);
/// The object manager's alias directory, which names DOS devices directly.
const ALIAS: &str = r"\??\";
const DEVICE: &str = r"\Device\";
/// The multiple UNC provider, through which every network share is opened.
const MUP: &str = r"\Device\Mup\";
/// The Win32 name of the object manager's root, under which any device path opens.
const GLOBAL_ROOT: &str = r"\\?\GLOBALROOT";

/// NT devices and the drive letter of each, such as `\Device\HarddiskVolume3` and `C:`.
#[derive(Default)]
pub(crate) struct DevicePaths {
    drives: Vec<(String, String)>,
    read_at: Option<Instant>,
}

impl DevicePaths {
    /// The Win32 spelling of `path`, an image path as Kernel-Process gives it, at `now`.
    /// A path that names no device is returned as it is: it is a Win32 path already, or a
    /// bare name such as `Registry`. The result never starts with `\Device\`.
    ///
    /// - `\??\C:\dir` is `C:\dir`, `\??\UNC\server\share` is `\\server\share`, and any other
    ///   alias, such as a volume GUID, is `\\?\` and the rest.
    /// - `\Device\Mup\server\share` is `\\server\share`. A redirector may put components
    ///   that start with `;` first (`;LanmanRedirector`, `;Z:000…`); those are dropped.
    /// - A device with a drive letter becomes that letter: the lowest, when it has several.
    /// - Any other device, such as a volume mounted in a folder only, is
    ///   `\\?\GLOBALROOT\Device\…`, which opens the same file. Should that device get a
    ///   letter later, the same file is then spelled with the letter.
    pub(crate) fn win32(&mut self, path: &str, now: Instant) -> String {
        if let Some(converted) = without_device_map(path) {
            return converted;
        }
        self.read_when_older_than(MAX_AGE, now);
        if let Some(mapped) = map_device(&self.drives, path) {
            return mapped;
        }
        // A volume mounted since the last read is not in the map yet.
        self.read_when_older_than(MISS_REBUILD, now);
        map_device(&self.drives, path).unwrap_or_else(|| format!("{GLOBAL_ROOT}{path}"))
    }

    fn read_when_older_than(&mut self, age: Duration, now: Instant) {
        if self
            .read_at
            .is_none_or(|read_at| now.saturating_duration_since(read_at) >= age)
        {
            self.drives = drive_devices();
            self.read_at = Some(now);
        }
    }
}

/// The Win32 spelling of `path` when no drive letter is needed to give it, and `None` for
/// a `\Device\` path that is not a share's.
fn without_device_map(path: &str) -> Option<String> {
    if let Some(rest) = strip_prefix_ignore_ascii_case(path, ALIAS) {
        return Some(match strip_prefix_ignore_ascii_case(rest, r"UNC\") {
            Some(share) => format!(r"\\{share}"),
            None if starts_with_drive(rest) => rest.to_owned(),
            None => format!(r"\\?\{rest}"),
        });
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(path, MUP) {
        let share = rest
            .split('\\')
            .skip_while(|component| component.starts_with(';'))
            .collect::<Vec<_>>()
            .join("\\");
        return Some(format!(r"\\{share}"));
    }
    strip_prefix_ignore_ascii_case(path, DEVICE)
        .is_none()
        .then(|| path.to_owned())
}

/// `path` after `prefix`, compared without regard to ASCII case. `prefix` is ASCII, so the
/// cut falls on a character boundary whenever it matches.
fn strip_prefix_ignore_ascii_case<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let head = path.as_bytes().get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix.as_bytes())
        .then(|| &path[prefix.len()..])
}

/// Whether `path` starts with a drive letter and its colon, alone or before a `\`.
fn starts_with_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(bytes, [letter, b':', rest @ ..]
        if letter.is_ascii_alphabetic() && matches!(rest.first(), None | Some(b'\\')))
}

/// `path` with its device replaced by that device's drive letter: the longest device in
/// `drives` that is all of `path` or is followed by a `\` in it, since one device's name can
/// begin another's.
fn map_device(drives: &[(String, String)], path: &str) -> Option<String> {
    drives
        .iter()
        .filter_map(|(device, drive)| {
            let rest = strip_prefix_ignore_ascii_case(path, device)?;
            (rest.is_empty() || rest.starts_with('\\')).then_some((device.len(), drive, rest))
        })
        .max_by_key(|(length, ..)| *length)
        .map(|(_, drive, rest)| format!("{drive}{rest}"))
}

/// The device behind each drive letter, lowest letter first, each device once. A device
/// can have several letters (a `subst` alias, a volume given two): the lowest is kept, so
/// a path's spelling does not depend on which was asked last.
#[expect(unsafe_code, reason = "calls QueryDosDeviceW")]
fn drive_devices() -> Vec<(String, String)> {
    let mut drives: Vec<(String, String)> = Vec::new();
    let mut target = [0u16; 512];
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        let name: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        // SAFETY: `name` is a NUL-terminated string that outlives the call, and the call
        // writes no more than `target`'s length, which the slice gives it.
        let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
        if written == 0 {
            continue;
        }
        // The buffer holds a list of NUL-terminated strings; the first is the current
        // mapping (<https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-querydosdevicew>).
        let end = target.iter().position(|&unit| unit == 0).unwrap_or(0);
        let device = String::from_utf16_lossy(&target[..end]);
        if !device.is_empty() && drives.iter().all(|(known, _)| *known != device) {
            drives.push((device, drive));
        }
    }
    drives
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drives(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(device, drive)| (device.to_owned(), drive.to_owned()))
            .collect()
    }

    /// A path that names no device, or an alias or a share, needs no drive letter.
    #[test]
    fn paths_that_need_no_drive_letter_are_spelled_without_the_map() {
        for (path, expected) in [
            (r"C:\already\win32.exe", Some(r"C:\already\win32.exe")),
            ("Registry", Some("Registry")),
            ("", Some("")),
            (
                r"\??\C:\Program Files\app.exe",
                Some(r"C:\Program Files\app.exe"),
            ),
            (
                r"\??\unc\server\share\tool.exe",
                Some(r"\\server\share\tool.exe"),
            ),
            (
                r"\??\Volume{00000000-0000-0000-0000-000000000000}\tool.exe",
                Some(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\tool.exe"),
            ),
            (
                r"\Device\Mup\server\share\tool.exe",
                Some(r"\\server\share\tool.exe"),
            ),
            (
                r"\device\mup\;LanmanRedirector\;Z:00000000000a1b2c\server\share\tool.exe",
                Some(r"\\server\share\tool.exe"),
            ),
            (r"\Device\HarddiskVolume3\Windows\a.exe", None),
            (r"\device\HarddiskVolume3", None),
        ] {
            assert_eq!(without_device_map(path).as_deref(), expected, "{path}");
        }
    }

    /// A device is replaced by its drive letter only where its name ends in the path, the
    /// longest device wins, and a path that is not ASCII is cut on a character boundary.
    #[test]
    fn a_device_is_replaced_by_its_drive_letter() {
        let known = drives(&[
            (r"\Device\HarddiskVolume3", "C:"),
            (r"\Device\A", "E:"),
            (r"\Device\A\B", "F:"),
        ]);
        for (path, expected) in [
            (
                r"\Device\HarddiskVolume3\Windows\a.exe",
                Some(r"C:\Windows\a.exe"),
            ),
            (
                r"\device\harddiskvolume3\Windows\a.exe",
                Some(r"C:\Windows\a.exe"),
            ),
            (r"\Device\HarddiskVolume3", Some("C:")),
            (r"\Device\HarddiskVolume30\a.exe", None),
            (r"\Device\A\B\tool.exe", Some(r"F:\tool.exe")),
            (r"\Device\A\C\tool.exe", Some(r"E:\C\tool.exe")),
            // Thirteen three-byte characters: byte 23, the length of the first device's
            // name, falls inside one.
            ("€€€€€€€€€€€€€", None),
        ] {
            assert_eq!(map_device(&known, path).as_deref(), expected, "{path}");
        }
    }

    /// The system drive's device is spelled with its letter, and a device with no letter
    /// through the object manager's root, never as a device path.
    #[test]
    fn a_live_device_gets_its_letter_and_an_unknown_one_the_global_root() {
        let now = Instant::now();
        let mut paths = DevicePaths::default();
        let (device, drive) = drive_devices().swap_remove(0);
        assert_eq!(
            paths.win32(&format!(r"{device}\Windows\System32\svchost.exe"), now),
            format!(r"{drive}\Windows\System32\svchost.exe")
        );
        assert_eq!(
            paths.win32(r"\Device\NetmetricsNoSuchVolume\dir\tool.exe", now),
            r"\\?\GLOBALROOT\Device\NetmetricsNoSuchVolume\dir\tool.exe"
        );
    }

    /// The drive letters are read when the map is a minute old, and after a path it does
    /// not know only once a second.
    #[test]
    fn the_drive_letters_are_read_again_only_when_due() {
        let start = Instant::now();
        let mut paths = DevicePaths::default();
        let unknown = r"\Device\NetmetricsNoSuchVolume\tool.exe";
        paths.win32(unknown, start);
        assert_eq!(paths.read_at, Some(start));
        let soon = start + MISS_REBUILD / 2;
        paths.win32(unknown, soon);
        assert_eq!(
            paths.read_at,
            Some(start),
            "a miss within a second reads nothing"
        );
        let later = start + MISS_REBUILD;
        paths.win32(unknown, later);
        assert_eq!(paths.read_at, Some(later));
        let known = format!(r"{}\a.exe", paths.drives[0].0);
        paths.win32(&known, later + MAX_AGE / 2);
        assert_eq!(
            paths.read_at,
            Some(later),
            "a hit on a young map reads nothing"
        );
        paths.win32(&known, later + MAX_AGE);
        assert_eq!(paths.read_at, Some(later + MAX_AGE));
    }
}
