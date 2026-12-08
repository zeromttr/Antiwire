//! Win32 paths for the NT device paths Kernel-Process names images by.
//!
//! An image comes as `\Device\HarddiskVolume3\dir\app.exe`. A consumer keys an application by
//! its path, and every other source spells it `C:\dir\app.exe`, so the device is replaced by
//! the Win32 path that names it: a volume's drive letter, or the folder it is mounted in.
//! Those are read from the system, a few calls per volume and one per drive letter, so the
//! map is kept and read again only when it is a minute old, or, at most once a second,
//! after a path it did not know.

use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumePathNamesForVolumeNameW,
    QueryDosDeviceW,
};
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

/// NT devices and the Win32 path of each, such as `\Device\HarddiskVolume3` and `C:`.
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
    /// - A volume becomes its drive letter (the lowest, when it has several), else the
    ///   folder it is mounted in (the shortest path), else its `\\?\Volume{GUID}` name.
    ///   Should it get a letter or a folder later, the same file is then spelled with that.
    /// - A device that is no volume and has a drive letter becomes its lowest letter.
    /// - Any other device is `\\?\GLOBALROOT\Device\…`, which opens the same file.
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

/// `path` with its device replaced by that device's Win32 path: the longest device in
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

/// Each device's Win32 path: the volumes' first ([`volume_devices`]), then the devices
/// drive letters name that are no volume, such as a mapped share's, lowest letter first.
fn drive_devices() -> Vec<(String, String)> {
    let mut drives = volume_devices();
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        if let Some(device) = dos_device(&drive)
            && drives.iter().all(|(known, _)| *known != device)
        {
            drives.push((device, drive));
        }
    }
    drives
}

/// The device of each volume and the Win32 path that names it ([`volume_path`]). The
/// system lists volumes by their `\\?\Volume{GUID}\` names.
#[expect(unsafe_code, reason = "calls the volume enumeration functions")]
fn volume_devices() -> Vec<(String, String)> {
    let mut volumes = Vec::new();
    let mut name = [0u16; 64];
    // SAFETY: the call writes a NUL-terminated name of no more than `name`'s length, which
    // the slice gives it.
    let Ok(search) = (unsafe { FindFirstVolumeW(&mut name) }) else {
        return volumes;
    };
    loop {
        let volume = until_nul(&name);
        // `QueryDosDeviceW` takes the name without its `\\?\` and its last `\`.
        let device = volume
            .strip_prefix(r"\\?\")
            .and_then(|name| name.strip_suffix('\\'))
            .and_then(dos_device);
        if let Some(device) = device {
            let path = volume_path(&mount_paths(&name), &volume);
            volumes.push((device, path));
        }
        // SAFETY: `search` is the open handle `FindFirstVolumeW` returned, and the call
        // writes within `name` as above. It fails when no volume is left.
        if unsafe { FindNextVolumeW(search, &mut name) }.is_err() {
            break;
        }
    }
    // SAFETY: `search` is open and is not used after this.
    let _ = unsafe { FindVolumeClose(search) };
    volumes
}

/// The Win32 path that names a volume mounted at `mounts` (each ending in `\`) and named
/// `volume` (`\\?\Volume{GUID}\`), without the last `\`: its lowest drive letter, else the
/// shortest folder it is mounted in (the first in order, of several as short), else the
/// volume name, which stays the same across restarts where the device's number does not.
fn volume_path(mounts: &[String], volume: &str) -> String {
    let drive = |mount: &&String| mount.len() == 3;
    mounts
        .iter()
        .filter(drive)
        .min()
        .or_else(|| mounts.iter().min_by_key(|mount| (mount.len(), *mount)))
        .map_or(volume, String::as_str)
        .trim_end_matches('\\')
        .to_owned()
}

/// The drive letters and folders the volume named `volume` (NUL-terminated) is mounted at.
#[expect(unsafe_code, reason = "calls GetVolumePathNamesForVolumeNameW")]
fn mount_paths(volume: &[u16]) -> Vec<String> {
    let mut paths = vec![0u16; 1024];
    let mut needed = 0u32;
    for _ in 0..2 {
        // SAFETY: `volume` is NUL-terminated and outlives the call, which writes no more
        // than `paths`' length, given by the slice, and the length it needs to `needed`.
        let read = unsafe {
            GetVolumePathNamesForVolumeNameW(
                PCWSTR(volume.as_ptr()),
                Some(&mut paths),
                &raw mut needed,
            )
        };
        if read.is_ok() {
            // A list of NUL-terminated strings, ended by an empty one.
            return paths
                .split(|&unit| unit == 0)
                .take_while(|path| !path.is_empty())
                .map(String::from_utf16_lossy)
                .collect();
        }
        if needed as usize <= paths.len() {
            break;
        }
        paths = vec![0u16; needed as usize];
    }
    Vec::new()
}

/// The device the DOS device `name` (`C:`, `Volume{GUID}`) names, if it names one.
#[expect(unsafe_code, reason = "calls QueryDosDeviceW")]
fn dos_device(name: &str) -> Option<String> {
    let mut target = [0u16; 512];
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: `name` is a NUL-terminated string that outlives the call, and the call
    // writes no more than `target`'s length, which the slice gives it.
    let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
    // The buffer holds a list of NUL-terminated strings; the first is the current
    // mapping (<https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-querydosdevicew>).
    let device = until_nul(&target);
    (written != 0 && !device.is_empty()).then_some(device)
}

/// The string `units` holds up to its first NUL.
fn until_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&unit| unit == 0).unwrap_or(0);
    String::from_utf16_lossy(&units[..end])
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

    /// A volume is named by its lowest drive letter, else its shortest folder, else its
    /// own name.
    #[test]
    fn a_volume_is_named_by_a_letter_then_a_folder_then_its_own_name() {
        let volume = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\";
        let mounts = |paths: &[&str]| {
            paths
                .iter()
                .map(|&path| path.to_owned())
                .collect::<Vec<_>>()
        };
        for (paths, expected) in [
            (mounts(&[r"D:\", r"C:\mnt\", r"C:\"]), "C:"),
            (
                mounts(&[r"C:\mounts\data\", r"C:\mnt\b\", r"C:\mnt\a\"]),
                r"C:\mnt\a",
            ),
            (
                mounts(&[]),
                r"\\?\Volume{00000000-0000-0000-0000-000000000000}",
            ),
        ] {
            assert_eq!(volume_path(&paths, volume), expected);
        }
    }

    /// The volume this test runs from is spelled as the system spells it, and a device
    /// nothing names through the object manager's root, never as a device path.
    #[test]
    fn a_live_device_gets_its_letter_and_an_unknown_one_the_global_root() {
        let now = Instant::now();
        let mut paths = DevicePaths::default();
        // The executable's own path, by its drive's device.
        let own = std::env::current_exe().expect("this test's path");
        let own = own.to_str().expect("a Unicode path");
        let device = dos_device(&own[..2]).expect("the drive's device");
        assert_eq!(
            paths
                .win32(&format!("{device}{}", &own[2..]), now)
                .to_lowercase(),
            own.to_lowercase()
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
