//! Win32 paths for the NT device paths Kernel-Process names images by.
//!
//! An image comes as `\Device\HarddiskVolume3\dir\app.exe`. A consumer keys an application by
//! its path, and every other source spells it `C:\dir\app.exe`, so the device is replaced by
//! the Win32 path that names it: a volume's drive letter, or the folder it is mounted in.
//! Those are read from the system, a few calls per volume and one per drive letter, any of
//! which can wait on the mount manager. The session's callback must not wait, so the map is
//! read on a thread of its own and the callback reads the latest copy. The thread reads it
//! again when it is a minute old, when the drive letters in use change, which it checks once
//! a second, and, at most once a second, after a path it did not know.

use arc_swap::ArcSwap;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetLogicalDrives,
    GetVolumePathNamesForVolumeNameW, QueryDosDeviceW,
};
use windows::core::PCWSTR;

/// How old the map may grow before it is read again.
const MAX_AGE: Duration = Duration::from_secs(60);
/// The shortest time between two reads forced by paths the map does not know, so a burst
/// of them reads the drive letters once.
const MISS_REBUILD: Duration = Duration::from_secs(1);
/// How often the drive letters in use are checked for a change.
const LETTER_CHECK: Duration = Duration::from_secs(1);
/// The object manager's alias directory, which names DOS devices directly.
const ALIAS: &str = r"\??\";
const DEVICE: &str = r"\Device\";
/// The multiple UNC provider, through which every network share is opened.
const MUP: &str = r"\Device\Mup\";
/// The Win32 name of the object manager's root, under which any device path opens.
const GLOBAL_ROOT: &str = r"\\?\GLOBALROOT";

/// NT devices and the Win32 path of each, such as `\Device\HarddiskVolume3` and `C:`.
type Drives = Vec<(String, String)>;

/// The Win32 paths of NT devices, read on a thread of their own. Clones share the map and
/// the thread, which ends once the last of them is dropped.
#[derive(Clone)]
pub(crate) struct DevicePaths {
    drives: Arc<ArcSwap<Drives>>,
    /// Tells the thread that a path was not in the map.
    request_read: SyncSender<()>,
}

impl DevicePaths {
    /// Reads the map on the calling thread, so the first conversions find the volumes mounted
    /// now, and starts the thread that reads it again. Should the thread not start, the map
    /// read now is kept.
    pub(crate) fn start() -> Self {
        let schedule = Schedule {
            letters: logical_drives(),
            read_at: Instant::now(),
        };
        let drives = Arc::new(ArcSwap::from_pointee(drive_devices()));
        let (request_read, read_requests) = mpsc::sync_channel(1);
        let reader = Arc::clone(&drives);
        // Not joined: a read can wait on the mount manager, and stopping the session must
        // not wait with it. The thread ends when it next finds every sender gone.
        let _ = std::thread::Builder::new()
            .name("netmetrics-device-paths".to_owned())
            .spawn(move || keep_reading(&reader, &read_requests, schedule));
        Self {
            drives,
            request_read,
        }
    }

    /// The Win32 spelling of `path`, an image path as Kernel-Process gives it, from the map
    /// as last read. It never calls the system.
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
    /// - Any other device is `\\?\GLOBALROOT\Device\…`, which opens the same file. So is a
    ///   device the map does not name yet, such as a volume mounted since it was read, and
    ///   the thread is asked to read it again.
    pub(crate) fn win32(&self, path: &str) -> String {
        if let Some(converted) = without_device_map(path) {
            return converted;
        }
        if let Some(mapped) = map_device(&self.drives.load(), path) {
            return mapped;
        }
        // A full channel holds a request already, which this one would only repeat.
        let _ = self.request_read.try_send(());
        format!("{GLOBAL_ROOT}{path}")
    }
}

/// When the map was last read, and the drive letters in use then.
#[derive(Clone, Copy)]
struct Schedule {
    read_at: Instant,
    letters: u32,
}

impl Schedule {
    /// How long a read asked for at `now`, after a path the map did not know, waits: until
    /// the map is a second old, so a burst of such paths reads it once.
    fn miss_wait(self, now: Instant) -> Duration {
        MISS_REBUILD.saturating_sub(now.saturating_duration_since(self.read_at))
    }

    /// Whether the map is read again at `now`, unasked, with `letters` the drive letters in
    /// use: when it is a minute old, or the letters changed.
    fn is_stale(self, now: Instant, letters: u32) -> bool {
        letters != self.letters || now.saturating_duration_since(self.read_at) >= MAX_AGE
    }
}

/// Reads the map into `drives` again when `schedule` says or `read_requests` asks, until
/// every sender of `read_requests` is gone.
fn keep_reading(drives: &ArcSwap<Drives>, read_requests: &Receiver<()>, mut schedule: Schedule) {
    loop {
        let asked = match read_requests.recv_timeout(LETTER_CHECK) {
            Ok(()) => true,
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if asked {
            std::thread::sleep(schedule.miss_wait(Instant::now()));
        }
        let letters = logical_drives();
        let now = Instant::now();
        if asked || schedule.is_stale(now, letters) {
            // The letters are read first, so one that appears during this read is a change
            // at the next check, and is read then.
            drives.store(Arc::new(drive_devices()));
            schedule = Schedule {
                read_at: now,
                letters,
            };
        }
    }
}

/// The drive letters in use, one bit each, `A:` the lowest, or zero when the call fails
/// (<https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getlogicaldrives>).
#[expect(unsafe_code, reason = "calls GetLogicalDrives")]
fn logical_drives() -> u32 {
    // SAFETY: the call takes no arguments and only returns a value.
    unsafe { GetLogicalDrives() }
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
        let paths = DevicePaths::start();
        // The executable's own path, by its drive's device.
        let own = std::env::current_exe().expect("this test's path");
        let own = own.to_str().expect("a Unicode path");
        let device = dos_device(&own[..2]).expect("the drive's device");
        assert_eq!(
            paths
                .win32(&format!("{device}{}", &own[2..]))
                .to_lowercase(),
            own.to_lowercase()
        );
        assert_eq!(
            paths.win32(r"\Device\NetmetricsNoSuchVolume\dir\tool.exe"),
            r"\\?\GLOBALROOT\Device\NetmetricsNoSuchVolume\dir\tool.exe"
        );
    }

    /// A conversion reads only the map it holds: a device the map does not name is spelled
    /// through the object manager's root, and asks for a read, which the requests still
    /// waiting share.
    #[test]
    fn a_device_the_map_does_not_name_asks_for_a_read_and_waits_for_none() {
        let (request_read, read_requests) = mpsc::sync_channel(1);
        let paths = DevicePaths {
            drives: Arc::new(ArcSwap::from_pointee(drives(&[(
                r"\Device\HarddiskVolume3",
                "C:",
            )]))),
            request_read,
        };
        assert_eq!(paths.win32(r"\Device\HarddiskVolume3\a.exe"), r"C:\a.exe");
        assert!(
            read_requests.try_recv().is_err(),
            "a known device asks for nothing"
        );
        for path in [
            r"\Device\HarddiskVolume7\a.exe",
            r"\Device\HarddiskVolume8\b.exe",
        ] {
            assert_eq!(paths.win32(path), format!("{GLOBAL_ROOT}{path}"));
        }
        assert!(
            read_requests.try_recv().is_ok(),
            "an unknown device asks for a read"
        );
        assert!(
            read_requests.try_recv().is_err(),
            "waiting requests share one read"
        );
    }

    /// The map is read again unasked when it is a minute old or the drive letters in use
    /// change, and after a path it did not know once it is a second old.
    #[test]
    fn the_map_is_read_again_only_when_due() {
        let read_at = Instant::now();
        let schedule = Schedule {
            read_at,
            letters: 0b100,
        };
        assert_eq!(schedule.miss_wait(read_at), MISS_REBUILD);
        assert_eq!(
            schedule.miss_wait(read_at + MISS_REBUILD / 4),
            MISS_REBUILD * 3 / 4
        );
        assert_eq!(schedule.miss_wait(read_at + MISS_REBUILD), Duration::ZERO);
        let young = read_at + MAX_AGE / 2;
        assert!(
            !schedule.is_stale(young, 0b100),
            "a young map, the same letters"
        );
        assert!(schedule.is_stale(young, 0b1100), "a letter was added");
        assert!(schedule.is_stale(young, 0), "the letters could not be read");
        assert!(schedule.is_stale(read_at + MAX_AGE, 0b100), "a minute old");
    }

    /// The thread reads the map after a path it did not know, and ends once every sender is
    /// gone.
    #[test]
    fn the_thread_reads_the_map_when_asked_and_ends_with_its_senders() {
        let drives = Arc::new(ArcSwap::from_pointee(Drives::new()));
        let (request_read, read_requests) = mpsc::sync_channel(1);
        let now = Instant::now();
        // Read a second ago, so the request is served at once.
        let schedule = Schedule {
            read_at: now.checked_sub(MISS_REBUILD).unwrap_or(now),
            letters: logical_drives(),
        };
        let reader = Arc::clone(&drives);
        let thread = std::thread::spawn(move || keep_reading(&reader, &read_requests, schedule));
        request_read.send(()).expect("the thread is running");
        let deadline = Instant::now() + Duration::from_secs(10);
        while drives.load().is_empty() {
            assert!(Instant::now() < deadline, "no read within ten seconds");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(request_read);
        thread.join().expect("the thread ends");
    }
}
