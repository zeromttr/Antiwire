//! Files on this computer's own disks, on Windows.
//!
//! The path is opened by the name of its volume's device, with links refused by the kernel
//! itself. Checking the path first and opening it afterwards would leave a gap in which one of
//! its folders could be turned into a link to another computer.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io::Read as _;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::MetadataExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Component, Path, Prefix};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_NO_RECALL, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows::Win32::Foundation::{
    HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_REPARSE_POINT_ENCOUNTERED,
    UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_BASIC_INFO, FILE_GENERIC_READ, FILE_ID_INFO,
    FILE_INFO_BY_HANDLE_CLASS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo,
    FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx, QueryDosDeviceW,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::System::WindowsProgramming::{
    DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
};
use windows::core::{PCWSTR, PWSTR};

use crate::finding::UnknownReason;
use crate::stamp::FileStamp;

/// An open file of this computer. While it is open others may still read, write, rename and
/// delete it, so a slow check never stands in the way of an update.
pub(crate) struct LocalFile(File);

impl LocalFile {
    /// Opens the file at `path`, which names it by drive letter and passes through no link.
    ///
    /// The paths of running programs are of that form, because Windows resolves links before
    /// it runs one. A program on a volume that is mounted in a folder is not: that folder is
    /// a link, and the file is refused.
    pub(crate) fn open(path: &Path) -> Result<Self, UnknownReason> {
        let (drive, below) = split(path).ok_or(UnknownReason::NotLocal)?;
        let mut name = local_device(drive).ok_or(UnknownReason::NotLocal)?;
        name.extend(below);
        let file = open_device_path(&mut name)?;

        let attributes = file
            .metadata()
            .map_err(|_| UnknownReason::Unreadable)?
            .file_attributes();
        let elsewhere = FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if attributes & elsewhere.0 != 0 {
            return Err(UnknownReason::NotDownloaded);
        }
        Ok(Self(file))
    }

    pub(crate) fn stamp(&self) -> Result<FileStamp, UnknownReason> {
        let id: FILE_ID_INFO = self.information(FileIdInfo)?;
        let basic: FILE_BASIC_INFO = self.information(FileBasicInfo)?;
        let metadata = self.0.metadata().map_err(|_| UnknownReason::Unreadable)?;
        Ok(FileStamp {
            volume: id.VolumeSerialNumber,
            file: u128::from_le_bytes(id.FileId.Identifier),
            size: metadata.file_size(),
            written: basic.LastWriteTime.into(),
            changed: basic.ChangeTime.into(),
        })
    }

    /// The whole file as text. `None` when it is not text, or is longer than `limit` bytes.
    pub(crate) fn read_text(&self, limit: u64) -> Option<String> {
        let mut text = String::new();
        let read = (&self.0).take(limit + 1).read_to_string(&mut text).ok()?;
        (u64::try_from(read).ok()? <= limit).then_some(text)
    }

    pub(super) const fn file(&self) -> &File {
        &self.0
    }

    /// The open file, for as long as `self` lives.
    pub(crate) fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    fn information<T: FileInformation>(
        &self,
        class: FILE_INFO_BY_HANDLE_CLASS,
    ) -> Result<T, UnknownReason> {
        let mut information = T::default();
        let size = u32::try_from(size_of::<T>()).map_err(|_| UnknownReason::Unreadable)?;
        // <https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex>
        // SAFETY: the handle is open for as long as `self`, and the call writes at most `size`
        // bytes to `information`, a plain structure of that size.
        unsafe {
            GetFileInformationByHandleEx(
                self.handle(),
                class,
                (&raw mut information).cast::<c_void>(),
                size,
            )
        }
        .map_err(|_| UnknownReason::Unreadable)?;
        Ok(information)
    }
}

/// The plain structures `GetFileInformationByHandleEx` is asked to fill here, for which every
/// bit pattern is a value.
trait FileInformation: Default {}
impl FileInformation for FILE_ID_INFO {}
impl FileInformation for FILE_BASIC_INFO {}

/// The drive letter of `path`, and what follows the drive as the kernel spells it: each part
/// with a backslash before it.
///
/// `None` for a path that does not name a file below a drive letter, such as that of a share,
/// and for one with a part that Windows would not take literally.
fn split(path: &Path) -> Option<(u8, Vec<u16>)> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return None;
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return None;
    };
    if components.next() != Some(Component::RootDir) {
        return None;
    }
    let mut below = Vec::new();
    for component in components {
        let Component::Normal(part) = component else {
            return None;
        };
        // A colon would name a stream inside the file.
        if part.encode_wide().any(|unit| unit == u16::from(b':')) {
            return None;
        }
        below.push(u16::from(b'\\'));
        below.extend(part.encode_wide());
    }
    (!below.is_empty()).then_some((drive, below))
}

/// The device behind a drive letter, such as `\Device\HarddiskVolume3`, when it is a disk of
/// this computer.
fn local_device(drive: u8) -> Option<Vec<u16>> {
    let [letter, colon, backslash] = [drive, b':', b'\\'].map(u16::from);
    let root = [letter, colon, backslash, 0];
    // <https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdrivetypew>
    // SAFETY: `root` is NUL-terminated and outlives the call.
    let kind = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    if !matches!(
        kind,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    ) {
        return None;
    }

    let name = [letter, colon, 0];
    let mut target = [0_u16; 512];
    // <https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-querydosdevicew>
    // SAFETY: `name` is NUL-terminated and outlives the call, which writes at most as many
    // characters as `target` holds.
    let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
    let written = target.get(..usize::try_from(written).ok()?)?;
    // A list of strings; the first is the mapping in effect.
    let device = written.split(|&unit| unit == 0).next()?;
    // Any other mapping, such as one `subst` makes, is a second name for a folder.
    let devices: Vec<u16> = r"\Device\".encode_utf16().collect();
    device.starts_with(&devices).then(|| device.to_vec())
}

/// Opens the file a device path names, following no link anywhere in it.
///
/// `NtCreateFile` is the documented way to pass `OBJ_DONT_REPARSE`; `CreateFileW` can only
/// refuse a link in the last part of a path.
/// <https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntcreatefile>
/// <https://learn.microsoft.com/windows/win32/api/ntdef/ns-ntdef-_object_attributes>
fn open_device_path(name: &mut [u16]) -> Result<File, UnknownReason> {
    // The length is counted in bytes and has 16 bits. No path of a file comes near it.
    let bytes = u16::try_from(size_of_val(name)).map_err(|_| UnknownReason::Unreadable)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(name.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>())
            .map_err(|_| UnknownReason::Unreadable)?,
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = HANDLE::default();
    let mut result = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a local that outlives the call, `name` describes a buffer of
    // exactly that many bytes, and the optional ones are absent. The call is synchronous, so
    // nothing is written after it returns.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            FILE_GENERIC_READ,
            &raw const attributes,
            &raw mut result,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            // Not to have a cloud provider download the contents.
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_NO_RECALL,
            None,
            0,
        )
    };
    if status == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(UnknownReason::NotLocal);
    }
    if status.is_err() || handle.is_invalid() {
        return Err(UnknownReason::Unreadable);
    }
    // SAFETY: the call succeeded, so this is an open handle that nothing else owns.
    Ok(File::from(unsafe {
        OwnedHandle::from_raw_handle(handle.0)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: impl AsRef<Path>) -> Result<(), UnknownReason> {
        LocalFile::open(path.as_ref()).map(|_| ())
    }

    /// None of these may so much as be looked up: that alone would contact the other computer.
    #[test]
    fn a_path_that_is_not_below_a_drive_letter_is_refused() {
        for path in [
            r"\\host\share\program.exe",
            r"\\?\UNC\host\share\program.exe",
            r"\\.\C:\Windows\explorer.exe",
            r"\\?\GLOBALROOT\Device\Mup\host\share\program.exe",
            r"\Windows\explorer.exe",
            r"C:Windows\explorer.exe",
            r"C:\Windows\..\Windows\explorer.exe",
            r"C:\Windows\explorer.exe:stream",
            r"C:\",
        ] {
            assert_eq!(split(Path::new(path)), None, "{path}");
            assert_eq!(open(path), Err(UnknownReason::NotLocal), "{path}");
        }
    }

    #[test]
    fn a_program_of_this_computer_opens_in_any_spelling() {
        let windows = std::env::var("SystemRoot").expect("SystemRoot");
        for path in [
            format!(r"{windows}\explorer.exe"),
            format!(r"\\?\{windows}\explorer.exe"),
            format!(r"{windows}\EXPLORER.EXE").to_lowercase(),
            format!(r"{windows}\explorer.exe").replace('\\', "/"),
        ] {
            assert_eq!(open(&path), Ok(()), "{path}");
        }
    }

    /// A junction, which any user can make, stands for every kind of link.
    #[test]
    fn a_path_through_a_link_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir(&real).expect("folder");
        std::fs::write(real.join("program.exe"), b"MZ").expect("write");
        let link = dir.path().join("link");
        junction::create(&real, &link).expect("junction");

        assert_eq!(open(real.join("program.exe")), Ok(()));
        assert_eq!(open(link.join("program.exe")), Err(UnknownReason::NotLocal));
    }

    #[test]
    fn only_so_much_text_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("manifest.xml");
        std::fs::write(&path, "abcd").expect("write");
        let read = |limit| LocalFile::open(&path).expect("open").read_text(limit);
        assert_eq!(read(4).as_deref(), Some("abcd"));
        assert_eq!(read(3), None);
        std::fs::write(&path, [0xff, 0xfe]).expect("write");
        assert_eq!(read(4), None);
    }

    #[test]
    fn an_open_file_can_still_be_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("program.exe");
        std::fs::write(&path, b"MZ").expect("write");
        let open = LocalFile::open(&path).expect("open");
        std::fs::rename(&path, dir.path().join("old.exe")).expect("rename");
        std::fs::write(&path, b"MZ new").expect("replace");
        drop(open);
    }
}
