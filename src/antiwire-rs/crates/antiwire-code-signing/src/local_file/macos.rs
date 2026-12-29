//! Files on this computer's own disks, on macOS.

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use crate::finding::UnknownReason;
use crate::stamp::FileStamp;

/// An open file of this computer.
pub(crate) struct LocalFile(File);

impl LocalFile {
    pub(crate) fn open(path: &Path) -> Result<Self, UnknownReason> {
        if !path.is_absolute() {
            return Err(UnknownReason::NotLocal);
        }
        // Without `NONBLOCK`, open(2) waits for a writer when the path is that of a pipe.
        let file = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| UnknownReason::Unreadable)?;
        let system = rustix::fs::fstatfs(&file).map_err(|_| UnknownReason::Unreadable)?;
        // Set by statfs(2) for a file system stored on this computer.
        if system.f_flags & libc::MNT_LOCAL.cast_unsigned() == 0 {
            return Err(UnknownReason::NotLocal);
        }
        let file = File::from(file);
        let is_file = file.metadata().is_ok_and(|metadata| metadata.is_file());
        if is_file {
            Ok(Self(file))
        } else {
            Err(UnknownReason::Unreadable)
        }
    }

    pub(super) const fn file(&self) -> &File {
        &self.0
    }

    pub(crate) fn stamp(&self) -> Result<FileStamp, UnknownReason> {
        const NANOS: i128 = 1_000_000_000;
        let metadata = self.0.metadata().map_err(|_| UnknownReason::Unreadable)?;
        Ok(FileStamp {
            volume: metadata.dev(),
            file: metadata.ino().into(),
            size: metadata.size(),
            written: i128::from(metadata.mtime()) * NANOS + i128::from(metadata.mtime_nsec()),
            changed: i128::from(metadata.ctime()) * NANOS + i128::from(metadata.ctime_nsec()),
        })
    }
}
