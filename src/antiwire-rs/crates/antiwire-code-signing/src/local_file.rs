//! Files that are on a disk of this computer, and no others.
//!
//! The daemon runs as SYSTEM or root and is given paths by processes and users it does not
//! trust. On Windows, just opening one that leads to another computer would sign in there as
//! this one, so it is refused unopened. macOS mounts a file system before a path leads into
//! it, so there the open file is asked where it is.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use macos::LocalFile;
#[cfg(windows)]
pub(crate) use windows::LocalFile;

impl LocalFile {
    /// SHA-256 of the whole file, in hexadecimal. `None` when it cannot be read.
    pub(crate) fn sha256(&self) -> Option<String> {
        use std::io::{Seek as _, SeekFrom};

        use sha2::Digest as _;

        let mut file = self.file();
        file.seek(SeekFrom::Start(0)).ok()?;
        let mut hasher = digest_io::IoWrapper(sha2::Sha256::new());
        std::io::copy(&mut file, &mut hasher).ok()?;
        Some(data_encoding::HEXLOWER.encode(&hasher.0.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::LocalFile;
    use crate::finding::UnknownReason;

    #[test]
    fn a_stamp_changes_with_the_file_and_not_with_the_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = dir.path().canonicalize().expect("a path without links");
        let path = dir.join("program");
        let stamp = |path: &Path| LocalFile::open(path).and_then(|file| file.stamp());

        std::fs::write(&path, b"one").expect("write");
        let first = stamp(&path).expect("stamp");
        assert_eq!(stamp(&path), Ok(first));

        std::fs::write(&path, b"three").expect("write");
        let rewritten = stamp(&path).expect("stamp");
        assert_ne!(rewritten, first);

        // An updater puts the new version beside the old one and swaps them.
        let beside = dir.join("beside");
        std::fs::write(&beside, b"three").expect("write");
        std::fs::rename(&beside, &path).expect("swap");
        assert_ne!(stamp(&path).expect("stamp"), rewritten);
    }

    #[test]
    fn what_is_no_file_is_unreadable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = dir.path().canonicalize().expect("a path without links");
        for path in [dir.join("absent"), dir.clone()] {
            assert_eq!(
                LocalFile::open(&path).map(|_| ()),
                Err(UnknownReason::Unreadable),
                "{}",
                path.display()
            );
        }
    }

    #[test]
    fn a_path_that_depends_on_the_current_directory_is_refused() {
        for path in ["program.exe", "./program.exe", ""] {
            assert_eq!(
                LocalFile::open(Path::new(path)).map(|_| ()),
                Err(UnknownReason::NotLocal),
                "{path}"
            );
        }
    }
}
