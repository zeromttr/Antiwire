//! Publishing a file that only privileged accounts may read.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::time::Duration;

/// Replaces `target` with `contents`, restricting the file before anything is
/// written into it.
///
/// The contents go to a staging file beside `target`, created `0600` on unix.
/// `restrict` runs on that file while it is still empty, so the contents are
/// never readable under the directory's inherited permissions, even briefly.
/// The file is then synced and renamed over `target`, so a reader never sees a
/// partial file, and a file someone else created at `target` is replaced rather
/// than written through. Nothing is left at the staging path on failure.
///
/// # Errors
///
/// Returns the I/O error from creating the directory, writing, restricting, or
/// moving the file into place, and [`io::ErrorKind::InvalidInput`] when `target`
/// has no file name.
pub fn write_private_file<T>(
    target: &Path,
    contents: &[u8],
    restrict: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<T> {
    write_private_stream(target, restrict, |file| file.write_all(contents))
}

/// Streams a file with the same restrictions and atomic replacement as [`write_private_file`].
///
/// # Errors
/// Returns staging, restriction, write, synchronization or rename failures.
pub fn write_private_stream<T>(
    target: &Path,
    restrict: impl FnOnce(&File) -> io::Result<T>,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<T> {
    if target.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a private file needs a file name",
        ));
    }
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
        // CreateFileW: deny other data handles until the protected DACL is in place.
        options
            .access_mode((FILE_GENERIC_WRITE | WRITE_DAC).0)
            .share_mode(0);
    }
    let staging = tempfile::Builder::new()
        .rand_bytes(16)
        .make_in(parent, |path| options.open(path))?;
    // Drop the exclusive handle before TempPath removes the file on error.
    let (file, path) = staging.into_parts();
    let mut file = file;
    let restricted = restrict(&file)?;
    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    rename_retrying(&path, target)?;
    Ok(restricted)
}

/// Milliseconds between the attempts of [`rename_retrying`].
const RENAME_PAUSES: [u64; 5] = [50, 100, 200, 400, 800];

/// Renames the file or directory `from` to `to`, replacing a file there.
///
/// On Windows a reader, a virus scanner or the indexer that has either open for a
/// moment makes the rename fail, so that failure is retried a few times.
///
/// # Errors
///
/// The last attempt's error.
pub fn rename_retrying(from: &Path, to: &Path) -> io::Result<()> {
    for pause in RENAME_PAUSES {
        match fs::rename(from, to) {
            Err(error) if held_open(&error) => {
                std::thread::sleep(Duration::from_millis(pause));
            }
            done => return done,
        }
    }
    fs::rename(from, to)
}

/// Whether a rename failed because something has the file open:
/// `ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION` or `ERROR_LOCK_VIOLATION`
/// (<https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->).
fn held_open(error: &io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricts_the_empty_file_then_writes_and_replaces_the_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("nested").join("secret.json");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "old").unwrap();

        let seen = write_private_file(&target, b"new", |file| {
            assert_eq!(file.metadata()?.len(), 0, "restricted before writing");
            Ok(7)
        })
        .expect("write");

        assert_eq!(seen, 7);
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
        let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from("secret.json")]);
    }

    #[test]
    fn a_failed_restriction_leaves_the_target_and_no_staging_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("secret.json");
        fs::write(&target, "old").unwrap();

        let error = write_private_file(&target, b"new", |_| -> io::Result<()> {
            Err(io::Error::other("denied"))
        })
        .expect_err("restriction failed");

        assert_eq!(error.to_string(), "denied");
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn overlapping_writes_do_not_replace_each_others_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("snapshot");
        write_private_stream(
            &target,
            |_| Ok(()),
            |outer| {
                outer.write_all(b"first")?;
                write_private_file(&target, b"inner", |_| Ok(()))?;
                assert_eq!(fs::read(&target)?, b"inner");
                outer.write_all(b" complete")
            },
        )
        .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first complete");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_interrupted_stream_preserves_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("snapshot");
        fs::write(&target, "complete").unwrap();
        let result = write_private_stream(
            &target,
            |_| Ok(()),
            |file| {
                file.write_all(b"partial")?;
                Err(io::Error::other("interrupted"))
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"complete");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// A scanner can hold a file of a directory that is being moved.
    #[cfg(windows)]
    #[test]
    fn a_rename_waits_out_a_file_held_open_for_a_moment() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let from = dir.path().join("from");
        fs::create_dir(&from).expect("directory");
        fs::write(from.join("file"), "x").expect("file");
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(from.join("file"))
            .expect("hold");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            drop(held);
        });

        rename_retrying(&from, &dir.path().join("to")).expect("renamed once released");

        release.join().expect("release");
        assert!(dir.path().join("to").join("file").is_file());
    }

    #[test]
    fn a_rename_that_cannot_succeed_fails_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let started = std::time::Instant::now();
        let error = rename_retrying(&dir.path().join("absent"), &dir.path().join("to"))
            .expect_err("nothing to rename");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(started.elapsed() < Duration::from_millis(RENAME_PAUSES.iter().sum()));
    }

    #[test]
    fn creates_a_missing_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("a").join("b").join("secret");
        write_private_file(&target, b"x", |_| Ok(())).expect("write");
        assert_eq!(fs::read(&target).unwrap(), b"x");
    }
}
