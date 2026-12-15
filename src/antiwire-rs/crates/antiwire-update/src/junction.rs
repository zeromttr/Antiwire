//! Directory junctions, which `{install}/current` is on Windows.
//!
//! The `junction` crate writes the mount-point reparse point. A junction is an
//! empty directory with that reparse point, and its substitute name is the NT path
//! `\??\` followed by the absolute target, which Microsoft Learn does not
//! document. So every junction made here is checked to lead to its target, and
//! removed if it does not.

use std::fs;
use std::io;
use std::path::{Component, Path, Prefix};

/// Makes `link`, which must not exist, a junction to the directory `target`.
///
/// # Errors
///
/// When `target` is not an absolute path on a local drive, when the junction
/// cannot be made, or when it does not lead to `target`. `link` does not exist
/// afterwards in any of those cases.
pub(crate) fn create(link: &Path, target: &Path) -> io::Result<()> {
    if !on_local_drive(target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is not an absolute path on a local drive",
                target.display()
            ),
        ));
    }
    let made = junction::create(target, link).and_then(|()| leads_to(link, target));
    if made.is_err() {
        // Removing a junction removes only the link, never its target.
        let _ = fs::remove_dir(link);
    }
    made
}

/// Whether `path` is absolute on a drive letter. A junction cannot lead to a
/// network share.
fn on_local_drive(path: &Path) -> bool {
    let mut components = path.components();
    let on_drive = matches!(
        components.next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    on_drive && components.next() == Some(Component::RootDir)
}

/// Checks that `link` resolves to the directory `target`.
fn leads_to(link: &Path, target: &Path) -> io::Result<()> {
    if fs::canonicalize(link)? == fs::canonicalize(target)? {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} does not lead to {}",
            link.display(),
            target.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_junction_leads_to_its_target() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("versions").join("1.1.0");
        fs::create_dir_all(&target).expect("target");
        fs::write(target.join("antiwire.exe"), b"client").expect("file");
        let link = dir.path().join("current");

        create(&link, &target).expect("junction");

        assert_eq!(
            fs::read(link.join("antiwire.exe")).expect("through"),
            b"client"
        );
        assert!(
            fs::symlink_metadata(&link)
                .expect("link")
                .file_type()
                .is_symlink()
        );
        fs::remove_dir(&link).expect("remove the link");
        assert!(target.join("antiwire.exe").is_file(), "only the link goes");
    }

    #[test]
    fn a_junction_to_a_missing_target_is_not_left_behind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let link = dir.path().join("current");

        create(&link, &dir.path().join("absent")).expect_err("nothing to lead to");

        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn only_a_path_on_a_local_drive_can_be_a_target() {
        let dir = tempfile::tempdir().expect("temp dir");
        let link = dir.path().join("current");
        for target in [
            r"relative\versions",
            r"\\server\share\versions",
            r"C:relative",
        ] {
            let error = create(&link, Path::new(target)).expect_err("refused");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{target}");
        }
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn a_verbatim_drive_path_is_on_a_local_drive() {
        assert!(on_local_drive(Path::new(r"\\?\C:\Program Files\Antiwire")));
        assert!(on_local_drive(Path::new(r"C:\Program Files\Antiwire")));
    }
}
