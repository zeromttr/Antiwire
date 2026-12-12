//! The check on a directory that the application names for netmet to keep files in.

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;

/// Create a new recovery record before installing a divert.
///
/// # Errors
/// Reports an existing record or a failed write or sync.
pub fn save_divert_state(path: &Path, value: &str) -> Result<(), String> {
    let persist = || -> io::Result<()> {
        let mut file = File::create_new(path)?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(dir) = path.parent() {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    };
    persist().map_err(|e| format!("could not persist {}: {e}", path.display()))
}

/// Remove a recovery record after confirmed cleanup.
///
/// # Errors
/// Reports any failure except an already absent file.
pub fn remove_divert_state(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not remove {}: {e}", path.display())),
    }
}

/// Refuses `directory` unless its path is absolute. `role` names the directory in the error.
///
/// A relative path names a different place from each working directory. A privileged
/// process must not write to, or load from, wherever it happened to be started, and a later
/// process that is to find the same files needs the same name for them.
///
/// Only the form of the path is checked. An absolute path with a `..` component still names
/// one place, which the operating system resolves, so it is taken. So is, on Windows, a
/// path on a network share or in the device namespace: a caller that must not reach one
/// refuses it itself. Whether the directory exists, and who may write to it, is for the
/// caller to ensure.
///
/// # Errors
///
/// When the path is empty or relative to the working directory. On Windows, also when it is
/// relative to a drive's working directory (`C:files`) or to the current drive (`\files`).
pub fn require_absolute(directory: &Path, role: &str) -> Result<(), String> {
    if directory.is_absolute() {
        Ok(())
    } else {
        Err(format!(
            "the {role} must be an absolute path, which `{}` is not",
            directory.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(path: &str) -> String {
        require_absolute(Path::new(path), "package directory")
            .expect_err("a path that is not absolute")
    }

    #[test]
    fn an_absolute_directory_is_taken() {
        require_absolute(&std::env::temp_dir(), "package directory").expect("the temp directory");
        let working = std::env::current_dir().expect("working directory");
        require_absolute(&working, "package directory").expect("the working directory");
        // It names one place whatever the working directory is, so it is not refused.
        require_absolute(&working.join("..").join("files"), "package directory")
            .expect("an absolute path with a parent component");
    }

    #[test]
    fn an_empty_or_relative_directory_is_refused_by_name() {
        assert_eq!(
            refused(""),
            "the package directory must be an absolute path, which `` is not"
        );
        for path in ["files", "./files", "../files", "."] {
            assert_eq!(
                refused(path),
                format!("the package directory must be an absolute path, which `{path}` is not")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_rooted_unix_path_is_absolute() {
        require_absolute(Path::new("/var/lib/files"), "package directory").expect("rooted");
        refused("var/lib/files");
    }

    /// Windows resolves each of the refused forms against something the process can change:
    /// the working directory of a drive, or the current drive.
    ///
    /// A share and a device are absolute, and this check takes them. The `WinDivert` package
    /// directory must not be either, and `netmetrics-windows` refuses them for it.
    #[cfg(windows)]
    #[test]
    fn a_windows_path_needs_both_a_prefix_and_a_root() {
        for path in [
            r"C:\files",
            r"\\?\C:\files",
            r"\\server\share\files",
            r"\\.\files",
        ] {
            require_absolute(Path::new(path), "package directory").expect(path);
        }
        for path in ["C:files", r"\files", "/files", "C:"] {
            refused(path);
        }
    }
}
