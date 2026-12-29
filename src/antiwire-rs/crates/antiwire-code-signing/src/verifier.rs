//! Checking a file on this computer.

use std::path::Path;

use crate::finding::Verification;

/// Checks who signed a file.
///
/// The daemon uses [`SystemVerifier`]. Tests script one with
/// [`test_support`](crate::test_support).
pub trait SignatureVerifier: Send + Sync {
    /// Checks the signature of the file at `path`. Reads the whole file, so it can take
    /// seconds for a large one.
    fn verify(&self, path: &Path) -> Verification;

    /// Whether `path` still leads to the file `verification` is about, not written to since.
    /// `false` when that file was never identified.
    fn is_current(&self, path: &Path, verification: &Verification) -> bool;

    /// SHA-256 of the file `verification` is about, in hexadecimal, while `path` still leads
    /// to it as it was. Reads the whole file, whoever vouches for it.
    fn sha256(&self, path: &Path, verification: &Verification) -> Option<String>;
}

/// Asks this computer's operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemVerifier;

#[cfg(any(windows, target_os = "macos"))]
impl SignatureVerifier for SystemVerifier {
    fn verify(&self, path: &Path) -> Verification {
        #[cfg(windows)]
        use crate::authenticode::check;
        #[cfg(target_os = "macos")]
        use crate::codesign::check;
        use crate::finding::{Finding, UnknownReason};
        use crate::local_file::LocalFile;

        let file = match LocalFile::open(path) {
            Ok(file) => file,
            Err(reason) => return Verification::unknown(reason),
        };
        let stamp = match file.stamp() {
            Ok(stamp) => stamp,
            Err(reason) => return Verification::unknown(reason),
        };
        let finding = check(&file, path);
        let sha256 = match finding {
            Finding::Verified(_) | Finding::Unknown(_) | Finding::Unsupported => None,
            _ => file.sha256(),
        };
        let verification = Verification {
            finding,
            sha256,
            stamp: Some(stamp),
        };
        if self.is_current(path, &verification) {
            verification
        } else {
            Verification::unknown(UnknownReason::Changed)
        }
    }

    fn is_current(&self, path: &Path, verification: &Verification) -> bool {
        use crate::local_file::LocalFile;

        verification.stamp.is_some_and(|checked| {
            LocalFile::open(path)
                .and_then(|file| file.stamp())
                .is_ok_and(|now| now == checked)
        })
    }

    fn sha256(&self, path: &Path, verification: &Verification) -> Option<String> {
        let sha256 = crate::local_file::LocalFile::open(path).ok()?.sha256()?;
        self.is_current(path, verification).then_some(sha256)
    }
}

/// Linux has no general signature on executables, so no file is even opened.
#[cfg(not(any(windows, target_os = "macos")))]
impl SignatureVerifier for SystemVerifier {
    fn verify(&self, _path: &Path) -> Verification {
        Verification {
            finding: crate::finding::Finding::Unsupported,
            sha256: None,
            stamp: None,
        }
    }

    fn is_current(&self, _path: &Path, _verification: &Verification) -> bool {
        false
    }

    fn sha256(&self, _path: &Path, _verification: &Verification) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, UnknownReason};

    #[test]
    fn a_missing_file_is_never_reported_as_unsigned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("absent.exe");
        let verification = SystemVerifier.verify(&path);
        let expected = if cfg!(any(windows, target_os = "macos")) {
            Finding::Unknown(UnknownReason::Unreadable)
        } else {
            Finding::Unsupported
        };
        assert_eq!(verification.finding, expected);
        assert!(!SystemVerifier.is_current(&path, &verification));
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn a_finding_is_current_until_its_file_is_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir
            .path()
            .canonicalize()
            .expect("a path without links")
            .join("program.exe");
        std::fs::write(&path, b"MZ not really a program").expect("write");
        let verification = SystemVerifier.verify(&path);
        assert_eq!(verification.finding, Finding::Unsigned);
        assert_eq!(
            verification.sha256.as_deref(),
            Some("1f339cd60f753834a1e4b316d2467f8a40053e8f344d8b54a660b58cbe1bcbf3")
        );
        assert!(SystemVerifier.is_current(&path, &verification));
        assert_eq!(
            SystemVerifier.sha256(&path, &verification),
            verification.sha256
        );

        std::fs::write(&path, b"MZ another one").expect("replace");
        assert!(!SystemVerifier.is_current(&path, &verification));
        assert_eq!(SystemVerifier.sha256(&path, &verification), None);
    }

    /// `ls` is part of macOS and signed by Apple as such.
    #[cfg(target_os = "macos")]
    #[test]
    fn apples_own_programs_are_signed_by_apple() {
        let verification = SystemVerifier.verify(Path::new("/bin/ls"));
        let Finding::Verified(signers) = verification.finding else {
            panic!("ls is {}", verification.finding);
        };
        assert_eq!(signers.to_string(), "Apple as com.apple.ls");
    }
}
