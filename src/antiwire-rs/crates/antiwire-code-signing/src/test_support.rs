//! Signatures for tests of the crates that act on them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::finding::{Finding, UnknownReason, Verification};
use crate::signer::{Signer, Signers, WindowsSigner};
use crate::stamp::FileStamp;
use crate::verifier::SignatureVerifier;

/// A company's signer. Two with one name are the same signer, and two with different names
/// are different ones.
#[must_use]
pub fn signer(company: &str) -> Signer {
    WindowsSigner {
        organization: Some(company.to_owned()),
        issuer_key: "one authority".to_owned(),
        ..WindowsSigner::default()
    }
    .into()
}

/// A signer that may or may not be [`signer`] of the same name.
#[must_use]
pub fn doubtful_signer(company: &str) -> Signer {
    WindowsSigner {
        organization: Some(company.to_owned()),
        issuer_key: "another authority".to_owned(),
        ..WindowsSigner::default()
    }
    .into()
}

/// `signer`, for a file that only a catalog of theirs lists.
#[must_use]
pub fn in_catalog(signer: Signer) -> Signers {
    Signers::of_catalog(signer)
}

/// Files that exist only here, with the findings a test gives them.
#[derive(Debug, Default)]
pub struct ScriptedSignatures {
    files: Mutex<Files>,
}

#[derive(Debug, Default)]
struct Files {
    by_path: HashMap<PathBuf, Verification>,
    /// The number of the file last put at each path, which its contents are known by.
    contents: HashMap<PathBuf, u128>,
    /// Paths whose file is replaced as soon as it has been checked.
    replaced_after_check: HashMap<PathBuf, Finding>,
    checked: Vec<PathBuf>,
    versions: u128,
}

impl Files {
    fn put(&mut self, path: &Path, finding: Finding) {
        self.versions += 1;
        self.contents.insert(path.to_owned(), self.versions);
        self.judge(path, finding);
    }

    /// Has the file that is at `path` found to be `finding`.
    fn judge(&mut self, path: &Path, finding: Finding) {
        let contents = self.contents[path];
        let stamp = FileStamp {
            volume: 0,
            file: contents,
            size: 0,
            written: 0,
            changed: 0,
        };
        let sha256 = match finding {
            Finding::Verified(_) | Finding::Unknown(_) | Finding::Unsupported => None,
            _ => Some(sha256(contents)),
        };
        self.by_path.insert(
            path.to_owned(),
            Verification {
                finding,
                sha256,
                stamp: Some(stamp),
            },
        );
    }
}

/// The hash of the file with that number. No two files here have the same contents.
fn sha256(contents: u128) -> String {
    format!("{contents:064x}")
}

impl ScriptedSignatures {
    /// Puts a new file at `path`, in place of any that was there.
    pub fn put(&self, path: impl AsRef<Path>, finding: Finding) {
        self.files().put(path.as_ref(), finding);
    }

    /// Puts a file at `path` signed by the company of that name.
    pub fn put_signed(&self, path: impl AsRef<Path>, company: &str) {
        self.put(path, Finding::Verified(signer(company).into()));
    }

    /// Has the file that is at `path` found to be something else from now on, as when Windows
    /// comes to know a root certificate.
    ///
    /// # Panics
    ///
    /// When no file was put there.
    pub fn judge_anew(&self, path: impl AsRef<Path>, finding: Finding) {
        self.files().judge(path.as_ref(), finding);
    }

    /// Removes the file at `path`.
    pub fn remove(&self, path: impl AsRef<Path>) {
        self.files().by_path.remove(path.as_ref());
    }

    /// Has the file at `path` replaced by another right after its next check.
    pub fn replace_after_check(&self, path: impl AsRef<Path>, finding: Finding) {
        self.files()
            .replaced_after_check
            .insert(path.as_ref().to_owned(), finding);
    }

    /// Takes the paths checked since the last call, in order.
    #[must_use]
    pub fn take_checked(&self) -> Vec<PathBuf> {
        std::mem::take(&mut self.files().checked)
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SignatureVerifier for ScriptedSignatures {
    fn verify(&self, path: &Path) -> Verification {
        let mut files = self.files();
        files.checked.push(path.to_owned());
        let verification = files
            .by_path
            .get(path)
            .cloned()
            .unwrap_or(Verification::unknown(UnknownReason::Unreadable));
        if let Some(finding) = files.replaced_after_check.remove(path) {
            files.put(path, finding);
        }
        verification
    }

    fn is_current(&self, path: &Path, verification: &Verification) -> bool {
        verification.stamp.is_some()
            && self
                .files()
                .by_path
                .get(path)
                .is_some_and(|file| file.stamp == verification.stamp)
    }

    fn sha256(&self, path: &Path, verification: &Verification) -> Option<String> {
        self.is_current(path, verification)
            .then(|| sha256(self.files().contents[path]))
    }
}
