//! Who signed an executable, as the operating system verifies it, and whether two signers
//! are the same.
//!
//! This crate reads, verifies and compares signatures, and nothing else: what a signer is
//! allowed, and what happens when it changes, is decided by its callers.
//!
//! A signature changes with every build, so what is compared is the verified [`Signer`].
//! Only local files are read, and nothing is fetched to verify one.

mod finding;
#[cfg(any(windows, target_os = "macos"))]
mod local_file;
mod signer;
mod stamp;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod verifier;

#[cfg(windows)]
mod authenticode;
#[cfg(windows)]
mod catalog;
#[cfg(windows)]
mod package;
#[cfg(target_os = "macos")]
mod static_code;

pub use finding::{Finding, UnknownReason, Verification};
pub use signer::{Comparison, Signer, Signers};
pub use verifier::{SignatureVerifier, SystemVerifier};

/// Whether this operating system has signatures on executables to check.
pub const SUPPORTED: bool = cfg!(any(windows, target_os = "macos"));

/// Whether the program at `path` belongs to an app package that is installed on this computer,
/// from the Microsoft Store or by hand.
#[cfg(windows)]
#[must_use]
pub fn is_in_app_package(path: &std::path::Path) -> bool {
    package::AppPackage::containing(path).is_some()
}

/// `path` as Windows is given one, NUL-terminated.
#[cfg(windows)]
fn wide(path: &std::path::Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;

    path.as_os_str().encode_wide().chain([0]).collect()
}

/// The size of a structure Windows is told the size of.
#[cfg(windows)]
fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).expect("a Windows structure is small")
}
