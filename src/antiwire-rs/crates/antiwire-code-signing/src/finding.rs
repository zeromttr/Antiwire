//! What a check of one file found.

use std::fmt;

use crate::signer::{Signer, Signers};
use crate::stamp::FileStamp;

/// What checking the signature of a file found.
///
/// A check that could not be completed is always [`Self::Unknown`], never one of the
/// findings that say something about the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The operating system accepted a signature of each of these.
    Verified(Signers),
    /// The file carries no signature.
    Unsigned,
    /// Signed without an identity, as macOS lets anyone do.
    AdHoc,
    /// There is a signature, and it is damaged or does not match the file.
    Invalid,
    /// Signed with a certificate that does not lead to an authority this computer trusts.
    Untrusted,
    /// Signed with a certificate whose only fault is that it was out of date.
    Expired(Signer),
    /// Signed with a certificate the operating system or its administrator has refused.
    Distrusted,
    /// The check could not be completed.
    Unknown(UnknownReason),
    /// This operating system has no signatures on executables.
    Unsupported,
}

/// Completes the sentence "The program is …".
impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified(signers) => write!(f, "signed by {signers}"),
            Self::Unsigned => f.write_str("not signed"),
            Self::AdHoc => f.write_str("signed without naming a publisher"),
            Self::Invalid => {
                f.write_str("carrying a signature that is damaged or does not match it")
            }
            Self::Untrusted => {
                f.write_str("signed with a certificate this computer does not trust")
            }
            Self::Expired(signer) => {
                write!(f, "signed with an expired certificate of {signer}")
            }
            Self::Distrusted => f.write_str("signed with a certificate that has been refused"),
            Self::Unknown(reason) => write!(f, "not verified: {reason}"),
            Self::Unsupported => f.write_str("not verifiable on this operating system"),
        }
    }
}

/// Why a check could not be completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    /// The path is not that of a file on a local disk. No other is read, and Windows is not
    /// even asked to open one: that would have it sign in to the other computer as this one.
    NotLocal,
    /// The contents are in the cloud, and reading them would download them.
    NotDownloaded,
    /// The file could not be opened or read.
    Unreadable,
    /// It has no signature of its own and belongs to a package from the Microsoft Store or the
    /// like, which brings none that covers it.
    Packaged,
    /// The file changed while it was being checked.
    Changed,
    /// The operating system took too long to answer.
    TimedOut,
    /// The operating system did not say whether the signature is good.
    CheckFailed,
}

impl fmt::Display for UnknownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotLocal => "it is not on a local disk",
            Self::NotDownloaded => "its contents have not been downloaded",
            Self::Unreadable => "it could not be read",
            Self::Packaged => "it belongs to an app package whose signature does not cover it",
            Self::Changed => "it changed while it was being checked",
            Self::TimedOut => "checking its signature took too long",
            Self::CheckFailed => "its signature could not be checked",
        })
    }
}

/// A finding, and the file it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub finding: Finding,
    /// SHA-256 of the file, in hexadecimal, when it was read and nobody vouches for it: then
    /// its contents are all there is to know it by.
    pub sha256: Option<String>,
    /// The file as it was when checked. `None` when there was none to describe.
    pub(crate) stamp: Option<FileStamp>,
}

impl Verification {
    /// One that was not made, for `reason`.
    #[must_use]
    pub const fn unknown(reason: UnknownReason) -> Self {
        Self {
            finding: Finding::Unknown(reason),
            sha256: None,
            stamp: None,
        }
    }
}
