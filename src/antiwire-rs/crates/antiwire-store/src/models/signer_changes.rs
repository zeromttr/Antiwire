//! The signature each application is expected to carry, and programs that carry another.

use time::OffsetDateTime;

use super::RecordedSignature;

/// Who said that an application is to carry a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptedBy {
    /// Nobody: it is what the application had when it was first seen.
    FirstSeen,
    User,
}

impl AcceptedBy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FirstSeen => "first_seen",
            Self::User => "user",
        }
    }

    pub(crate) fn from_stored(name: &str) -> Option<Self> {
        [Self::FirstSeen, Self::User]
            .into_iter()
            .find(|by| by.as_str() == name)
    }
}

/// The signature an application is expected to carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedSignature {
    pub signature: RecordedSignature,
    /// The program carries it itself, rather than being listed in a catalog.
    pub in_file: bool,
    pub accepted_by: AcceptedBy,
    pub accepted_at: OffsetDateTime,
    /// Goes up each time another signature is accepted.
    pub revision: i64,
}

/// A program found to carry another signature than was expected, as it is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSignerChange {
    pub app_id: i32,
    /// The program itself, not only its application.
    pub app_path: String,
    /// The [`AcceptedSignature::revision`] it was compared with, or 0 when there was none.
    pub baseline_revision: i64,
    /// What was found. `None` when the program could not be checked for a while.
    pub found: Option<RecordedSignature>,
    /// SHA-256 of a program that no signer vouches for.
    pub sha256: Option<String>,
    /// The program is certainly not by the signer expected. Otherwise that is in doubt, or
    /// nobody was expected.
    pub certain: bool,
    /// The program is to be blocked without asking.
    pub block_due: bool,
    pub seen_at: OffsetDateTime,
}

/// What became of the block on the program of a [`SignerChange`]. The rule itself says whether
/// there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerBlock {
    /// To be made without the user, once that is possible.
    Due,
    /// Made without the user, for what was found with this very change.
    Automatic,
    /// Only the user lifts it: they want it, or it was first made for another program at the
    /// same path.
    Lasting,
    /// It was lifted.
    Removed,
}

impl SignerBlock {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Due => "due",
            Self::Automatic => "automatic",
            Self::Lasting => "lasting",
            Self::Removed => "removed",
        }
    }

    pub(crate) fn from_stored(name: &str) -> Option<Self> {
        [Self::Due, Self::Automatic, Self::Lasting, Self::Removed]
            .into_iter()
            .find(|block| block.as_str() == name)
    }
}

/// What became of a [`SignerChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerChangeState {
    /// Nobody has decided on it.
    Open,
    /// Its signature is now the one expected.
    Accepted,
    /// The user knows of this program, and still expects the earlier signature.
    Acknowledged,
    /// The program is again as expected.
    Recovered,
    /// A later change took its place.
    Superseded,
}

impl SignerChangeState {
    pub(crate) const ALL: [Self; 5] = [
        Self::Open,
        Self::Accepted,
        Self::Acknowledged,
        Self::Recovered,
        Self::Superseded,
    ];

    /// The name the database stores this state by.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Accepted => "accepted",
            Self::Acknowledged => "acknowledged",
            Self::Recovered => "recovered",
            Self::Superseded => "superseded",
        }
    }

    pub(crate) fn from_stored(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == name)
    }

    /// Whether it still answers for its program, so that one seen again as it was then is no
    /// news, and so that it can still be decided on.
    #[must_use]
    pub const fn stands(self) -> bool {
        matches!(self, Self::Open | Self::Acknowledged)
    }
}

/// A program found to carry another signature than was expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerChange {
    pub id: i64,
    pub app_id: i32,
    pub app_path: String,
    pub baseline_revision: i64,
    /// What was expected then, or `None` when nothing was.
    pub previous: Option<RecordedSignature>,
    pub found: Option<RecordedSignature>,
    pub sha256: Option<String>,
    pub certain: bool,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub state: SignerChangeState,
    /// Goes up with each change of `state` or `block`, so a decision made on an older one is
    /// refused.
    pub revision: i64,
    /// `None` when no block was ever wanted for it.
    pub block: Option<SignerBlock>,
}

/// The change that answers for a program which was just reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedChange {
    pub change: SignerChange,
    /// It is new, and the user was not told of another version by the same signer.
    pub is_news: bool,
}
