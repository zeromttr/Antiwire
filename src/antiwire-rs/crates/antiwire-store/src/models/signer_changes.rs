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
    pub seen_at: OffsetDateTime,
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
    /// Goes up with each change of `state`, so a decision made on an older one is refused.
    pub revision: i64,
}
