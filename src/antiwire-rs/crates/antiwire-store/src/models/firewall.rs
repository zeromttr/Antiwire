//! Firewall rules.

use antiwire_policy::{RuleDirection, RuleTargetKind, Verdict};
use time::OffsetDateTime;

/// Firewall rule targeting an application path, IP/CIDR, or DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: i32,
    pub target_type: RuleTargetKind,
    pub target_value: String,
    pub action: Verdict,
    pub direction: RuleDirection,
    pub created_at: OffsetDateTime,
    pub signer: RuleSigner,
}

/// Who had signed the program an allow rule was given to.
///
/// Once recorded it stays: the rule was given to that signer and to no other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RuleSigner {
    /// Nobody has looked yet, or it could not be told. A rule that is not an allow on an
    /// application has no signer to look for, and stays this.
    #[default]
    Unchecked,
    /// The program had no signature that could be verified.
    Nobody,
    /// The signer, in the text form the `antiwire-code-signing` crate reads and writes.
    Known(String),
}

impl RuleSigner {
    pub(crate) fn as_stored(&self) -> Option<&str> {
        match self {
            Self::Unchecked => None,
            Self::Nobody => Some(""),
            Self::Known(key) => Some(key),
        }
    }

    pub(crate) fn from_stored(key: Option<String>) -> Self {
        match key {
            None => Self::Unchecked,
            Some(key) if key.is_empty() => Self::Nobody,
            Some(key) => Self::Known(key),
        }
    }
}
