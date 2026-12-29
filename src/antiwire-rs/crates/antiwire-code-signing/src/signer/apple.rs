//! Signers of macOS code.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::Comparison;

/// Who signed code on macOS: a developer team, under a name of its own for the program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppleSigner {
    /// The Team ID Apple gave the developer. `None` is Apple itself.
    pub(crate) team: Option<String>,
    /// The code-signing identifier, such as `com.example.app`.
    pub(crate) identifier: String,
}

impl AppleSigner {
    /// One team signs many programs, so the team alone does not make this the same one.
    pub(super) fn compare_to(&self, now: &Self) -> Comparison {
        if self.team != now.team {
            Comparison::Different
        } else if self.identifier == now.identifier {
            Comparison::Same
        } else {
            Comparison::Ambiguous
        }
    }
}

impl fmt::Display for AppleSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.team {
            Some(team) => write!(f, "team {team} as {}", self.identifier),
            None => write!(f, "Apple as {}", self.identifier),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_team_and_the_identifier_both_count() {
        let signer = |team: Option<&str>, identifier: &str| AppleSigner {
            team: team.map(str::to_owned),
            identifier: identifier.to_owned(),
        };
        let recorded = signer(Some("ABCDE12345"), "com.contoso.app");
        for (now, expected) in [
            (recorded.clone(), Comparison::Same),
            (
                signer(Some("ABCDE12345"), "com.contoso.tool"),
                Comparison::Ambiguous,
            ),
            (
                signer(Some("ZZZZZ12345"), "com.contoso.app"),
                Comparison::Different,
            ),
            (signer(None, "com.contoso.app"), Comparison::Different),
        ] {
            assert_eq!(recorded.compare_to(&now), expected, "{now}");
            assert_eq!(now.compare_to(&recorded), expected, "{now}, the other way");
        }
    }
}
