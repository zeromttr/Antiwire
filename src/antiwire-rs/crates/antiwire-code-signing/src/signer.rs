//! The identity of a signer, its stored form, and when two of them are the same.

mod apple;
mod windows;

use std::fmt;

use serde::{Deserialize, Serialize};

pub(crate) use apple::AppleSigner;
pub(crate) use windows::WindowsSigner;

/// Who signed a file, with everything needed to recognise the same signer again.
///
/// Compare two with [`Self::compare_to`]. They are not equal merely because they are the same
/// signer: a publisher's certificates differ from one another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer(Identity);

/// The tag is the version of the stored form. A change to what is stored gets a new one, so
/// that no text is ever read as something it did not say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Identity {
    #[serde(rename = "windows-1")]
    Windows(WindowsSigner),
    #[serde(rename = "apple-1")]
    Apple(AppleSigner),
}

/// How a signer relates to one recorded earlier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    /// The same signer.
    Same,
    /// Possibly the same signer: the facts do not settle it.
    Ambiguous,
    /// Another signer.
    Different,
}

impl Signer {
    /// The signer `key` stands for, or `None` when this version cannot read it. Such a key
    /// vouches for nobody.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        serde_json::from_str(key).ok()
    }

    /// The form in which a signer is stored. [`Self::from_key`] reads it back.
    ///
    /// # Panics
    ///
    /// Never: a signer is made of text and booleans, which are always representable.
    #[must_use]
    pub fn to_key(&self) -> String {
        serde_json::to_string(self).expect("a signer is made of text and booleans")
    }

    /// What `now` is to this signer, which was recorded earlier.
    #[must_use]
    pub fn compare_to(&self, now: &Self) -> Comparison {
        match (&self.0, &now.0) {
            (Identity::Windows(recorded), Identity::Windows(now)) => recorded.compare_to(now),
            (Identity::Apple(recorded), Identity::Apple(now)) => recorded.compare_to(now),
            _ => Comparison::Different,
        }
    }
}

impl From<WindowsSigner> for Signer {
    fn from(signer: WindowsSigner) -> Self {
        Self(Identity::Windows(signer))
    }
}

impl From<AppleSigner> for Signer {
    fn from(signer: AppleSigner) -> Self {
        Self(Identity::Apple(signer))
    }
}

/// The signer's name, for people.
impl fmt::Display for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Identity::Windows(signer) => signer.fmt(f),
            Identity::Apple(signer) => signer.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows() -> Signer {
        WindowsSigner {
            organization: Some("Contoso, Ltd.".to_owned()),
            issuer_key: "ab".to_owned(),
            ..WindowsSigner::default()
        }
        .into()
    }

    fn apple() -> Signer {
        AppleSigner {
            team: Some("ABCDE12345".to_owned()),
            identifier: "com.contoso.app".to_owned(),
        }
        .into()
    }

    #[test]
    fn a_stored_signer_reads_back_as_itself() {
        for signer in [windows(), apple()] {
            assert_eq!(Signer::from_key(&signer.to_key()), Some(signer));
        }
    }

    /// A key that says more than this version understands might say the opposite of what the
    /// part it does understand says.
    #[test]
    fn a_key_this_version_cannot_read_stands_for_nobody() {
        let key = windows().to_key();
        let extended = key.replacen("{\"windows-1\":{", "{\"windows-1\":{\"more\":true,", 1);
        assert_ne!(extended, key);
        for unreadable in [
            extended,
            key.replace("windows-1", "windows-2"),
            key.replace("issuer_key", "issuer"),
            String::new(),
            "CN=Contoso, O=Contoso".to_owned(),
        ] {
            assert_eq!(Signer::from_key(&unreadable), None, "{unreadable}");
        }
    }

    #[test]
    fn signers_of_two_systems_are_never_the_same() {
        assert_eq!(windows().compare_to(&apple()), Comparison::Different);
        assert_eq!(apple().compare_to(&windows()), Comparison::Different);
    }
}
