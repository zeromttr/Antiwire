//! The identity of a signer, its stored form, and when two of them are the same.

mod apple;
mod package;
mod windows;

use std::fmt;

use serde::{Deserialize, Serialize};

pub(crate) use apple::AppleSigner;
#[cfg(any(windows, test))]
pub(crate) use package::PackageSigner;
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
    #[serde(rename = "package-1")]
    Package(package::PackageSigner),
    #[serde(rename = "apple-1")]
    Apple(AppleSigner),
}

/// Everyone who has validly signed one file, in the order of its signatures.
///
/// Each vouches for the whole file, so the signer to look for may be any of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers {
    first: Signer,
    others: Vec<Signer>,
    in_file: bool,
}

/// How a signer relates to one recorded earlier, the closest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
            (Identity::Package(recorded), Identity::Package(now)) => recorded.compare_to(now),
            // A package and a program name one publisher in ways that cannot be compared.
            (Identity::Package(_), Identity::Windows(_))
            | (Identity::Windows(_), Identity::Package(_)) => Comparison::Ambiguous,
            (Identity::Apple(recorded), Identity::Apple(now)) => recorded.compare_to(now),
            _ => Comparison::Different,
        }
    }
}

impl Signers {
    /// `None` when `signers` is empty.
    #[cfg(windows)]
    pub(crate) fn collect(signers: impl IntoIterator<Item = Signer>) -> Option<Self> {
        let mut signers = signers.into_iter();
        Some(Self {
            first: signers.next()?,
            others: signers.collect(),
            in_file: true,
        })
    }

    /// The signer of a catalog that lists the file.
    #[cfg(any(windows, test, feature = "test-support"))]
    pub(crate) fn of_catalog(signer: Signer) -> Self {
        Self {
            in_file: false,
            ..signer.into()
        }
    }

    /// These, and after them `others`.
    #[cfg(windows)]
    pub(crate) fn followed_by(mut self, others: Self) -> Self {
        self.in_file |= others.in_file;
        self.others.push(others.first);
        self.others.extend(others.others);
        self
    }

    /// The signer that stands for the file where only one can be recorded.
    #[must_use]
    pub const fn first(&self) -> &Signer {
        &self.first
    }

    /// Whether the file carries a signature of one of these itself. Otherwise it is listed in a
    /// catalog, and is without a signer as soon as that catalog is gone.
    #[must_use]
    pub const fn in_file(&self) -> bool {
        self.in_file
    }

    fn iter(&self) -> impl Iterator<Item = &Signer> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// The one of these that comes closest to `recorded`, and what it is to that signer.
    #[must_use]
    pub fn closest_to(&self, recorded: &Signer) -> (Comparison, &Signer) {
        self.others.iter().fold(
            (recorded.compare_to(&self.first), &self.first),
            |closest, signer| {
                let comparison = recorded.compare_to(signer);
                if comparison < closest.0 {
                    (comparison, signer)
                } else {
                    closest
                }
            },
        )
    }
}

impl From<Signer> for Signers {
    fn from(first: Signer) -> Self {
        Self {
            first,
            others: Vec::new(),
            in_file: true,
        }
    }
}

/// The signers' names, each once.
impl fmt::Display for Signers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<String> = Vec::new();
        for signer in self.iter() {
            let name = signer.to_string();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        f.write_str(&names.join(" and "))
    }
}

impl From<WindowsSigner> for Signer {
    fn from(signer: WindowsSigner) -> Self {
        Self(Identity::Windows(signer))
    }
}

#[cfg(any(windows, test))]
impl From<PackageSigner> for Signer {
    fn from(signer: PackageSigner) -> Self {
        Self(Identity::Package(signer))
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
            Identity::Package(signer) => signer.fmt(f),
            Identity::Apple(signer) => signer.fmt(f),
        }
    }
}

/// Writes a name from a certificate or a package. It can hold any character, and it reaches
/// alerts.
fn without_controls(name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    name.chars()
        .filter(|character| !character.is_control())
        .try_for_each(|character| fmt::Write::write_char(f, character))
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

    fn package() -> Signer {
        PackageSigner {
            publisher: "CN=453637B3".to_owned(),
            name: Some("Contoso, Ltd.".to_owned()),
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
        for signer in [windows(), package(), apple()] {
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

    /// A file is often signed twice by one publisher, and a second one may add a signature.
    #[test]
    fn any_signer_of_a_file_can_be_the_one_looked_for() {
        let company = |name: &str, issuer: &str| -> Signer {
            WindowsSigner {
                organization: Some(name.to_owned()),
                issuer_key: issuer.to_owned(),
                ..WindowsSigner::default()
            }
            .into()
        };
        let recorded = company("Contoso", "ab");
        let signed = |first: &Signer, other: &Signer| Signers {
            first: first.clone(),
            others: vec![other.clone()],
            in_file: true,
        };
        let stranger = company("Fabrikam", "ab");
        let doubtful = company("Contoso", "another");
        for (signers, expected) in [
            (signed(&recorded, &stranger), (Comparison::Same, &recorded)),
            (signed(&stranger, &recorded), (Comparison::Same, &recorded)),
            (
                signed(&stranger, &doubtful),
                (Comparison::Ambiguous, &doubtful),
            ),
            (
                signed(&stranger, &apple()),
                (Comparison::Different, &stranger),
            ),
        ] {
            assert_eq!(signers.closest_to(&recorded), expected, "{signers}");
        }
        assert_eq!(
            signed(&recorded, &stranger).to_string(),
            "Contoso and Fabrikam"
        );
        assert_eq!(signed(&recorded, &doubtful).to_string(), "Contoso");
    }

    #[test]
    fn signers_of_two_systems_are_never_the_same() {
        assert_eq!(windows().compare_to(&apple()), Comparison::Different);
        assert_eq!(apple().compare_to(&windows()), Comparison::Different);
    }

    /// The same company may sign its package and the program in it, and nothing would tell.
    #[test]
    fn a_package_and_a_program_may_be_by_one_publisher() {
        assert_eq!(windows().compare_to(&package()), Comparison::Ambiguous);
        assert_eq!(package().compare_to(&windows()), Comparison::Ambiguous);
    }
}
