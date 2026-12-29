//! Signers of Windows executables, and when two certificates are one publisher's.
//!
//! A publisher's certificate is replaced every few years, or every few days, and its details
//! drift, so no single field settles it. The rules in [`WindowsSigner::compare_to`] rest on a
//! survey of 806 signed executables from 19 publishers:
//!
//! - One authority signs under several names, so authorities are told apart by key.
//! - One authority's key can lead to different roots, so roots are not compared.
//! - Departments and registration numbers come and go, so one that is missing says nothing.
//! - Microsoft writes a number of the certificate where others have their registration number.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::Comparison;

/// The organization Microsoft's own certificates name.
const MICROSOFT: &str = "Microsoft Corporation";

/// Who signed a Windows executable: what the certificate says of its holder, and who issued it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsSigner {
    /// Missing from a certificate made out to a person.
    pub(crate) organization: Option<String>,
    pub(crate) common_name: Option<String>,
    pub(crate) country: Option<String>,
    /// The number the holder is registered under, which certificates carry as `serialNumber`.
    pub(crate) registration_number: Option<String>,
    /// Where it is registered: country, state and locality, as far as they are given.
    pub(crate) jurisdiction: Option<String>,
    /// The key usage that names one Artifact Signing certificate profile, on a certificate
    /// that service issued. It outlives the certificates, which last three days.
    pub(crate) artifact_signing_profile: Option<String>,
    /// The certificate leads to one of Microsoft's own roots.
    pub(crate) microsoft_root: bool,
    /// SHA-256 of the public key of the authority that issued the certificate.
    pub(crate) issuer_key: String,
    /// SHA-256 of the certificate's own public key.
    pub(crate) own_key: String,
}

impl WindowsSigner {
    /// The first rule that applies decides, and their order matters: a stranger must end at
    /// `Different`, not at `Ambiguous` because of some side detail.
    pub(super) fn compare_to(&self, now: &Self) -> Comparison {
        // One Artifact Signing profile belongs to one subscriber.
        if self.artifact_signing_profile.is_some()
            && self.artifact_signing_profile == now.artifact_signing_profile
        {
            return Comparison::Same;
        }
        let same_publisher_name = match (self.publisher(), now.publisher()) {
            (Some(recorded), Some(now)) => same_name(recorded, now),
            _ => false,
        };
        if !same_publisher_name {
            return Comparison::Different;
        }
        // Another profile, or a move to or from that service.
        if self.artifact_signing_profile.is_some() || now.artifact_signing_profile.is_some() {
            return Comparison::Ambiguous;
        }
        let microsoft = self.is_microsoft() && now.is_microsoft();
        if self.named_otherwise(now) || (!microsoft && self.registered_otherwise(now)) {
            return Comparison::Ambiguous;
        }
        let same = if self.organization.is_some() {
            // Microsoft signs under many authorities of its own.
            microsoft || self.issuer_key == now.issuer_key
        } else {
            // Two people can share a name, so only the key tells them apart.
            self.own_key == now.own_key
        };
        if same {
            Comparison::Same
        } else {
            Comparison::Ambiguous
        }
    }

    /// Whom the certificate is made out to.
    fn publisher(&self) -> Option<&str> {
        self.organization.as_deref().or(self.common_name.as_deref())
    }

    /// Whether this is Microsoft, under a root of its own.
    ///
    /// Its certificates hold no registration number: what stands in its place ends in a number
    /// of the certificate itself, such as `230012+505362`, so that is not compared. The common
    /// name is, because under some of those Microsoft signs what others wrote.
    fn is_microsoft(&self) -> bool {
        self.microsoft_root
            && self
                .organization
                .as_deref()
                .is_some_and(|organization| spelled_alike(organization, MICROSOFT))
    }

    /// Whether the names or the country speak against two like-named holders being one. A
    /// detail only one of them has counts.
    fn named_otherwise(&self, now: &Self) -> bool {
        let differs = |recorded: &Option<String>, now: &Option<String>| match (recorded, now) {
            (Some(recorded), Some(now)) => !spelled_alike(recorded, now),
            (None, None) => false,
            _ => true,
        };
        differs(&self.organization, &now.organization)
            || differs(&self.common_name, &now.common_name)
            || differs(&self.country, &now.country)
    }

    /// Whether the two are registered as different companies. Authorities began to record this
    /// later than the rest, so only details both of them have can disagree.
    fn registered_otherwise(&self, now: &Self) -> bool {
        let differs = |recorded: &Option<String>, now: &Option<String>| matches!((recorded, now), (Some(recorded), Some(now)) if !same_name(recorded, now));
        differs(&self.registration_number, &now.registration_number)
            || differs(&self.jurisdiction, &now.jurisdiction)
    }
}

/// The publisher's name. A certificate can hold any character, and this text reaches alerts.
impl fmt::Display for WindowsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.publisher().unwrap_or("an unnamed publisher");
        name.chars()
            .filter(|character| !character.is_control())
            .try_for_each(|character| fmt::Write::write_char(f, character))
    }
}

/// Whether two texts are equal but for case and spaces.
fn spelled_alike(first: &str, second: &str) -> bool {
    let letters = |text: &str| {
        text.chars()
            .filter(|character| !character.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect::<String>()
    };
    letters(first) == letters(second)
}

/// Whether two texts are equal but for case, spaces and punctuation.
fn same_name(first: &str, second: &str) -> bool {
    let bare = |text: &str| text.replace(is_punctuation, "");
    // A name of nothing but punctuation is not every other such name.
    let (bare_first, bare_second) = (bare(first), bare(second));
    if bare_first.trim().is_empty() || bare_second.trim().is_empty() {
        return spelled_alike(first, second);
    }
    spelled_alike(&bare_first, &bare_second)
}

/// ASCII punctuation, and the dashes, quotation marks and dots of Unicode's general block.
fn is_punctuation(character: char) -> bool {
    character.is_ascii_punctuation() || matches!(character, '\u{2010}'..='\u{2027}')
}

#[cfg(test)]
mod tests {
    use super::*;

    use Comparison::{Ambiguous, Different, Same};

    const PROFILE: &str = "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583";
    const OTHER_PROFILE: &str = "1.3.6.1.4.1.311.97.1111.2222.3333.4444";

    /// A company as most certificates describe one.
    fn company() -> WindowsSigner {
        WindowsSigner {
            organization: Some("Contoso, Inc.".to_owned()),
            common_name: Some("Contoso, Inc.".to_owned()),
            country: Some("US".to_owned()),
            registration_number: Some("SC123456".to_owned()),
            jurisdiction: Some("US, Delaware".to_owned()),
            artifact_signing_profile: None,
            microsoft_root: false,
            issuer_key: "issuer".to_owned(),
            own_key: "own".to_owned(),
        }
    }

    fn person() -> WindowsSigner {
        WindowsSigner {
            common_name: Some("Kim Example".to_owned()),
            country: Some("NL".to_owned()),
            issuer_key: "issuer".to_owned(),
            own_key: "own".to_owned(),
            ..WindowsSigner::default()
        }
    }

    fn microsoft() -> WindowsSigner {
        WindowsSigner {
            organization: Some(MICROSOFT.to_owned()),
            common_name: Some(MICROSOFT.to_owned()),
            country: Some("US".to_owned()),
            registration_number: Some("230012+458385".to_owned()),
            microsoft_root: true,
            issuer_key: "production 2011".to_owned(),
            own_key: "own".to_owned(),
            ..WindowsSigner::default()
        }
    }

    fn change(mut signer: WindowsSigner, edit: impl FnOnce(&mut WindowsSigner)) -> WindowsSigner {
        edit(&mut signer);
        signer
    }

    /// Checks both directions: which of the two was recorded first must not matter.
    #[track_caller]
    fn check(recorded: &WindowsSigner, now: &WindowsSigner, expected: Comparison) {
        assert_eq!(recorded.compare_to(now), expected);
        assert_eq!(now.compare_to(recorded), expected, "the other way round");
    }

    #[test]
    fn a_renewed_certificate_from_the_same_authority_is_the_same_signer() {
        let recorded = company();
        check(&recorded, &recorded, Same);
        check(
            &recorded,
            &change(company(), |now| {
                now.own_key = "renewed".to_owned();
                now.organization = Some("CONTOSO,  Inc.".to_owned());
            }),
            Same,
        );
        // Certificates gain and lose these over the years.
        check(
            &recorded,
            &change(company(), |now| {
                now.registration_number = None;
                now.jurisdiction = None;
            }),
            Same,
        );
        check(
            &recorded,
            &change(company(), |now| {
                now.registration_number = Some("sc-123 456".to_owned());
            }),
            Same,
        );
    }

    #[test]
    fn another_publisher_is_different_whatever_else_they_share() {
        for name in ["Fabrikam, Inc.", "Contoso Corp.", "Contoso", ""] {
            let stranger = change(company(), |now| {
                now.organization = Some(name.to_owned());
                now.common_name = Some(name.to_owned());
            });
            check(&company(), &stranger, Different);
            // Details that would leave a like-named publisher in doubt do not soften it.
            check(
                &company(),
                &change(stranger.clone(), |now| {
                    now.registration_number = Some("999".to_owned());
                    now.country = Some("DE".to_owned());
                }),
                Different,
            );
            check(
                &company(),
                &change(stranger, |now| {
                    now.artifact_signing_profile = Some(PROFILE.to_owned());
                }),
                Different,
            );
        }
        let nameless = change(company(), |now| {
            now.organization = None;
            now.common_name = None;
        });
        check(&company(), &nameless, Different);
        check(&nameless, &nameless, Different);
    }

    #[test]
    fn a_like_named_publisher_with_a_contradiction_is_in_doubt() {
        let edits: [fn(&mut WindowsSigner); 8] = [
            |now| now.organization = Some("Contoso Inc".to_owned()),
            |now| now.common_name = Some("Contoso Games".to_owned()),
            |now| now.common_name = None,
            |now| now.country = Some("DE".to_owned()),
            |now| now.country = None,
            |now| now.registration_number = Some("NI123456".to_owned()),
            |now| now.jurisdiction = Some("US, Nevada".to_owned()),
            |now| now.issuer_key = "another authority".to_owned(),
        ];
        for (index, edit) in edits.into_iter().enumerate() {
            let now = change(company(), edit);
            assert_eq!(company().compare_to(&now), Ambiguous, "edit {index}");
            assert_eq!(now.compare_to(&company()), Ambiguous, "edit {index}");
        }
        // A person who shares the company's name.
        check(
            &company(),
            &change(company(), |now| now.organization = None),
            Ambiguous,
        );
    }

    #[test]
    fn a_person_is_known_by_key_alone() {
        check(&person(), &person(), Same);
        check(
            &person(),
            &change(person(), |now| now.issuer_key = "another".to_owned()),
            Same,
        );
        check(
            &person(),
            &change(person(), |now| now.own_key = "renewed".to_owned()),
            Ambiguous,
        );
    }

    #[test]
    fn an_artifact_signing_profile_settles_it_for_that_profile_only() {
        let recorded = change(company(), |signer| {
            signer.artifact_signing_profile = Some(PROFILE.to_owned());
        });
        // The service changes its issuing keys, and the subscriber may change its name.
        check(
            &recorded,
            &change(recorded.clone(), |now| {
                now.issuer_key = "another".to_owned();
                now.own_key = "three days later".to_owned();
                now.organization = Some("Contoso Holdings".to_owned());
            }),
            Same,
        );
        let other_profile = change(recorded.clone(), |now| {
            now.artifact_signing_profile = Some(OTHER_PROFILE.to_owned());
        });
        check(&recorded, &other_profile, Ambiguous);
        check(&recorded, &company(), Ambiguous);
        check(
            &recorded,
            &change(other_profile, |now| {
                now.organization = Some("Fabrikam".to_owned());
            }),
            Different,
        );
    }

    #[test]
    fn microsoft_is_recognised_across_its_own_authorities_only() {
        let other_authority = change(microsoft(), |now| {
            now.registration_number = Some("230865+506965".to_owned());
            now.issuer_key = "windows 2024".to_owned();
        });
        check(&microsoft(), &other_authority, Same);
        // As which it approves the drivers of others.
        check(
            &microsoft(),
            &change(microsoft(), |now| {
                now.common_name =
                    Some("Microsoft Windows Hardware Compatibility Publisher".to_owned());
            }),
            Ambiguous,
        );
        // The name alone, from an authority that is not Microsoft's.
        check(
            &microsoft(),
            &change(other_authority, |now| now.microsoft_root = false),
            Ambiguous,
        );
        // Another company under those roots gets no such allowance.
        check(
            &change(microsoft(), |signer| {
                signer.organization = Some("Contoso, Inc.".to_owned());
            }),
            &change(microsoft(), |now| {
                now.organization = Some("Contoso, Inc.".to_owned());
                now.issuer_key = "windows 2024".to_owned();
            }),
            Ambiguous,
        );
    }

    #[test]
    fn names_are_compared_without_case_spaces_and_punctuation() {
        for (first, second, same) in [
            ("DigiCert Inc", "DigiCert, Inc.", true),
            ("DIGICERT INC", "Digi Cert Inc", true),
            ("Rock\u{2013}Paper", "rock-paper", true),
            ("Valve", "Valve Corp.", false),
            ("株式会社カプコン", "株式会社コナミ", false),
            ("...", "!!!", false),
            ("...", "...", true),
            ("...", "Contoso", false),
        ] {
            assert_eq!(same_name(first, second), same, "{first} and {second}");
        }
    }

    #[test]
    fn a_name_reaches_people_without_control_characters() {
        let signer = change(company(), |signer| {
            signer.organization = Some("Con\u{7}toso\r\nInc".to_owned());
        });
        assert_eq!(signer.to_string(), "ContosoInc");
    }
}
