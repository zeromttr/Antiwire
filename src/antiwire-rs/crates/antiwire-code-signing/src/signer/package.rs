//! Publishers of Windows app packages.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{Comparison, without_controls};

/// Who published an app package.
///
/// Windows ties a package to the exact subject of its certificate and installs no update from
/// anybody else, so that is the publisher. The certificates themselves say nothing more: the
/// Store issues new ones all the time, from authorities that change as well.
/// <https://learn.microsoft.com/windows/msix/package/create-certificate-package-signing>
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageSigner {
    /// The subject of the certificate, such as `CN=453637B3-4E12-4CDF-B0D3-2A3C863BF6EF`.
    pub(crate) publisher: String,
    /// What the package calls its publisher, for people. It proves nothing.
    pub(crate) name: Option<String>,
}

impl PackageSigner {
    pub(super) fn compare_to(&self, now: &Self) -> Comparison {
        if self.publisher == now.publisher {
            Comparison::Same
        } else {
            Comparison::Different
        }
    }
}

/// The name the package gives or, without one, the subject.
impl fmt::Display for PackageSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        without_controls(self.name.as_ref().unwrap_or(&self.publisher), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_subject_tells_publishers_apart_and_the_name_does_not() {
        let signer = |publisher: &str, name: Option<&str>| PackageSigner {
            publisher: publisher.to_owned(),
            name: name.map(str::to_owned),
        };
        let recorded = signer("CN=453637B3", Some("Contoso"));
        for (now, expected) in [
            (recorded.clone(), Comparison::Same),
            (signer("CN=453637B3", Some("Contoso AB")), Comparison::Same),
            (signer("CN=453637B3", None), Comparison::Same),
            (
                signer("CN=ED346674", Some("Contoso")),
                Comparison::Different,
            ),
        ] {
            assert_eq!(recorded.compare_to(&now), expected, "{now:?}");
        }
        assert_eq!(recorded.to_string(), "Contoso");
        assert_eq!(signer("CN=453637B3", None).to_string(), "CN=453637B3");
    }
}
