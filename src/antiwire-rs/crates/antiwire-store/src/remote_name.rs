//! The name a connection's remote address is given, and what stands behind it.
//!
//! The enrichment path, the tracker's copy of an open row, and the SQLite update
//! all choose between names by the same preference, so it lives here.

use std::fmt;

/// What a [`RemoteName`] rests on, weakest first.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum DomainEvidence {
    /// There is no name.
    None,
    /// The name comes from DNS answers that do not say which process asked.
    Inferred,
    /// The connection's own process was seen asking for the name.
    Confirmed,
}

/// The name given to a connection's remote address. Empty when it has none.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteName {
    name: String,
    inferred: bool,
}

impl RemoteName {
    /// A name the connection's own process was seen asking for.
    #[must_use]
    pub fn confirmed(name: impl Into<String>) -> Self {
        Self::new(name, false)
    }

    /// A name from DNS answers that do not say which process asked.
    #[must_use]
    pub fn inferred(name: impl Into<String>) -> Self {
        Self::new(name, true)
    }

    /// `name`, which is only an inference when `inferred`.
    #[must_use]
    pub fn new(name: impl Into<String>, inferred: bool) -> Self {
        let name = name.into();
        let inferred = inferred && !name.is_empty();
        Self { name, inferred }
    }

    /// The hostname alone.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.name
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_empty()
    }

    #[must_use]
    pub fn is_inferred(&self) -> bool {
        self.inferred
    }

    #[must_use]
    pub fn evidence(&self) -> DomainEvidence {
        if self.name.is_empty() {
            DomainEvidence::None
        } else if self.inferred {
            DomainEvidence::Inferred
        } else {
            DomainEvidence::Confirmed
        }
    }

    /// The name to keep when a stored one meets a newer observation: the one
    /// with the stronger evidence, and the stored one where both are equal, so
    /// that repeated enrichment does not rewrite the row.
    ///
    /// A writer that judged the name again from better evidence says so, with
    /// [`NewConnectionLog::replace_domain`](crate::NewConnectionLog::replace_domain),
    /// and its name is then stored without asking this.
    #[must_use]
    pub fn or_stronger<'a>(&'a self, newer: &'a Self) -> &'a Self {
        if newer.evidence() > self.evidence() {
            newer
        } else {
            self
        }
    }
}

/// For people to read: an inferred name says that it is one.
impl fmt::Display for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if self.inferred {
            f.write_str(" (inferred)")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_as_strong_as_its_evidence() {
        assert_eq!(RemoteName::default().evidence(), DomainEvidence::None);
        assert_eq!(
            RemoteName::inferred("example.com").evidence(),
            DomainEvidence::Inferred
        );
        assert_eq!(
            RemoteName::confirmed("example.com").evidence(),
            DomainEvidence::Confirmed
        );
        assert_eq!(
            RemoteName::inferred(""),
            RemoteName::default(),
            "no name is not an inference"
        );
    }

    #[test]
    fn only_stronger_evidence_replaces_a_name() {
        let none = RemoteName::default();
        let guess = RemoteName::inferred("guess.example");
        let other_guess = RemoteName::inferred("other.example");
        let seen = RemoteName::confirmed("seen.example");
        let other_seen = RemoteName::confirmed("other.example");

        assert_eq!(none.or_stronger(&guess), &guess);
        assert_eq!(guess.or_stronger(&seen), &seen);
        for (stored, newer) in [
            (&guess, &other_guess),
            (&seen, &other_seen),
            (&seen, &guess),
            (&seen, &none),
        ] {
            assert_eq!(stored.or_stronger(newer), stored);
        }
    }

    #[test]
    fn an_inferred_name_reads_as_one() {
        assert_eq!(RemoteName::confirmed("a.example").to_string(), "a.example");
        assert_eq!(
            RemoteName::inferred("a.example").to_string(),
            "a.example (inferred)"
        );
    }
}
