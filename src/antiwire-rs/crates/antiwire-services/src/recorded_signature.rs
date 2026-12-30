//! Signatures in the form the store keeps them.

use antiwire_code_signing::{Comparison, Finding, Signer, Signers, UnknownReason, Verification};
use antiwire_store::{RecordedSignature, SignatureStatus, SignerChange};

/// What a check says about the signature of a program.
pub(crate) struct Conclusion {
    pub(crate) signature: RecordedSignature,
    signers: Option<Signers>,
}

impl Conclusion {
    /// `None` when the check said nothing about the signature.
    pub(crate) fn of(finding: &Finding) -> Option<Self> {
        let (status, signers) = match finding {
            Finding::Verified(signers) => (SignatureStatus::Verified, Some(signers.clone())),
            Finding::Expired(signer) => (SignatureStatus::Expired, Some(signer.clone().into())),
            Finding::Unsigned => (SignatureStatus::Unsigned, None),
            Finding::AdHoc => (SignatureStatus::AdHoc, None),
            Finding::Invalid => (SignatureStatus::Invalid, None),
            Finding::Untrusted => (SignatureStatus::Untrusted, None),
            Finding::Distrusted => (SignatureStatus::Distrusted, None),
            Finding::Unknown(_) | Finding::Unsupported => return None,
        };
        Some(Self {
            signature: RecordedSignature {
                status,
                signer_key: signers.as_ref().map(|signers| signers.first().to_key()),
            },
            signers,
        })
    }

    /// Whether `check`, which this is the conclusion of, came to what was found with `change`.
    pub(crate) fn is_of(&self, change: &SignerChange, check: &Verification) -> bool {
        change.sha256 == check.sha256 && change.found.as_ref().is_some_and(|found| self.is(found))
    }

    /// Whether the program carries the signature itself, rather than being listed in a catalog.
    pub(crate) fn in_file(&self) -> bool {
        self.signers.as_ref().is_some_and(Signers::in_file)
    }

    /// Whether this is the signature `recorded`. One that only may be by the same signer is not.
    pub(crate) fn is(&self, recorded: &RecordedSignature) -> bool {
        if *recorded == self.signature {
            return true;
        }
        recorded.status == self.signature.status
            && signer_of(recorded)
                .zip(self.signers.as_ref())
                .is_some_and(|(earlier, now)| now.closest_to(&earlier).0 == Comparison::Same)
    }
}

/// The signer `signature` names, if it names one that this version can read.
pub(crate) fn signer_of(signature: &RecordedSignature) -> Option<Signer> {
    signature.signer_key.as_deref().and_then(Signer::from_key)
}

/// The name of the signer of `signature`, when it has one that this version can read.
#[must_use]
pub fn signer_name(signature: &RecordedSignature) -> Option<String> {
    signer_of(signature).map(|signer| signer.to_string())
}

/// The finding that `signature` was recorded for. Where the program had several signers, only
/// the one on record is known.
pub(crate) fn finding_on_record(signature: &RecordedSignature) -> Finding {
    let unreadable = Finding::Unknown(UnknownReason::CheckFailed);
    match signature.status {
        SignatureStatus::Verified => {
            signer_of(signature).map_or(unreadable, |signer| Finding::Verified(signer.into()))
        }
        SignatureStatus::Expired => signer_of(signature).map_or(unreadable, Finding::Expired),
        SignatureStatus::Unsigned => Finding::Unsigned,
        SignatureStatus::AdHoc => Finding::AdHoc,
        SignatureStatus::Invalid => Finding::Invalid,
        SignatureStatus::Untrusted => Finding::Untrusted,
        SignatureStatus::Distrusted => Finding::Distrusted,
    }
}

#[cfg(test)]
mod tests {
    use antiwire_code_signing::test_support::signer;

    use super::*;

    #[test]
    fn a_finding_reads_back_from_what_is_recorded_of_it() {
        for finding in [
            Finding::Verified(signer("Contoso").into()),
            Finding::Expired(signer("Contoso")),
            Finding::Unsigned,
            Finding::AdHoc,
            Finding::Invalid,
            Finding::Untrusted,
            Finding::Distrusted,
        ] {
            let recorded = Conclusion::of(&finding).expect("a conclusion");
            assert_eq!(finding_on_record(&recorded.signature), finding);
            assert!(recorded.is(&recorded.signature));
        }
        for nothing in [
            Finding::Unknown(UnknownReason::Changed),
            Finding::Unsupported,
        ] {
            assert!(Conclusion::of(&nothing).is_none());
        }
        assert_eq!(
            finding_on_record(&RecordedSignature {
                status: SignatureStatus::Verified,
                signer_key: Some("from a later version".to_owned()),
            }),
            Finding::Unknown(UnknownReason::CheckFailed)
        );
    }
}
