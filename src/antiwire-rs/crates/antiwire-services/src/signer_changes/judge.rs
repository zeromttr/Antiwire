//! What a check of a program means for its application.

use antiwire_code_signing::{Comparison, Finding, Signers};
use antiwire_store::{AcceptedSignature, SignatureStatus};

use crate::recorded_signature::signer_of;

/// What is to be done about a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Judgement {
    /// Nothing: it does not say enough about the program.
    Nothing,
    /// Nothing: the program is signed as expected.
    Expected,
    /// Its signature is to be expected of the application from now on.
    Accept,
    /// Another signature is expected. It is `certain` that the program is not by the signer who
    /// was accepted. Otherwise that is in doubt, or nobody was accepted.
    Changed { certain: bool },
    /// A signer is expected, and who signed the program could not be told.
    Unchecked,
}

/// Judges a program that `finding` is about, of an application that `accepted` is expected of.
///
/// The first signature seen is accepted, which is trust on first use. No other is ever accepted
/// for having been seen, except that of a signer where there was none before.
pub(super) fn judge(accepted: Option<&AcceptedSignature>, finding: &Finding) -> Judgement {
    let uncertain = Judgement::Changed { certain: false };
    let certain = Judgement::Changed { certain: true };
    let Some(accepted) = accepted else {
        return match finding {
            Finding::Verified(_) | Finding::Unsigned | Finding::AdHoc => Judgement::Accept,
            Finding::Invalid | Finding::Distrusted => uncertain,
            Finding::Untrusted
            | Finding::Expired(_)
            | Finding::Unknown(_)
            | Finding::Unsupported => Judgement::Nothing,
        };
    };
    if accepted.signature.status != SignatureStatus::Verified {
        return match finding {
            Finding::Verified(_) => Judgement::Accept,
            Finding::Unsigned | Finding::AdHoc => Judgement::Expected,
            Finding::Invalid | Finding::Untrusted | Finding::Expired(_) | Finding::Distrusted => {
                uncertain
            }
            Finding::Unknown(_) | Finding::Unsupported => Judgement::Nothing,
        };
    }
    // A signer that this version cannot read can be told from nobody.
    let compare = |now: &Signers| {
        signer_of(&accepted.signature).map_or(Comparison::Ambiguous, |accepted| {
            now.closest_to(&accepted).0
        })
    };
    match finding {
        Finding::Verified(signers) => match compare(signers) {
            Comparison::Same => Judgement::Expected,
            Comparison::Ambiguous => uncertain,
            Comparison::Different => certain,
        },
        Finding::Expired(signer) => match compare(&signer.clone().into()) {
            Comparison::Same | Comparison::Ambiguous => uncertain,
            Comparison::Different => certain,
        },
        // A program that only a catalog listed is unsigned as soon as the catalog is gone.
        Finding::Unsigned if !accepted.in_file => uncertain,
        Finding::Unsigned
        | Finding::AdHoc
        | Finding::Invalid
        | Finding::Untrusted
        | Finding::Distrusted => certain,
        Finding::Unknown(_) | Finding::Unsupported => Judgement::Unchecked,
    }
}

#[cfg(test)]
mod tests {
    use antiwire_code_signing::UnknownReason;
    use antiwire_code_signing::test_support::{doubtful_signer, signer};
    use antiwire_store::{AcceptedBy, RecordedSignature};
    use time::OffsetDateTime;

    use super::*;

    const NOTHING: Judgement = Judgement::Nothing;
    const EXPECTED: Judgement = Judgement::Expected;
    const ACCEPT: Judgement = Judgement::Accept;
    const DOUBT: Judgement = Judgement::Changed { certain: false };
    const CERTAIN: Judgement = Judgement::Changed { certain: true };
    const UNCHECKED: Judgement = Judgement::Unchecked;

    fn accepted(
        status: SignatureStatus,
        signer_key: Option<String>,
        in_file: bool,
    ) -> AcceptedSignature {
        AcceptedSignature {
            signature: RecordedSignature { status, signer_key },
            in_file,
            accepted_by: AcceptedBy::FirstSeen,
            accepted_at: OffsetDateTime::UNIX_EPOCH,
            revision: 1,
        }
    }

    #[test]
    fn every_finding_is_judged_by_what_is_expected() {
        let contoso = || Some(signer("Contoso").to_key());
        let expectations = [
            None,
            Some(accepted(SignatureStatus::Verified, contoso(), true)),
            Some(accepted(SignatureStatus::Verified, contoso(), false)),
            Some(accepted(
                SignatureStatus::Verified,
                Some("from a later version".to_owned()),
                true,
            )),
            Some(accepted(SignatureStatus::Unsigned, None, false)),
            Some(accepted(SignatureStatus::AdHoc, None, false)),
        ];
        let verified = |signer| Finding::Verified(Signers::from(signer));
        // By expectation: none, a signer in the file, one in a catalog, one this version cannot
        // read, unsigned, ad hoc.
        #[rustfmt::skip]
        let table = [
            (verified(signer("Contoso")),
                [ACCEPT, EXPECTED, EXPECTED, DOUBT, ACCEPT, ACCEPT]),
            (verified(doubtful_signer("Contoso")),
                [ACCEPT, DOUBT, DOUBT, DOUBT, ACCEPT, ACCEPT]),
            (verified(signer("Fabrikam")),
                [ACCEPT, CERTAIN, CERTAIN, DOUBT, ACCEPT, ACCEPT]),
            (Finding::Expired(signer("Contoso")),
                [NOTHING, DOUBT, DOUBT, DOUBT, DOUBT, DOUBT]),
            (Finding::Expired(signer("Fabrikam")),
                [NOTHING, CERTAIN, CERTAIN, DOUBT, DOUBT, DOUBT]),
            (Finding::Unsigned,
                [ACCEPT, CERTAIN, DOUBT, CERTAIN, EXPECTED, EXPECTED]),
            (Finding::AdHoc,
                [ACCEPT, CERTAIN, CERTAIN, CERTAIN, EXPECTED, EXPECTED]),
            (Finding::Invalid,
                [DOUBT, CERTAIN, CERTAIN, CERTAIN, DOUBT, DOUBT]),
            (Finding::Untrusted,
                [NOTHING, CERTAIN, CERTAIN, CERTAIN, DOUBT, DOUBT]),
            (Finding::Distrusted,
                [DOUBT, CERTAIN, CERTAIN, CERTAIN, DOUBT, DOUBT]),
            (Finding::Unknown(UnknownReason::Unreadable),
                [NOTHING, UNCHECKED, UNCHECKED, UNCHECKED, NOTHING, NOTHING]),
            (Finding::Unsupported,
                [NOTHING, UNCHECKED, UNCHECKED, UNCHECKED, NOTHING, NOTHING]),
        ];
        for (finding, judgements) in table {
            for (accepted, expected) in expectations.iter().zip(judgements) {
                assert_eq!(
                    judge(accepted.as_ref(), &finding),
                    expected,
                    "{finding:?} where {accepted:?} is expected"
                );
            }
        }
    }
}
