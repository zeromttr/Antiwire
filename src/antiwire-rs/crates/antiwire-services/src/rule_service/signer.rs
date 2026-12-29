//! Whom an allow rule was given to, and whether a new version of its program is still theirs.
//!
//! An allow on an application is given to a program at a path. The path says nothing about a
//! new version at another path, so what is recorded with the rule is who had signed the
//! program. The record is made once and never again from another version: otherwise a version
//! that was refused a rule would vouch for the one after it.

use std::fmt;
use std::path::Path;

use antiwire_code_signing::{Comparison, Finding, Signer, UnknownReason, Verification};
use antiwire_policy::{RuleTargetKind, TargetType, Verdict, app_rule_identity, same_app_path};
use antiwire_store::{FirewallRule, RuleSigner};

use super::classify::normalize_target;
use super::error::Result;
use super::service::RuleService;

/// Why an allow rule did not follow its program to a new version.
///
/// Displays as the end of a sentence that begins with the new version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldAllow {
    /// The program the rule was given to had no signer on record to compare with.
    NoSignerOnRecord,
    /// The new version is signed by someone else.
    DifferentSigner(Signer),
    /// The new version may or may not be signed by the same publisher.
    DoubtfulSigner(Signer),
    /// Nobody vouches for the new version.
    NotVerified(Finding),
}

impl fmt::Display for HeldAllow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSignerOnRecord => {
                f.write_str("replaces a program with no verified publisher on record")
            }
            Self::DifferentSigner(signer) => {
                write!(f, "is signed by a different publisher, {signer}")
            }
            Self::DoubtfulSigner(signer) => write!(
                f,
                "is signed by {signer}, which could not be confirmed to be the same publisher"
            ),
            Self::NotVerified(finding) => write!(f, "is {finding}"),
        }
    }
}

/// How many allow rules of an application matter to one of its programs.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ProgramAllows {
    /// Those on its own path, which are for whatever program is there.
    pub(crate) here: usize,
    /// Those on the path of another version that may not be given to this program.
    pub(crate) held: usize,
    /// Those that were given to somebody else than the program's signer, wherever they are.
    pub(crate) of_others: usize,
}

/// Whether `rule` is one that a signer is recorded with: an allow on an application. Any other
/// grants no program anything.
pub(super) fn may_have_signer(rule: &FirewallRule) -> bool {
    rule.target_type == RuleTargetKind::Application && rule.action == Verdict::Allow
}

/// Why the allow `rule` may not be given to a program that `finding` is about, or `None` when
/// it may: only the rule's own signer can vouch for the program.
pub(super) fn reason_to_hold(rule: &FirewallRule, finding: &Finding) -> Option<HeldAllow> {
    let recorded = match &rule.signer {
        RuleSigner::Known(key) => Signer::from_key(key),
        RuleSigner::Unchecked | RuleSigner::Nobody => None,
    };
    let Some(recorded) = recorded else {
        return Some(HeldAllow::NoSignerOnRecord);
    };
    let Finding::Verified(now) = finding else {
        return Some(HeldAllow::NotVerified(finding.clone()));
    };
    match now.closest_to(&recorded) {
        (Comparison::Same, _) => None,
        (Comparison::Ambiguous, now) => Some(HeldAllow::DoubtfulSigner(now.clone())),
        (Comparison::Different, now) => Some(HeldAllow::DifferentSigner(now.clone())),
    }
}

/// What to record for a program that `finding` is about.
fn signer_to_record(finding: &Finding) -> RuleSigner {
    match finding {
        Finding::Verified(signers) => RuleSigner::Known(signers.first().to_key()),
        // Nothing was learned, so it can be tried again.
        Finding::Unknown(_) | Finding::Unsupported => RuleSigner::Unchecked,
        Finding::Unsigned
        | Finding::AdHoc
        | Finding::Invalid
        | Finding::Untrusted
        | Finding::Expired(_)
        | Finding::Distrusted => RuleSigner::Nobody,
    }
}

impl RuleService {
    /// Records who has signed the program the allow `rule` is on, and returns that. The rule
    /// is left as it was when it could not be told.
    ///
    /// Reads the whole program, so it is not to be called with the gate held.
    pub(super) fn record_signer(&self, rule: &FirewallRule) -> Result<RuleSigner> {
        let path = Path::new(&rule.target_value);
        let check = self.signatures.verify(path);
        let _gate = self.hold_gate();
        let signer = signer_to_record(&self.still_valid(path, check));
        if signer != RuleSigner::Unchecked {
            self.store.record_rule_signer(rule, &signer)?;
        }
        Ok(signer)
    }

    /// The allow rules that matter to the program at `path`, which `finding` is about.
    pub(crate) fn allows_for(&self, path: &str, finding: &Finding) -> Result<ProgramAllows> {
        let path = normalize_target(TargetType::App, path)?;
        let _gate = self.hold_gate();
        let mut allows = ProgramAllows::default();
        for rule in self.family_rules(&app_rule_identity(&path))? {
            if !may_have_signer(&rule) {
                continue;
            }
            let is_here = same_app_path(&rule.target_value, &path);
            let is_held = reason_to_hold(&rule, finding).is_some();
            allows.here += usize::from(is_here);
            allows.held += usize::from(is_held && !is_here);
            allows.of_others += usize::from(is_held);
        }
        Ok(allows)
    }

    /// What `check` found about the program at `path`, unless the program has been replaced
    /// since.
    pub(super) fn still_valid(&self, path: &Path, check: Verification) -> Finding {
        // Only a signer vouches for a program, so only that must not be of an earlier one.
        if matches!(check.finding, Finding::Verified(_))
            && !self.signatures.is_current(path, &check)
        {
            Finding::Unknown(UnknownReason::Changed)
        } else {
            check.finding
        }
    }

    /// Records whom each allow rule on an application was given to, for the rules that do not
    /// say yet: those from before this was recorded, and those whose program could not be read
    /// at the time.
    ///
    /// The program at the rule's own path is taken to be the one the rule was meant for. That
    /// is trust on first use: one that was already replaced goes unnoticed.
    ///
    /// Reads each program, so it can take a while. `stop` is asked before each, and ends it.
    ///
    /// # Errors
    ///
    /// A store failure. The rules already done stay recorded.
    pub fn record_missing_signers(&self, stop: impl Fn() -> bool) -> Result<()> {
        let missing = self
            .store
            .list_application_rules()?
            .into_iter()
            .filter(|rule| may_have_signer(rule) && rule.signer == RuleSigner::Unchecked);
        for rule in missing {
            if stop() {
                break;
            }
            self.record_signer(&rule)?;
        }
        Ok(())
    }
}
