//! Blocking a program that is certainly not by the signer expected, and lifting that again.

use std::path::Path;

use antiwire_code_signing::Verification;
use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_policy::{display_text, same_app_path};
use antiwire_store::{SignatureStatus, SignerBlock, SignerChange, SignerChangeState, StoreError};

use super::SignerChangeService;
use super::alert::MAX_PATH_CHARS;
use crate::rule_service::RuleServiceError;

/// What came of the block that was due for a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Blocking {
    /// Nothing: none was due, or it has to wait.
    Nothing,
    /// The program is blocked from now on.
    Blocked,
    /// The program is not blocked without asking, for this reason.
    Spared(&'static str),
}

impl SignerChangeService {
    /// Whether the program at `path` can be blocked at all.
    pub(super) fn can_block(&self, path: &str) -> bool {
        self.programs.can_block(path)
            && self
                .rules
                .supports_application_rules()
                .inspect_err(|error| tracing::warn!(%error, "could not ask the firewall"))
                .unwrap_or(false)
    }

    /// Whether the program at `path`, found just now, is to be blocked without asking. It is
    /// `certain` that it is not by the signer expected, or not.
    pub(super) fn wants_block(&self, path: &str, certain: bool) -> Result<bool, StoreError> {
        Ok(certain && self.can_block(path) && self.store.get_settings()?.block_signer_change)
    }

    /// Blocks the program of `change`, which `check` was made of, if that is due.
    ///
    /// A block that cannot be made now stays due, and is made when the program next runs.
    pub(super) fn block_if_due(
        &self,
        change: &SignerChange,
        check: &Verification,
    ) -> Result<Blocking, StoreError> {
        if change.block != Some(SignerBlock::Due) || change.state != SignerChangeState::Open {
            return Ok(Blocking::Nothing);
        }
        let settings = self.store.get_settings()?;
        let path = change.app_path.as_str();
        if !settings.block_signer_change
            || !settings.uses_packet_rules()
            || !self.signatures.is_current(Path::new(path), check)
        {
            return Ok(Blocking::Nothing);
        }
        if self.store.is_never_blocked(change.app_id)? {
            return Ok(Blocking::Spared(
                "you chose never to block this application",
            ));
        }
        if let Some(reason) = self.programs.why_spared(path) {
            return Ok(Blocking::Spared(reason));
        }
        match self.rules.block_program(change, SignerBlock::Automatic) {
            Ok(true) => Ok(Blocking::Blocked),
            // The user decided on it in the meantime.
            Ok(false) => Ok(Blocking::Nothing),
            Err(error) => {
                tracing::error!(%error, "could not block a changed program");
                Ok(Blocking::Nothing)
            }
        }
    }

    /// Lifts the block on the program at `path` when it was only made because nobody vouched
    /// for the program, and `check` found the very same file to be as expected.
    ///
    /// Windows may only fetch the root certificate a signature leads to once it is asked about
    /// it. The original coming back in place of another program lifts nothing.
    pub(super) fn lift_if_vindicated(
        &self,
        app_id: i32,
        path: &str,
        check: &Verification,
    ) -> Result<(), StoreError> {
        let blocked = self.store.list_blocked_changes(app_id)?;
        let Some(change) = blocked.into_iter().find(|change| {
            let found = change.found.as_ref().map(|found| found.status);
            same_app_path(&change.app_path, path)
                && change.state == SignerChangeState::Open
                && change.block == Some(SignerBlock::Automatic)
                && found == Some(SignatureStatus::Untrusted)
        }) else {
            return Ok(());
        };
        if change.sha256.is_none()
            || change.sha256 != self.signatures.sha256(Path::new(path), check)
        {
            return Ok(());
        }
        match self.rules.unblock_program(change.id, true) {
            Ok(true) => {
                let path = display_text(path, MAX_PATH_CHARS);
                self.alerts.publish(Alert::new(
                    AlertKind::ApplicationSignerChanged,
                    Severity::Info,
                    "Application No Longer Blocked",
                    format!(
                        "'{path}' is {} after all, so it is not blocked any more.",
                        check.finding
                    ),
                ));
            }
            Ok(false) => {}
            Err(error) => tracing::error!(%error, "could not lift the block on a program"),
        }
        Ok(())
    }

    /// Lifts the blocks on programs of `app_id` that `is_settled` holds for. Tries all of them,
    /// and returns the first failure.
    pub(super) fn lift_blocks(
        &self,
        app_id: i32,
        is_settled: impl Fn(&SignerChange) -> bool,
    ) -> Result<(), RuleServiceError> {
        let blocked = self.store.list_blocked_changes(app_id)?;
        blocked
            .iter()
            .filter(|change| is_settled(change))
            .map(|change| self.rules.unblock_program(change.id, false).map(drop))
            .fold(Ok(()), Result::and)
    }
}
