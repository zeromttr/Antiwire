//! What follows from an application running one of its programs.

use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use time::OffsetDateTime;

use crate::application_history::ApplicationHistoryService;
use crate::rule_service::{HeldAllow, RuleService};
use crate::signer_changes::SignerChangeService;

/// Has the application's rules follow it, its history kept, and its signer compared with the one
/// expected, and tells the user once of what came of that.
pub struct ProgramUseService {
    rules: Arc<RuleService>,
    history: Arc<ApplicationHistoryService>,
    changes: Arc<SignerChangeService>,
    alerts: AlertPublisher,
}

impl ProgramUseService {
    #[must_use]
    pub fn new(
        rules: Arc<RuleService>,
        history: Arc<ApplicationHistoryService>,
        changes: Arc<SignerChangeService>,
        alerts: AlertPublisher,
    ) -> Self {
        Self {
            rules,
            history,
            changes,
            alerts,
        }
    }

    /// Takes in that the application `app_id` ran the program at `path` at `seen_at`. It was
    /// updated to that one when it is `updated_from` another.
    ///
    /// Reads the whole program unless it is one that was checked already, and waits until an
    /// alert is saved, so it is not to be called where traffic is processed. What fails is
    /// logged. It is done the next time the program is seen, except that rules wait for the next
    /// update.
    pub fn record(
        &self,
        app_id: i32,
        path: &str,
        updated_from: Option<&str>,
        seen_at: OffsetDateTime,
    ) {
        // First, so that a block is on the new version as soon as can be.
        let held = updated_from.and_then(|previous| self.move_rules(previous, path));
        let is_told = self
            .history
            .record_use(app_id, path, seen_at)
            .and_then(|check| self.changes.observe(app_id, path, &check, seen_at))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, path, "could not record the use of a program");
                false
            });
        // The alert about another signer says what became of the allow rules as well.
        if let Some((previous, reason)) = updated_from.zip(held)
            && !is_told
        {
            self.alerts.publish(Alert::new(
                AlertKind::ApplicationRulesNotMoved,
                Severity::Warning,
                "Allow Rules Not Applied to a New Version",
                format!(
                    "'{path}' {reason}. The allow rules given to an earlier version, such as \
                     '{previous}', were not moved to it. Review the application's rules if you \
                     trust the new version."
                ),
            ));
        }
    }

    /// Moves the rules on the program at `previous` to the one at `path`, and returns why allow
    /// rules stayed behind, if any did.
    fn move_rules(&self, previous: &str, path: &str) -> Option<HeldAllow> {
        let mut outcome = self
            .rules
            .retarget_app_rules(previous, path)
            .inspect_err(|error| {
                tracing::warn!(
                    %error,
                    previous,
                    path,
                    "failed to re-point application rules after a version move"
                );
            })
            .ok()?;
        if outcome.moved > 0 {
            tracing::info!(
                count = outcome.moved,
                previous,
                path,
                "re-pointed application rules after a version move"
            );
        }
        let count = outcome.held_allows.len();
        // The latest rule is the one that was in effect.
        let reason = outcome.held_allows.pop()?;
        tracing::warn!(
            count,
            previous,
            path,
            "allow rules not moved: the new executable {reason}"
        );
        Some(reason)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use antiwire_code_signing::Finding;
    use time::macros::datetime;

    use super::*;
    use crate::signer_changes::tests::Harness;

    const NOW: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
    const V1: &str = r"c:\apps\app-1.0\app.exe";
    const V2: &str = r"c:\apps\app-2.0\app.exe";

    /// What came of an update from `V1`, which has an allow rule, to `V2`.
    struct Update {
        /// How many allow rules are on the new version.
        allows: usize,
        titles: Vec<String>,
        read: Vec<PathBuf>,
    }

    fn update(from: impl FnOnce(&Harness), to: impl FnOnce(&Harness)) -> Update {
        let app = Harness::new();
        let uses = app.program_use();
        from(&app);
        uses.record(app.app_id, V1, None, NOW);
        app.allow(V1);
        to(&app);
        uses.record(app.app_id, V2, Some(V1), NOW);
        let allows = uses.rules.allows_for(V2, &Finding::Unsigned);
        Update {
            allows: allows.expect("rules").here,
            titles: app.titles(),
            read: app.signatures.take_checked(),
        }
    }

    #[test]
    fn rules_follow_an_update_by_the_same_signer_and_each_version_is_read_once() {
        let update = update(
            |app| app.signatures.put_signed(V1, "Contoso"),
            |app| app.signatures.put_signed(V2, "Contoso"),
        );
        assert_eq!(update.allows, 1);
        assert_eq!(update.titles, [] as [&str; 0]);
        assert_eq!(update.read, [PathBuf::from(V1), PathBuf::from(V2)]);
    }

    #[test]
    fn the_alert_about_another_signer_is_the_only_one() {
        let update = update(
            |app| app.signatures.put_signed(V1, "Contoso"),
            |app| app.signatures.put_signed(V2, "Stranger"),
        );
        assert_eq!(update.allows, 0);
        assert_eq!(
            update.titles,
            ["Application Signed by a Different Publisher"]
        );
        assert_eq!(update.read, [PathBuf::from(V1), PathBuf::from(V2)]);
    }

    #[test]
    fn an_allow_that_stays_behind_is_told_of_where_no_signer_changed() {
        let update = update(
            |app| app.signatures.put(V1, Finding::Unsigned),
            |app| app.signatures.put(V2, Finding::Unsigned),
        );
        assert_eq!(update.allows, 0);
        assert_eq!(update.titles, ["Allow Rules Not Applied to a New Version"]);
    }
}
