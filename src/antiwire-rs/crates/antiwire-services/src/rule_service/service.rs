//! The `RuleService` handle and the gate every rule change holds.

use std::sync::Arc;

use antiwire_code_signing::SignatureVerifier;
use antiwire_enforce::EnforcementClient;
use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_policy::{RuleEngine, RuleTargetKind};
use antiwire_store::{FirewallRule, Store, StoreError};
use parking_lot::{Mutex, MutexGuard, RwLock};
use tokio_util::sync::CancellationToken;

use super::error::{Result, RuleServiceError};
use crate::bounded_verifier::BoundedVerifier;

/// Owns the user's firewall rules: what is saved, what the policy engine
/// evaluates, and what the native firewall enforces, kept in agreement. Also
/// keeps the firewall's `DoH` block as the settings ask.
pub struct RuleService {
    pub(super) store: Arc<Store>,
    pub(super) engine: Arc<RwLock<RuleEngine>>,
    pub(super) enforce: EnforcementClient,
    pub(super) alerts: AlertPublisher,
    pub(super) health: Mutex<super::load::Health>,
    /// Tells who signed the program a rule is on.
    pub(super) signatures: Arc<dyn SignatureVerifier>,
    /// Held for the whole of every change and every listing. A change spans
    /// the store, the engine, and the firewall, each with its own lock;
    /// without this, two changes could interleave between them, and a
    /// listing could show a row whose change is about to be undone.
    gate: Mutex<()>,
    /// Run after a rule on a domain is added or removed; see
    /// [`Self::on_domain_rule_change`].
    domain_rule_changed: Box<dyn Fn() + Send + Sync>,
}

impl RuleService {
    pub(super) fn rule_by_id(&self, id: i32) -> Result<Option<FirewallRule>> {
        match self.store.get_rule(id) {
            Ok(rule) => Ok(Some(rule)),
            Err(StoreError::RuleNotFound(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn rule_by_target(
        &self,
        kind: RuleTargetKind,
        target: &str,
    ) -> Result<Option<FirewallRule>> {
        Ok(self
            .store
            .list_rules()?
            .into_iter()
            .find(|rule| rule.target_type == kind && rule.target_value == target))
    }

    #[must_use]
    pub fn new(
        store: Arc<Store>,
        engine: Arc<RwLock<RuleEngine>>,
        enforce: EnforcementClient,
        alerts: AlertPublisher,
    ) -> Self {
        Self {
            store,
            engine,
            enforce,
            alerts,
            health: Mutex::default(),
            // Not cut short at shutdown: a rule whose program was not checked stays behind.
            signatures: Arc::new(BoundedVerifier::new(CancellationToken::new())),
            gate: Mutex::new(()),
            domain_rule_changed: Box::new(|| {}),
        }
    }

    /// Has `hook` run after every rule on a domain that is added or removed, once the
    /// change is in effect and the gate is released.
    ///
    /// Such a change alters the answer to names the operating system may already have
    /// cached, so the daemon passes the resolver's cache flush. A service without a hook,
    /// as in tests, changes nothing outside itself.
    #[must_use]
    pub fn on_domain_rule_change(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.domain_rule_changed = Box::new(hook);
        self
    }

    /// Has `signatures` tell who signed a program, in place of the operating system.
    #[cfg(test)]
    pub(crate) fn with_signatures(mut self, signatures: Arc<dyn SignatureVerifier>) -> Self {
        self.signatures = signatures;
        self
    }

    pub(super) fn domain_rule_changed(&self) {
        (self.domain_rule_changed)();
    }

    /// Refuses a new rule the firewall would have to enforce while the settings keep the
    /// firewall off, so the rule is not saved as if it were in effect.
    ///
    /// # Errors
    ///
    /// [`RuleServiceError::Invalid`] under Private Relay compatibility, and a store
    /// failure reading the settings.
    pub(super) fn require_packet_rules(&self) -> Result<()> {
        if self.store.get_settings()?.uses_packet_rules() {
            return Ok(());
        }
        Err(RuleServiceError::invalid(
            "rules on addresses, applications and countries are off while Private Relay \
             compatibility is on; only rules on domains are in effect",
        ))
    }

    /// Whether this host can block a program at all.
    pub(crate) fn supports_application_rules(&self) -> Result<bool> {
        Ok(self.enforce.supports_application_rules()?)
    }

    pub(crate) fn persistence_requires_restart(&self) -> Result<bool> {
        Ok(self.enforce.persistence_requires_restart()?)
    }

    /// Holds the gate for one change. When the change ends, any firewall rule
    /// the backend found modified outside Antiwire is reported.
    pub(super) fn begin_change(&self) -> ChangeGuard<'_> {
        ChangeGuard {
            service: self,
            _gate: self.gate.lock(),
        }
    }

    /// Holds the gate for what changes no rule in effect, such as a read, so it never sees a
    /// change halfway through.
    pub(super) fn hold_gate(&self) -> MutexGuard<'_, ()> {
        self.gate.lock()
    }

    /// Reports rules the backend found renamed or edited outside Antiwire.
    ///
    /// Such a rule stops being recognisable as ours, so the backend skips it
    /// rather than failing every later change. Without this the user would
    /// not know a rule they rely on quietly stopped being enforced. Each name
    /// is reported once.
    fn report_drift(&self) {
        let drifted = match self.enforce.take_drift() {
            Ok(drifted) => drifted,
            Err(error) => {
                tracing::warn!(%error, "could not read firewall rule drift");
                return;
            }
        };
        if drifted.is_empty() {
            return;
        }
        tracing::warn!(
            count = drifted.len(),
            rules = ?drifted,
            "firewall rules were modified outside antiwire and are no longer managed"
        );
        let message = match drifted.as_slice() {
            [only] => format!(
                "\"{only}\" was changed outside Antiwire and is no longer managed. \
                 Review the native firewall and the saved rule."
            ),
            many => format!(
                "{} firewall rules were changed outside Antiwire and are no longer managed. \
                 Review the native firewall and the saved rules.",
                many.len()
            ),
        };
        self.alerts.publish(Alert::new(
            AlertKind::FirewallRuleDrift,
            Severity::Warning,
            "Firewall rule modified outside Antiwire",
            message,
        ));
    }
}

/// Proof that the caller holds the rule service's gate for a change.
pub(super) struct ChangeGuard<'a> {
    pub(super) service: &'a RuleService,
    _gate: MutexGuard<'a, ()>,
}

impl Drop for ChangeGuard<'_> {
    fn drop(&mut self) {
        // Every change talks to the firewall, which is where drift surfaces.
        self.service.report_drift();
    }
}
