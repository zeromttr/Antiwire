//! Rule service tests, by operation, over one scriptable fake firewall.

mod concurrency;
mod country;
mod doh;
mod drift;
mod load;
mod private_relay;
mod program_block;
mod retarget;
mod rules;
mod signer;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use antiwire_code_signing::SignatureVerifier;
use antiwire_code_signing::test_support::ScriptedSignatures;
use antiwire_enforce::EnforcementClient;
use antiwire_events::{AlertPublisher, NotificationHub, NotificationSubscription};
use antiwire_policy::{RuleDirection, RuleEngine, TargetType, UserRule, Verdict};
use antiwire_store::Store;
use parking_lot::RwLock;

use super::{NewCountryBlock, NewRule, RuleService};
use crate::program_checks::tests::checks_by;

use antiwire_enforce::test_support::FakeFirewall;

/// A rule service over a temporary store and a started fake firewall.
struct Harness {
    store: Arc<Store>,
    engine: Arc<RwLock<RuleEngine>>,
    firewall: FakeFirewall,
    /// The signatures of the programs that rules are on. A path not in it has no file.
    signatures: Arc<ScriptedSignatures>,
    alerts: NotificationSubscription,
    /// How often the service ran its hook for a changed rule on a domain.
    domain_rule_changes: Arc<AtomicUsize>,
    service: RuleService,
    // Last, so the store closes before its file is removed.
    _file: tempfile::NamedTempFile,
}

fn harness() -> Harness {
    let file = tempfile::NamedTempFile::new().expect("temp");
    let store = Arc::new(Store::open(file.path()).expect("open"));
    let engine = Arc::new(RwLock::new(RuleEngine::new()));
    let firewall = FakeFirewall::default();
    let enforce = EnforcementClient::with_filter(firewall.clone()).expect("enforcement worker");
    enforce.start().expect("start");
    let publisher = AlertPublisher::unsaved(NotificationHub::with_capacity(16), None);
    let alerts = publisher.subscribe();
    let domain_rule_changes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&domain_rule_changes);
    let signatures = Arc::new(ScriptedSignatures::default());
    let service = RuleService::new(
        Arc::clone(&store),
        Arc::clone(&engine),
        enforce,
        publisher,
        checks_by(Arc::clone(&signatures) as Arc<dyn SignatureVerifier>),
    )
    .on_domain_rule_change(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    firewall.forget_events();
    Harness {
        _file: file,
        store,
        engine,
        firewall,
        signatures,
        alerts,
        domain_rule_changes,
        service,
    }
}

impl Harness {
    /// Saves the Private Relay compatibility setting and applies it as a settings change
    /// does.
    fn set_private_relay_compatibility(&self, on: bool) {
        let mut settings = self.store.get_settings().expect("settings");
        settings.private_relay_compatibility = on;
        self.store.update_settings(&settings).expect("save");
        self.service.install_saved_rules().expect("install");
    }

    /// Has the database refuse every later `change` to a saved rule, such as `DELETE`.
    fn refuse(&self, change: &str, when: &str) {
        let fault = rusqlite::Connection::open(self.store.path()).expect("second connection");
        fault
            .execute_batch(&format!(
                "CREATE TRIGGER refuse BEFORE {change} ON firewall_rules WHEN {when}
                 BEGIN SELECT RAISE(ABORT, 'scripted failure'); END;",
            ))
            .expect("install fault");
    }

    /// What the firewall enforces now: each rule's program, network or country.
    fn enforced(&self) -> Vec<String> {
        let target = |rule| match rule {
            UserRule::Simple(rule) => rule.target,
            UserRule::Country(country) => country.code,
            UserRule::Program(block) => block.path,
        };
        self.firewall.rules().into_iter().map(target).collect()
    }

    /// Each call that set or cleared a rule in the firewall.
    fn rule_calls(&self) -> Vec<String> {
        let mut calls = self.firewall.events();
        calls.retain(|call| call.contains(" rule "));
        calls
    }
}

fn saved_targets(h: &Harness) -> Vec<String> {
    h.store
        .list_rules()
        .expect("rules")
        .into_iter()
        .map(|rule| rule.target_value)
        .collect()
}

fn rule(target_type: TargetType, target: &str, verdict: Verdict) -> NewRule {
    NewRule {
        target_type,
        target: target.to_owned(),
        verdict,
        direction: RuleDirection::Both,
    }
}

fn app(path: &str, verdict: Verdict) -> NewRule {
    rule(TargetType::App, path, verdict)
}

fn country(code: &str, networks: &[&str]) -> NewCountryBlock {
    NewCountryBlock {
        code: code.to_owned(),
        networks: networks
            .iter()
            .map(|network| (*network).to_owned())
            .collect(),
        verdict: Verdict::Block,
        direction: RuleDirection::Both,
    }
}
