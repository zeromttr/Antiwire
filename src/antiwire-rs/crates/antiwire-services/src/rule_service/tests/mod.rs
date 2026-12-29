//! Rule service tests, by operation, over one scriptable fake firewall.

mod concurrency;
mod country;
mod drift;
mod load;
mod private_relay;
mod retarget;
mod rules;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use antiwire_enforce::EnforcementClient;
use antiwire_events::{AlertPublisher, NotificationHub, NotificationSubscription};
use antiwire_policy::{EnforcementOp, RuleDirection, RuleEngine, TargetType, Verdict};
use antiwire_store::Store;
use parking_lot::RwLock;

use super::{NewCountryBlock, NewRule, RuleService};

use antiwire_enforce::test_support::FakeFirewall;
/// A rule service over a temporary store and a started fake firewall.
struct Harness {
    store: Arc<Store>,
    engine: Arc<RwLock<RuleEngine>>,
    firewall: FakeFirewall,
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
    let firewall = FakeFirewall::requiring_start(is_add);
    let enforce = EnforcementClient::with_filter(firewall.clone()).expect("enforcement worker");
    enforce.start().expect("start");
    let publisher = AlertPublisher::unsaved(NotificationHub::with_capacity(16), None);
    let alerts = publisher.subscribe();
    let domain_rule_changes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&domain_rule_changes);
    let service = RuleService::new(Arc::clone(&store), Arc::clone(&engine), enforce, publisher)
        .on_domain_rule_change(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });
    firewall.clear();
    Harness {
        _file: file,
        store,
        engine,
        firewall,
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

fn is_add(op: &EnforcementOp) -> bool {
    matches!(
        op,
        EnforcementOp::AddAppRule { .. }
            | EnforcementOp::AddIpRule { .. }
            | EnforcementOp::AddCountryBlock { .. }
    )
}

fn is_country(op: &EnforcementOp) -> bool {
    matches!(
        op,
        EnforcementOp::AddCountryBlock { .. } | EnforcementOp::RemoveCountryBlock { .. }
    )
}
