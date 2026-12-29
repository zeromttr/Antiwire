use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::EnforcementClient;
use crate::test_support::blocked_ip;
use firew_rs::RuleFilter;

/// Uses its own native namespace and removes it even if an assertion panics.
/// The observer reads native state independently of the filter's tracking.
pub(super) struct NativeRules {
    observer: Firewall,
    /// Held for its `Drop`. It keeps the packet filter running for `observer`, which outlives
    /// the filter under test.
    _packet_filter: Box<dyn PacketFilter>,
    data_dir: tempfile::TempDir,
}

impl NativeRules {
    pub(super) fn seed() -> (Self, FirewFilter) {
        static NEXT_NAMESPACE: AtomicUsize = AtomicUsize::new(0);
        let prefix = format!(
            "antiwire-stop-test-{}-{}",
            std::process::id(),
            NEXT_NAMESPACE.fetch_add(1, Ordering::Relaxed)
        );
        let open = || {
            Firewall::builder()
                .name_prefix(&prefix)
                .memory_mode(false)
                .build()
                .expect("open isolated native firewall")
        };
        let data_dir = tempfile::tempdir().expect("data directory");
        let mut packet_filter = packet_filter::on_host(data_dir.path());
        packet_filter.hold().expect("start the packet filter");
        let rules = Self {
            observer: open(),
            _packet_filter: packet_filter,
            data_dir,
        };
        let mut filter = FirewFilter::new(packet_filter::on_host(rules.data_dir.path()));
        filter.firewall = Some(open());
        filter
            .remove_all_managed()
            .expect("initialize isolated namespace");
        filter
            .set_rule(&blocked_ip(1, "192.0.2.1").into())
            .expect("install persistent IP block");
        // Windows keeps new DoH blocks in dynamic WFP sessions. Seed the
        // persistent rules an older installation could have left behind.
        #[cfg(windows)]
        for (tag, protocol) in [
            ('t', firew_rs::Protocol::Tcp),
            ('u', firew_rs::Protocol::Udp),
        ] {
            let key = format!("{DOH_KEY_PREFIX}legacy{tag}");
            let rule = Rule::builder(&key, firew_rs::Action::Block, firew_rs::Direction::Outbound)
                .remote_address("192.0.2.2/32".parse().unwrap())
                .protocol(protocol)
                .remote_port(firew_rs::PortRange::single(443).unwrap())
                .build()
                .unwrap();
            filter.replace(&[], vec![(key, rule)]).unwrap();
        }
        #[cfg(not(windows))]
        filter
            .set_doh_block(Some(&DohBlock {
                addresses: vec!["192.0.2.2".to_owned()],
                port: 443,
            }))
            .expect("install resolver-dependent blocks");
        assert!(rules.keys().len() >= 3);
        (rules, filter)
    }

    pub(super) fn keys(&self) -> Vec<String> {
        let mut keys: Vec<_> = self
            .observer
            .list_rules(&RuleFilter::new())
            .expect("read native rules")
            .into_iter()
            .map(|(id, _)| id.key().as_str().to_owned())
            .collect();
        keys.sort();
        keys
    }
}

impl Drop for NativeRules {
    fn drop(&mut self) {
        if let Err(error) = self.observer.remove_all_rules() {
            eprintln!("could not clean up isolated shutdown-test rules: {error}");
            assert!(std::thread::panicking(), "native test cleanup failed");
        }
    }
}

fn cleanup_failure() -> EnforceError {
    firew_rs::Error::new(
        ErrorKind::BackendUnavailable,
        "injected DoH cleanup failure",
    )
    .into()
}

fn assert_cleanup_failure(result: Result<()>) {
    let EnforceError::Firewall(error) = result.expect_err("cleanup failure must reach the caller")
    else {
        panic!("expected the injected firewall error");
    };
    assert_eq!(error.kind(), ErrorKind::BackendUnavailable);
    assert_eq!(error.message(), "injected DoH cleanup failure");
}

#[test]
fn stopping_an_inactive_filter_is_idempotent() {
    let mut filter = FirewFilter::new(packet_filter::on_host(&std::env::temp_dir()));
    filter
        .close(|_| panic!("an inactive filter has nothing to clean up"))
        .expect("already closed");
    filter.stop_keeping_rules().expect("already stopped");
    filter.stop().expect("already stopped");
    assert!(!filter.is_enforcing());
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_failed_cleanup_preserves_rules_on_drop() {
    for partial_cleanup in [false, true] {
        let (rules, mut filter) = NativeRules::seed();
        let mut expected = rules.keys();
        // Inject at the cleanup boundary used by stop_keeping_rules. Exercise
        // both failure before mutation and failure after removing one DoH rule.
        let result = filter.close(|firewall| {
            if partial_cleanup {
                let (id, _) = firewall
                    .list_rules(&RuleFilter::new())?
                    .into_iter()
                    .find(|(id, _)| id.key().as_str().starts_with(DOH_KEY_PREFIX))
                    .expect("DoH rule");
                firewall.remove_rule(&id)?;
                expected.retain(|key| key != id.key().as_str());
            }
            Err(cleanup_failure())
        });
        assert_cleanup_failure(result);
        let detached = !filter.is_enforcing();
        let tracking_cleared = filter.installed.is_empty() && filter.rule_keys.is_empty();
        drop(filter);

        assert_eq!(rules.keys(), expected, "drop must preserve remaining rules");
        assert!(detached, "failed cleanup must still detach the backend");
        assert!(
            tracking_cleared,
            "a detached filter must forget its tracking"
        );
    }
}

/// Injects a failure into the real filter's persistent close path. Ordinary
/// stop and Drop still use the real implementation, including native cleanup.
struct FailingCleanupFilter(FirewFilter);

impl FirewallFilter for FailingCleanupFilter {
    fn start(&mut self) -> Result<()> {
        self.0.start()
    }

    fn stop(&mut self) -> Result<()> {
        self.0.stop()
    }

    fn stop_keeping_rules(&mut self) -> Result<()> {
        self.0.close(|_| Err(cleanup_failure()))
    }

    fn is_enforcing(&self) -> bool {
        self.0.is_enforcing()
    }

    fn set_rule(&mut self, rule: &UserRule) -> Result<()> {
        self.0.set_rule(rule)
    }

    fn clear_rule(&mut self, id: i32) -> Result<()> {
        self.0.clear_rule(id)
    }

    fn set_doh_block(&mut self, block: Option<&DohBlock>) -> Result<()> {
        self.0.set_doh_block(block)
    }
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_failed_cleanup_preserves_rules_on_worker_shutdown() {
    let (rules, filter) = NativeRules::seed();
    let expected = rules.keys();
    let client = EnforcementClient::with_filter(FailingCleanupFilter(filter)).expect("worker");

    assert_cleanup_failure(client.stop_keeping_rules());
    drop(client);

    assert_eq!(
        rules.keys(),
        expected,
        "worker shutdown must preserve rules"
    );
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_persistent_stop_removes_only_resolver_dependent_rules() {
    let (rules, mut filter) = NativeRules::seed();
    let expected: Vec<_> = rules
        .keys()
        .into_iter()
        .filter(|key| !key.starts_with(DOH_KEY_PREFIX))
        .collect();
    // Also find DoH rules recovered from a previous process, which this
    // filter did not install or track.
    filter.installed.clear();
    filter.clear_doh();
    let client = EnforcementClient::with_filter(filter).expect("worker");

    client.stop_keeping_rules().expect("persistent stop");
    assert!(!client.is_enforcing().expect("state"));
    client
        .stop_keeping_rules()
        .expect("repeated persistent stop");
    client.stop().expect("ordinary stop after persistent stop");
    drop(client);

    assert_eq!(rules.keys(), expected);
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_ordinary_stop_and_drop_still_remove_all_rules() {
    for explicit_stop in [false, true] {
        let (rules, mut filter) = NativeRules::seed();
        if explicit_stop {
            filter.stop().expect("ordinary stop");
            assert!(!filter.is_enforcing());
        }
        drop(filter);
        assert_eq!(rules.keys(), [] as [String; 0]);
    }
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_health_restores_externally_deleted_rule_and_leaves_healthy_rules_alone() {
    let (mut rules, mut filter) = NativeRules::seed();
    let before = rules.keys();
    let (id, _) = rules
        .observer
        .list_rules(&RuleFilter::new())
        .unwrap()
        .pop()
        .unwrap();
    rules.observer.remove_rule(&id).unwrap();
    assert_eq!(filter.check_rules().unwrap(), 1);
    assert_eq!(rules.keys(), before);
    assert_eq!(filter.check_rules().unwrap(), 0);
}

/// A packet filter that another program has just stopped.
struct Stopped(bool);

impl PacketFilter for Stopped {
    fn restart_if_stopped(&mut self) -> Result<bool> {
        Ok(std::mem::take(&mut self.0))
    }
}

/// The rules are all still in place then, so nothing but the packet filter shows that they
/// were not enforced.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_health_counts_every_rule_that_a_stopped_packet_filter_did_not_enforce() {
    let (rules, mut filter) = NativeRules::seed();
    filter.packet_filter = Box::new(Stopped(true));
    assert_eq!(filter.check_rules().unwrap(), rules.keys().len());
    assert_eq!(filter.check_rules().unwrap(), 0);
}

/// An application rule keeps its firewall rule when its executable moves, and an address
/// rule gets another one, because its key names the address.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_a_rule_set_again_replaces_what_was_enforced_for_it() {
    let (rules, mut filter) = NativeRules::seed();
    let seeded = rules.keys();

    filter
        .set_rule(&blocked_ip(1, "192.0.2.9").into())
        .expect("move the address rule");
    let moved = rules.keys();
    assert_eq!(moved.len(), seeded.len());
    assert_ne!(moved, seeded);

    #[cfg(windows)]
    {
        use crate::test_support::blocked_app;
        for path in [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\System32\write.exe",
        ] {
            filter
                .set_rule(&blocked_app(2, path).into())
                .expect("application rule");
            let enforced = rules
                .observer
                .list_rules(&RuleFilter::new())
                .expect("read native rules")
                .into_iter()
                .filter_map(|(_, rule)| rule.application_path().map(Path::to_owned))
                .collect::<Vec<_>>();
            assert_eq!(enforced.len(), 1, "{enforced:?}");
            assert!(
                enforced[0].as_os_str().eq_ignore_ascii_case(path),
                "{enforced:?}"
            );
        }
        filter.clear_rule(2).expect("clear the application rule");
    }

    filter.clear_rule(1).expect("clear the address rule");
    filter.clear_rule(1).expect("nothing left to clear");
    assert_eq!(rules.keys().len(), seeded.len() - 1);
}

#[cfg(windows)]
#[test]
#[ignore = "requires Administrator and the Windows Filtering Platform"]
fn live_doh_session_follows_the_resolver_lifetime() {
    let (rules, mut filter) = NativeRules::seed();
    let before = rules.keys();
    let block = DohBlock {
        addresses: vec!["203.0.113.95".into(), "2001:db8::1".into()],
        port: 443,
    };
    filter.set_doh_block(Some(&block)).unwrap();
    filter.set_doh_block(Some(&block)).unwrap();
    assert!(filter.doh.is_some());
    assert_eq!(filter.check_rules().unwrap(), 0);
    assert_eq!(rules.keys(), before, "DoH never changes persistent policy");
    filter.set_doh_block(None).unwrap();
    assert!(filter.doh.is_none());
    filter.set_doh_block(Some(&block)).unwrap();
    filter.stop_keeping_rules().unwrap();
    assert!(filter.doh.is_none());
    assert_eq!(rules.keys().len(), 1);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root and nftables"]
fn live_nftables_checks_the_socket_mark_even_for_root() {
    let (rules, filter) = NativeRules::seed();
    if rules.observer.backend_name() != "nftables" {
        return;
    }
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let target = "192.0.2.2:443";
    assert_eq!(
        socket.send_to(b"x", target).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    netmetrics::dns_divert::exempt_socket(&socket).unwrap();
    socket.send_to(b"x", target).expect("marked root socket");
    drop(filter);
}
