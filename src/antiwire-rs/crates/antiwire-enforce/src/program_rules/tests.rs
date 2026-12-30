use std::sync::{Arc, Mutex};

use antiwire_policy::{ProgramBlock, RuleSnapshot, Verdict};

use super::*;
use crate::test_support::{blocked_app, blocked_ip};

/// What a scripted filter blocks. A test keeps a clone to look at it.
#[derive(Clone, Default)]
pub(crate) struct Scripted(Arc<Mutex<Script>>);

#[derive(Default)]
struct Script {
    blocked: Blocked,
    fails: bool,
    is_away: bool,
    caught_up: usize,
    left_installed: bool,
}

impl Scripted {
    fn state(&self) -> std::sync::MutexGuard<'_, Script> {
        self.0.lock().expect("script")
    }

    pub(crate) fn blocked(&self) -> Vec<(String, Traffic)> {
        self.state().blocked.clone().into_iter().collect()
    }

    /// Whether it ended with its blocks in place.
    pub(crate) fn left_installed(&self) -> bool {
        self.state().left_installed
    }

    /// Rules enforced by this filter, started.
    pub(crate) fn rules(&self) -> ProgramRules {
        ProgramRules {
            filter: Some(Box::new(self.clone())),
            unsupported: None,
            ..ProgramRules::new("test")
        }
    }
}

impl ProgramFilter for Scripted {
    fn is_available(&self) -> bool {
        !self.state().is_away
    }

    fn block_only(&mut self, programs: &Blocked) -> std::result::Result<(), String> {
        let mut state = self.state();
        if state.fails || state.is_away {
            return Err("scripted failure".to_owned());
        }
        state.blocked.clone_from(programs);
        Ok(())
    }

    fn catch_up(&mut self) -> std::result::Result<(), String> {
        self.state().caught_up += 1;
        Ok(())
    }

    fn leave_installed(self: Box<Self>) -> std::result::Result<(), String> {
        self.state().left_installed = true;
        Ok(())
    }
}

fn rule_on(path: &str, verdict: Verdict, direction: RuleDirection) -> ProgramRule {
    let rule = RuleSnapshot {
        verdict,
        direction,
        ..blocked_app(1, path)
    };
    ProgramRule::of(&rule.into()).expect("a rule on a program")
}

fn block(path: &str, direction: RuleDirection) -> ProgramRule {
    rule_on(path, Verdict::Block, direction)
}

#[test]
fn a_rule_on_something_else_is_none_on_a_program() {
    assert_eq!(ProgramRule::of(&blocked_ip(1, "192.0.2.1").into()), None);
    let block = ProgramBlock {
        id: 2,
        path: "/opt/app".to_owned(),
    };
    assert_eq!(
        ProgramRule::of(&block.into()),
        Some(self::block("/opt/app", RuleDirection::Both))
    );
}

#[test]
fn rules_on_one_program_add_up() {
    let filter = Scripted::default();
    let mut rules = filter.rules();
    rules
        .set(1, block("/opt/app", RuleDirection::Outbound))
        .expect("outbound");
    rules
        .set(2, block("/opt/app", RuleDirection::Inbound))
        .expect("inbound");
    assert_eq!(
        filter.blocked(),
        [("/opt/app".to_owned(), RuleDirection::Both.into())]
    );

    // An allow rule lifts no block.
    let allow = rule_on("/opt/app", Verdict::Allow, RuleDirection::Both);
    rules.set(3, allow).expect("allow");
    assert!(rules.clear(1).expect("clear"));
    assert_eq!(
        filter.blocked(),
        [("/opt/app".to_owned(), RuleDirection::Inbound.into())]
    );
    assert!(rules.clear(2).expect("clear"));
    assert_eq!(filter.blocked(), []);
    assert!(!rules.clear(9).expect("no such rule"));
}

#[test]
fn a_change_the_system_refuses_leaves_the_rules_as_they_were() {
    let filter = Scripted::default();
    let mut rules = filter.rules();
    let app = block("/opt/app", RuleDirection::Outbound);
    rules.set(1, app.clone()).expect("block");

    filter.state().fails = true;
    rules
        .set(1, block("/opt/other", RuleDirection::Both))
        .expect_err("refused");
    rules
        .set(2, block("/opt/other", RuleDirection::Both))
        .expect_err("refused");
    rules.clear(1).expect_err("refused");
    assert_eq!(rules.rules, BTreeMap::from([(1, app)]));
}

#[test]
fn a_rule_that_is_gone_from_the_system_is_put_back() {
    let filter = Scripted::default();
    let mut rules = filter.rules();
    rules.check().expect("nothing to do");
    assert_eq!(filter.state().caught_up, 0);
    rules
        .set(1, block("/opt/app", RuleDirection::Both))
        .expect("block");

    let blocked = std::mem::take(&mut filter.state().blocked);
    rules.check().expect("check");
    assert_eq!(filter.state().blocked, blocked);
    assert_eq!(filter.state().caught_up, 1);
}

/// As on macOS, where the user turns the filter on and off.
#[test]
fn rules_wait_for_a_filter_that_is_not_available() {
    let filter = Scripted::default();
    let mut rules = filter.rules();
    for (id, path) in [(1, "/opt/app"), (2, "/opt/other")] {
        rules
            .set(id, block(path, RuleDirection::Both))
            .expect("block");
    }
    assert!(rules.are_supported());

    filter.state().is_away = true;
    filter.state().blocked.clear();
    assert!(!rules.are_supported());
    rules
        .set(3, block("/opt/third", RuleDirection::Both))
        .expect_err("nothing would enforce it");
    rules.check().expect_err("nothing enforces the others");
    assert!(rules.clear(1).expect("one is still taken out"));

    filter.state().is_away = false;
    rules.check().expect("check");
    assert_eq!(
        filter.blocked(),
        [("/opt/other".to_owned(), RuleDirection::Both.into())]
    );
}

#[cfg(unix)]
#[test]
fn a_link_stands_for_the_program_it_leads_to() {
    let directory = tempfile::tempdir().expect("directory");
    let directory = directory.path().canonicalize().expect("its own path");
    let path = |name: &str| directory.join(name).to_str().expect("a path").to_owned();
    for name in ["app-1", "app-2"] {
        std::fs::write(path(name), "").expect("write a program");
    }
    let lead_to = |target: &str| {
        let _ = std::fs::remove_file(path("app"));
        std::os::unix::fs::symlink(target, path("app")).expect("link");
    };

    let filter = Scripted::default();
    let mut rules = filter.rules();
    let blocked = |name: &str| (path(name), RuleDirection::Both.into());
    lead_to("app-1");
    rules
        .set(1, block(&path("app"), RuleDirection::Both))
        .expect("block");
    assert_eq!(filter.blocked(), [blocked("app"), blocked("app-1")]);

    // As when an update brings a new version.
    lead_to("app-2");
    rules.check().expect("check");
    assert_eq!(filter.blocked(), [blocked("app"), blocked("app-2")]);
}

#[test]
fn a_host_that_cannot_block_programs_refuses_every_rule_on_one() {
    let mut rules = ProgramRules {
        unsupported: Some("a reason".to_owned()),
        ..ProgramRules::new("test")
    };
    let error = rules
        .set(1, block("/opt/app", RuleDirection::Both))
        .expect_err("refused")
        .to_string();
    assert!(error.ends_with("a reason"), "{error}");
    rules.check().expect("nothing to check");
    rules.clear_all().expect("nothing to clear");
    rules.stop(true).expect("nothing to stop");
    assert!(!rules.are_supported(), "a stopped one still knows");
}

#[test]
fn blocks_stay_only_when_they_are_to_be_kept() {
    for keep in [false, true] {
        let filter = Scripted::default();
        let mut rules = filter.rules();
        rules.stop(keep).expect("stop");
        assert_eq!(filter.left_installed(), keep);
        assert_eq!(Arc::strong_count(&filter.0), 1, "the filter is dropped");
        assert!(matches!(
            rules.set(1, block("/opt/app", RuleDirection::Both)),
            Err(EnforceError::NotStarted)
        ));
    }
}
