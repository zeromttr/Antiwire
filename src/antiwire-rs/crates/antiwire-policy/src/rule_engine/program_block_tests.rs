use super::*;
use crate::rule::{RuleDirection, RuleSnapshot, TargetType, UserRule, Verdict};

const PROGRAM: &str = r"C:\Program Files\Contoso\app-2.0\Contoso.exe";

fn block(id: i32, path: &str) -> ProgramBlock {
    ProgramBlock {
        id,
        path: path.to_owned(),
    }
}

fn allow(id: i32, target_type: TargetType, target: &str) -> RuleSnapshot {
    RuleSnapshot::new(id, target_type, target, Verdict::Allow, RuleDirection::Both)
}

#[test]
fn a_blocked_program_is_blocked_whatever_is_allowed() {
    let mut engine = RuleEngine::new();
    engine.upsert_rule(block(1, PROGRAM));
    // Every one is newer, which decides between application rules.
    engine.upsert_rule(allow(2, TargetType::App, PROGRAM));
    engine.upsert_rule(allow(3, TargetType::Dns, "example.com"));
    engine.upsert_rule(allow(4, TargetType::Ip, "203.0.113.4/32"));
    let evaluate = |engine: &RuleEngine| engine.evaluate(PROGRAM, "203.0.113.4", "example.com");

    assert_eq!(evaluate(&engine), Some(Verdict::Block));
    assert_eq!(engine.rule_count(), 3, "it is not one of the listed rules");
    assert_eq!(engine.rule(1), Some(UserRule::Program(block(1, PROGRAM))));

    engine.remove_rule(1);
    assert_eq!(evaluate(&engine), Some(Verdict::Allow));
    assert_eq!(engine.rule(1), None);
}

#[test]
fn a_block_is_on_one_file_only() {
    let mut engine = RuleEngine::new();
    engine.replace_user_rules([block(1, PROGRAM)]);
    for other in [
        // Another version, which a block of the user would carry over to.
        r"C:\Program Files\Contoso\app-3.0\Contoso.exe",
        r"C:\Program Files\Contoso\app-2.0\Contoso.exe::Service",
        "Contoso.exe",
        "",
    ] {
        assert_eq!(engine.evaluate(other, "203.0.113.4", ""), None, "{other}");
    }

    engine.clear_user_rules();
    assert_eq!(engine.evaluate(PROGRAM, "203.0.113.4", ""), None);
}

#[test]
fn a_rule_takes_the_place_of_the_block_with_its_id() {
    let mut engine = RuleEngine::new();
    engine.upsert_rule(block(1, PROGRAM));
    engine.upsert_rule(block(1, r"C:\other.exe"));
    assert_eq!(engine.evaluate(PROGRAM, "", ""), None);
    assert_eq!(
        engine.evaluate(r"C:\other.exe", "", ""),
        Some(Verdict::Block)
    );

    engine.upsert_rule(allow(1, TargetType::App, r"C:\other.exe"));
    assert_eq!(
        engine.evaluate(r"C:\other.exe", "", ""),
        Some(Verdict::Allow)
    );
}
