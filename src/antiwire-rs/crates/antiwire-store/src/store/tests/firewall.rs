use std::sync::{Arc, Barrier};

use antiwire_policy::RuleTargetKind;
use time::macros::datetime;

use super::*;
use crate::models::{FirewallRule, RuleSigner, format_timestamp};

#[test]
fn an_unreadable_rule_is_reported_instead_of_guessed() {
    // A damaged action used to read back as a block, which showed and
    // enforced a rule the user never made.
    let (_file, store) = temp_store();
    for (target_type, action) in [("DNS", "BLOCK"), ("DNS", "DENY"), ("PORT", "ALLOW")] {
        store
            .db
            .execute(
                "INSERT INTO firewall_rules (target_type, target_value, action, direction, created_at)
                 VALUES (?1, 'example.com', ?2, 'OUTBOUND', ?3)",
                rusqlite::params![
                    target_type,
                    action,
                    format_timestamp(datetime!(2026-02-01 10:00:00 UTC))
                ],
            )
            .expect("rule row");
    }

    let rules = store.list_rules().expect("rules");
    assert_eq!(rules.len(), 1, "only the readable row is listed");
    assert_eq!(rules[0].target_type, RuleTargetKind::Dns);
    assert!(matches!(
        store.get_rule(rules[0].id + 1),
        Err(StoreError::UnreadableRule { .. })
    ));
}

fn country_rule() -> FirewallRule {
    FirewallRule {
        id: 0,
        target_type: RuleTargetKind::Country,
        target_value: "KP".to_owned(),
        action: antiwire_policy::Verdict::Block,
        direction: antiwire_policy::RuleDirection::Both,
        created_at: datetime!(2026-01-15 12:00:00 UTC),
        signer: RuleSigner::Unchecked,
    }
}

#[test]
fn rule_cidrs_round_trip_in_insertion_order() {
    let (_file, store) = temp_store();
    let cidrs = vec![
        "175.45.176.0/22".to_owned(),
        "210.52.109.0/24".to_owned(),
        "77.94.35.0/24".to_owned(),
    ];
    let id = store
        .insert_rule_with_cidrs(&country_rule(), &cidrs)
        .expect("insert");

    assert_eq!(store.list_rule_cidrs(id).expect("list"), cidrs);
    assert_eq!(
        store.list_all_rule_cidrs().expect("all").get(&id),
        Some(&cidrs)
    );
    assert_eq!(
        store.count_rule_cidrs_by_rule().expect("counts").get(&id),
        Some(&3)
    );
    assert_eq!(store.get_rule(id).expect("rule").target_value, "KP");
}

#[test]
fn deleting_a_rule_cascades_to_its_cidrs() {
    // The cascade depends on `PRAGMA foreign_keys = ON` being set at open,
    // which is easy to lose silently — so assert it rather than assume it.
    let (_file, store) = temp_store();
    let id = store
        .insert_rule_with_cidrs(&country_rule(), &["203.0.113.0/24".to_owned()])
        .expect("insert");
    assert_eq!(store.list_rule_cidrs(id).expect("before").len(), 1);

    store.delete_rule(id).expect("delete");
    assert_eq!(store.list_rule_cidrs(id).expect("after"), [] as [String; 0]);
    assert!(store.list_all_rule_cidrs().expect("all").is_empty());
}

#[test]
fn a_failed_transaction_leaves_no_rule_behind() {
    // `insert_rule_with_cidrs` writes the rule and its networks in one
    // transaction so a failure part-way through cannot persist a rule with
    // a truncated network list. Exercise that rollback directly: forcing a
    // mid-statement SQLite failure is contrived, but the guarantee the
    // caller depends on is that an error anywhere discards the whole write.
    let (_file, store) = temp_store();
    let rule = country_rule();

    let outcome: Result<i32> = store.db.transaction(|tx| {
        tx.execute(
            "INSERT INTO firewall_rules (target_type, target_value, action, direction, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                rule.target_type.as_str(),
                rule.target_value,
                rule.action.as_str(),
                rule.direction.as_str(),
                format_timestamp(rule.created_at),
            ],
        )?;
        let rule_id = row_id_to_i32(tx.last_insert_rowid())?;
        tx.execute(
            "INSERT INTO firewall_rule_cidrs (rule_id, cidr, ordinal) VALUES (?1, ?2, 0)",
            rusqlite::params![rule_id, "203.0.113.0/24"],
        )?;
        Err(StoreError::RuleNotFound(rule_id))
    });

    assert!(outcome.is_err());
    assert_eq!(store.list_rules().expect("rules"), []);
    assert!(store.list_all_rule_cidrs().expect("cidrs").is_empty());
}

#[test]
fn orphaned_cidr_rows_are_refused() {
    // The child table's foreign key is what makes the cascade meaningful;
    // without enforcement, deleting a rule would silently leak its networks.
    let (_file, store) = temp_store();
    assert!(store
        .db
        .execute(
            "INSERT INTO firewall_rule_cidrs (rule_id, cidr, ordinal) VALUES (424242, '10.0.0.0/8', 0)",
            [],
        )
        .is_err());
}

#[test]
fn firewall_rule_crud_round_trip() {
    let (_file, store) = temp_store();
    let created_at = datetime!(2026-01-15 12:00:00 UTC);
    let mut rule = FirewallRule {
        id: 0,
        target_type: RuleTargetKind::Dns,
        target_value: "evil.test".to_owned(),
        action: antiwire_policy::Verdict::Block,
        direction: antiwire_policy::RuleDirection::Both,
        created_at,
        signer: RuleSigner::Unchecked,
    };

    let id = store.insert_rule(&rule).expect("insert rule");
    rule.id = id;

    let loaded = store.get_rule(id).expect("get rule");
    assert_eq!(loaded, rule);

    rule.action = antiwire_policy::Verdict::Allow;
    rule.direction = antiwire_policy::RuleDirection::Inbound;
    rule.signer = RuleSigner::Known("someone".to_owned());
    store.update_rule(&rule).expect("update rule");
    assert_eq!(store.get_rule(id).expect("reload"), rule);

    let all = store.list_rules().expect("list rules");
    assert_eq!(all.len(), 1);

    store.delete_rule(id).expect("delete rule");
    assert!(matches!(
        store.get_rule(id),
        Err(StoreError::RuleNotFound(found)) if found == id
    ));
}

#[test]
fn application_rules_are_listed_in_creation_order_and_exclude_other_types() {
    let (_file, store) = temp_store();
    let first_id = store
        .insert_rule(&FirewallRule {
            id: 0,
            target_type: RuleTargetKind::Application,
            target_value: r"C:\Apps\App-1.0\app.exe".to_owned(),
            action: antiwire_policy::Verdict::Block,
            direction: antiwire_policy::RuleDirection::Both,
            created_at: datetime!(2026-01-15 12:00:00 UTC),
            signer: RuleSigner::Unchecked,
        })
        .expect("first application rule");
    store
        .insert_rule(&FirewallRule {
            id: 0,
            target_type: RuleTargetKind::Application,
            target_value: r"C:\Other\app.exe".to_owned(),
            action: antiwire_policy::Verdict::Allow,
            direction: antiwire_policy::RuleDirection::Both,
            created_at: datetime!(2026-01-16 12:00:00 UTC),
            signer: RuleSigner::Unchecked,
        })
        .expect("second application rule");
    store
        .insert_rule(&country_rule())
        .expect("country rule is not an application");

    let listed = store.list_application_rules().expect("list");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, first_id);
    assert_eq!(listed[0].target_value, r"C:\Apps\App-1.0\app.exe");
    assert_eq!(listed[1].target_value, r"C:\Other\app.exe");
}

#[test]
fn concurrent_rule_inserts_return_their_own_row_ids() {
    const INSERT_COUNT: usize = 16;

    let (_file, store) = temp_store();
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(INSERT_COUNT));
    let mut workers = Vec::with_capacity(INSERT_COUNT);

    for index in 0..INSERT_COUNT {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            let target_value = format!("concurrent-{index}.test");
            let rule = FirewallRule {
                id: 0,
                target_type: RuleTargetKind::Dns,
                target_value: target_value.clone(),
                action: antiwire_policy::Verdict::Block,
                direction: antiwire_policy::RuleDirection::Outbound,
                created_at: datetime!(2026-01-15 12:00:00 UTC),
                signer: RuleSigner::Unchecked,
            };
            barrier.wait();
            let id = store.insert_rule(&rule).expect("insert concurrent rule");
            let stored = store.get_rule(id).expect("load inserted rule");
            assert_eq!(stored.target_value, target_value);
            id
        }));
    }

    let mut ids = workers
        .into_iter()
        .map(|worker| worker.join().expect("join insert worker"))
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), INSERT_COUNT);
}

/// A record of nobody is a record: it must not be filled in later from another file.
#[test]
fn a_rules_signer_is_recorded_once() {
    let (_file, store) = temp_store();
    let known = |name: &str| RuleSigner::Known(name.to_owned());
    for (first, second) in [
        (known("one"), known("two")),
        (RuleSigner::Nobody, known("two")),
    ] {
        let id = store
            .insert_rule(&FirewallRule {
                target_type: RuleTargetKind::Application,
                target_value: "app.exe".to_owned(),
                action: antiwire_policy::Verdict::Allow,
                ..country_rule()
            })
            .expect("insert");
        let rule = store.get_rule(id).expect("rule");
        assert_eq!(rule.signer, RuleSigner::Unchecked);

        assert!(store.record_rule_signer(&rule, &first).expect("first"));
        assert!(!store.record_rule_signer(&rule, &second).expect("second"));
        assert_eq!(store.get_rule(id).expect("rule").signer, first);
    }
}

#[test]
fn a_signer_is_not_recorded_for_a_rule_that_moved_meanwhile() {
    let (_file, store) = temp_store();
    let id = store.insert_rule(&country_rule()).expect("insert");
    let before = store.get_rule(id).expect("rule");
    store
        .update_rule(&FirewallRule {
            target_value: "SY".to_owned(),
            ..before.clone()
        })
        .expect("move");

    assert!(
        !store
            .record_rule_signer(&before, &RuleSigner::Nobody)
            .expect("record")
    );
    assert_eq!(
        store.get_rule(id).expect("rule").signer,
        RuleSigner::Unchecked
    );
}
