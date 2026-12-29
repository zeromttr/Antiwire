use std::borrow::Cow;

use super::*;
use crate::Store;
use crate::models::DomainLookup;
use crate::normalize_domain_key;
use crate::test_support::{test_decision, test_lookup};
use antiwire_tuning::{DNS_AI_DECISION_CACHE_CAP, DNS_AI_DECISION_CACHE_TTL};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

#[test]
fn a_late_lookup_cannot_restore_a_deleted_domain_but_a_new_lookup_can() {
    let store = Store::open(":memory:").unwrap();
    for has_decision in [false, true] {
        let row = test_lookup("Example.COM.");
        if has_decision {
            store
                .upsert_domain_decision(&test_decision("example.com", 0.9))
                .unwrap();
        }
        let started = DeletionFence(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        assert!(
            store
                .upsert_domain_lookup(&row, DeletionFence::now())
                .unwrap()
        );
        assert_eq!(
            store
                .delete_domain_decision("EXAMPLE.COM.")
                .unwrap()
                .is_some(),
            has_decision
        );
        assert!(!store.upsert_domain_lookup(&row, started).unwrap());
        assert!(store.get_domain_lookup("example.com").unwrap().is_none());
        assert!(
            store
                .upsert_domain_lookup(&row, DeletionFence::now())
                .unwrap()
        );
        assert!(store.get_domain_lookup("example.com").unwrap().is_some());
    }
}

#[test]
fn advanced_save_drops_only_a_registration_row_deleted_during_the_check() {
    let store = Store::open(":memory:").unwrap();
    let started = DeletionFence(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    store.delete_domain_decision("example.com").unwrap();
    assert!(
        store
            .save_advanced_check(
                &test_decision("sub.example.com", 0.9),
                started,
                Some(&test_lookup("Example.COM."))
            )
            .unwrap()
    );
    assert!(
        store
            .get_domain_decision("sub.example.com")
            .unwrap()
            .is_some()
    );
    assert!(store.get_domain_lookup("example.com").unwrap().is_none());

    // A check that starts after the deletion saves the registration row.
    assert!(
        store
            .save_advanced_check(
                &test_decision("sub.example.com", 0.9),
                DeletionFence::now(),
                Some(&test_lookup("example.com"))
            )
            .unwrap()
    );
    assert!(store.get_domain_lookup("example.com").unwrap().is_some());
}

#[test]
fn advanced_save_is_rejected_when_its_own_domain_was_deleted() {
    let store = Store::open(":memory:").unwrap();
    let started = DeletionFence(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    store.delete_domain_decision("sub.example.com").unwrap();
    assert!(
        !store
            .save_advanced_check(
                &test_decision("sub.example.com", 0.9),
                started,
                Some(&test_lookup("example.com"))
            )
            .unwrap()
    );
    assert!(
        store
            .get_domain_decision("sub.example.com")
            .unwrap()
            .is_none()
    );
    assert!(store.get_domain_lookup("example.com").unwrap().is_none());
}

#[test]
fn failed_lookup_deletion_preserves_the_decision_and_cache() {
    let store = Store::open(":memory:").unwrap();
    store
        .upsert_domain_decision(&test_decision("example.com", 0.9))
        .unwrap();
    store.db.execute_batch("CREATE TRIGGER reject_lookup_delete BEFORE DELETE ON domain_lookups BEGIN SELECT RAISE(ABORT, 'test failure'); END;").unwrap();
    store
        .upsert_domain_lookup(&test_lookup("example.com"), DeletionFence::now())
        .unwrap();
    assert!(store.delete_domain_decision("example.com").is_err());
    assert!(store.cached_domain_decision("example.com").is_some());
    assert!(store.get_domain_decision("example.com").unwrap().is_some());
    assert!(store.get_domain_lookup("example.com").unwrap().is_some());
}

#[test]
fn an_older_classification_does_not_restore_a_deleted_decision() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    let started = DeletionFence(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    store
        .upsert_domain_decision(&test_decision("ads.example", 0.9))
        .unwrap();
    assert!(
        store
            .delete_domain_decision("ads.example")
            .unwrap()
            .is_some()
    );

    let stale = test_decision("ads.example", 0.9);
    assert!(
        !store
            .insert_domain_decision_if_absent(&stale, started)
            .unwrap()
    );
    assert!(
        !store
            .upsert_domain_decision_unless_deleted(&stale, Some(started))
            .unwrap()
    );
    assert!(store.get_domain_decision("ads.example").unwrap().is_none());

    let later = DeletionFence::now();
    assert!(
        store
            .insert_domain_decision_if_absent(&stale, later)
            .unwrap()
    );
    assert!(store.get_domain_decision("ads.example").unwrap().is_some());
}

#[test]
fn an_older_classification_does_not_replace_a_saved_row() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    let started = DeletionFence::now();
    store
        .upsert_domain_decision(&test_decision("ads.example", 0.2))
        .unwrap();
    let mut newer_score = test_decision("ads.example", 0.9);
    newer_score.verdict = "block".to_owned();
    assert!(
        !store
            .insert_domain_decision_if_absent(&newer_score, started)
            .unwrap()
    );
    let kept = store
        .get_domain_decision("ads.example")
        .unwrap()
        .expect("row");
    assert!((kept.rating_malicious - 0.2).abs() < f64::EPSILON);
}

#[test]
fn a_failed_lookup_rolls_back_the_advanced_decision() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    store
        .upsert_domain_decision(&test_decision("ads.example", 0.2))
        .unwrap();
    store
        .db
        .execute("DROP TABLE domain_lookups", rusqlite::params![])
        .unwrap();
    let mut advanced = test_decision("ads.example", 0.9);
    advanced.scan_tier = "advanced".to_owned();
    advanced.verdict = "block".to_owned();
    let now = OffsetDateTime::now_utc();
    let lookup = DomainLookup {
        fetched_at: now,
        ..test_lookup("ads.example")
    };
    assert!(
        store
            .save_advanced_check(&advanced, DeletionFence::now(), Some(&lookup))
            .is_err()
    );
    let tier: String = store
        .db
        .query_row(
            "SELECT scan_tier FROM domain_decisions WHERE domain = ?1",
            rusqlite::params!["ads.example"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tier, "basic");
    let cached = store.cached_domain_decision("ads.example").unwrap();
    assert_eq!(cached.scan_tier, "basic");
    assert!((cached.rating_malicious - 0.2).abs() < f64::EPSILON);
}

#[test]
fn an_advanced_check_writes_a_lookup_row_only_when_given_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    let mut advanced = test_decision("example.com", 0.0);
    advanced.scan_tier = "advanced".to_owned();
    let lookup = DomainLookup {
        registrar: Some("Reserved".to_owned()),
        registrar_id: Some("376".to_owned()),
        dnssec: Some(true),
        ..test_lookup("example.com")
    };

    assert!(
        store
            .save_advanced_check(&advanced, DeletionFence::now(), None)
            .unwrap()
    );
    assert!(store.get_domain_lookup("example.com").unwrap().is_none());

    assert!(
        store
            .save_advanced_check(&advanced, DeletionFence::now(), Some(&lookup))
            .unwrap()
    );
    assert_eq!(
        store
            .get_domain_lookup("example.com")
            .unwrap()
            .unwrap()
            .registrar_id
            .as_deref(),
        Some("376")
    );
}

#[test]
fn canonical_decision_keys_borrow_lowercase_input() {
    for name in ["example.com", " example.com. "] {
        assert!(matches!(
            normalize_domain_key(name).unwrap(),
            Cow::Borrowed("example.com")
        ));
    }
    assert_eq!(
        normalize_domain_key(" ExAmple.COM. ").unwrap(),
        "example.com"
    );
    assert!(normalize_domain_key(" . ").is_err());
}

#[test]
fn saved_decision_is_resident_and_write_through() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    assert!(store.cached_domain_decision("Example.COM.").is_none());
    store
        .upsert_domain_decision(&test_decision("Example.COM.", 0.8))
        .unwrap();
    let first = store.cached_domain_decision("example.com").unwrap();
    assert!((first.rating_malicious - 0.8).abs() < f64::EPSILON);
    store
        .upsert_domain_decision(&test_decision("example.com", 0.2))
        .unwrap();
    let updated = store.cached_domain_decision("EXAMPLE.com.").unwrap();
    assert!((updated.rating_malicious - 0.2).abs() < f64::EPSILON);
    assert_eq!(updated.first_seen, first.first_seen);
    let projected = store.project_normalized_decision("example.com", |row| row.rating_malicious);
    assert_eq!(
        projected.decision,
        ResidentDecision::Saved(updated.rating_malicious)
    );
}

#[test]
fn a_read_that_finds_no_decision_is_remembered_until_one_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    assert_eq!(
        store.resident_domain_decision("New.Example.").decision,
        ResidentDecision::Unknown,
        "nothing is known before SQLite is read"
    );
    assert!(store.get_domain_decision("new.example").unwrap().is_none());
    assert_eq!(
        store.resident_domain_decision("New.Example.").decision,
        ResidentDecision::NotSaved
    );
    assert!(store.cached_domain_decision("new.example").is_none());

    store
        .upsert_domain_decision(&test_decision("new.example", 0.4))
        .unwrap();
    assert!(store.cached_domain_decision("new.example").is_some());
    assert!(matches!(
        store.resident_domain_decision("new.example").decision,
        ResidentDecision::Saved(_)
    ));
}

#[test]
fn a_remembered_absence_is_answered_without_reading_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    assert!(
        store
            .get_domain_decision("absent.example")
            .unwrap()
            .is_none()
    );

    // A read would now fail, so only memory can answer.
    store
        .db
        .execute_batch("ALTER TABLE domain_decisions RENAME TO hidden_decisions;")
        .unwrap();
    assert!(
        store
            .get_domain_decision("Absent.Example.")
            .expect("answered from memory")
            .is_none()
    );
    assert!(store.get_domain_decision("other.example").is_err());
}

#[test]
fn every_way_of_saving_replaces_a_remembered_absence() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    let absent = |domain: &str| {
        assert!(store.get_domain_decision(domain).unwrap().is_none());
        assert_eq!(
            store.resident_domain_decision(domain).decision,
            ResidentDecision::NotSaved
        );
    };
    let saved = |domain: &str| {
        assert!(
            matches!(
                store.resident_domain_decision(domain).decision,
                ResidentDecision::Saved(_)
            ),
            "{domain}"
        );
    };

    absent("upsert.example");
    store
        .upsert_domain_decision(&test_decision("upsert.example", 0.4))
        .unwrap();
    saved("upsert.example");

    absent("insert.example");
    assert!(
        store
            .insert_domain_decision_if_absent(
                &test_decision("insert.example", 0.4),
                DeletionFence::now()
            )
            .unwrap()
    );
    saved("insert.example");

    absent("advanced.example");
    assert!(
        store
            .save_advanced_check(
                &test_decision("advanced.example", 0.4),
                DeletionFence::now(),
                None
            )
            .unwrap()
    );
    saved("advanced.example");
}

#[test]
fn a_deleted_decision_is_not_remembered_either_way() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    store
        .upsert_domain_decision(&test_decision("gone.example", 0.4))
        .unwrap();
    store.delete_domain_decision("gone.example").unwrap();
    assert_eq!(
        store.resident_domain_decision("gone.example").decision,
        ResidentDecision::Unknown
    );

    assert!(
        store
            .get_domain_decision("never.example")
            .unwrap()
            .is_none()
    );
    store.delete_domain_decision("never.example").unwrap();
    assert_eq!(
        store.resident_domain_decision("never.example").decision,
        ResidentDecision::Unknown
    );
}

#[test]
fn a_remembered_absence_expires_and_sees_another_handles_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("decisions.db");
    let first = Store::open(&path).unwrap();
    assert!(first.get_domain_decision("late.example").unwrap().is_none());
    Store::open(&path)
        .unwrap()
        .upsert_domain_decision(&test_decision("late.example", 0.8))
        .unwrap();
    assert_eq!(
        first.resident_domain_decision("late.example").decision,
        ResidentDecision::NotSaved,
        "another process's write is not seen before the entry expires"
    );

    first.age_resident_decision("late.example", DNS_AI_DECISION_CACHE_TTL);
    assert_eq!(
        first.resident_domain_decision("late.example").decision,
        ResidentDecision::Unknown
    );
    assert!(first.get_domain_decision("late.example").unwrap().is_some());
    assert!(matches!(
        first.resident_domain_decision("late.example").decision,
        ResidentDecision::Saved(_)
    ));
}

#[test]
fn an_entry_near_the_end_of_its_residency_is_due_a_refresh() {
    let ttl = DNS_AI_DECISION_CACHE_TTL;
    let lead = antiwire_tuning::DNS_AI_DECISION_REFRESH_LEAD;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    store
        .upsert_domain_decision(&test_decision("saved.example", 0.4))
        .unwrap();
    assert!(
        store
            .get_domain_decision("absent.example")
            .unwrap()
            .is_none()
    );

    for domain in ["saved.example", "absent.example"] {
        assert!(
            !store.resident_domain_decision(domain).refresh_due,
            "{domain} was just read"
        );
        let lead_starts = ttl.saturating_sub(lead);
        store.age_resident_decision(domain, lead_starts.saturating_sub(Duration::from_secs(1)));
        assert!(!store.resident_domain_decision(domain).refresh_due);
        store.age_resident_decision(domain, lead_starts + Duration::from_secs(1));
        let aging = store.resident_domain_decision(domain);
        assert!(aging.refresh_due, "{domain} is inside the lead");
        assert_ne!(
            aging.decision,
            ResidentDecision::Unknown,
            "{domain} is still decided from memory"
        );
    }
}

#[test]
fn a_reload_reads_sqlite_again_and_restarts_the_residency() {
    let ttl = DNS_AI_DECISION_CACHE_TTL;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("decisions.db");
    let first = Store::open(&path).unwrap();
    first
        .upsert_domain_decision(&test_decision("changed.example", 0.8))
        .unwrap();
    assert!(first.get_domain_decision("new.example").unwrap().is_none());
    // Another process changes one decision and saves the other.
    let second = Store::open(&path).unwrap();
    second
        .upsert_domain_decision(&test_decision("changed.example", 0.2))
        .unwrap();
    second
        .upsert_domain_decision(&test_decision("new.example", 0.6))
        .unwrap();
    for domain in ["changed.example", "new.example"] {
        first.age_resident_decision(domain, ttl.saturating_sub(Duration::from_secs(1)));
    }

    let reloaded = first.reload_domain_decision("Changed.Example.").unwrap();
    assert!((reloaded.unwrap().rating_malicious - 0.2).abs() < f64::EPSILON);
    assert!(
        first
            .reload_domain_decision("new.example")
            .unwrap()
            .is_some()
    );
    for domain in ["changed.example", "new.example"] {
        let resident = first.resident_domain_decision(domain);
        assert!(matches!(resident.decision, ResidentDecision::Saved(_)));
        assert!(!resident.refresh_due, "{domain} starts a new residency");
    }

    assert!(
        first
            .reload_domain_decision("none.example")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        first.resident_domain_decision("none.example").decision,
        ResidentDecision::NotSaved
    );
}

#[test]
fn clearing_residents_preserves_deletion_guards() {
    let cache = DecisionCache::new();
    cache.insert(test_decision("saved.example", 0.5));
    cache.insert_not_saved("absent.example");
    cache.mark_deleted("deleted.example");
    cache.clear();
    assert_eq!(cache.resident("saved.example"), Resident::UNKNOWN);
    assert_eq!(cache.resident("absent.example"), Resident::UNKNOWN);
    assert!(cache.deleted_at.contains_key("deleted.example"));
}

#[test]
fn never_classified_names_do_not_evict_saved_decisions() {
    let cache = DecisionCache::new();
    cache.insert(test_decision("kept.example", 0.5));
    for index in 0..=DNS_AI_DECISION_CACHE_CAP {
        cache.insert_not_saved(&format!("absent-{index}.example"));
    }
    cache.not_saved.run_pending_tasks();
    assert!(cache.resident("kept.example").decision.saved().is_some());
    assert_eq!(
        cache.resident("absent-0.example").decision,
        ResidentDecision::Unknown,
        "the oldest absence was evicted"
    );
    assert_eq!(
        cache.resident("absent-1.example").decision,
        ResidentDecision::NotSaved
    );
}

#[test]
fn expired_entry_reload_sees_another_handle_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("decisions.db");
    let first = Store::open(&path).unwrap();
    first
        .upsert_domain_decision(&test_decision("shared.example", 0.8))
        .unwrap();
    let second = Store::open(&path).unwrap();
    second
        .upsert_domain_decision(&test_decision("shared.example", 0.2))
        .unwrap();
    assert!(
        (first
            .cached_domain_decision("shared.example")
            .unwrap()
            .rating_malicious
            - 0.8)
            .abs()
            < f64::EPSILON
    );
    first.age_resident_decision("shared.example", DNS_AI_DECISION_CACHE_TTL);
    assert!(first.cached_domain_decision("shared.example").is_none());
    assert!(
        (first
            .get_domain_decision("shared.example")
            .unwrap()
            .unwrap()
            .rating_malicious
            - 0.2)
            .abs()
            < f64::EPSILON
    );
}

#[test]
fn cache_evicts_least_recently_used_decision() {
    let cache = DecisionCache::new();
    for index in 0..DNS_AI_DECISION_CACHE_CAP {
        cache.insert(test_decision(&format!("domain-{index}.example"), 0.5));
    }
    cache.saved.run_pending_tasks();
    assert!(
        cache
            .resident("domain-0.example")
            .decision
            .saved()
            .is_some()
    );
    cache.saved.run_pending_tasks();
    cache.insert(test_decision("extra.example", 0.5));
    cache.saved.run_pending_tasks();
    assert!(
        cache
            .resident("domain-1.example")
            .decision
            .saved()
            .is_none()
    );
    assert!(
        cache
            .resident("domain-0.example")
            .decision
            .saved()
            .is_some()
    );
}
