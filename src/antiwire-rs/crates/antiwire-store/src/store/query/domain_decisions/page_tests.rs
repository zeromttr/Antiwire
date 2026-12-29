use super::*;
use crate::models::{DomainDecisionPage, DomainDecisionQuery, DomainDecisionVerdictFilter};
use crate::test_support::{test_decision, test_lookup};
use time::OffsetDateTime;

fn saved(store: &Store, domain: &str, verdict: &str, updated_unix: i64) {
    let updated_at = OffsetDateTime::from_unix_timestamp(updated_unix).unwrap();
    store
        .upsert_domain_decision(&DomainDecision {
            verdict: verdict.to_owned(),
            top_category: if verdict.is_empty() { "" } else { "malicious" }.to_owned(),
            first_seen: updated_at,
            updated_at,
            ..test_decision(domain, 0.9)
        })
        .unwrap();
}

fn seeded() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("decisions.db")).unwrap();
    saved(&store, "ads.example", "block", 1_700_000_300);
    saved(&store, "metrics.example", "record", 1_700_000_200);
    saved(&store, "clean.example", "", 1_700_000_100);
    saved(&store, "under_score.test", "record", 1_700_000_000);
    (dir, store)
}

fn domains(page: &DomainDecisionPage) -> Vec<&str> {
    page.decisions
        .iter()
        .map(|row| row.domain.as_str())
        .collect()
}

#[test]
fn lists_newest_first_with_verdict_counts() {
    let (_dir, store) = seeded();
    let page = store
        .query_domain_decisions(&DomainDecisionQuery::default())
        .unwrap();
    assert_eq!(
        domains(&page),
        [
            "ads.example",
            "metrics.example",
            "clean.example",
            "under_score.test"
        ]
    );
    assert_eq!(page.total_count, 4);
    assert_eq!(
        (page.block_count, page.record_count, page.clean_count),
        (1, 2, 1)
    );
}

#[test]
fn verdict_filter_narrows_rows_but_not_verdict_counts() {
    let (_dir, store) = seeded();
    for (verdict, expected) in [
        (DomainDecisionVerdictFilter::Block, vec!["ads.example"]),
        (
            DomainDecisionVerdictFilter::Record,
            vec!["metrics.example", "under_score.test"],
        ),
        (DomainDecisionVerdictFilter::Clean, vec!["clean.example"]),
    ] {
        let page = store
            .query_domain_decisions(&DomainDecisionQuery {
                verdict,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(domains(&page), expected, "{verdict:?}");
        assert_eq!(page.total_count, expected.len() as u64);
        assert_eq!(page.block_count + page.record_count + page.clean_count, 4);
    }
}

#[test]
fn search_matches_substrings_and_treats_like_wildcards_literally() {
    let (_dir, store) = seeded();
    let search = |text: &str| {
        store
            .query_domain_decisions(&DomainDecisionQuery {
                search_query: Some(text.to_owned()),
                ..Default::default()
            })
            .unwrap()
    };
    let page = search("  METRICS ");
    assert_eq!(domains(&page), ["metrics.example"]);
    assert_eq!(
        (page.block_count, page.record_count, page.clean_count),
        (0, 1, 0)
    );
    assert_eq!(domains(&search("_")), ["under_score.test"]);
    assert_eq!(search("%").decisions, []);
    assert_eq!(search("").total_count, 4);
}

#[test]
fn pages_with_limit_and_offset() {
    let (_dir, store) = seeded();
    let page = store
        .query_domain_decisions(&DomainDecisionQuery {
            limit: 2,
            offset: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(domains(&page), ["metrics.example", "clean.example"]);
    assert_eq!(page.total_count, 4);
}

fn cleared(domain: &str, top_score: f64) -> OutcomeRevision<'_> {
    OutcomeRevision {
        domain,
        verdict: "",
        top_category: "",
        top_score,
    }
}

#[test]
fn revising_a_verdict_keeps_scores_timestamps_and_the_cache() {
    let (_dir, store) = seeded();
    let before = store
        .get_domain_decision("ads.example")
        .unwrap()
        .expect("seeded row");
    assert!(store.cached_domain_decision("ads.example").is_some());

    assert_eq!(
        store
            .revise_domain_decision_outcomes(&[cleared("ads.example", before.top_score)])
            .unwrap(),
        1
    );
    let after = store
        .cached_domain_decision("ads.example")
        .expect("cache keeps the revised row");
    assert_eq!(after.verdict, "");
    assert_eq!(after.top_category, "");
    assert_eq!(
        after.rating_malicious.to_bits(),
        before.rating_malicious.to_bits()
    );
    assert_eq!(after.first_seen, before.first_seen);
    assert_eq!(after.updated_at, before.updated_at);

    let stored = store
        .get_domain_decision("ads.example")
        .unwrap()
        .expect("row");
    assert_eq!(stored.verdict, "");
    assert_eq!(stored.updated_at, before.updated_at);

    assert_eq!(
        store
            .revise_domain_decision_outcomes(&[
                cleared("ads.example", before.top_score),
                cleared("missing.example", 0.0),
            ])
            .unwrap(),
        0,
        "a row that already has the verdict, and one that is gone, do not change"
    );
}

#[test]
fn legacy_security_fraud_category_reads_as_fraud() {
    let (_dir, store) = seeded();
    let updated_at = OffsetDateTime::from_unix_timestamp(1_700_000_400).unwrap();
    store
        .upsert_domain_decision(&DomainDecision {
            rating_fraud: 0.91,
            verdict: "record".to_owned(),
            top_category: "security_fraud".to_owned(),
            top_score: 0.91,
            first_seen: updated_at,
            updated_at,
            ..test_decision("lookalike.example", 0.0)
        })
        .unwrap();

    let loaded = store
        .get_domain_decision("lookalike.example")
        .unwrap()
        .expect("row");
    assert_eq!(loaded.top_category, "fraud");
}

#[test]
fn deleting_a_decision_removes_the_row_and_the_cache() {
    let (_dir, store) = seeded();
    assert!(store.get_domain_decision("ads.example").unwrap().is_some());
    assert!(store.cached_domain_decision("ads.example").is_some());

    assert!(
        store
            .delete_domain_decision("ADS.EXAMPLE.")
            .unwrap()
            .is_some()
    );

    assert!(store.cached_domain_decision("ads.example").is_none());
    assert!(store.get_domain_decision("ads.example").unwrap().is_none());
    let page = store
        .query_domain_decisions(&DomainDecisionQuery::default())
        .unwrap();
    assert!(!domains(&page).contains(&"ads.example"));
    assert_eq!(page.total_count, 3);
    assert_eq!(page.block_count, 0);

    assert!(
        store
            .delete_domain_decision("ads.example")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .delete_domain_decision("missing.example")
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_lookup_is_replaced_and_removed_with_the_decision() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("lookups.db")).unwrap();
    assert!(!store.get_settings().unwrap().save_domain_lookups);
    let fetched = OffsetDateTime::UNIX_EPOCH;
    store
        .upsert_domain_lookup(
            &DomainLookup {
                registrar: Some("Reserved".to_owned()),
                registrar_id: Some("376".to_owned()),
                statuses: vec!["ok".to_owned()],
                nameservers: vec!["ns.example".to_owned()],
                registered_at: Some(fetched),
                registrant_organization: Some("IANA".to_owned()),
                dnssec: Some(true),
                fetched_at: fetched,
                ..test_lookup("Example.COM.")
            },
            DeletionFence::now(),
        )
        .unwrap();
    store
        .upsert_domain_lookup(
            &DomainLookup {
                source: "whois".to_owned(),
                redacted: true,
                fetched_at: fetched,
                ..test_lookup("example.com")
            },
            DeletionFence::now(),
        )
        .unwrap();
    let saved = store.get_domain_lookup("example.com").unwrap().unwrap();
    assert_eq!(saved.source, "whois");
    assert!(saved.redacted);
    assert!(store.delete_domain_decision("missing.example").is_ok());
    store
        .upsert_domain_lookup(
            &DomainLookup {
                fetched_at: fetched,
                ..test_lookup("missing.example")
            },
            DeletionFence::now(),
        )
        .unwrap();
    assert!(
        store
            .delete_domain_decision("missing.example")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_domain_lookup("missing.example")
            .unwrap()
            .is_none()
    );
    assert!(store.get_domain_lookup("example.com").unwrap().is_some());
}
