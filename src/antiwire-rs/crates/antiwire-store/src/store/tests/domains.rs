use time::macros::datetime;

use super::*;
use crate::models::DomainDecision;
use crate::test_support::test_decision;

#[test]
fn domain_decision_upsert_preserves_first_seen() {
    let (_file, store) = temp_store();
    let first = datetime!(2026-04-01 09:00:00 UTC);
    let later = datetime!(2026-04-02 10:00:00 UTC);

    assert!(
        store
            .get_domain_decision("ads.example.com")
            .expect("get missing")
            .is_none()
    );

    let decision = DomainDecision {
        model: "jev-1.13.0".to_owned(),
        rating_advertising: 0.92,
        rating_tracking: 0.41,
        rating_telemetry: 0.1,
        rating_analytics: 0.2,
        rating_tunnel: 0.05,
        top_category: "advertising".to_owned(),
        top_score: 0.92,
        scan_tier: "advanced".to_owned(),
        first_seen: first,
        updated_at: first,
        ..test_decision("ADS.Example.com", 0.01)
    };
    store
        .upsert_domain_decision(&decision)
        .expect("insert decision");

    let stored = store
        .get_domain_decision("ads.example.com")
        .expect("get decision")
        .expect("decision present");
    assert_eq!(stored.domain, "ads.example.com", "domain key is normalized");
    assert_eq!(stored.model, "jev-1.13.0");
    assert!((stored.rating_advertising - 0.92).abs() < 1e-9);
    assert_eq!(stored.verdict, "block");
    assert_eq!(stored.top_category, "advertising");
    assert_eq!(stored.scan_tier, "advanced");
    assert_eq!(stored.first_seen, first);

    let updated = DomainDecision {
        rating_advertising: 0.3,
        verdict: "record".to_owned(),
        top_category: "tracking".to_owned(),
        top_score: 0.61,
        rating_newly_registered: 0.0,
        rating_registry_hold: 0.0,
        rating_hidden_registrant: 0.0,
        rating_abusive_registrar: 0.0,
        scan_tier: "nonsense".to_owned(),
        updated_at: later,
        ..decision
    };
    store
        .upsert_domain_decision(&updated)
        .expect("update decision");

    let stored = store
        .get_domain_decision("ads.example.com")
        .expect("get updated")
        .expect("decision present");
    assert_eq!(
        stored.first_seen, first,
        "first_seen must survive an update"
    );
    assert_eq!(stored.updated_at, later);
    assert!((stored.rating_advertising - 0.3).abs() < 1e-9);
    assert_eq!(stored.verdict, "record");
    assert_eq!(stored.top_category, "tracking");
    assert_eq!(
        stored.scan_tier, "basic",
        "unknown tier normalizes to basic"
    );

    assert!(
        store.get_domain_decision("   ").is_err(),
        "an empty domain is rejected"
    );
}

#[test]
fn domain_sighting_is_reported_only_once() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-08-10 12:00:00 UTC);
    assert!(
        store
            .record_domain_sighting("Example.COM", now)
            .expect("first")
    );
    assert!(
        !store
            .record_domain_sighting("example.com", now)
            .expect("second")
    );
    assert!(!store.record_domain_sighting("  ", now).expect("blank"));
}
