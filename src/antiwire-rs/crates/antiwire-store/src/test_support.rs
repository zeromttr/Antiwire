use crate::DomainDecision;
#[cfg(test)]
use crate::DomainLookup;
use time::OffsetDateTime;

pub fn test_decision(domain: &str, score: f64) -> DomainDecision {
    let now = OffsetDateTime::now_utc();
    DomainDecision {
        domain: domain.to_owned(),
        model: "test".to_owned(),
        rating_advertising: 0.0,
        rating_tracking: 0.0,
        rating_telemetry: 0.0,
        rating_analytics: 0.0,
        rating_malicious: score,
        rating_fraud: 0.0,
        rating_cryptomining: 0.0,
        rating_tunnel: 0.0,
        verdict: "block".to_owned(),
        top_category: "malicious".to_owned(),
        top_score: score,
        rating_newly_registered: 0.0,
        rating_registry_hold: 0.0,
        rating_hidden_registrant: 0.0,
        rating_abusive_registrar: 0.0,
        scan_tier: "basic".to_owned(),
        first_seen: now,
        updated_at: now,
    }
}

#[cfg(test)]
pub(crate) fn test_lookup(domain: &str) -> DomainLookup {
    DomainLookup {
        domain: domain.to_owned(),
        source: "rdap".to_owned(),
        registrar: None,
        registrar_id: None,
        statuses: Vec::new(),
        nameservers: Vec::new(),
        registered_at: None,
        expires_at: None,
        registry_updated_at: None,
        registrant_name: None,
        registrant_organization: None,
        redacted: false,
        dnssec: None,
        fetched_at: OffsetDateTime::now_utc(),
    }
}
