//! Domain ratings, the decisions made from them, and registration records.

use time::OffsetDateTime;

/// `TypeSafe` ratings and the applied decision for one classified domain.
///
/// One row per domain: `first_seen` is the original classification time and
/// `updated_at` the most recent. `rating_*` are the raw probabilities (0.0-1.0).
/// `verdict` is `block`, `record`, or empty when no category met its threshold;
/// `top_category` / `top_score` identify the category that drove it.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainDecision {
    pub domain: String,
    pub model: String,
    pub rating_advertising: f64,
    pub rating_tracking: f64,
    pub rating_telemetry: f64,
    pub rating_analytics: f64,
    pub rating_malicious: f64,
    pub rating_fraud: f64,
    pub rating_cryptomining: f64,
    pub rating_tunnel: f64,
    pub rating_newly_registered: f64,
    pub rating_registry_hold: f64,
    pub rating_hidden_registrant: f64,
    pub rating_abusive_registrar: f64,
    pub verdict: String,
    pub top_category: String,
    pub top_score: f64,
    /// `basic` or `advanced`; advanced scans are not implemented yet.
    pub scan_tier: String,
    pub first_seen: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Official registration record saved for one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLookup {
    pub domain: String,
    pub source: String,
    pub registrar: Option<String>,
    pub registrar_id: Option<String>,
    pub statuses: Vec<String>,
    pub nameservers: Vec<String>,
    pub registered_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub registry_updated_at: Option<OffsetDateTime>,
    pub registrant_name: Option<String>,
    pub registrant_organization: Option<String>,
    pub redacted: bool,
    pub dnssec: Option<bool>,
    pub fetched_at: OffsetDateTime,
}

/// Which saved decisions [`crate::Store::query_domain_decisions`] returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DomainDecisionVerdictFilter {
    #[default]
    All,
    Block,
    Record,
    /// Classified domains where no category met its threshold.
    Clean,
}

/// One page of saved decisions, newest `updated_at` first.
#[derive(Debug, Clone, Default)]
pub struct DomainDecisionQuery {
    pub limit: usize,
    pub offset: usize,
    pub verdict: DomainDecisionVerdictFilter,
    /// Case-insensitive substring match on the domain.
    pub search_query: Option<String>,
}

/// Decisions matching a [`DomainDecisionQuery`].
///
/// `total_count` honors every filter. The per-verdict counts honor the search
/// but ignore the verdict filter, so a UI can label each verdict choice.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainDecisionPage {
    pub decisions: Vec<DomainDecision>,
    pub total_count: u64,
    pub block_count: u64,
    pub record_count: u64,
    pub clean_count: u64,
}

pub(crate) fn default_scan_tier() -> String {
    "basic".to_owned()
}

/// Coerces a stored scan tier to `basic` or `advanced`, defaulting to `basic`.
pub(crate) fn normalize_scan_tier(tier: &str) -> String {
    if tier == "advanced" {
        "advanced".to_owned()
    } else {
        default_scan_tier()
    }
}
