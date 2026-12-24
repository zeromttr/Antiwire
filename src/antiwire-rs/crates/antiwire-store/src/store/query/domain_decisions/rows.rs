//! The `domain_decisions` row: its columns, how it is written and how it is read.

use rusqlite::{Connection, OptionalExtension};

use crate::models::{DomainDecision, format_timestamp, normalize_scan_tier};
use crate::store::get_timestamp;

/// The `domain_decisions` columns in the order [`map_domain_decision`] reads
/// them and [`write_decision`] binds them.
macro_rules! decision_columns {
    () => {
        "domain, model, rating_advertising, rating_tracking, rating_telemetry, rating_analytics,
         rating_malicious, rating_fraud, rating_cryptomining, rating_tunnel, verdict, top_category,
         top_score, scan_tier, first_seen, updated_at,
         rating_newly_registered, rating_registry_hold, rating_hidden_registrant,
         rating_abusive_registrar"
    };
}

pub(super) const DOMAIN_DECISION_COLUMNS: &str = decision_columns!();

pub(super) const SELECT_DOMAIN_DECISION: &str = concat!(
    "SELECT ",
    decision_columns!(),
    " FROM domain_decisions WHERE domain = ?1"
);

macro_rules! decision_write {
    ($conflict:literal) => {
        concat!("INSERT INTO domain_decisions (", decision_columns!(),
            ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
             ON CONFLICT(domain) DO ", $conflict, " RETURNING ", decision_columns!())
    };
}

pub(super) const INSERT_DOMAIN_DECISION: &str = decision_write!("NOTHING");

pub(super) const UPSERT_DOMAIN_DECISION: &str = decision_write!(
    "UPDATE SET
        model = excluded.model,
        rating_advertising = excluded.rating_advertising,
        rating_tracking = excluded.rating_tracking,
        rating_telemetry = excluded.rating_telemetry,
        rating_analytics = excluded.rating_analytics,
        rating_malicious = excluded.rating_malicious,
        rating_fraud = excluded.rating_fraud,
        rating_cryptomining = excluded.rating_cryptomining,
        rating_tunnel = excluded.rating_tunnel,
        verdict = excluded.verdict,
        top_category = excluded.top_category,
        top_score = excluded.top_score,
        scan_tier = excluded.scan_tier,
        updated_at = excluded.updated_at,
        rating_newly_registered = excluded.rating_newly_registered,
        rating_registry_hold = excluded.rating_registry_hold,
        rating_hidden_registrant = excluded.rating_hidden_registrant,
        rating_abusive_registrar = excluded.rating_abusive_registrar"
);

/// Writes `decision` under the normalized `domain` with `sql`, one of
/// [`INSERT_DOMAIN_DECISION`] and [`UPSERT_DOMAIN_DECISION`], and returns the
/// row as SQLite saved it: `scan_tier` normalized and an existing
/// `first_seen` kept. `None` when the statement saved nothing.
pub(super) fn write_decision(
    conn: &Connection,
    sql: &str,
    domain: &str,
    decision: &DomainDecision,
) -> rusqlite::Result<Option<DomainDecision>> {
    conn.prepare_cached(sql)?
        .query_row(
            rusqlite::params![
                domain,
                decision.model,
                decision.rating_advertising,
                decision.rating_tracking,
                decision.rating_telemetry,
                decision.rating_analytics,
                decision.rating_malicious,
                decision.rating_fraud,
                decision.rating_cryptomining,
                decision.rating_tunnel,
                decision.verdict,
                decision.top_category,
                decision.top_score,
                normalize_scan_tier(&decision.scan_tier),
                format_timestamp(decision.first_seen),
                format_timestamp(decision.updated_at),
                decision.rating_newly_registered,
                decision.rating_registry_hold,
                decision.rating_hidden_registrant,
                decision.rating_abusive_registrar,
            ],
            map_domain_decision,
        )
        .optional()
}

/// The decisions page knows this category as `fraud`. Rows written before that
/// rename still say `security_fraud`; both names are the same score.
fn canonical_top_category(category: String) -> String {
    if category == "security_fraud" {
        "fraud".to_owned()
    } else {
        category
    }
}

row_mapper!(pub(super) map_domain_decision(row) -> DomainDecision {
    domain: 0, model: 1, rating_advertising: 2, rating_tracking: 3, rating_telemetry: 4,
    rating_analytics: 5, rating_malicious: 6, rating_fraud: 7, rating_cryptomining: 8,
    rating_tunnel: 9, verdict: 10,
    top_category: (canonical_top_category(row.get(11)?)),
    top_score: 12,
    scan_tier: (normalize_scan_tier(&row.get::<_, String>(13)?)),
    first_seen: (get_timestamp(row, 14)?),
    updated_at: (get_timestamp(row, 15)?),
    rating_newly_registered: 16, rating_registry_hold: 17, rating_hidden_registrant: 18,
    rating_abusive_registrar: 19,
});
