//! Saved decisions in pages.

use super::super::like_contains_pattern;
use super::rows::{DOMAIN_DECISION_COLUMNS, map_domain_decision};
use crate::error::Result;
use crate::models::{
    DomainDecision, DomainDecisionPage, DomainDecisionQuery, DomainDecisionVerdictFilter,
};
use crate::store::Store;

const DEFAULT_DECISION_PAGE_SIZE: usize = 100;

const MAX_DECISION_PAGE_SIZE: usize = 500;

/// Bound as `?1`: NULL matches every domain.
const DECISION_SEARCH_CLAUSE: &str = "(?1 IS NULL OR domain LIKE ?1 ESCAPE '\\')";

impl DomainDecisionVerdictFilter {
    const fn sql_clause(self) -> &'static str {
        match self {
            Self::All => "1 = 1",
            Self::Block => "verdict = 'block'",
            Self::Record => "verdict = 'record'",
            Self::Clean => "verdict NOT IN ('block', 'record')",
        }
    }
}

impl Store {
    /// Decisions with a domain key strictly after `after_domain`, in key order.
    ///
    /// Pass `""` to start at the first row. Used to recompute verdicts without
    /// loading the whole table at once.
    pub fn list_domain_decisions_after(
        &self,
        after_domain: &str,
        limit: usize,
    ) -> Result<Vec<DomainDecision>> {
        let limit = i64::try_from(limit.clamp(1, MAX_DECISION_PAGE_SIZE)).unwrap_or(i64::MAX);
        self.db.query_map(
            &format!(
                "SELECT {DOMAIN_DECISION_COLUMNS}
                 FROM domain_decisions WHERE domain > ?1 ORDER BY domain LIMIT ?2"
            ),
            rusqlite::params![after_domain, limit],
            map_domain_decision,
        )
    }

    /// Returns one page of saved decisions, most recently updated first.
    ///
    /// A `limit` of 0 selects the default page size; larger requests are capped.
    pub fn query_domain_decisions(
        &self,
        query: &DomainDecisionQuery,
    ) -> Result<DomainDecisionPage> {
        let limit = match query.limit {
            0 => DEFAULT_DECISION_PAGE_SIZE,
            limit => limit.min(MAX_DECISION_PAGE_SIZE),
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset = i64::try_from(query.offset).unwrap_or(i64::MAX);
        let pattern = query
            .search_query
            .as_deref()
            .map(str::trim)
            .filter(|search| !search.is_empty())
            .map(like_contains_pattern);

        let counts_sql = format!(
            "SELECT
                    COALESCE(SUM(verdict = 'block'), 0),
                    COALESCE(SUM(verdict = 'record'), 0),
                    COALESCE(SUM(verdict NOT IN ('block', 'record')), 0)
                 FROM domain_decisions WHERE {DECISION_SEARCH_CLAUSE}"
        );
        let page_sql = format!(
            "SELECT {DOMAIN_DECISION_COLUMNS}
             FROM domain_decisions
             WHERE {DECISION_SEARCH_CLAUSE} AND {}
             ORDER BY updated_at DESC, domain ASC
             LIMIT ?2 OFFSET ?3",
            query.verdict.sql_clause()
        );
        // One snapshot, so the counts describe the page they come with.
        let ((block_count, record_count, clean_count), decisions) =
            self.db.read_snapshot(|tx| {
                let counts = tx.prepare_cached(&counts_sql)?.query_row(
                    rusqlite::params![pattern],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )?;
                let decisions = tx
                    .prepare_cached(&page_sql)?
                    .query_map(
                        rusqlite::params![pattern, limit, offset],
                        map_domain_decision,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok((counts, decisions))
            })?;
        let [block_count, record_count, clean_count] =
            [block_count, record_count, clean_count].map(|count| u64::try_from(count).unwrap_or(0));
        let total_count = match query.verdict {
            DomainDecisionVerdictFilter::All => block_count + record_count + clean_count,
            DomainDecisionVerdictFilter::Block => block_count,
            DomainDecisionVerdictFilter::Record => record_count,
            DomainDecisionVerdictFilter::Clean => clean_count,
        };

        Ok(DomainDecisionPage {
            decisions,
            total_count,
            block_count,
            record_count,
            clean_count,
        })
    }
}
