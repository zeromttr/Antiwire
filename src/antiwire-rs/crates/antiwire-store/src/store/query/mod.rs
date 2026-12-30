//! Query methods on [`Store`](super::Store), grouped by domain.
//!
//! Each file holds one or more inherent `impl Store` blocks; the split is
//! purely organizational. Every module here is a child of `store`, so they
//! all share its private database handle without any visibility changes.

// Keep fields in SELECT order. A column number uses FromSql directly, while
// a parenthesized expression handles conversions at the call site.
macro_rules! row_mapper {
    ($vis:vis $name:ident($row:ident) -> $model:ident { $($field:ident: $value:tt),+ $(,)? }) => {
        $vis fn $name($row: &rusqlite::Row<'_>) -> rusqlite::Result<$model> {
            Ok($model { $($field: row_mapper!(@value $row, $value)),+ })
        }
    };
    (@value $row:ident, ($expr:expr)) => { $expr };
    (@value $row:ident, $column:literal) => { $row.get($column)? };
}

mod activity;
mod alerts;
mod application_signatures;
mod applications;
mod connection_logs;
mod country_statistics;
mod data_syncs;
mod dns;
mod dns_redirect;
pub(crate) mod domain_decisions;
mod firewall;
mod history;
mod network;
mod retention;
mod script_runs;
mod settings;
mod signer_changes;
mod subdomains;

pub use data_syncs::SyncedData;
pub use domain_decisions::{DeletionFence, OutcomeRevision, Resident, ResidentDecision};
pub use subdomains::SeenSubdomain;

/// `value` with LIKE metacharacters escaped for `ESCAPE '\'`.
fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// `%value%` with LIKE metacharacters escaped for `ESCAPE '\'`.
fn like_contains_pattern(value: &str) -> String {
    format!("%{}%", escape_like(value))
}
