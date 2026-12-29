//! Connection log queries: per-connection upserts, attribution, filtering, paging.

mod filter;
mod page;
mod summaries;
mod write;

pub(in crate::store) use write::ConnTriple;

#[cfg(test)]
mod tests;
