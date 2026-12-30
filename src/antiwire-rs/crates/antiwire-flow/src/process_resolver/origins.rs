//! What a connection came from: the program that made it, the script that ran, and the
//! processes that led to it.

use std::sync::Arc;

use antiwire_store::{Origin, OriginParent};
use antiwire_tuning::{MAX_ORIGIN_PARENTS, ORIGIN_CACHE_CAP};
use moka::policy::EvictionPolicy;
use moka::sync::Cache;
use netmetrics::Owner;

use super::launch::Started;
use super::{ProcessIdentities, scripts};
use crate::sanitize;

/// The origins of the processes asked for, by [`ProcessIdentities`].
pub(super) struct Origins {
    known: Cache<ProcessKey, Option<Arc<Origin>>>,
}

/// A process: its PID and creation time, and its program, which it can change on Unix.
type ProcessKey = (u32, u64, String);

impl Origins {
    pub(super) fn new() -> Self {
        Self {
            known: Cache::builder()
                .max_capacity(ORIGIN_CACHE_CAP)
                .eviction_policy(EvictionPolicy::lru())
                .build(),
        }
    }

    /// What `owner` is known to come from, or `None` when nothing but its program is. What may
    /// still be found out is looked for again the next time.
    pub(super) fn origin_of(
        &self,
        identities: &ProcessIdentities,
        owner: &Owner,
    ) -> Option<Arc<Origin>> {
        let Owner::Process(process) = owner else {
            return None;
        };
        let key = (
            process.pid,
            owner.start_ts()?,
            process.identity.executable.clone(),
        );
        if let Some(origin) = self.known.get(&key) {
            return origin;
        }
        let started = Started::new(identities.owners(), process.clone());
        let script = scripts::script_of(&started);
        let is_all = started.is_known() && script.is_ok();
        let script = script.unwrap_or_default();
        let parents = parents(&started, identities);
        let origin = (script.is_some() || !parents.is_empty()).then(|| {
            Arc::new(Origin {
                program: sanitize::trimmed(&process.identity.executable, sanitize::MAX_PATH_CHARS),
                script,
                parents,
            })
        });
        if is_all {
            self.known.insert(key, origin.clone());
        }
        origin
    }
}

/// The processes that led to `process`, the nearest first.
fn parents(process: &Started<'_>, identities: &ProcessIdentities) -> Vec<OriginParent> {
    std::iter::successors(process.parent(), Started::parent)
        .take(MAX_ORIGIN_PARENTS)
        .map(|parent| {
            let app = identities.identity_of(&Owner::from(parent.process().clone()));
            OriginParent {
                // The path of a host process says what it hosts, as its name does.
                path: app.executable().map_or_else(String::new, |_| {
                    sanitize::trimmed(
                        &parent.process().identity.executable,
                        sanitize::MAX_PATH_CHARS,
                    )
                }),
                name: app.name,
                script: scripts::script_of(&parent)
                    .unwrap_or_default()
                    .map_or_else(String::new, |script| script.name),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
