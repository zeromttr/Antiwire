//! Byte observations and inferred opens for out-of-order observations.

use super::{FlowTable, UpsertOutcome};
use crate::{FlowKey, ProcessIdentity, SocketCookie};
use std::sync::Arc;

impl FlowTable {
    /// Records a byte observation and applies any PID/process attribution it carries,
    /// borrowing the process identity from an attribution cache. The table keeps no byte
    /// totals: the observation refreshes the row, or opens it at `timestamp` as an
    /// unattributed row if lifecycle arrived out of order.
    ///
    /// Existing rows clone identity strings only when attribution actually changes.
    /// A matching cookie is compared against borrowed metadata and does not take the
    /// replacement path. A contradicting cookie splits the old identity, and the
    /// observation belongs to the replacement. Inferred opens adopt the cookie.
    pub fn add_attributed_bytes_ref(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        timestamp: u64,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        let key = self.resolve_existing_key(key);
        if self.entries.contains_key(&key) {
            if Self::cookie_contradicts_stored(
                self.entries.get(&key).and_then(|entry| entry.meta.cookie),
                cookie,
            ) {
                return self.open(key, pid, process.cloned(), cookie, timestamp);
            }
            return self.add_bytes_to_existing(key, pid, process, cookie);
        }
        self.open(key, pid, process.cloned(), cookie, timestamp)
    }

    fn add_bytes_to_existing(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        let generation = self.next_generation();
        let Some(entry) = self.entries.get_mut(&key) else {
            return UpsertOutcome {
                key,
                inserted: false,
                attribution_changed: false,
                cookie_learned: false,
                evicted: None,
                superseded: None,
            };
        };
        let pid_changed = pid != 0 && entry.meta.pid == 0;
        let process_changed = Self::should_update_process(&entry.meta, pid, process);
        let cookie_learned = Self::should_upgrade_cookie(entry.meta.cookie, cookie);
        if pid_changed || process_changed || cookie_learned {
            let meta = Arc::make_mut(&mut entry.meta);
            if pid_changed {
                meta.pid = pid;
            }
            if process_changed {
                meta.process = process.cloned();
            }
            if cookie_learned {
                meta.cookie = cookie;
            }
        }
        entry.generation = generation;
        self.record_access(key, generation);
        UpsertOutcome {
            key,
            inserted: false,
            attribution_changed: pid_changed || process_changed,
            cookie_learned,
            evicted: None,
            superseded: None,
        }
    }
}
