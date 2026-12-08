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
    ///
    /// A row is looked up once: under `key`, and only when it is not there under the
    /// reverse orientation (UDP Recv, or a TCP event that missed Connect).
    pub fn add_attributed_bytes_ref(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        timestamp: u64,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        let (key, entry) = if let Some(entry) = self.entries.get_mut(&key) {
            (key, entry)
        } else {
            let reversed = key.reverse();
            let Some(entry) = self.entries.get_mut(&reversed) else {
                return self.open(key, pid, process, cookie, timestamp);
            };
            (reversed, entry)
        };
        if Self::cookie_contradicts_stored(entry.meta.cookie, cookie) {
            return self.open(key, pid, process, cookie, timestamp);
        }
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
        let generation = Self::next_generation(&mut self.generation);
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
