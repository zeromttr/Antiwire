//! Flow opens, closes, and replacement when a socket cookie proves tuple reuse.

use super::{FlowEntry, FlowTable, UpsertOutcome};
use crate::socket::wildcards_covering;
use crate::{FlowKey, FlowMeta, FlowRecord, ProcessIdentity, Protocol, SocketCookie};
use std::collections::hash_map::Entry;
use std::net::IpAddr;

impl FlowTable {
    /// Inserts or refreshes an open flow.
    ///
    /// When `cookie` contradicts the cookie already stored for `key`, the tuple has been
    /// recycled onto a different socket: the previous row is closed and returned as
    /// [`UpsertOutcome::superseded`], and a new row takes its place.
    pub fn open(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        cookie: Option<SocketCookie>,
        timestamp: u64,
    ) -> UpsertOutcome {
        self.upsert(key, pid, process, cookie, timestamp, true)
    }

    /// Records a byte observation and applies any PID/process attribution it carries,
    /// borrowing the process identity from an attribution cache. The table keeps no byte
    /// totals: the observation refreshes the row, under `key` or else under its reverse
    /// orientation (UDP Recv, or a TCP event that missed Connect), or opens it at
    /// `timestamp` as an unattributed row if lifecycle arrived out of order.
    ///
    /// Unlike [`FlowTable::open`], refreshing a row leaves the time it opened alone. A
    /// contradicting cookie splits the old identity, and the observation belongs to the
    /// replacement. Inferred opens adopt the cookie.
    pub fn add_attributed_bytes_ref(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        timestamp: u64,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        self.upsert(key, pid, process, cookie, timestamp, false)
    }

    /// Refreshes the row at `key`, or unless `refresh_open` at its reverse when only that is
    /// tracked: owner, process and cookie when they improve, and an earlier open time when
    /// `refresh_open`. A row `cookie` contradicts (a missing cookie never does) is superseded:
    /// a new row opens at `timestamp` in its place, as it does for an untracked `key`.
    fn upsert(
        &mut self,
        key: FlowKey,
        pid: u32,
        process: Option<&ProcessIdentity>,
        cookie: Option<SocketCookie>,
        timestamp: u64,
        refresh_open: bool,
    ) -> UpsertOutcome {
        let superseded = match self.entries.entry(key) {
            Entry::Occupied(occupied)
                if occupied
                    .get()
                    .meta
                    .cookie
                    .zip(cookie)
                    .is_some_and(|(stored, incoming)| stored.contradicts(incoming)) =>
            {
                Some(occupied.remove().record(key))
            }
            Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                let pid_changed = pid != 0 && entry.meta.pid == 0;
                let process_changed = Self::should_update_process(&entry.meta, pid, process);
                let cookie_learned = Self::should_upgrade_cookie(entry.meta.cookie, cookie);
                if pid_changed {
                    entry.meta.pid = pid;
                }
                if process_changed {
                    entry.meta.process = process.cloned();
                }
                if cookie_learned {
                    entry.meta.cookie = cookie;
                }
                if refresh_open {
                    entry.meta.open_ts = entry.meta.open_ts.min(timestamp);
                }
                let generation = Self::next_generation(&mut self.generation);
                entry.generation = generation;
                self.record_access(key, generation);
                return UpsertOutcome {
                    key,
                    inserted: false,
                    attribution_changed: pid_changed || process_changed,
                    cookie_learned,
                    evicted: None,
                    superseded: None,
                };
            }
            Entry::Vacant(_) => {
                if !refresh_open && self.entries.contains_key(&key.reverse()) {
                    return self.upsert(key.reverse(), pid, process, cookie, timestamp, false);
                }
                None
            }
        };

        let evicted = self.ensure_capacity();
        let generation = Self::next_generation(&mut self.generation);
        self.entries.insert(
            key,
            FlowEntry {
                meta: FlowMeta {
                    pid,
                    // As in `should_update_process`: a process created after the flow
                    // opened is a later holder of the PID, not the flow's owner.
                    process: process
                        .filter(|process| process.start_ts <= timestamp)
                        .cloned(),
                    open_ts: timestamp,
                    cookie,
                },
                generation,
                finishing: false,
            },
        );
        self.record_access(key, generation);
        UpsertOutcome {
            key,
            inserted: true,
            attribution_changed: false,
            cookie_learned: false,
            evicted,
            superseded,
        }
    }

    /// Applies a cookie learned from a side channel to an already-tracked flow.
    ///
    /// Unlike [`FlowTable::open`] this never inserts: a cookie source that enumerates the
    /// whole system socket table must not start tracking flows the lifecycle source never
    /// reported. Returns `None` when `key` is untracked.
    pub fn learn_cookie(
        &mut self,
        key: FlowKey,
        pid: u32,
        cookie: SocketCookie,
        timestamp: u64,
    ) -> Option<UpsertOutcome> {
        let key = self.resolve_existing_key(key);
        // `pid` matters most when the cookie contradicts: the replacement row would otherwise
        // start unattributed even though the caller knows who owns the new socket.
        self.entries
            .contains_key(&key)
            .then(|| self.open(key, pid, None, Some(cookie), timestamp))
    }

    /// Closes every flow whose local bind matches `protocol`, `local_addr`, and `local_port`.
    ///
    /// An unspecified `local_addr` matches every address it receives for on `local_port`,
    /// which is how a wildcard UDP bind disappearing is reported: `0.0.0.0` every IPv4
    /// address, and `::` every address, since a dual-stack socket bound to it carries IPv4
    /// as well.
    pub fn close_local_endpoint(
        &mut self,
        protocol: Protocol,
        local_addr: IpAddr,
        local_port: u16,
        cookie: Option<SocketCookie>,
    ) -> Vec<FlowRecord> {
        let keys: Vec<FlowKey> = self
            .entries
            .iter()
            .filter_map(|(key, entry)| {
                let bind_matches = key.protocol == protocol
                    && key.local_port == local_port
                    && (key.local_addr == local_addr
                        || (local_addr.is_unspecified()
                            && wildcards_covering(key.local_addr).contains(&local_addr)));
                if !bind_matches {
                    return None;
                }
                if let Some(vanished) = cookie
                    && let Some(stored) = entry.meta.cookie
                    && stored.contradicts(vanished)
                {
                    return None;
                }
                Some(*key)
            })
            .collect();
        keys.into_iter()
            .filter_map(|key| self.close(&key))
            .collect()
    }

    /// Marks the flow at `key` as finishing: its connection is no longer established, and
    /// its socket is still open. The flow stays in the table and keeps taking bytes until
    /// [`FlowTable::close`].
    ///
    /// Returns the key the flow is tracked under the first time, and `None` for a flow that
    /// is untracked or already finishing, so a caller reports the change once.
    pub fn finish(&mut self, key: &FlowKey) -> Option<FlowKey> {
        let key = self.resolve_existing_key(*key);
        let entry = self.entries.get_mut(&key)?;
        if entry.finishing {
            return None;
        }
        entry.finishing = true;
        Some(key)
    }

    /// Whether the flow tracked at exactly `key` is finishing ([`FlowTable::finish`]).
    #[must_use]
    pub fn is_finishing(&self, key: &FlowKey) -> bool {
        self.entries.get(key).is_some_and(|entry| entry.finishing)
    }

    /// Whether the flow tracked for `key` opened after `timestamp`.
    ///
    /// Something reported for that moment happened to an earlier socket on the same
    /// addresses, not to this flow's: a close delivered after a new socket took them over.
    #[must_use]
    pub fn opened_after(&self, key: &FlowKey, timestamp: u64) -> bool {
        let key = self.resolve_existing_key(*key);
        self.entries
            .get(&key)
            .is_some_and(|entry| entry.meta.open_ts > timestamp)
    }

    /// Removes and returns a terminal record for a flow.
    pub fn close(&mut self, key: &FlowKey) -> Option<FlowRecord> {
        let key = self.resolve_existing_key(*key);
        self.entries.remove(&key).map(|entry| entry.record(key))
    }

    /// Removes every active flow and returns terminal records in deterministic key order.
    #[doc(hidden)]
    pub fn close_all(&mut self) -> Vec<FlowRecord> {
        let mut keys: Vec<_> = self.entries.keys().copied().collect();
        keys.sort_unstable();
        keys.into_iter()
            .filter_map(|key| self.close(&key))
            .collect()
    }
}
