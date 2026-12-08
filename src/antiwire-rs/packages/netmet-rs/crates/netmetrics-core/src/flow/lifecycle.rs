//! Flow opens, closes, and replacement when a socket cookie proves tuple reuse.

use super::{FlowEntry, FlowTable, UpsertOutcome};
use crate::process::started_by;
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
    pub fn open<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(u64) -> Option<&'a ProcessIdentity>,
        cookie: Option<SocketCookie>,
        timestamp: u64,
    ) -> UpsertOutcome {
        self.upsert(key, pid, process_at, cookie, timestamp, true)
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
    pub fn add_attributed_bytes_ref<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(u64) -> Option<&'a ProcessIdentity>,
        timestamp: u64,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        self.upsert(key, pid, process_at, cookie, timestamp, false)
    }

    /// Refreshes the row at `key`, or unless `refresh_open` at its reverse when only that is
    /// tracked: owner, process and cookie when they improve, and an earlier open time when
    /// `refresh_open`. A row `cookie` contradicts (a missing cookie never does) is superseded:
    /// a new row opens at `timestamp` in its place, as it does for an untracked `key`. The
    /// process is the one `process_at` gives for when the row it lands on opened.
    fn upsert<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(u64) -> Option<&'a ProcessIdentity>,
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
                if refresh_open {
                    entry.meta.open_ts = entry.meta.open_ts.min(timestamp);
                }
                let process = process_at(entry.meta.open_ts);
                let pid_changed = Self::take_owner(&mut entry.meta, pid);
                let process_changed = Self::should_update_process(&entry.meta, pid, process);
                let cookie_learned = Self::should_upgrade_cookie(entry.meta.cookie, cookie);
                if process_changed {
                    entry.meta.process = process.cloned();
                }
                if cookie_learned {
                    entry.meta.cookie = cookie;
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
                // Bytes or a close for the reversed tuple of a flow are that flow's, unless
                // the connection stays on this host (see `resolve_existing_key`) or their
                // cookie says they are another socket's, the other end of a connection
                // between two addresses of this host. Those open a row of their own.
                let reversed = key.reverse();
                let routes = !refresh_open
                    && !key.stays_on_host()
                    && self.entries.get(&reversed).is_some_and(|flow| {
                        !flow
                            .meta
                            .cookie
                            .zip(cookie)
                            .is_some_and(|(stored, incoming)| stored.contradicts(incoming))
                    });
                if routes {
                    return self.upsert(reversed, pid, process_at, cookie, timestamp, false);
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
                    // As in `should_update_process`: a process created over a second after
                    // the flow opened is a later holder of the PID, not the flow's owner.
                    process: process_at(timestamp)
                        .filter(|process| started_by(process, timestamp))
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

    /// Applies an owner, and the socket's cookie when it is known, learned from a side
    /// channel to an already-tracked flow.
    ///
    /// Unlike [`FlowTable::open`] this never inserts: a cookie source that enumerates the
    /// whole system socket table must not start tracking flows the lifecycle source never
    /// reported. Returns `None` when `key` is untracked, or when it is tracked only reversed
    /// and the cookie contradicts that flow's: then it is another socket, the other end of a
    /// connection between two addresses of this host. The process is the one `process_at`
    /// gives for when the row opened, as for [`FlowTable::open`].
    pub fn learn_cookie<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(u64) -> Option<&'a ProcessIdentity>,
        cookie: Option<SocketCookie>,
        timestamp: u64,
    ) -> Option<UpsertOutcome> {
        let resolved = self.resolve_existing_key(key);
        let stored = self.entries.get(&resolved)?.meta.cookie;
        let contradicts = stored
            .zip(cookie)
            .is_some_and(|(stored, cookie)| stored.contradicts(cookie));
        if resolved != key && contradicts {
            return None;
        }
        // `pid` matters most when the cookie contradicts: the replacement row would otherwise
        // start unattributed even though the caller knows who owns the new socket.
        Some(self.open(resolved, pid, process_at, cookie, timestamp))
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

    /// When the flow tracked for `key` opened.
    #[must_use]
    pub fn open_ts(&self, key: &FlowKey) -> Option<u64> {
        let key = self.resolve_existing_key(*key);
        self.entries.get(&key).map(|entry| entry.meta.open_ts)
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
