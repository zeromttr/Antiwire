//! Flow opens, closes, and replacement when a socket cookie proves tuple reuse.

use super::attribution::Named;
use super::{ClosedUdpSocket, FlowEntry, FlowTable, UpsertOutcome};
use crate::{
    FlowKey, FlowMeta, FlowRecord, Owner, ProcessIdentity, Protocol, SocketCookie, UnknownCause,
    start_keys_agree,
};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;

impl FlowTable {
    /// Inserts or refreshes an open flow. `unknown` says why the owner is not known when
    /// `pid` is zero.
    ///
    /// When `cookie` contradicts the cookie already stored for `key`, the tuple has been
    /// recycled onto a different socket: the previous row is closed and returned as
    /// [`UpsertOutcome::superseded`], and a new row takes its place.
    pub fn open<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(u64) -> Option<&'a ProcessIdentity>,
        unknown: UnknownCause,
        cookie: Option<SocketCookie>,
        timestamp: u64,
    ) -> UpsertOutcome {
        let named = |open_ts| Named::of(pid, process_at(open_ts), open_ts, unknown);
        self.upsert(key, named, cookie, timestamp, true)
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
        unknown: UnknownCause,
        timestamp: u64,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        let named = |open_ts| Named::of(pid, process_at(open_ts), open_ts, unknown);
        self.upsert(key, named, cookie, timestamp, false)
    }

    /// Refreshes the row at `key`, or unless `refresh_open` at its reverse when only that is
    /// tracked: owner and cookie when they improve, and an earlier open time when
    /// `refresh_open`. A row `cookie` contradicts (a missing cookie never does) is superseded:
    /// a new row opens at `timestamp` in its place, as it does for an untracked `key`. The
    /// owner is the one `named` gives for when the row it lands on opened.
    fn upsert<'a>(
        &mut self,
        key: FlowKey,
        named: impl FnOnce(u64) -> Named<'a>,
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
                entry.last_ts = entry.last_ts.max(timestamp);
                if refresh_open {
                    entry.meta.open_ts = entry.meta.open_ts.min(timestamp);
                }
                // A flow with a start key is named for it alone.
                let owner_changed = entry.start_key == 0
                    && Self::take_owner(
                        &mut entry.meta.owner,
                        named(entry.meta.open_ts),
                        self.counters,
                    );
                let cookie_learned = Self::should_upgrade_cookie(entry.meta.cookie, cookie);
                if cookie_learned {
                    entry.meta.cookie = cookie;
                }
                let generation = Self::next_generation(&mut self.generation);
                entry.generation = generation;
                self.record_access(key, generation);
                return UpsertOutcome {
                    key,
                    inserted: false,
                    attribution_changed: owner_changed,
                    cookie_learned,
                    evicted: None,
                    superseded: None,
                };
            }
            Entry::Vacant(_) => {
                // Bytes or a close for the reversed tuple of a flow are that flow's, unless
                // the key never matches reversed (`FlowKey::may_match_reversed`) or their
                // cookie says they are another socket's, the other end of a connection
                // between two addresses of this host. Those open a row of their own.
                let reversed = key.reverse();
                let routes = !refresh_open
                    && key.may_match_reversed()
                    && self.entries.get(&reversed).is_some_and(|flow| {
                        !flow
                            .meta
                            .cookie
                            .zip(cookie)
                            .is_some_and(|(stored, incoming)| stored.contradicts(incoming))
                    });
                if routes {
                    return self.upsert(reversed, named, cookie, timestamp, false);
                }
                None
            }
        };

        let evicted = self.ensure_capacity();
        let generation = Self::next_generation(&mut self.generation);
        if key.sharer != 0 {
            self.shared.insert(key);
        }
        self.entries.insert(
            key,
            FlowEntry {
                meta: FlowMeta {
                    owner: named(timestamp).owner(),
                    open_ts: timestamp,
                    cookie,
                },
                last_ts: timestamp,
                generation,
                finishing: false,
                start_key: 0,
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
        unknown: UnknownCause,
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
        Some(self.open(resolved, pid, process_at, unknown, cookie, timestamp))
    }

    /// Closes every flow whose local bind matches `protocol`, `local_addr`, and `local_port`.
    ///
    /// An unspecified `local_addr` matches every address it receives for on `local_port`
    /// ([`FlowKey::is_on`]), which is how a wildcard UDP bind disappearing is reported.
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
                if !key.is_on(protocol, local_addr, local_port) {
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

    /// Closes the UDP flows of the sockets in `closed`: on a socket's endpoint, of its
    /// process, and with no event more than `skew_ms`, what the clocks can disagree by, after
    /// it closed. A flow with a later one is a later socket's of the process, on the same
    /// addresses. A flow no process was named for is the socket's too, unless processes
    /// shared its port.
    pub fn close_udp_sockets(
        &mut self,
        closed: &[ClosedUdpSocket],
        skew_ms: u64,
    ) -> Vec<FlowRecord> {
        let mut on_port: HashMap<u16, Vec<&ClosedUdpSocket>> = HashMap::new();
        for socket in closed {
            on_port.entry(socket.local_port).or_default().push(socket);
        }
        let mut keys: Vec<FlowKey> = self
            .entries
            .iter()
            .filter(|(key, entry)| {
                let of = |socket: &&ClosedUdpSocket| {
                    key.is_on(Protocol::Udp, socket.local_addr, socket.local_port)
                        && entry.last_ts <= socket.closed_at.saturating_add(skew_ms)
                        && match &entry.meta.owner {
                            Owner::Kernel | Owner::Unknown(UnknownCause::SharedPort) => false,
                            Owner::Unknown(_) => true,
                            named => {
                                named.pid() == Some(socket.pid)
                                    && start_keys_agree(entry.start_key, socket.start_key)
                            }
                        }
                };
                on_port
                    .get(&key.local_port)
                    .is_some_and(|sockets| sockets.iter().any(of))
            })
            .map(|(key, _)| *key)
            .collect();
        keys.sort_unstable();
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
        self.shared.remove(&key);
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
