//! Flow opens, closes, and replacement when a socket cookie proves tuple reuse.

use super::attribution::Named;
use super::{ClosedUdpSocket, FlowEntry, FlowTable, UpsertOutcome};
use crate::{
    FlowKey, FlowMeta, FlowRecord, Owner, ProcessIdentity, Protocol, SocketCookie, Timestamp,
    UnknownCause, start_keys_agree,
};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::time::Instant;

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
        process_at: impl FnOnce(Instant) -> Option<&'a ProcessIdentity>,
        unknown: UnknownCause,
        cookie: Option<SocketCookie>,
        timestamp: Timestamp,
    ) -> UpsertOutcome {
        let named = |opened| Named::of(pid, process_at(opened), unknown);
        self.upsert(key, named, cookie, timestamp, true)
    }

    /// Records a byte observation and applies any PID/process attribution it carries,
    /// borrowing the process identity from an attribution cache. The table keeps no byte
    /// totals: the observation refreshes the row, or opens it at `timestamp` as an
    /// unattributed row if lifecycle arrived out of order.
    ///
    /// Unlike [`FlowTable::open`], refreshing a row leaves the time it opened alone. A
    /// contradicting cookie splits the old identity, and the observation belongs to the
    /// replacement. Inferred opens adopt the cookie.
    pub fn add_attributed_bytes_ref<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(Instant) -> Option<&'a ProcessIdentity>,
        unknown: UnknownCause,
        timestamp: Timestamp,
        cookie: Option<SocketCookie>,
    ) -> UpsertOutcome {
        let named = |opened| Named::of(pid, process_at(opened), unknown);
        self.upsert(key, named, cookie, timestamp, false)
    }

    /// Refreshes the row at `key`: owner and cookie when they improve, and an earlier open
    /// time when `refresh_open`. A row `cookie` contradicts (a missing cookie never does) is
    /// superseded: a new row opens at `timestamp` in its place, as it does for an untracked
    /// `key`. The owner is the one `named` gives for when the row it lands on opened.
    fn upsert<'a>(
        &mut self,
        key: FlowKey,
        named: impl FnOnce(Instant) -> Named<'a>,
        cookie: Option<SocketCookie>,
        timestamp: Timestamp,
        refresh_open: bool,
    ) -> UpsertOutcome {
        let superseded = match self.entries.entry(key) {
            Entry::Occupied(occupied)
                if occupied
                    .get()
                    .cookie
                    .zip(cookie)
                    .is_some_and(|(stored, incoming)| stored.contradicts(incoming)) =>
            {
                Some(occupied.remove().record(key))
            }
            Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                entry.last_event = entry.last_event.max(timestamp.at);
                if refresh_open && timestamp.at < entry.meta.opened.at {
                    entry.meta.opened = timestamp;
                }
                // A flow with a start key is named for it alone.
                let owner_changed = entry.start_key == 0
                    && Self::take_owner(
                        &mut entry.meta.owner,
                        named(entry.meta.opened.at),
                        self.counters,
                    );
                if Self::should_upgrade_cookie(entry.cookie, cookie) {
                    entry.cookie = cookie;
                }
                let generation = Self::next_generation(&mut self.generation);
                entry.generation = generation;
                self.record_access(key, generation);
                return UpsertOutcome {
                    key,
                    inserted: false,
                    attribution_changed: owner_changed,
                    evicted: None,
                    superseded: None,
                };
            }
            Entry::Vacant(_) => None,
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
                    owner: named(timestamp.at).owner(),
                    opened: timestamp,
                },
                cookie,
                last_event: timestamp.at,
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
            evicted,
            superseded,
        }
    }

    /// Applies an owner, and the socket's cookie when it is known, learned from a side
    /// channel to an already-tracked flow.
    ///
    /// Unlike [`FlowTable::open`] this never inserts: a cookie source that enumerates the
    /// whole system socket table must not start tracking flows the lifecycle source never
    /// reported. Returns `None` when `key` is untracked. The process is the one `process_at`
    /// gives for when the row opened, as for [`FlowTable::open`].
    pub fn learn_cookie<'a>(
        &mut self,
        key: FlowKey,
        pid: u32,
        process_at: impl FnOnce(Instant) -> Option<&'a ProcessIdentity>,
        unknown: UnknownCause,
        cookie: Option<SocketCookie>,
        timestamp: Timestamp,
    ) -> Option<UpsertOutcome> {
        // `pid` matters most when the cookie contradicts the row's: the replacement row would
        // otherwise start unattributed even though the caller knows who owns the new socket.
        self.entries
            .contains_key(&key)
            .then(|| self.open(key, pid, process_at, unknown, cookie, timestamp))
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
                    && let Some(stored) = entry.cookie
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
    /// process, and with no event more than [`ClosedUdpSocket::LAST_DATAGRAM_WITHIN`] after it
    /// closed. A flow with a later one is a later socket's of the process, on the same
    /// addresses. A flow no process was named for is the socket's too, unless processes
    /// shared its port.
    pub fn close_udp_sockets(&mut self, closed: &[ClosedUdpSocket]) -> Vec<FlowRecord> {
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
                        && entry.last_event
                            <= socket.closed_at + ClosedUdpSocket::LAST_DATAGRAM_WITHIN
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

    /// The flows of `protocol` with no event since `since`, in key order.
    #[must_use]
    pub fn idle(&self, protocol: Protocol, since: Instant) -> Vec<FlowKey> {
        let mut keys: Vec<FlowKey> = self
            .entries
            .iter()
            .filter(|(key, entry)| key.protocol == protocol && entry.last_event <= since)
            .map(|(key, _)| *key)
            .collect();
        keys.sort_unstable();
        keys
    }

    /// The flow at `key` was found open at `at`, though no event said so.
    pub fn still_open(&mut self, key: &FlowKey, at: Instant) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_event = entry.last_event.max(at);
        }
    }

    /// Marks the flow at `key` as finishing: its connection is no longer established, and
    /// its socket is still open. The flow stays in the table and keeps taking bytes until
    /// [`FlowTable::close`].
    ///
    /// Returns true the first time, and false for a flow that is untracked or already
    /// finishing, so a caller reports the change once.
    pub fn finish(&mut self, key: &FlowKey) -> bool {
        self.entries
            .get_mut(key)
            .is_some_and(|entry| !std::mem::replace(&mut entry.finishing, true))
    }

    /// Whether the flow at `key` is finishing ([`FlowTable::finish`]).
    #[must_use]
    pub fn is_finishing(&self, key: &FlowKey) -> bool {
        self.entries.get(key).is_some_and(|entry| entry.finishing)
    }

    /// When the flow at `key` opened.
    #[must_use]
    pub fn opened(&self, key: &FlowKey) -> Option<Instant> {
        self.entries.get(key).map(|entry| entry.meta.opened.at)
    }

    /// Removes and returns a terminal record for a flow.
    pub fn close(&mut self, key: &FlowKey) -> Option<FlowRecord> {
        self.shared.remove(key);
        self.entries.remove(key).map(|entry| entry.record(*key))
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
