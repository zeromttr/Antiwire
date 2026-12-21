//! Socket creation timestamps read from the IP Helper owner-module TCP tables.
//!
//! Kernel TCP/IP ETW payloads carry no socket handle, so this is the only Windows source
//! that can tell two sockets sharing one 5-tuple apart. `liCreateTimestamp` is stable for
//! the life of a socket, so re-reading a live connection yields the same cookie and no
//! spurious flow split.
//!
//! UDP owner-module rows describe only a local bind. They still supply PID and a creation
//! timestamp, which is enough to enrich ETW byte events and to close flows when the bind
//! disappears.
//!
//! Timestamp resolution is coarse, so two sockets created on one tuple within a single tick
//! are indistinguishable. That produces a *missed* split rather than a false one.

use netmetrics_core::{CookieSource, FlowKey, SocketCookie, SocketCount, wildcards_covering};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

mod poller;
mod tables;
pub use tables::recent_socket_owners;
#[cfg(test)]
mod tests;

pub(crate) use poller::CookiePoller;
use tables::count_owner_pid_tables;
#[cfg(target_arch = "x86_64")]
pub(crate) use tables::owns_local_endpoint;
pub(crate) use tables::snapshot;
pub(crate) use tables::socket_owner_scan;

/// How long a disappeared owner may still pin a delayed ETW event after process/socket exit.
const CLOSED_OWNER_GRACE: Duration = Duration::from_secs(10);
/// Memory bound on recently closed TCP or UDP owners.
const MAX_CLOSED_OWNERS: usize = 8_192;

/// An established TCP socket paired with the token that identifies it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OwnedSocket {
    /// Connection tuple.
    pub(crate) key: FlowKey,
    /// Owning process.
    pub(crate) pid: u32,
    /// Raw `liCreateTimestamp`, used as the cookie value.
    pub(crate) created: i64,
}

impl OwnedSocket {
    /// Returns the cookie for this socket.
    ///
    /// The raw timestamp is the value: cookies are only ever compared between observations
    /// of the same [`FlowKey`], so folding the tuple in would add nothing.
    pub(crate) fn cookie(self) -> SocketCookie {
        cookie(self.created)
    }
}

/// The cookie of a socket created at `created`, a raw `liCreateTimestamp`.
fn cookie(created: i64) -> SocketCookie {
    SocketCookie {
        value: created.cast_unsigned(),
        source: CookieSource::WindowsCreateTimestamp,
    }
}

/// What a table row's owner leaves behind once the row is gone.
trait Owner: Copy {
    /// The owner a vanished row is remembered by.
    type Gone: Copy;

    /// The owner to remember once this row is gone, or `None` when it names no socket.
    fn gone(self) -> Option<Self::Gone>;

    /// Whether this row is still the socket `gone` describes.
    fn still(self, gone: Self::Gone) -> bool;
}

/// An owner whose row is gone, kept for events that arrive late.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Closed<T> {
    owner: T,
    /// The observation of the poll that no longer listed the row: no later event is its.
    valid_through: i64,
    keep_until: Instant,
}

impl<T> Closed<T> {
    /// Whether an event at `event_time` may belong to this owner, created at `created`.
    fn covers(&self, created: i64, event_time: i64) -> bool {
        created > 0
            && created <= event_time
            && event_time <= self.valid_through
            && Instant::now() <= self.keep_until
    }
}

/// One owner-module table as published for ETW events, which arrive late: the rows of the
/// last poll, and the owners of rows that recent polls no longer listed.
///
/// A live row matches an event only between its creation and the time the table is valid
/// until: about when the poll after the one that read it is published, or later when that
/// poll was skipped because nothing had happened ([`Self::extend`]). A closed owner is kept
/// for [`CLOSED_OWNER_GRACE`], and matches only events up to the observation that no longer
/// listed it, so a delayed ETW payload with PID 0 can still be pinned. A later live owner
/// of a reused key is tried first.
#[derive(Debug)]
struct OwnerTable<K, V: Owner> {
    live: HashMap<K, V>,
    closed: HashMap<K, Closed<V::Gone>>,
    valid_until: AtomicI64,
}

impl<K, V: Owner> Default for OwnerTable<K, V> {
    fn default() -> Self {
        Self {
            live: HashMap::new(),
            closed: HashMap::new(),
            valid_until: AtomicI64::new(0),
        }
    }
}

impl<K: Copy + Eq + Hash, V: Owner> OwnerTable<K, V> {
    /// Whether a live row created at `created` may have sent an event at `event_time`.
    fn covers(&self, created: i64, event_time: i64) -> bool {
        created > 0
            && created <= event_time
            && event_time <= self.valid_until.load(Ordering::Relaxed)
    }

    /// Lets the table answer for `validity` more from `observed`, a time by which nothing
    /// was seen to happen to its sockets since it was read.
    fn extend(&self, observed: i64, validity: Duration) {
        self.valid_until
            .fetch_max(valid_until(observed, validity), Ordering::Relaxed);
    }

    /// Replaces this table's contents with the table that follows `previous`: the rows
    /// `live` of a poll observed no earlier than `valid_through`, at `now`, valid for
    /// `validity` after that.
    ///
    /// An owner `previous` listed live that `live` lists no more is closed by this poll.
    /// The ones `previous` had closed are kept until their grace ends or their key is live
    /// again with the same socket. Past [`MAX_CLOSED_OWNERS`], those whose grace ends first
    /// are dropped.
    fn refresh(
        &mut self,
        previous: &Self,
        live: &HashMap<K, V>,
        valid_through: i64,
        now: Instant,
        validity: Duration,
    ) {
        let reopened = |key: &K, owner: V::Gone| live.get(key).is_some_and(|row| row.still(owner));
        self.closed.clear();
        self.closed.extend(
            previous
                .closed
                .iter()
                .filter(|(key, closed)| now < closed.keep_until && !reopened(key, closed.owner))
                .map(|(key, closed)| (*key, *closed)),
        );
        let keep_until = now.checked_add(CLOSED_OWNER_GRACE).unwrap_or(now);
        for (key, row) in &previous.live {
            if let Some(owner) = row.gone()
                && !reopened(key, owner)
            {
                let closed = Closed {
                    owner,
                    valid_through,
                    keep_until,
                };
                self.closed.insert(*key, closed);
            }
        }
        // Drops the closed owners whose grace ends first, past [`MAX_CLOSED_OWNERS`].
        if self.closed.len() > MAX_CLOSED_OWNERS {
            let mut deadlines: Vec<(Instant, K)> = self
                .closed
                .iter()
                .map(|(key, entry)| (entry.keep_until, *key))
                .collect();
            deadlines.sort_unstable_by_key(|(deadline, _)| *deadline);
            let drop_count = self.closed.len() - MAX_CLOSED_OWNERS;
            for (_, key) in deadlines.into_iter().take(drop_count) {
                self.closed.remove(&key);
            }
        }
        self.live.clone_from(live);
        *self.valid_until.get_mut() = valid_until(valid_through, validity);
    }
}

/// The `FILETIME` (100 ns ticks) until which a table observed at `observed` answers. A close
/// and reuse within `validity` is corrected by the next poll's changed cookie and the
/// consumer's cookie split.
fn valid_until(observed: i64, validity: Duration) -> i64 {
    let ticks = i64::try_from(validity.as_nanos() / 100).unwrap_or(i64::MAX);
    observed.saturating_add(ticks)
}

impl Owner for TcpSeen {
    type Gone = Self;

    fn gone(self) -> Option<Self> {
        (self.created > 0).then_some(self)
    }

    fn still(self, gone: Self) -> bool {
        self.pid == gone.pid && self.created == gone.created
    }
}

/// Full-tuple TCP owners, and the owners of listening ports, published for delayed ETW
/// delivery.
#[derive(Debug, Default)]
pub(crate) struct TcpOwnerSnapshot {
    owners: OwnerTable<FlowKey, TcpSeen>,
    /// Listener owners keyed by local bind, used for inbound connections whose
    /// established 5-tuple is no longer in the platform table.
    listeners: HashMap<(IpAddr, u16), Option<TcpSeen>>,
}

impl TcpOwnerSnapshot {
    pub(crate) fn lookup(&self, key: &FlowKey, event_time: i64) -> Option<OwnedSocket> {
        let owned = |owner: &TcpSeen| OwnedSocket {
            key: *key,
            pid: owner.pid,
            created: owner.created,
        };
        let owners = &self.owners;
        if let Some(owner) = find(&owners.live, key)
            && owners.covers(owner.created, event_time)
        {
            return Some(owned(owner));
        }
        if let Some(closed) = find(&owners.closed, key)
            && closed.covers(closed.owner.created, event_time)
        {
            return Some(owned(&closed.owner));
        }
        // Else the process that owns the local port, bound to the address or to a wildcard
        // that receives it. A listener is weaker evidence than an exact 5-tuple and has no
        // per-connection identity, so the returned owner carries `created == 0` and must
        // never contribute a cookie.
        let (addr, port) = (key.local_addr, key.local_port);
        let listener = self
            .listeners
            .get(&(addr, port))
            .or_else(|| {
                wildcards_covering(addr)
                    .iter()
                    .find_map(|&wildcard| self.listeners.get(&(wildcard, port)))
            })
            .copied()
            .flatten()?;
        owners
            .covers(listener.created, event_time)
            .then_some(OwnedSocket {
                key: *key,
                pid: listener.pid,
                created: 0,
            })
    }

    /// Replaces this snapshot's contents with the one that follows `previous` (see
    /// [`OwnerTable::refresh`]), with `listeners` as its listening ports.
    fn refresh(
        &mut self,
        previous: &Self,
        live: &HashMap<FlowKey, TcpSeen>,
        listeners: &HashMap<(IpAddr, u16), Option<TcpSeen>>,
        valid_through: i64,
        now: Instant,
        validity: Duration,
    ) {
        self.owners
            .refresh(&previous.owners, live, valid_through, now, validity);
        self.listeners.clone_from(listeners);
    }
}

/// The entry for a connection's tuple in either direction.
fn find<'a, T>(map: &'a HashMap<FlowKey, T>, key: &FlowKey) -> Option<&'a T> {
    map.get(key).or_else(|| map.get(&key.reverse()))
}

/// A UDP bind paired with the token that identifies it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OwnedUdpEndpoint {
    /// Bound address, which may be unspecified.
    pub(crate) local_addr: IpAddr,
    /// Bound port.
    pub(crate) local_port: u16,
    /// Owning process.
    pub(crate) pid: u32,
    /// Raw `liCreateTimestamp`.
    pub(crate) created: i64,
}

impl OwnedUdpEndpoint {
    pub(crate) fn cookie(self) -> SocketCookie {
        cookie(self.created)
    }

    pub(crate) fn key(self) -> (IpAddr, u16) {
        (self.local_addr, self.local_port)
    }
}

/// The sockets the table lists on one local bind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpBind {
    /// One socket.
    Unique(OwnedUdpEndpoint),
    /// Several sockets of one process, as the one created first: it names their process,
    /// but not which of them a datagram is.
    OneProcess(OwnedUdpEndpoint),
    /// Sockets of several processes (`SO_REUSEADDR`).
    Ambiguous,
}

impl UdpBind {
    /// These sockets and `other`.
    fn and(self, other: OwnedUdpEndpoint) -> Self {
        match self {
            Self::Unique(endpoint) if endpoint == other => self,
            Self::Unique(endpoint) | Self::OneProcess(endpoint) if endpoint.pid == other.pid => {
                Self::OneProcess(OwnedUdpEndpoint {
                    created: endpoint.created.min(other.created),
                    ..endpoint
                })
            }
            _ => Self::Ambiguous,
        }
    }

    /// The process's first socket, unless several processes share the bind.
    fn endpoint(self) -> Option<OwnedUdpEndpoint> {
        match self {
            Self::Unique(endpoint) | Self::OneProcess(endpoint) => Some(endpoint),
            Self::Ambiguous => None,
        }
    }
}

impl Owner for UdpBind {
    type Gone = Self;

    fn gone(self) -> Option<Self> {
        self.endpoint().map(|_| self)
    }

    fn still(self, gone: Self) -> bool {
        self == gone
    }
}

/// UDP bind owners published for ETW byte observations.
#[derive(Debug, Default)]
pub(crate) struct UdpOwnerSnapshot {
    binds: OwnerTable<(IpAddr, u16), UdpBind>,
}

impl UdpOwnerSnapshot {
    /// The socket bound to `port` at `addr`, or at a wildcard that covers it, for an event
    /// at `event_time`. When several of one process are, it names the process but has
    /// `created == 0`, and must never contribute a cookie.
    pub(crate) fn lookup(
        &self,
        addr: IpAddr,
        port: u16,
        event_time: i64,
    ) -> Option<OwnedUdpEndpoint> {
        match self.bind(addr, port, event_time)? {
            UdpBind::Unique(endpoint) => Some(endpoint),
            UdpBind::OneProcess(endpoint) => Some(OwnedUdpEndpoint {
                created: 0,
                ..endpoint
            }),
            UdpBind::Ambiguous => None,
        }
    }

    /// Whether sockets of several processes were bound to `port` at `addr`, or at a
    /// wildcard that covers it, so that [`Self::lookup`] names no one owner.
    pub(crate) fn is_shared(&self, addr: IpAddr, port: u16, event_time: i64) -> bool {
        self.bind(addr, port, event_time) == Some(UdpBind::Ambiguous)
    }

    /// The bind at `addr`, or else at the first wildcard that covers it and has one.
    fn bind(&self, addr: IpAddr, port: u16, event_time: i64) -> Option<UdpBind> {
        self.lookup_bind(addr, port, event_time).or_else(|| {
            wildcards_covering(addr)
                .iter()
                .find_map(|&wildcard| self.lookup_bind(wildcard, port, event_time))
        })
    }

    /// The bind at exactly `addr`, live or recently closed. An ambiguous live bind ends
    /// the search.
    fn lookup_bind(&self, addr: IpAddr, port: u16, event_time: i64) -> Option<UdpBind> {
        let binds = &self.binds;
        if let Some(live) = binds.live.get(&(addr, port))
            && live
                .endpoint()
                .is_none_or(|endpoint| binds.covers(endpoint.created, event_time))
        {
            return Some(*live);
        }
        let closed = binds.closed.get(&(addr, port))?;
        closed
            .covers(closed.owner.endpoint()?.created, event_time)
            .then_some(closed.owner)
    }
}

/// How long a published TCP count may be reused before RPC walks `OWNER_PID`.
pub(crate) const TCP_COUNT_TTL: Duration = Duration::from_secs(5);

/// The count from the last successful read of the TCP owner table.
#[derive(Clone, Copy, Debug)]
struct CachedTcpCount {
    /// Established TCP connections: owned rows with both ports whose state is established
    /// (`TcpState::is_established`).
    count: u32,
    sampled_at: Instant,
}

static LAST_TCP_COUNT: Mutex<Option<CachedTcpCount>> = Mutex::new(None);

fn store_tcp_socket_count(count: u32) {
    *LAST_TCP_COUNT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedTcpCount {
        count,
        sampled_at: Instant::now(),
    });
}

/// Fresh cache → that count. Stale or missing cache → `OWNER_PID` walker.
/// Walker failure keeps last-known and marks it stale; never sampled and walker
/// failure is unavailable.
pub(crate) fn active_tcp_socket_count() -> SocketCount {
    let cached = *LAST_TCP_COUNT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (count, refresh) = resolve_tcp_socket_count(
        cached,
        Instant::now(),
        TCP_COUNT_TTL,
        count_owner_pid_tables,
    );
    if let Some(count) = refresh {
        store_tcp_socket_count(count);
    }
    count
}

/// Returns `(report, Some(count))` when the cache should be overwritten with a new sample.
///
/// A cached count younger than `ttl` is reported as it is. Otherwise the table is read: a
/// count read is fresh, and a failed read reports the last count known as stale, or none.
fn resolve_tcp_socket_count(
    cached: Option<CachedTcpCount>,
    now: Instant,
    ttl: Duration,
    fresh_read: impl FnOnce() -> Result<u32, String>,
) -> (SocketCount, Option<u32>) {
    if let Some(cached) = cached
        && now.saturating_duration_since(cached.sampled_at) < ttl
    {
        return (SocketCount::fresh(cached.count), None);
    }
    match fresh_read() {
        Ok(count) => (SocketCount::fresh(count), Some(count)),
        Err(_) => (
            cached.map_or(SocketCount::UNAVAILABLE, |cached| {
                SocketCount::stale(cached.count)
            }),
            None,
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TcpSeen {
    pid: u32,
    created: i64,
    /// Whether the connection's state is established (`TcpState::is_established`). Such a
    /// row is opened as a flow by the first poll, and is counted as an active connection.
    established: bool,
}

impl TcpSeen {
    fn cookie(self) -> SocketCookie {
        cookie(self.created)
    }
}

fn insert_tcp_listener(
    map: &mut HashMap<(IpAddr, u16), Option<TcpSeen>>,
    endpoint: (IpAddr, u16),
    owner: TcpSeen,
) {
    if owner.pid == 0 {
        return;
    }
    map.entry(endpoint)
        .and_modify(|existing| {
            if *existing != Some(owner) {
                *existing = None;
            }
        })
        .or_insert(Some(owner));
}

fn insert_udp_bind(map: &mut HashMap<(IpAddr, u16), UdpBind>, endpoint: OwnedUdpEndpoint) {
    map.entry(endpoint.key())
        .and_modify(|existing| *existing = existing.and(endpoint))
        .or_insert(UdpBind::Unique(endpoint));
}
