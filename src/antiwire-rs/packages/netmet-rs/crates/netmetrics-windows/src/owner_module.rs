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

use crate::filetime::{system_filetime_at, ticks_duration};
use netmetrics_core::{
    CookieSource, FlowKey, PROCESS_CLOCK_SKEW, SocketCookie, SocketCount, wildcards_covering,
};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod poller;
mod tables;
pub use tables::recent_socket_owners;
#[cfg(test)]
pub(crate) mod tests;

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

/// The owner a table row names.
trait Owner: Copy {
    /// The PID and creation time of the row's socket, or of its process's first there, or
    /// `None` when it names no one process, or no time.
    fn socket(self) -> Option<(u32, i64)>;
}

/// An owner whose row is gone, kept for events that arrive late.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Closed<T> {
    owner: T,
    /// When its socket was created ([`Reading::opened`]).
    opened: Option<Instant>,
    /// The observation of the poll that no longer listed the row: no later event is its.
    valid_through: Instant,
    keep_until: Instant,
}

/// When a poll read its table, and what the system clock, by which the rows date their
/// sockets, then was.
#[derive(Clone, Copy, Debug)]
struct Reading {
    /// As the read began. A socket the table does not list was closed by then.
    valid_through: Instant,
    /// Once the rows were read.
    read_at: Instant,
    /// What the system clock gave for `read_at`, as a `FILETIME`.
    dated: i64,
}

impl Reading {
    /// The reading that began at `valid_through` and is over at `read_at`, which is now.
    fn over(valid_through: Instant, read_at: Instant) -> Self {
        Self {
            valid_through,
            read_at,
            dated: system_filetime_at(read_at),
        }
    }

    /// When the socket a row dates `created` was created: as long before the read as that date
    /// is before the read's. The two are of one clock unless it was set in between, and one
    /// set back can leave a date later than the read's: that socket is taken to have been
    /// created by the read. `None` is before any moment an `Instant` can say, and so before
    /// every event.
    fn opened(&self, created: i64) -> Option<Instant> {
        let age = ticks_duration(self.dated.saturating_sub(created));
        self.read_at.checked_sub(age)
    }
}

/// Whether an event at `event_time` may be that of a socket created at `opened` and last
/// known open at `until`, when the event's clock and the table's are at most `skew` apart.
fn may_be_of(opened: Option<Instant>, until: Instant, event_time: Instant, skew: Duration) -> bool {
    opened.is_none_or(|opened| opened <= event_time + skew) && event_time <= until + skew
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
///
/// The creation times come from the system clock, by as coarse a tick as the kernel keeps, so
/// an event no owner matches takes one it misses by no more than [`PROCESS_CLOCK_SKEW`].
#[derive(Debug)]
struct OwnerTable<K, V> {
    live: HashMap<K, V>,
    closed: HashMap<K, Closed<V>>,
    /// The poll that listed `live`, once there was one.
    reading: Option<Reading>,
    /// How long after that poll began the table is valid, in nanoseconds.
    valid_for: AtomicU64,
}

impl<K, V> Default for OwnerTable<K, V> {
    fn default() -> Self {
        Self {
            live: HashMap::new(),
            closed: HashMap::new(),
            reading: None,
            valid_for: AtomicU64::new(0),
        }
    }
}

impl<K: Copy + Eq + Hash, V: Owner> OwnerTable<K, V> {
    /// Whether a live row that dates its socket's creation `created` may have sent an event
    /// at `event_time`, the two at most `skew` off.
    fn covers(&self, created: i64, event_time: Instant, skew: Duration) -> bool {
        self.reading.is_some_and(|reading| {
            let valid_for = Duration::from_nanos(self.valid_for.load(Ordering::Relaxed));
            let until = reading.valid_through + valid_for;
            may_be_of(reading.opened(created), until, event_time, skew)
        })
    }

    /// The row an event at `event_time` belongs to, its clock at most `skew` off, of the
    /// `live` and the `closed` one its key has: the live one, else the closed one. Neither
    /// when both match only because of the skew and are different processes': which came
    /// first is then what the clocks cannot tell.
    fn owner_at(
        &self,
        live: Option<&V>,
        closed: Option<&Closed<V>>,
        event_time: Instant,
        skew: Duration,
    ) -> Option<V> {
        let live = live.and_then(|row| {
            let (pid, created) = row.socket()?;
            self.covers(created, event_time, skew)
                .then_some((pid, *row))
        });
        let closed = closed.and_then(|closed| {
            let (pid, _) = closed.owner.socket()?;
            (may_be_of(closed.opened, closed.valid_through, event_time, skew)
                && Instant::now() <= closed.keep_until)
                .then_some((pid, closed.owner))
        });
        match (live, closed) {
            (Some((live, _)), Some((closed, _))) if !skew.is_zero() && live != closed => None,
            (live, closed) => live.or(closed).map(|(_, row)| row),
        }
    }

    /// Lets the table answer for `validity` more from `observed`, a time by which nothing
    /// was seen to happen to its sockets since it was read.
    fn extend(&self, observed: Instant, validity: Duration) {
        if let Some(reading) = self.reading {
            let since_read = observed.saturating_duration_since(reading.valid_through);
            self.valid_for.fetch_max(
                nanos(since_read.saturating_add(validity)),
                Ordering::Relaxed,
            );
        }
    }

    /// Replaces this table's contents with the table that follows `previous`: the rows
    /// `live` that `reading` read, at `now`, valid for `validity` after it began. A close and
    /// reuse within that time is corrected by the next poll's changed cookie and the
    /// consumer's cookie split.
    ///
    /// An owner `previous` listed live that `live` lists no more is closed by this poll.
    /// The ones `previous` had closed are kept until their grace ends or their key is live
    /// again with the same socket. Past [`MAX_CLOSED_OWNERS`], those whose grace ends first
    /// are dropped.
    fn refresh(
        &mut self,
        previous: &Self,
        live: &HashMap<K, V>,
        reading: Reading,
        now: Instant,
        validity: Duration,
    ) {
        let reopened = |key: &K, owner: V| {
            live.get(key)
                .is_some_and(|row| row.socket() == owner.socket())
        };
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
            if let Some((_, created)) = row.socket()
                && !reopened(key, *row)
            {
                let closed = Closed {
                    owner: *row,
                    opened: previous.reading.and_then(|poll| poll.opened(created)),
                    valid_through: reading.valid_through,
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
        self.reading = Some(reading);
        *self.valid_for.get_mut() = nanos(validity);
    }
}

/// `duration` in whole nanoseconds, saturating.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl Owner for TcpSeen {
    fn socket(self) -> Option<(u32, i64)> {
        (self.created > 0).then_some((self.pid, self.created))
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
    pub(crate) fn lookup(&self, key: &FlowKey, event_time: Instant) -> Option<OwnedSocket> {
        let owners = &self.owners;
        let (live, closed) = (owners.live.get(key), owners.closed.get(key));
        let exact = [Duration::ZERO, PROCESS_CLOCK_SKEW]
            .into_iter()
            .find_map(|skew| owners.owner_at(live, closed, event_time, skew));
        if let Some(owner) = exact {
            return Some(OwnedSocket {
                key: *key,
                pid: owner.pid,
                created: owner.created,
            });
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
        let (pid, created) = listener.socket()?;
        owners
            .covers(created, event_time, PROCESS_CLOCK_SKEW)
            .then_some(OwnedSocket {
                key: *key,
                pid,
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
        reading: Reading,
        now: Instant,
        validity: Duration,
    ) {
        self.owners
            .refresh(&previous.owners, live, reading, now, validity);
        self.listeners.clone_from(listeners);
    }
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
}

impl Owner for UdpBind {
    fn socket(self) -> Option<(u32, i64)> {
        match self {
            Self::Unique(endpoint) | Self::OneProcess(endpoint) => {
                (endpoint.created > 0).then_some((endpoint.pid, endpoint.created))
            }
            Self::Ambiguous => None,
        }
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
        event_time: Instant,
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
    pub(crate) fn is_shared(&self, addr: IpAddr, port: u16, event_time: Instant) -> bool {
        self.bind(addr, port, event_time) == Some(UdpBind::Ambiguous)
    }

    /// The bind at `addr`, or else at the first wildcard that covers it and has one: one
    /// that matches `event_time` as it is, before one that does within the clocks' skew.
    fn bind(&self, addr: IpAddr, port: u16, event_time: Instant) -> Option<UdpBind> {
        [Duration::ZERO, PROCESS_CLOCK_SKEW]
            .into_iter()
            .find_map(|skew| {
                self.lookup_bind(addr, port, event_time, skew).or_else(|| {
                    wildcards_covering(addr)
                        .iter()
                        .find_map(|&wildcard| self.lookup_bind(wildcard, port, event_time, skew))
                })
            })
    }

    /// The bind at exactly `addr`, live or recently closed. An ambiguous live bind ends
    /// the search.
    fn lookup_bind(
        &self,
        addr: IpAddr,
        port: u16,
        event_time: Instant,
        skew: Duration,
    ) -> Option<UdpBind> {
        let key = (addr, port);
        let live = self.binds.live.get(&key);
        if live == Some(&UdpBind::Ambiguous) {
            return live.copied();
        }
        let closed = self.binds.closed.get(&key);
        self.binds.owner_at(live, closed, event_time, skew)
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
