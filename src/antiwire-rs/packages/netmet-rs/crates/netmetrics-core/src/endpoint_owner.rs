//! Shared bounded history of native endpoint ownership observations.
//!
//! Native readers supply event times, owners, and receive progress. Socket-table
//! snapshots must not be fed here: an owner seen now does not prove past ownership.

use crate::expiring_map::ExpiringMap;
use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeBounds;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::socket::wildcards_covering;
use crate::{EndpointOwner, LocalEndpoint, Protocol, canonicalize_ip, start_keys_agree};

#[cfg(test)]
mod tests;

/// How long an endpoint's owners stay known after their last event or lookup.
///
/// A native source may report a socket only once, so a lookup hit extends
/// retention. A newly observed owner supersedes it at the event timestamp.
const RETENTION: Duration = Duration::from_secs(120);
/// Bound on endpoints with retained owners.
const CAPACITY: usize = 8_192;
/// Claims kept per endpoint, newest last.
const HISTORY: usize = 4;
/// How long a close that matched no bind is kept, for its bind delivered after it.
const UNMATCHED_CLOSE: Duration = Duration::from_secs(5);
/// Bound on closes kept that way.
const UNMATCHED_CLOSES: usize = 256;
/// How long the listener must sit in an empty receive, after the query
/// arrived, before a waiting lookup treats it as caught up. A queued event
/// wakes the receive within microseconds; this leaves room for scheduling.
/// Where the buffer can be asked for unread events, it is instead the margin
/// for an event timed before the query to reach the buffer.
const IDLE_PROOF: Duration = Duration::from_millis(1);
/// Recorded in place of an owner the event cannot be trusted for.
const UNKNOWN_OWNER: u32 = 0;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct EndpointKey {
    protocol: Protocol,
    address: IpAddr,
    port: u16,
}

impl EndpointKey {
    fn new(protocol: Protocol, endpoint: LocalEndpoint) -> Self {
        Self {
            protocol,
            address: canonicalize_ip(endpoint.address),
            port: endpoint.port,
        }
    }
}

/// A socket's claim to a local endpoint, as a native event names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketClaim {
    /// The endpoint's protocol.
    pub protocol: Protocol,
    /// The local endpoint.
    pub endpoint: LocalEndpoint,
    /// The process that owns the socket. Zero names none.
    pub pid: u32,
    /// The kernel's socket cookie, where the source has one. It tells two
    /// sockets of one process apart, which the PID cannot.
    pub cookie: Option<u64>,
    /// The start key ([`crate::ProcessIdentity::start_key`]) of the process that owns the
    /// socket, where the source has one; zero when unknown. It tells two processes that had
    /// one PID apart.
    pub start_key: u64,
}

/// One socket's ownership of an endpoint: from when its owner was recorded,
/// until its close when that has been seen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Claim {
    established_at: Instant,
    ended_at: Option<Instant>,
    pid: u32,
    cookie: Option<u64>,
    start_key: u64,
}

/// The owner a claim names: its PID and its process's start key.
type ClaimOwner = (u32, u64);

/// A close of a bound socket that matched no bind: its bind may be delivered after it.
#[derive(Clone, Copy, Debug)]
struct UnmatchedClose {
    key: EndpointKey,
    cookie: u64,
    ended_at: Instant,
    kept_until: Instant,
}

/// Bounded `endpoint -> recent claims` memory, each history oldest first.
#[derive(Debug)]
struct Owners {
    entries: ExpiringMap<EndpointKey, Vec<Claim>>,
    /// Closes of bound sockets that matched no bind, oldest first.
    unmatched: VecDeque<UnmatchedClose>,
}

impl Default for Owners {
    fn default() -> Self {
        Self {
            entries: ExpiringMap::new(CAPACITY),
            unmatched: VecDeque::new(),
        }
    }
}

/// Inserts `claim` into `history` in time order, keeping the newest [`HISTORY`].
fn insert_claim(history: &mut Vec<Claim>, claim: Claim) {
    let position = history.partition_point(|held| held.established_at <= claim.established_at);
    history.insert(position, claim);
    if history.len() > HISTORY {
        history.remove(0);
    }
}

/// The history of `key` in `entries`, made empty when it has none, after forgetting what
/// expired by `now`. `None` only when the map cannot hold it.
fn history(
    entries: &mut ExpiringMap<EndpointKey, Vec<Claim>>,
    key: EndpointKey,
    now: Instant,
) -> Option<&mut Vec<Claim>> {
    entries.expire(now);
    if !entries.contains_key(&key) {
        let expires_at = now.checked_add(RETENTION).unwrap_or(now);
        entries.insert(key, Vec::with_capacity(HISTORY), expires_at);
    }
    entries.get_mut(&key)
}

/// The earliest close in `unmatched` of the socket `cookie` names on `key` within `times`,
/// with its place in the queue.
fn earliest_close(
    unmatched: &VecDeque<UnmatchedClose>,
    key: EndpointKey,
    cookie: u64,
    times: impl RangeBounds<Instant>,
) -> Option<(usize, Instant)> {
    unmatched
        .iter()
        .enumerate()
        .filter(|(_, close)| {
            close.key == key && close.cookie == cookie && times.contains(&close.ended_at)
        })
        .map(|(at, close)| (at, close.ended_at))
        .min_by_key(|(_, ended_at)| *ended_at)
}

impl Owners {
    /// Records that `pid` bound the socket `cookie` names to `key` at `bound_at`: a claim of
    /// its own, never merged into another, since the cookie can name another socket once
    /// this one closes. A socket's close is its first after its bind: the earliest close
    /// with its cookie after `bound_at`, either one recorded as unmatched or one that ended
    /// an earlier claim with the cookie after `bound_at`. That earlier socket had closed by
    /// then, since one cookie names one live socket, so it is open again, for its own close
    /// recorded as unmatched or still to come.
    fn bind(
        &mut self,
        key: EndpointKey,
        bound_at: Instant,
        (pid, cookie, start_key): (u32, Option<u64>, u64),
        now: Instant,
    ) {
        self.forget_unmatched(now);
        let Some(history) = history(&mut self.entries, key, now) else {
            return;
        };
        let unmatched = &mut self.unmatched;
        let close = cookie.and_then(|cookie| {
            let queued = earliest_close(unmatched, key, cookie, bound_at..);
            let taken = history.iter_mut().find(|claim| {
                claim.cookie == Some(cookie)
                    && claim.established_at < bound_at
                    && claim.ended_at.is_some_and(|ended_at| ended_at > bound_at)
            });
            match taken {
                Some(earlier)
                    if queued.is_none_or(|(_, queued)| {
                        earlier.ended_at.is_some_and(|ended_at| ended_at <= queued)
                    }) =>
                {
                    let close = earlier.ended_at.take();
                    let own =
                        earliest_close(unmatched, key, cookie, earlier.established_at..=bound_at);
                    if let Some((at, ended_at)) = own {
                        unmatched.remove(at);
                        earlier.ended_at = Some(ended_at);
                    }
                    close
                }
                _ => queued.and_then(|(at, _)| unmatched.remove(at).map(|close| close.ended_at)),
            }
        });
        insert_claim(
            history,
            Claim {
                established_at: bound_at,
                ended_at: close,
                pid,
                cookie,
                start_key,
            },
        );
        self.entries
            .set_deadline(&key, now.checked_add(RETENTION).unwrap_or(now));
    }

    /// Forgets the unmatched closes kept until `now` or before.
    fn forget_unmatched(&mut self, now: Instant) {
        while self
            .unmatched
            .front()
            .is_some_and(|close| close.kept_until <= now)
        {
            self.unmatched.pop_front();
        }
    }

    /// Records that the bound socket `cookie` names on `key` closed at `ended_at`, ending the
    /// newest open claim with that cookie bound before then; the bind of a later socket,
    /// when it is delivered after the close, takes the close back ([`Self::bind`]). A close
    /// that ends none is kept for [`UNMATCHED_CLOSE`], for its bind delivered after it. The
    /// close does not extend retention.
    fn unbind(&mut self, key: EndpointKey, ended_at: Instant, cookie: u64, now: Instant) {
        self.forget_unmatched(now);
        self.entries.expire(now);
        let ended = self.entries.get_mut(&key).and_then(|history| {
            history.iter_mut().rev().find(|claim| {
                claim.cookie == Some(cookie)
                    && claim.established_at <= ended_at
                    && claim.ended_at.is_none()
            })
        });
        if let Some(claim) = ended {
            claim.ended_at = Some(ended_at);
            return;
        }
        if self.unmatched.len() >= UNMATCHED_CLOSES {
            self.unmatched.pop_front();
        }
        self.unmatched.push_back(UnmatchedClose {
            key,
            cookie,
            ended_at,
            kept_until: now.checked_add(UNMATCHED_CLOSE).unwrap_or(now),
        });
    }

    /// Records that `pid`, on the socket `cookie` names, established a flow on
    /// `key`. [`UNKNOWN_OWNER`] still supersedes earlier owners, so lookups
    /// after it find none.
    fn record(
        &mut self,
        key: EndpointKey,
        established_at: Instant,
        (pid, cookie, start_key): (u32, Option<u64>, u64),
        now: Instant,
    ) {
        let Some(history) = history(&mut self.entries, key, now) else {
            return;
        };
        // The kernel never gives two sockets one cookie, so I/O on a socket
        // whose close is recorded is the closed socket's: an observation
        // delivered out of order, or a read of what it had queued. It reopens
        // nothing.
        if cookie.is_some()
            && history
                .iter()
                .any(|claim| claim.cookie == cookie && claim.ended_at.is_some())
        {
            return;
        }
        // Events arrive in kernel order, so this is normally the end.
        let position = history.partition_point(|claim| claim.established_at <= established_at);
        // Repeated I/O on one socket must not evict history of earlier owners.
        // I/O timed before a claim's close is that socket's, delivered late;
        // after it, without a cookie, it is the owner's next socket.
        if let Some(previous) = position.checked_sub(1).map(|at| &mut history[at])
            && previous
                .ended_at
                .is_none_or(|ended_at| established_at < ended_at)
            && previous.pid == pid
            && start_keys_agree(previous.start_key, start_key)
            && previous
                .cookie
                .zip(cookie)
                .is_none_or(|(own, new)| own == new)
        {
            previous.cookie = previous.cookie.or(cookie);
            if previous.start_key == 0 {
                previous.start_key = start_key;
            }
        } else {
            insert_claim(
                history,
                Claim {
                    established_at,
                    ended_at: None,
                    pid,
                    cookie,
                    start_key,
                },
            );
        }
        self.entries
            .set_deadline(&key, now.checked_add(RETENTION).unwrap_or(now));
    }

    /// Records that the socket `(pid, cookie)` names on `key` closed at
    /// `ended_at`, ending the newest open claim from before then that has its
    /// cookie, or else that has its owner and no other cookie. A close can be
    /// reported after the port's next socket recorded its owner, since the
    /// kernel frees the port first, so it never ends another socket's claim
    /// that a cookie or an owner tells apart. One that names neither an owner
    /// nor a cookie ends nothing. The close does not extend retention.
    fn end(
        &mut self,
        key: EndpointKey,
        ended_at: Instant,
        (pid, cookie): (u32, Option<u64>),
        now: Instant,
    ) {
        self.entries.expire(now);
        let Some(history) = self.entries.get_mut(&key) else {
            return;
        };
        let newest = |names: &dyn Fn(&Claim) -> bool| {
            history.iter().rposition(|claim| {
                claim.established_at <= ended_at && claim.ended_at.is_none() && names(claim)
            })
        };
        let by_cookie = cookie.and_then(|cookie| newest(&|claim| claim.cookie == Some(cookie)));
        let closed = by_cookie.or_else(|| {
            newest(&|claim| {
                claim.cookie.zip(cookie).is_none() && pid != UNKNOWN_OWNER && claim.pid == pid
            })
        });
        if let Some(at) = closed {
            history[at].ended_at = Some(ended_at);
        }
    }

    /// The owner of the newest claim established at or before `at`, unless
    /// that claim had ended by then. Its PID can be [`UNKNOWN_OWNER`].
    fn owner_at(&mut self, key: EndpointKey, at: Instant, now: Instant) -> Option<ClaimOwner> {
        self.entries.expire(now);
        // Unconnected UDP sockets can remain wildcard-bound in kernel I/O
        // records even though the captured query has a concrete source address.
        // That wildcard is `::` for a dual-stack socket sending IPv4.
        // Conflicting exact and wildcard owners cannot be disambiguated from
        // an endpoint alone (for example, shared UDP ports). Do not guess, and
        // do not extend either: the closed one must age out so the live one,
        // which keeps producing events, answers again.
        let candidate = |key: &EndpointKey| {
            let claim = self
                .entries
                .get(key)?
                .iter()
                .rev()
                .find(|claim| claim.established_at <= at)?;
            claim
                .ended_at
                .is_none_or(|ended_at| ended_at > at)
                .then_some((claim.established_at, (claim.pid, claim.start_key)))
        };
        let exact = candidate(&key);
        let fallback = wildcards_covering(key.address)
            .iter()
            .filter(|address| **address != key.address)
            .find_map(|address| {
                let wildcard = EndpointKey {
                    address: *address,
                    ..key
                };
                candidate(&wildcard).map(|seen| (wildcard, seen))
            });
        let (selected, (_, owner)) = match (exact, fallback) {
            (Some(exact), Some((_, fallback))) if exact.1.0 != fallback.1.0 => {
                return Some((UNKNOWN_OWNER, 0));
            }
            (Some(exact), Some((wildcard, fallback))) if fallback.0 > exact.0 => {
                (wildcard, fallback)
            }
            (Some(exact), _) => (key, exact),
            (None, Some(fallback)) => fallback,
            (None, None) => return None,
        };
        self.entries
            .set_deadline(&selected, now.checked_add(RETENTION).unwrap_or(now));
        Some(owner)
    }
}

/// What the native reader is doing, which decides what its record proves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Reader {
    /// Handling an event it already received, or not yet started. Its record
    /// may be missing that event, so it proves nothing about later queries.
    #[default]
    Processing,
    /// Blocked for the next event since this time. Once that wait outlasts
    /// [`IDLE_PROOF`], every earlier event has been recorded.
    Receiving(Instant),
    /// Stopped for good. Nothing more will be recorded.
    Closed,
}

#[derive(Debug, Default)]
struct FeedState {
    owners: Owners,
    /// Kernel time of the newest event the listener has processed.
    processed_through: Option<Instant>,
    reader: Reader,
}

impl FeedState {
    fn caught_up(&self, received_at: Instant, now: Instant, backlog: Option<&Backlog>) -> bool {
        self.processed_through.is_some_and(|at| at >= received_at)
            || match self.reader {
                Reader::Closed => true,
                Reader::Receiving(since) => {
                    idle_proof(since, received_at, backlog.is_some())
                        .is_some_and(|proof| now >= proof)
                        && !backlog.is_some_and(Backlog::unread)
                }
                Reader::Processing => false,
            }
    }

    fn closed(&self) -> bool {
        self.reader == Reader::Closed
    }

    /// Moves the reader to `next`, except that a closed feed stays closed.
    fn set_reader(&mut self, next: Reader) {
        if !self.closed() {
            self.reader = next;
        }
    }
}

/// When a receive that began at `since` proves `received_at` covered: once it
/// has been idle for [`IDLE_PROOF`] since the query, or, when the buffer can be
/// asked, once the query is that old and the buffer holds nothing unread. A
/// reader can be slow to wake for an event, so only the buffer can tell that
/// none is waiting for it.
fn idle_proof(since: Instant, received_at: Instant, asks_buffer: bool) -> Option<Instant> {
    let from = if asks_buffer {
        received_at
    } else {
        since.max(received_at)
    };
    from.checked_add(IDLE_PROOF)
}

/// Asks whether the native buffer holds events its reader has not taken yet.
struct Backlog(Box<dyn Fn() -> bool + Send + Sync>);

impl Backlog {
    fn unread(&self) -> bool {
        (self.0)()
    }
}

impl fmt::Debug for Backlog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Backlog")
    }
}

/// Endpoint owners fed by one native reader, and its progress through events.
#[derive(Debug)]
pub struct EndpointOwnerFeed {
    state: Mutex<FeedState>,
    progressed: Condvar,
    owner_filter: fn(LocalEndpoint, u32) -> u32,
    backlog: Option<Backlog>,
}

impl Default for EndpointOwnerFeed {
    fn default() -> Self {
        Self::new(|_, pid| pid)
    }
}

impl EndpointOwnerFeed {
    /// Creates a feed with a platform-specific owner validation policy.
    pub fn new(owner_filter: fn(LocalEndpoint, u32) -> u32) -> Self {
        Self {
            state: Mutex::default(),
            progressed: Condvar::new(),
            owner_filter,
            backlog: None,
        }
    }

    /// Lets lookups ask the native buffer whether it holds events the reader
    /// has not taken: `unread` returns true when it does, or cannot tell.
    #[must_use]
    pub fn with_backlog(self, unread: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            backlog: Some(Backlog(Box::new(unread))),
            ..self
        }
    }

    /// The listener is about to block for its next event.
    pub fn receiving(&self, now: Instant) {
        self.lock().set_reader(Reader::Receiving(now));
        self.progressed.notify_all();
    }

    /// The listener's receive returned an event it has not recorded yet.
    ///
    /// Called before any slow work on the event, so a lookup cannot take the
    /// receive that just ended as proof the record is current.
    pub fn processing(&self) {
        self.lock().set_reader(Reader::Processing);
    }

    /// The listener processed an event from `event_at`. `established` names
    /// the socket's claim when the event established a flow.
    ///
    /// Events must be passed in time order: one from after a query proves that
    /// every owner from before it is recorded. Use [`Self::observed`] for
    /// events that can arrive out of order.
    pub fn received(&self, event_at: Instant, established: Option<SocketClaim>, now: Instant) {
        {
            let mut state = self.lock();
            state.set_reader(Reader::Processing);
            if let Some(claim) = established {
                state.owners.record(
                    EndpointKey::new(claim.protocol, claim.endpoint),
                    event_at,
                    self.owner_of(claim),
                    now,
                );
            }
            state.processed_through = Some(
                state
                    .processed_through
                    .map_or(event_at, |through| through.max(event_at)),
            );
        }
        self.progressed.notify_all();
    }

    /// Records an owner from an event that may arrive out of time order, such
    /// as a byte count reported when a send returns. It adds history but is
    /// no evidence of progress, so it never lets a lookup stop waiting.
    pub fn observed(&self, event_at: Instant, claim: SocketClaim, now: Instant) {
        self.lock().owners.record(
            EndpointKey::new(claim.protocol, claim.endpoint),
            event_at,
            self.owner_of(claim),
            now,
        );
    }

    /// Records that the socket `claim` names closed at `event_at`: its owner
    /// no longer owns the endpoint after it. Like [`Self::observed`], it may
    /// arrive out of time order and is no evidence of progress.
    ///
    /// The close ends only that socket's claim, matched by its cookie, or by
    /// its owner where either side has no cookie. If that claim is the
    /// endpoint's newest, the endpoint stays unowned until its next owner is
    /// recorded, even when another socket shares it (`SO_REUSEPORT`, or TCP
    /// connections on one local port), so a lookup in between finds no owner
    /// rather than a wrong one.
    pub fn ended(&self, event_at: Instant, claim: SocketClaim, now: Instant) {
        let (pid, cookie, _) = self.owner_of(claim);
        self.lock().owners.end(
            EndpointKey::new(claim.protocol, claim.endpoint),
            event_at,
            (pid, cookie),
            now,
        );
    }

    /// Records that the socket `claim` names was bound at `event_at`, from an event that may
    /// arrive out of time order and is no evidence of progress. Unlike [`Self::observed`],
    /// each bind is a claim of its own, and its cookie names the socket only until it
    /// closes ([`Self::unbound`]): the source may give the cookie to the endpoint's next
    /// socket.
    pub fn bound(&self, event_at: Instant, claim: SocketClaim, now: Instant) {
        self.lock().owners.bind(
            EndpointKey::new(claim.protocol, claim.endpoint),
            event_at,
            self.owner_of(claim),
            now,
        );
    }

    /// Records that the socket `claim`'s cookie names, bound with [`Self::bound`], closed at
    /// `event_at`: it ends the newest claim with that cookie bound before then, or, when its
    /// bind is not recorded yet, that bind once it is, within a few seconds. A claim without
    /// a cookie names no socket and ends nothing.
    pub fn unbound(&self, event_at: Instant, claim: SocketClaim, now: Instant) {
        if let Some(cookie) = claim.cookie {
            self.lock().owners.unbind(
                EndpointKey::new(claim.protocol, claim.endpoint),
                event_at,
                cookie,
                now,
            );
        }
    }

    /// The owner, cookie and start key `claim` gives, its owner checked by the platform's
    /// policy. An owner the policy refuses keeps no start key.
    fn owner_of(&self, claim: SocketClaim) -> (u32, Option<u64>, u64) {
        let pid = (self.owner_filter)(claim.endpoint, claim.pid);
        let start_key = if pid == claim.pid { claim.start_key } else { 0 };
        (pid, claim.cookie, start_key)
    }

    /// The listener stopped; waiting lookups answer from what was recorded.
    pub fn close(&self) {
        self.lock().reader = Reader::Closed;
        self.progressed.notify_all();
    }

    /// Owner of `endpoint` when a query arrived at `received_at`.
    ///
    /// Blocks until the listener has caught up with `received_at`, or until
    /// `deadline`, then answers from what it has.
    pub fn owner_at(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
        deadline: Instant,
    ) -> EndpointOwner {
        let (caught_up, _, owner) = self.lookup(protocol, endpoint, received_at, deadline);
        match owner.map(|(pid, _)| pid) {
            Some(UNKNOWN_OWNER) => EndpointOwner::Untrusted,
            Some(pid) => EndpointOwner::Resolved(pid),
            None if caught_up => EndpointOwner::NotFound,
            None => EndpointOwner::Behind,
        }
    }

    /// Like [`Self::owner_at`], but answers only once a running listener has
    /// caught up: an owner recorded before then may already have been replaced.
    fn current_owner_at(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
        deadline: Instant,
    ) -> Option<u32> {
        match self.lookup(protocol, endpoint, received_at, deadline) {
            (true, false, Some((pid, _))) if pid != UNKNOWN_OWNER => Some(pid),
            _ => None,
        }
    }

    /// The owner of `endpoint` at `at` as far as what is recorded now tells, without waiting
    /// for the listener: its PID and start key (zero when unknown), or `None` when no
    /// socket's claim names one it can be trusted for.
    #[must_use]
    pub fn recorded_owner_at(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        at: Instant,
    ) -> Option<(u32, u64)> {
        let (_, _, owner) = self.lookup(protocol, endpoint, at, Instant::now());
        owner.filter(|&(pid, _)| pid != UNKNOWN_OWNER)
    }

    /// Waits for the listener to catch up with `received_at`, or for
    /// `deadline`, then returns whether it caught up, whether it has closed,
    /// and the recorded owner with its start key.
    fn lookup(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
        deadline: Instant,
    ) -> (bool, bool, Option<ClaimOwner>) {
        let key = EndpointKey::new(protocol, endpoint);
        let mut state = self.lock();
        loop {
            let now = Instant::now();
            let backlog = self.backlog.as_ref();
            let caught_up = state.caught_up(received_at, now, backlog);
            if caught_up || now >= deadline {
                let owner = state.owners.owner_at(key, received_at, now);
                return (caught_up, state.closed(), owner);
            }
            // Wake for the next event, or when an idle receive becomes proof. A
            // buffer with events unread waits for the reader to take them.
            let wake = match state.reader {
                Reader::Receiving(since) => idle_proof(since, received_at, backlog.is_some()),
                Reader::Processing | Reader::Closed => None,
            }
            .filter(|proof| *proof > now)
            .map_or(deadline, |proof| proof.min(deadline));
            state = self
                .progressed
                .wait_timeout(state, wake.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn lock(&self) -> MutexGuard<'_, FeedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

static ACTIVE: Mutex<Option<Arc<EndpointOwnerFeed>>> = Mutex::new(None);

fn active() -> MutexGuard<'static, Option<Arc<EndpointOwnerFeed>>> {
    ACTIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Makes `feed` the one lookups read.
pub fn publish(feed: &Arc<EndpointOwnerFeed>) {
    *active() = Some(Arc::clone(feed));
}

/// Stops lookups reading `feed`, unless a newer listener already replaced it.
pub fn withdraw(feed: &Arc<EndpointOwnerFeed>) {
    feed.close();
    let mut active = active();
    if active
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, feed))
    {
        *active = None;
    }
}

/// Whether a native reader is feeding endpoint owners.
#[must_use]
pub fn endpoint_owners_available() -> bool {
    active().is_some()
}

/// Owner of the local `endpoint` when a packet was captured at `received_at`,
/// only if the native reader catches up with that moment within `timeout`.
/// `None` means the caller needs another source.
pub fn current_endpoint_owner_at(
    protocol: Protocol,
    endpoint: LocalEndpoint,
    received_at: Instant,
    timeout: Duration,
) -> Option<u32> {
    let feed = active().clone()?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    feed.current_owner_at(protocol, endpoint, received_at, deadline)
}

/// Owner of the local `endpoint` when a query arrived at `received_at`.
///
/// Waits up to `timeout` for the native reader to catch up with
/// `received_at`, so call it off any latency-sensitive path. Returns
/// [`EndpointOwner::Unavailable`] when no listener is running.
#[must_use]
pub fn endpoint_owner_at(
    protocol: Protocol,
    endpoint: LocalEndpoint,
    received_at: Instant,
    timeout: Duration,
) -> EndpointOwner {
    let Some(feed) = active().clone() else {
        return EndpointOwner::Unavailable;
    };
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    feed.owner_at(protocol, endpoint, received_at, deadline)
}
