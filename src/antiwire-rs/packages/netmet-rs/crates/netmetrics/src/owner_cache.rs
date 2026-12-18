//! Socket-table snapshots shared between owner lookups.
//!
//! Reading the host's socket tables costs tens to hundreds of microseconds, so
//! a caller that names the owner of every query or flow cannot scan once per
//! lookup. A [`SocketOwnerCache`] keeps the newest snapshot of each protocol's
//! tables, runs at most one scan per protocol at a time, and lets every lookup
//! that a scan can answer share it.
//!
//! A snapshot taken before an event cannot prove the event's socket absent,
//! because the socket may have been opened after the scan. So a lookup trusts
//! a snapshot taken at or after the event for any answer, and one taken before
//! it only for a hit, and only while the snapshot is younger than the refresh
//! interval. Anything else needs a scan, and [`SocketOwnerCache::owner`] starts
//! at most one per refresh interval.
//!
//! On Windows each protocol has its own tables, and a UDP scan skips the TCP
//! ones, which cost several times as much. Elsewhere most of a scan is finding
//! which process holds each socket, a walk of every process's descriptors that
//! is the same whichever protocol is wanted. So there the host cache reads
//! every table in one scan, and both protocols share its snapshot.
//!
//! A scan can fail to read one protocol's tables and still read the other's.
//! The failed protocol keeps its last good snapshot, at the time that snapshot's
//! scan started, and the lookups the failed scan was to answer get
//! [`Pending::ScanFailed`]: the one that ran it, and those that waited for it
//! and needed a scan no older than it.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use netmetrics_core::{LocalEndpoint, Ownership, Protocol, SocketOwnerSnapshot};
use netmetrics_sys::{SocketScan, requested_protocols};

/// How often [`SocketOwnerCache::shared`] lets lookups start a scan.
const DEFAULT_REFRESH: Duration = Duration::from_millis(250);

/// Reads one protocol's socket owners, for [`SocketOwnerCache::with_scanner`].
pub type Scanner = fn(Protocol) -> SocketOwnerSnapshot;

/// Reads the owners of one protocol's sockets, or of every socket for `None`, and
/// names the protocols it could not read.
type TableReader = dyn Fn(Option<Protocol>) -> SocketScan + Sync;

#[cfg(windows)]
type RecentReader = fn(Protocol, Instant) -> Option<(Instant, SocketOwnerSnapshot)>;

/// How a cache reads the socket tables.
enum Reader<S> {
    /// A [`SocketOwnerCache::with_scanner`] scanner, which cannot fail.
    Scanner(S),
    /// The host's tables, read for the protocol a lookup needs, or for every protocol
    /// into a shared slot, reporting each protocol it could not read.
    Fallible(&'static TableReader),
}

/// Whether a lookup that needs a scan may block for one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Wait {
    /// Never block. A lookup that needs a scan returns [`Pending::Busy`] when
    /// another scan is running or, for [`SocketOwnerCache::owner`], when the
    /// refresh interval has not passed since the last one started.
    Never,
    /// Wait for a running scan, or for the refresh interval to allow the next,
    /// until this instant, after which a new scan's answer is no longer
    /// wanted: past it the lookup neither waits nor starts a scan, and returns
    /// [`Pending::DeadlinePassed`]. A scan already started is not cut short.
    Until(Instant),
}

/// Why a lookup returned without an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Pending {
    /// It needed a scan it could not start without waiting, under [`Wait::Never`].
    Busy,
    /// It needed a scan it could not get before its [`Wait::Until`] deadline.
    DeadlinePassed,
    /// The scan that was to answer it could not read the protocol's socket tables.
    ScanFailed,
}

impl Wait {
    fn passed(self, now: Instant) -> bool {
        matches!(self, Self::Until(deadline) if now >= deadline)
    }
}

impl fmt::Display for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Busy => "a socket-table scan is needed but cannot start without waiting",
            Self::DeadlinePassed => "a socket-table scan could not be had before the deadline",
            Self::ScanFailed => "a socket-table scan could not read the protocol's tables",
        })
    }
}

impl std::error::Error for Pending {}

/// One socket-table snapshot and the moment its scan started.
#[derive(Debug)]
pub struct CachedSnapshot {
    owners: SocketOwnerSnapshot,
    /// When the scan started. A socket opened before then and still open when the scan
    /// read its table is in `owners`; one opened while the scan ran may not be.
    captured_at: Instant,
}

impl CachedSnapshot {
    /// Start of the underlying read, including when a collector supplied it.
    pub fn captured_at(&self) -> Instant {
        self.captured_at
    }

    /// The socket owners the scan found.
    pub fn owners(&self) -> &SocketOwnerSnapshot {
        &self.owners
    }
}

/// Newest snapshot of each protocol's socket owners, shared between lookups.
///
/// Every method is safe to call from many threads at once. A lookup the
/// newest snapshot answers takes one uncontended read lock and does not scan.
pub struct SocketOwnerCache<S = Scanner> {
    refresh: Duration,
    reader: Reader<S>,
    /// A successful Windows poll can supply both families without a new scan.
    #[cfg(windows)]
    recent: Option<RecentReader>,
    /// One slot per protocol, or slot 0 for both when a scan reads every table.
    /// A shared slot is only right for a scanner that ignores the protocol it
    /// is given: a snapshot of one protocol answers "not found" for the other.
    per_protocol: bool,
    slots: [Slot; 2],
    scans: AtomicU64,
}

impl SocketOwnerCache {
    /// A cache that reads the host's tables and lets [`Self::owner`] start a
    /// scan at most once per `refresh`: a scan of one protocol's tables on
    /// Windows, and of every table elsewhere (see the module docs), with the
    /// platform's scan, which reports a protocol it could not read.
    const fn new(refresh: Duration) -> Self {
        Self {
            refresh,
            reader: Reader::Fallible(&crate::platform::socket_owner_scan),
            #[cfg(windows)]
            recent: Some(crate::platform::recent_socket_owners),
            per_protocol: cfg!(windows),
            slots: [Slot::new(), Slot::new()],
            scans: AtomicU64::new(0),
        }
    }

    /// The process-wide cache, refreshed at most every 250 ms.
    ///
    /// The socket tables are a property of the host, so independent parts of
    /// one process gain from sharing their scans.
    pub fn shared() -> &'static Self {
        static SHARED: SocketOwnerCache = SocketOwnerCache::new(DEFAULT_REFRESH);
        &SHARED
    }
}

impl<S> SocketOwnerCache<S>
where
    S: Fn(Protocol) -> SocketOwnerSnapshot,
{
    /// A cache that reads owners with `scan`, which receives the protocol a
    /// lookup needs and should return at least that protocol's sockets.
    ///
    /// `scan` runs with no lock held, on the thread of the lookup that needs
    /// it. If it panics, the panic reaches that lookup, and the slot it used
    /// still counts against the refresh interval.
    pub const fn with_scanner(refresh: Duration, scan: S) -> Self {
        Self {
            refresh,
            reader: Reader::Scanner(scan),
            #[cfg(windows)]
            recent: None,
            per_protocol: true,
            slots: [Slot::new(), Slot::new()],
            scans: AtomicU64::new(0),
        }
    }

    /// Scans run so far, by every method.
    pub fn scans(&self) -> u64 {
        self.scans.load(Ordering::Relaxed)
    }

    /// Owner of the local `endpoint` for an event observed at `observed_at`,
    /// such as a packet or query that arrived from it.
    ///
    /// Answers from the newest snapshot when it can (see the module docs).
    /// Otherwise it scans, unless a scan is running or one started less than
    /// [`Self::refresh`] ago; then `wait` decides whether to wait for that
    /// scan or the next slot. A scan this lookup runs answers it. Port 0 is
    /// never bound and answers [`Ownership::NotFound`] at once.
    ///
    /// # Errors
    ///
    /// [`Pending`] when a scan was needed and `wait` did not allow one, or
    /// [`Pending::ScanFailed`] when the scan that was to answer it failed.
    pub fn owner(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        observed_at: Instant,
        wait: Wait,
    ) -> Result<Ownership, Pending> {
        if endpoint.port == 0 {
            return Ok(Ownership::NotFound);
        }
        self.answer_or_scan(
            protocol,
            wait,
            true,
            observed_at,
            |slot| {
                slot.read(protocol, |snapshot| {
                    self.trusted_owner(snapshot, protocol, endpoint, observed_at)
                })
            },
            |snapshot| snapshot.owners.local_endpoint_owner(protocol, endpoint),
        )
    }

    /// What [`Self::owner`] under [`Wait::Never`] would return without
    /// scanning, or `None` when it would scan.
    ///
    /// Never scans and never waits: it takes the snapshot's read lock and at
    /// most the scan state's lock. A caller that must not block where it
    /// stands, such as a task on an async worker, asks this first and calls
    /// [`Self::owner`] from somewhere it may block only on `None`. Most
    /// lookups end here, with an answer from the newest snapshot or with
    /// [`Pending::Busy`], because a scan is due at most once per
    /// [`Self::refresh`].
    ///
    /// `None` is a hint, not a claim on the scan: another lookup may start it
    /// first, and [`Self::owner`] then answers from that scan or with
    /// [`Pending::Busy`].
    pub fn owner_without_scan(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        observed_at: Instant,
    ) -> Option<Result<Ownership, Pending>> {
        if endpoint.port == 0 {
            return Some(Ok(Ownership::NotFound));
        }
        let slot = self.slot(protocol);
        let lookup = |snapshot: &CachedSnapshot| {
            self.trusted_owner(snapshot, protocol, endpoint, observed_at)
        };
        if let Some(owner) = slot.read(protocol, lookup) {
            return Some(Ok(owner));
        }
        let state = slot.lock_state();
        let scan_would_start =
            state.running_since.is_none() && self.next_slot(&state, Instant::now()).is_none();
        drop(state);
        (!scan_would_start).then_some(Err(Pending::Busy))
    }

    /// `endpoint`'s owner in `snapshot`, if the snapshot can answer for an
    /// event observed at `observed_at` (see the module docs).
    fn trusted_owner(
        &self,
        snapshot: &CachedSnapshot,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        observed_at: Instant,
    ) -> Option<Ownership> {
        let owner = snapshot.owners.local_endpoint_owner(protocol, endpoint);
        let trusted = snapshot.captured_at >= observed_at
            || (owner != Ownership::NotFound && snapshot.captured_at.elapsed() < self.refresh);
        trusted.then_some(owner)
    }

    /// A snapshot of `protocol`'s owners whose scan started at or after
    /// `since`, which is clamped to now.
    ///
    /// Reuses the newest snapshot when it is recent enough, and joins a running
    /// scan that started at or after `since`. Otherwise it scans, after any
    /// running scan finishes. The refresh interval does not apply: a caller
    /// that names the freshness it needs gets it.
    ///
    /// # Errors
    ///
    /// [`Pending`] when a scan was needed and `wait` did not allow waiting
    /// for the running one, or starting one past its deadline, or
    /// [`Pending::ScanFailed`] when the scan that was to answer it failed.
    pub fn snapshot_since(
        &self,
        protocol: Protocol,
        since: Instant,
        wait: Wait,
    ) -> Result<Arc<CachedSnapshot>, Pending> {
        let since = since.min(Instant::now());
        self.answer_or_scan(
            protocol,
            wait,
            false,
            since,
            |slot| slot.latest_if(protocol, |snapshot| snapshot.captured_at >= since),
            |snapshot| snapshot,
        )
    }

    /// The lookup [`Self::owner`] and [`Self::snapshot_since`] share: `answer` from the
    /// newest snapshot of `protocol`'s slot when it can, else from a scan this lookup
    /// runs, passed to `scanned`, when the slot is idle and, if `rate_limited`, the
    /// refresh interval allows one. Otherwise `wait` decides whether to wait for the
    /// running scan or the next interval. A scan that finishes while it waits, and that
    /// failed to read `protocol`, fails it when that scan started at or after `need`
    /// (see [`Failure::answers`]).
    fn answer_or_scan<T>(
        &self,
        protocol: Protocol,
        wait: Wait,
        rate_limited: bool,
        need: Instant,
        answer: impl Fn(&Slot) -> Option<T>,
        scanned: impl FnOnce(Arc<CachedSnapshot>) -> T,
    ) -> Result<T, Pending> {
        let slot = self.slot(protocol);
        if let Some(answer) = answer(slot) {
            return Ok(answer);
        }
        let mut state = slot.lock_state();
        let mut seen = None;
        loop {
            // A scan may have finished since the last look.
            if seen != Some(state.completed) {
                let last_look = seen;
                seen = Some(state.completed);
                if let Some(answer) = answer(slot) {
                    return Ok(answer);
                }
                let failed = state.failed[index(protocol)];
                if let (Some(failure), Some(looked)) = (failed, last_look)
                    && failure.answers(looked, state.completed, need)
                {
                    return Err(Pending::ScanFailed);
                }
            }
            let now = Instant::now();
            let next_slot = self.next_slot(&state, now).filter(|_| rate_limited);
            let idle = state.running_since.is_none();
            if idle && next_slot.is_none() {
                if wait.passed(now) {
                    return Err(Pending::DeadlinePassed);
                }
                return self
                    .scan_now(
                        slot,
                        state,
                        protocol,
                        now,
                        #[cfg(windows)]
                        need,
                    )
                    .map(scanned);
            }
            let Wait::Until(deadline) = wait else {
                return Err(Pending::Busy);
            };
            // Wait for the running scan, or until the refresh interval allows one.
            let wake = next_slot.filter(|_| idle);
            if wake.unwrap_or(now) >= deadline {
                return Err(Pending::DeadlinePassed);
            }
            state = slot.wait(state, wake.unwrap_or(deadline) - now);
        }
    }

    /// When the refresh interval next lets a lookup start a scan, or `None` when it
    /// lets one start now.
    fn next_slot(&self, state: &ScanState, now: Instant) -> Option<Instant> {
        state
            .last_started
            .and_then(|at| at.checked_add(self.refresh))
            .filter(|next| *next > now)
    }

    fn slot(&self, protocol: Protocol) -> &Slot {
        match protocol {
            Protocol::Udp if self.per_protocol => &self.slots[1],
            _ => &self.slots[0],
        }
    }

    /// Scans `protocol` into `slot`, which `state` shows idle, and returns the
    /// new snapshot, or [`Pending::ScanFailed`] when `protocol`'s tables could not
    /// be read. The state lock is released for the scan itself.
    fn scan_now(
        &self,
        slot: &Slot,
        mut state: MutexGuard<'_, ScanState>,
        protocol: Protocol,
        now: Instant,
        #[cfg(windows)] need: Instant,
    ) -> Result<Arc<CachedSnapshot>, Pending> {
        state.running_since = Some(now);
        #[cfg(windows)]
        let previous = state.last_started;
        state.last_started = Some(now);
        drop(state);
        // Marks the scan finished and wakes waiters even if `scan` panics.
        let finished = Finished(slot);
        // Import only a read that started after the event. This does not
        // spend the scan budget or suppress a subsequent fresh lookup.
        #[cfg(windows)]
        if let Some(recent) = self.recent
            && let Some((captured_at, owners)) = recent(protocol, need)
        {
            slot.lock_state().last_started = previous;
            netmetrics_core::AttributionCounters::count(
                &netmetrics_core::ATTRIBUTION.owner_snapshot_reuses,
            );
            let snapshot = Arc::new(CachedSnapshot {
                owners,
                captured_at,
            });
            drop(finished.with_outcome(Some(protocol), &[], &snapshot));
            return Ok(snapshot);
        }
        self.scans.fetch_add(1, Ordering::Relaxed);
        let read = self.per_protocol.then_some(protocol);
        let scan = match &self.reader {
            Reader::Fallible(read_tables) => read_tables(read),
            Reader::Scanner(scan) => SocketScan {
                owners: scan(protocol),
                failed: Vec::new(),
            },
        };
        let snapshot = Arc::new(CachedSnapshot {
            owners: scan.owners,
            captured_at: now,
        });
        let replaced = finished.with_outcome(read, &scan.failed, &snapshot);
        // The old tables can be large; free them after waking the waiters.
        drop(replaced);
        if scan.failed.contains(&protocol) {
            return Err(Pending::ScanFailed);
        }
        Ok(snapshot)
    }
}

/// Where a slot keeps `protocol`'s snapshot and failure.
const fn index(protocol: Protocol) -> usize {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
    }
}

impl<S> fmt::Debug for SocketOwnerCache<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketOwnerCache")
            .field("refresh", &self.refresh)
            .field("per_protocol", &self.per_protocol)
            .field("scans", &self.scans.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Newest good snapshot of each protocol the slot serves, and the scan that
/// refreshes them. A slot that serves one protocol leaves the other's empty.
///
/// Lock order: `state`, then `latest`. Nothing takes `state` while holding
/// `latest`, and a scan holds neither.
struct Slot {
    /// By [`index`].
    latest: RwLock<[Option<Arc<CachedSnapshot>>; 2]>,
    state: Mutex<ScanState>,
    finished: Condvar,
}

#[derive(Clone, Copy)]
struct ScanState {
    /// When the running scan started, if one is running.
    running_since: Option<Instant>,
    /// When the newest scan started, finished or not.
    last_started: Option<Instant>,
    /// Scans finished, including ones that panicked.
    completed: u64,
    /// By [`index`]: the newest finished scan that could not read the
    /// protocol, unless a later scan read it.
    failed: [Option<Failure>; 2],
}

/// A finished scan that could not read a protocol's tables.
#[derive(Clone, Copy)]
struct Failure {
    /// When it started.
    started: Instant,
    /// [`ScanState::completed`] once it had finished.
    completion: u64,
}

impl Failure {
    /// Whether this failure answers a lookup that needs a scan started at or after
    /// `need`, and last looked when `looked` scans had finished, `completed` having
    /// finished now: the failed scan finished since that look, so the lookup waited
    /// for it, and started late enough to answer it.
    fn answers(self, looked: u64, completed: u64, need: Instant) -> bool {
        let after_look = self.completion.wrapping_sub(looked);
        after_look != 0 && after_look <= completed.wrapping_sub(looked) && self.started >= need
    }
}

impl Slot {
    const fn new() -> Self {
        Self {
            latest: RwLock::new([None, None]),
            state: Mutex::new(ScanState {
                running_since: None,
                last_started: None,
                completed: 0,
                failed: [None, None],
            }),
            finished: Condvar::new(),
        }
    }

    /// Applies `lookup` to `protocol`'s newest snapshot under the read lock.
    fn read<T>(
        &self,
        protocol: Protocol,
        lookup: impl FnOnce(&CachedSnapshot) -> Option<T>,
    ) -> Option<T> {
        let latest = self.latest.read().unwrap_or_else(PoisonError::into_inner);
        latest[index(protocol)].as_deref().and_then(lookup)
    }

    fn latest_if(
        &self,
        protocol: Protocol,
        wanted: impl FnOnce(&CachedSnapshot) -> bool,
    ) -> Option<Arc<CachedSnapshot>> {
        let latest = self.latest.read().unwrap_or_else(PoisonError::into_inner);
        latest[index(protocol)]
            .as_ref()
            .filter(|snapshot| wanted(snapshot))
            .cloned()
    }

    fn lock_state(&self) -> MutexGuard<'_, ScanState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(
        &self,
        state: MutexGuard<'a, ScanState>,
        timeout: Duration,
    ) -> MutexGuard<'a, ScanState> {
        self.finished
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

/// Ends a scan with what it found ([`Self::with_outcome`]), or, when dropped, as by a
/// panic, with nothing found and no failure recorded.
struct Finished<'a>(&'a Slot);

impl Finished<'_> {
    /// Ends the scan of `read`'s protocols, or of both for `None`: `snapshot` becomes
    /// the newest of each one not `failed`, and each failed one keeps its snapshot and
    /// records the failure. That, the scan's end and its completion number are
    /// published under one hold of the state lock, so a waiter sees each failure with
    /// the completion that brought it. Returns the snapshots it replaced.
    fn with_outcome(
        self,
        read: Option<Protocol>,
        failed: &[Protocol],
        snapshot: &Arc<CachedSnapshot>,
    ) -> [Option<Arc<CachedSnapshot>>; 2] {
        let slot = self.0;
        // This ends the scan here instead of in `drop`.
        std::mem::forget(self);
        let mut state = slot.lock_state();
        let completion = state.completed.wrapping_add(1);
        let mut latest = slot.latest.write().unwrap_or_else(PoisonError::into_inner);
        let mut replaced = [None, None];
        for protocol in requested_protocols(read) {
            let index = index(protocol);
            if failed.contains(&protocol) {
                state.failed[index] = Some(Failure {
                    started: snapshot.captured_at,
                    completion,
                });
            } else {
                state.failed[index] = None;
                replaced[index] = latest[index].replace(Arc::clone(snapshot));
            }
        }
        drop(latest);
        end_scan(slot, state);
        replaced
    }
}

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        end_scan(self.0, self.0.lock_state());
    }
}

/// Marks `slot`'s scan finished in `state`, releases it, and wakes the waiters.
fn end_scan(slot: &Slot, mut state: MutexGuard<'_, ScanState>) {
    state.running_since = None;
    state.completed = state.completed.wrapping_add(1);
    drop(state);
    slot.finished.notify_all();
}

#[cfg(test)]
mod tests;
