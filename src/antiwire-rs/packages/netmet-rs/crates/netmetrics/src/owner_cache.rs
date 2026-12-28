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

use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, LocalEndpoint, Ownership, Protocol, SocketOwnerSnapshot,
};
use netmetrics_sys::{SocketScan, requested_protocols};

/// How often [`SocketOwnerCache::shared`] lets lookups start a scan.
const DEFAULT_REFRESH: Duration = Duration::from_millis(250);

/// Reads the owners of one protocol's sockets, or of every socket for `None`, and
/// names the protocols it could not read.
type TableReader<'a> = dyn Fn(Option<Protocol>) -> SocketScan + Send + Sync + 'a;

#[cfg(windows)]
type RecentReader = fn(Protocol, Instant) -> Option<(Instant, SocketOwnerSnapshot)>;

/// Why a lookup returned without an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pending {
    /// It needed a scan it could not get before its deadline.
    DeadlinePassed,
    /// The scan that was to answer it could not read the protocol's socket tables.
    ScanFailed,
}

/// What can be said of an endpoint's owner without a scan
/// ([`SocketOwnerCache::owner_without_scan`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WithoutScan {
    /// The newest snapshot answers.
    Owner(Ownership),
    /// It takes a scan, and one can start now.
    ScanDue,
    /// It takes a scan that must be waited for: one is running, or the refresh
    /// interval has not passed since the last one started.
    ScanNotDue,
}

/// One socket-table snapshot and the moment its scan started.
#[derive(Debug)]
pub(crate) struct CachedSnapshot {
    owners: SocketOwnerSnapshot,
    /// When the scan started. A socket opened before then and still open when the scan
    /// read its table is in `owners`; one opened while the scan ran may not be.
    captured_at: Instant,
}

impl CachedSnapshot {
    /// The socket owners the scan found.
    pub(crate) fn owners(&self) -> &SocketOwnerSnapshot {
        &self.owners
    }
}

/// Newest snapshot of each protocol's socket owners, shared between lookups.
///
/// Every method is safe to call from many threads at once. A lookup the
/// newest snapshot answers takes one uncontended read lock and does not scan.
pub(crate) struct SocketOwnerCache<'a> {
    refresh: Duration,
    /// Reads the tables for the protocol a lookup needs, or for every protocol into a
    /// shared slot.
    reader: Box<TableReader<'a>>,
    /// A successful Windows poll can supply both families without a new scan.
    #[cfg(windows)]
    recent: Option<RecentReader>,
    /// One slot per protocol, or slot 0 for both when a scan reads every table.
    per_protocol: bool,
    slots: [Slot; 2],
}

impl SocketOwnerCache<'static> {
    /// A cache that reads the host's tables and lets [`Self::owner`] start a
    /// scan at most once per `refresh`: a scan of one protocol's tables on
    /// Windows, and of every table elsewhere (see the module docs), with the
    /// platform's scan, which reports a protocol it could not read.
    fn new(refresh: Duration) -> Self {
        Self {
            refresh,
            reader: Box::new(|protocol| {
                AttributionCounters::count(&ATTRIBUTION.socket_table_scans);
                crate::platform::socket_owner_scan(protocol)
            }),
            #[cfg(windows)]
            recent: Some(crate::platform::recent_socket_owners),
            per_protocol: cfg!(windows),
            slots: [Slot::new(), Slot::new()],
        }
    }

    /// The process-wide cache, refreshed at most every 250 ms.
    ///
    /// The socket tables are a property of the host, so independent parts of
    /// one process gain from sharing their scans.
    pub(crate) fn shared() -> &'static Self {
        static SHARED: LazyLock<SocketOwnerCache<'static>> =
            LazyLock::new(|| SocketOwnerCache::new(DEFAULT_REFRESH));
        &SHARED
    }
}

impl SocketOwnerCache<'_> {
    /// Owner of the local `endpoint` for an event observed at `observed_at`,
    /// such as a packet or query that arrived from it.
    ///
    /// Answers from the newest snapshot when it can (see the module docs).
    /// Otherwise it scans, unless a scan is running or one started less than
    /// [`Self::refresh`] ago; then it waits for that scan or the next slot,
    /// until `deadline`, after which a new scan's answer is no longer wanted:
    /// past it the lookup neither waits nor starts a scan. A scan already
    /// started is not cut short. Port 0 is never bound and answers
    /// [`Ownership::NotFound`] at once.
    ///
    /// # Errors
    ///
    /// [`Pending`] when the scan it needed failed or could not be had by
    /// `deadline`.
    pub(crate) fn owner(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        observed_at: Instant,
        deadline: Instant,
    ) -> Result<Ownership, Pending> {
        if endpoint.port == 0 {
            return Ok(Ownership::NotFound);
        }
        self.answer_or_scan(
            protocol,
            deadline,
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

    /// What the newest snapshot says of `endpoint`'s owner, as [`Self::owner`] reads it,
    /// or whether a scan that could say may start now.
    ///
    /// Never scans and never waits: it takes the snapshot's read lock and at
    /// most the scan state's lock. A caller that must not block where it
    /// stands asks this first, and gets a scan from somewhere it may. Most
    /// lookups end here, with an answer from the newest snapshot or with
    /// [`WithoutScan::ScanNotDue`], because a scan is due at most once per
    /// [`Self::refresh`].
    ///
    /// [`WithoutScan::ScanDue`] is a hint, not a claim on the scan: another
    /// lookup may start it first.
    pub(crate) fn owner_without_scan(
        &self,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        observed_at: Instant,
    ) -> WithoutScan {
        if endpoint.port == 0 {
            return WithoutScan::Owner(Ownership::NotFound);
        }
        let slot = self.slot(protocol);
        let lookup = |snapshot: &CachedSnapshot| {
            self.trusted_owner(snapshot, protocol, endpoint, observed_at)
        };
        if let Some(owner) = slot.read(protocol, lookup) {
            return WithoutScan::Owner(owner);
        }
        let state = slot.lock_state();
        if state.running_since.is_none() && self.next_slot(&state, Instant::now()).is_none() {
            WithoutScan::ScanDue
        } else {
            WithoutScan::ScanNotDue
        }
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
    /// [`Pending`] when the scan it needed failed or could not be had by
    /// `deadline`.
    pub(crate) fn snapshot_since(
        &self,
        protocol: Protocol,
        since: Instant,
        deadline: Instant,
    ) -> Result<Arc<CachedSnapshot>, Pending> {
        let since = since.min(Instant::now());
        self.answer_or_scan(
            protocol,
            deadline,
            false,
            since,
            |slot| slot.latest_if(protocol, |snapshot| snapshot.captured_at >= since),
            |snapshot| snapshot,
        )
    }

    /// The lookup [`Self::owner`] and [`Self::snapshot_since`] share: `answer` from the
    /// newest snapshot of `protocol`'s slot when it can, else from a scan this lookup
    /// runs, passed to `scanned`, when the slot is idle and, if `rate_limited`, the
    /// refresh interval allows one. Otherwise it waits for the running scan or the next
    /// interval, until `deadline`. A scan that finishes while it waits, and that
    /// failed to read `protocol`, fails it when that scan started at or after `need`
    /// (see [`Failure::answers`]).
    fn answer_or_scan<T>(
        &self,
        protocol: Protocol,
        deadline: Instant,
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
                if now >= deadline {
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
            AttributionCounters::count(&ATTRIBUTION.owner_snapshot_reuses);
            let snapshot = Arc::new(CachedSnapshot {
                owners,
                captured_at,
            });
            drop(finished.with_outcome(Some(protocol), &[], &snapshot));
            return Ok(snapshot);
        }
        let read = self.per_protocol.then_some(protocol);
        let scan = (self.reader)(read);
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
