//! Maps a query's client socket to its owning process id.
//!
//! Where an event source records the owners of the query's protocol, the
//! record answers ([`ReplyPathSource`]): off the reply path, after it has had
//! time to catch up with the query. On Windows the reply path also reads it
//! once, without waiting, for a provisional owner, and asks for the events it
//! is missing; it never scans the socket table there.
//!
//! Without such a source, a lookup on the reply path runs while the client is
//! still waiting for its answer, so its socket is still bound and the live
//! socket table can name the owner. A scan of that table is due at most once
//! per refresh interval, and any other lookup goes to a worker. The scan
//! itself runs off the UDP receive loop, before the reply it holds back is
//! sent, so it stalls no other query: each caller says where a scan may run
//! ([`Scans`]).

use crate::query_context::{DnsQueryContext, Transport};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use netmetrics::Ownership;

mod socket_table {
    use super::Ownership;
    use netmetrics::owner_cache::{Pending, Wait};
    use netmetrics::{LocalEndpoint, Protocol, SocketOwnerCache};
    use std::time::Instant;

    /// Owner of the client socket at `endpoint`, already mapped back from any
    /// DNS redirect by [`super::client_endpoint`], from the process-wide
    /// [`SocketOwnerCache`]. Its refresh interval keeps attribution bursts of
    /// missing (often already closed) ports from scanning the socket table per
    /// query: lookups start at most four scans a second, of one protocol's
    /// tables on Windows and of every table elsewhere.
    ///
    /// `wait_for_scan` waits behind a running scan or for the next slot, until
    /// the query's deadline; only callers off the reply path may wait. Without
    /// it, `None` means the lookup needs a scan the reply path may not run now.
    /// See [`reported`] for the rest.
    pub(crate) fn lookup_socket_owner(
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
        wait_for_scan: bool,
    ) -> Option<Ownership> {
        // Past the deadline the client has given up and its port may belong to
        // another process, so a scan then would name the wrong owner.
        let wait = if wait_for_scan {
            Wait::Until(super::query_deadline(received_at))
        } else {
            Wait::Never
        };
        reported(SocketOwnerCache::shared().owner(protocol, endpoint, received_at, wait))
    }

    /// The owner a lookup that ended with `result` reports. Past the query's
    /// deadline the client has given up and its port may belong to another
    /// process, so a passed deadline reports [`Ownership::NotFound`]. `None`
    /// when the socket tables cannot say: the scan could not run without
    /// waiting, or could not read them. The owner is then looked up another
    /// way, with [`super::deferred_query_owner`].
    pub(crate) fn reported(result: Result<Ownership, Pending>) -> Option<Ownership> {
        match result {
            Ok(owner) => Some(owner),
            Err(Pending::DeadlinePassed) => Some(Ownership::NotFound),
            Err(_) => None,
        }
    }

    /// Owner of the client socket at `endpoint` in a snapshot taken after its
    /// query arrived at `received_at`, which shows every socket bound before
    /// the query and still open. For a lookup handed off the receive loop,
    /// whose reply is held back until it answers.
    ///
    /// Unlike [`lookup_socket_owner`] it never waits for the refresh interval,
    /// only for a scan already running, and then scans. A lookup is handed off
    /// when a scan is due, so one started since began after the query arrived
    /// and its snapshot answers; only when that scan left none would the
    /// interval apply. What it reports is as for [`reported`].
    pub(crate) fn fresh_socket_owner<S>(
        cache: &SocketOwnerCache<S>,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
    ) -> Option<Ownership>
    where
        S: Fn(Protocol) -> netmetrics::SocketOwnerSnapshot,
    {
        let snapshot = cache.snapshot_since(
            protocol,
            received_at,
            Wait::Until(super::query_deadline(received_at)),
        );
        reported(
            snapshot.map(|snapshot| snapshot.owners().local_endpoint_owner(protocol, endpoint)),
        )
    }

    /// What [`lookup_socket_owner`] would do, found without blocking.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum WithoutScan {
        /// The newest snapshot names the owner.
        Owner(Ownership),
        /// It needs a scan that cannot start now, and the caller may not
        /// wait: the lookup's answer is `None`.
        Busy,
        /// It would scan, or wait for a scan. Only this blocks.
        Blocks,
    }

    /// Decides [`lookup_socket_owner`]'s outcome where that takes no scan, so
    /// only a lookup that will block has to be moved somewhere it may.
    pub(crate) fn lookup_without_scan<S>(
        cache: &SocketOwnerCache<S>,
        protocol: Protocol,
        endpoint: LocalEndpoint,
        received_at: Instant,
        wait_for_scan: bool,
    ) -> WithoutScan
    where
        S: Fn(Protocol) -> netmetrics::SocketOwnerSnapshot,
    {
        match cache.owner_without_scan(protocol, endpoint, received_at) {
            Some(Ok(owner)) => WithoutScan::Owner(owner),
            Some(Err(_)) if !wait_for_scan => WithoutScan::Busy,
            Some(Err(_)) | None => WithoutScan::Blocks,
        }
    }

    /// Bench support: times `samples` socket-table captures of each
    /// protocol's tables, and prints the observed scan cost.
    /// Windows-only: a scan reads one protocol's tables only there.
    #[cfg(all(windows, feature = "bench-internals"))]
    pub(crate) fn run_snapshot_benchmark() {
        const SAMPLES: u32 = 25;
        type Scan = fn() -> netmetrics::SocketOwnerSnapshot;
        let scans: [(&str, Scan); 2] = [
            ("udp", || {
                netmetrics::socket_owner_snapshot_for(netmetrics::Protocol::Udp)
            }),
            ("tcp", || {
                netmetrics::socket_owner_snapshot_for(netmetrics::Protocol::Tcp)
            }),
        ];
        for (tables, scan) in scans {
            std::hint::black_box(scan());
            let started = Instant::now();
            for _ in 0..SAMPLES {
                std::hint::black_box(scan());
            }
            println!(
                "socket_owner_snapshot tables={tables} samples={SAMPLES} us/scan={}",
                started.elapsed().as_micros() / u128::from(SAMPLES)
            );
        }
    }
}

/// What a client lookup is for, which decides whether it may scan the socket
/// tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    /// The history row of a blocked query.
    BlockedQuery,
    /// The hint that names the connections a served answer leads to.
    ServedAnswer,
}

impl Purpose {
    /// Whether a lookup for this may scan the socket tables.
    ///
    /// On Windows a scan reads one protocol's tables in well under a
    /// millisecond, and any lookup may ask for one. Elsewhere it walks every
    /// process's descriptors, which takes tens of milliseconds, and the
    /// receive loop that asked answers nothing meanwhile. A blocked query's
    /// row is worth that: it is what the user reads, and the client loses
    /// nothing when a refusal comes late. A served answer's hint is not: every
    /// client waiting on that loop would pay for it.
    fn may_scan(self) -> bool {
        cfg!(windows) || self == Self::BlockedQuery
    }
}

/// Where a reply-path owner lookup runs when it has to scan the socket tables.
#[derive(Clone, Copy)]
pub(crate) enum Scans<'a> {
    /// On this thread, stepping off its async worker where it can: for a
    /// query answered on a task of its own, a TCP connection's or a miss's.
    Here,
    /// Handed to the reply of a query a UDP receive loop answers itself, so a
    /// scan never stalls that loop.
    HandedOff(&'a HandedOffLookups),
}

/// The client a query came from, and where the reply path's lookup of its
/// owner may scan.
#[derive(Clone, Copy)]
pub(crate) struct QueryClient<'a> {
    pub(crate) context: &'a DnsQueryContext,
    pub(crate) scans: Scans<'a>,
}

impl<'a> QueryClient<'a> {
    /// A client whose owner is looked up on this thread ([`Scans::Here`]).
    pub(crate) fn scanned_here(context: &'a DnsQueryContext) -> Self {
        Self {
            context,
            scans: Scans::Here,
        }
    }
}

/// What the reply path knows of the owner of the socket a query came from.
pub(crate) enum ReplyPathOwner {
    /// The newest socket-table snapshot names the owner, or says there is none.
    Known(Ownership),
    /// A lookup handed off the receive loop names it before the reply goes
    /// out (see [`Scans::HandedOff`]).
    Promised(PromisedOwner),
    /// Naming it needs a scan that may not start now: finish it with
    /// [`deferred_query_owner`] off the reply path.
    Busy,
}

/// The owner of a query's client socket, promised by a lookup that runs off
/// the receive loop before the query's reply is sent.
pub(crate) struct PromisedOwner(std::sync::mpsc::Receiver<Ownership>);

impl PromisedOwner {
    /// Waits for the lookup, until `context`'s query deadline at the latest.
    /// `None` when it was not run, as when the receive loop already held as
    /// many replies as it may, or when its scan could not read the socket
    /// tables: look the owner up with [`deferred_query_owner`] instead.
    pub(crate) fn wait(self, context: &DnsQueryContext) -> Option<Ownership> {
        let deadline = query_deadline(context.received_at);
        self.0
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .ok()
    }
}

/// The owner of a query's client socket as far as the reply path found it,
/// finished off the reply path with [`Self::resolve`].
pub(crate) enum PendingOwner {
    /// Confirmed on this TCP stream or resolved from a socket table. A later
    /// lookup misses the short-lived UDP socket that a client closes as soon
    /// as it has its answer.
    Resolved(Ownership),
    /// Resolved from the socket table off the receive loop, before the
    /// response was sent, as `Resolved` is; finishing it waits for it.
    Promised(PromisedOwner, DnsQueryContext),
    /// Named by the event source's record as it stood on the reply path,
    /// before the source caught up with the query: a close of that socket and
    /// the bind of the endpoint's next one may still have been on their way.
    /// Finishing it reads the record again once it has caught up, as
    /// `Deferred` does, and that answer stands.
    Provisional(u32, DnsQueryContext),
    /// Resolved later from the owner an event source recorded, which outlives
    /// the socket (see [`deferred_query_owner`]), or from a socket-table scan
    /// the reply path could not run itself.
    Deferred(DnsQueryContext),
}

impl PendingOwner {
    /// Takes what the reply path can learn of `client`'s owner while the
    /// client still waits for its response, from where [`ReplyPathSource`]
    /// says, never blocking on an event source. A scan that is not due yet is
    /// left for later, racing the client's close, rather than stall every other
    /// query; the recorded owners, where there are any, answer it then.
    pub(crate) fn of(client: QueryClient<'_>, purpose: Purpose) -> Self {
        let context = client.context;
        if let Some(pid) = context
            .tcp
            .as_ref()
            .and_then(|connection| connection.cached())
        {
            return Self::Resolved(Ownership::Resolved(pid));
        }
        match reply_path_source(netmetrics::endpoint_owner::available()) {
            ReplyPathSource::Recorded => Self::Deferred(context.clone()),
            ReplyPathSource::RecordFirst => Self::record_first(
                context.clone(),
                netmetrics::endpoint_owner::recorded_owner_at,
            ),
            ReplyPathSource::Table => match reply_path_query_owner(client, purpose) {
                ReplyPathOwner::Known(owner) => Self::Resolved(owner),
                ReplyPathOwner::Promised(owner) => Self::Promised(owner, context.clone()),
                ReplyPathOwner::Busy => Self::Deferred(context.clone()),
            },
        }
    }

    /// What the record, read through `now` without waiting, says of
    /// `context`'s client: a provisional owner, or nothing yet. Reading it asks
    /// the source for the events it is missing, so the lookup that finishes
    /// this off the reply path finds them sooner.
    fn record_first(
        context: DnsQueryContext,
        now: impl FnOnce(
            netmetrics::Protocol,
            netmetrics::LocalEndpoint,
            std::time::Instant,
        ) -> netmetrics::endpoint_owner::EndpointOwner,
    ) -> Self {
        let (protocol, endpoint) = client_endpoint(&context);
        match now(protocol, endpoint, context.received_at) {
            netmetrics::endpoint_owner::EndpointOwner::Resolved(pid) => {
                Self::Provisional(pid, context)
            }
            _ => Self::Deferred(context),
        }
    }

    /// Finishes the lookup. May wait for the event source or scan the socket
    /// table; call it off the reply path.
    pub(crate) fn resolve(self, purpose: Purpose) -> Ownership {
        match self {
            Self::Resolved(owner) => owner,
            Self::Promised(owner, context) => owner
                .wait(&context)
                .unwrap_or_else(|| deferred_query_owner(&context, purpose)),
            Self::Provisional(pid, context) => {
                let owner = deferred_query_owner(&context, purpose);
                STATS.count_provisional(pid, owner);
                owner
            }
            Self::Deferred(context) => deferred_query_owner(&context, purpose),
        }
    }
}

/// Where the reply path looks for the owner of a query's client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyPathSource {
    /// Nowhere: an event source records the owners of the query's protocol,
    /// and proves within about a millisecond that it has caught up with the
    /// query (Linux, macOS), so the whole lookup runs off the reply path.
    Recorded,
    /// The record as it stands, without waiting (Windows). Until the next
    /// TCPIP marker its owner is provisional, and a miss is no answer.
    /// Reading it asks for the events it is missing, and the lookup off the
    /// reply path waits for them ([`RECORDED_OWNER_TIMEOUT`]). The socket table
    /// is not scanned here: that is left to the record's misses, off the reply
    /// path ([`deferred_query_owner`]).
    RecordFirst,
    /// The socket table when no native reader is available.
    Table,
}

/// All native readers cover both TCP and UDP.
fn reply_path_source(available: bool) -> ReplyPathSource {
    if !available {
        ReplyPathSource::Table
    } else if cfg!(windows) {
        ReplyPathSource::RecordFirst
    } else {
        ReplyPathSource::Recorded
    }
}

/// Owner lookups a receive loop hands off while it answers one query, to run
/// before that query's reply is sent, on a thread that may block (see
/// [`Self::run`]). They have to see the client's socket, and the client closes
/// it once the reply arrives.
#[derive(Default)]
pub(crate) struct HandedOffLookups(std::cell::RefCell<Vec<HandedOff>>);

struct HandedOff {
    protocol: netmetrics::Protocol,
    endpoint: netmetrics::LocalEndpoint,
    received_at: std::time::Instant,
    promise: std::sync::mpsc::SyncSender<Ownership>,
}

impl HandedOffLookups {
    /// These lookups, or `None` when nothing was handed off.
    pub(crate) fn any(mut self) -> Option<Self> {
        (!self.0.get_mut().is_empty()).then_some(self)
    }

    /// Hands off a lookup and returns its promise.
    fn hand_off(
        &self,
        protocol: netmetrics::Protocol,
        endpoint: netmetrics::LocalEndpoint,
        received_at: std::time::Instant,
    ) -> PromisedOwner {
        let (promise, owner) = std::sync::mpsc::sync_channel(1);
        self.0.borrow_mut().push(HandedOff {
            protocol,
            endpoint,
            received_at,
            promise,
        });
        PromisedOwner(owner)
    }

    /// Runs the lookups, scanning the socket tables when they must, and keeps
    /// each promise (see [`HandedOff::keep`]). Blocks for the scan; run it
    /// where that may.
    pub(crate) fn run(self) {
        for lookup in self.0.into_inner() {
            let owner = socket_table::fresh_socket_owner(
                netmetrics::SocketOwnerCache::shared(),
                lookup.protocol,
                lookup.endpoint,
                lookup.received_at,
            );
            lookup.keep(owner);
        }
    }
}

impl HandedOff {
    /// Sends `owner` to the waiter. Without one, as when the scan could not
    /// read the socket tables, the promise is dropped unkept, so the waiter's
    /// [`PromisedOwner::wait`] returns `None` at once and it looks the owner
    /// up another way.
    fn keep(self, owner: Option<Ownership>) {
        if let Some(owner) = owner {
            // The caller may have stopped waiting; the owner is then not needed.
            let _ = self.promise.send(owner);
        }
    }
}

/// Owner of the socket `client`'s query came from, as far as the reply path
/// can tell it.
///
/// Call it before the answer is sent, while the client's socket is still
/// bound. Most lookups are answered by the snapshot already taken, or need a
/// scan that is not due, and either is answered at once. One that may start a
/// scan, at most once per refresh interval, goes where `client.scans` says.
///
/// A lookup whose `purpose` is not worth a scan ([`Purpose::may_scan`]) is
/// answered [`Ownership::NotFound`] without one.
pub(crate) fn reply_path_query_owner(client: QueryClient<'_>, purpose: Purpose) -> ReplyPathOwner {
    if !purpose.may_scan() {
        return ReplyPathOwner::Known(Ownership::NotFound);
    }
    let context = client.context;
    let (protocol, endpoint) = client_endpoint(context);
    match lookup_without_scan(protocol, endpoint, context, false) {
        socket_table::WithoutScan::Owner(owner) => ReplyPathOwner::Known(owner),
        socket_table::WithoutScan::Busy => ReplyPathOwner::Busy,
        socket_table::WithoutScan::Blocks => match client.scans {
            Scans::HandedOff(lookups) => {
                ReplyPathOwner::Promised(lookups.hand_off(protocol, endpoint, context.received_at))
            }
            Scans::Here => scan_here(protocol, endpoint, context.received_at, false)
                .map_or(ReplyPathOwner::Busy, ReplyPathOwner::Known),
        },
    }
}

/// [`reply_path_query_owner`] off the reply path: it waits behind a scan
/// already running, or for the next one, and always answers.
fn table_query_owner(context: &DnsQueryContext, purpose: Purpose) -> Ownership {
    if !purpose.may_scan() {
        return Ownership::NotFound;
    }
    let (protocol, endpoint) = client_endpoint(context);
    match lookup_without_scan(protocol, endpoint, context, true) {
        socket_table::WithoutScan::Owner(owner) => owner,
        socket_table::WithoutScan::Busy | socket_table::WithoutScan::Blocks => {
            scan_here(protocol, endpoint, context.received_at, true).unwrap_or(Ownership::NotFound)
        }
    }
}

/// What a lookup would do without blocking. Nearly every lookup is answered by
/// the snapshot already taken, or needs a scan that is not due. Neither
/// blocks, and stepping off an async worker for them cost each answer more
/// than the lookup itself: it hands the worker's tasks to another thread,
/// which has to wake.
fn lookup_without_scan(
    protocol: netmetrics::Protocol,
    endpoint: netmetrics::LocalEndpoint,
    context: &DnsQueryContext,
    wait_for_scan: bool,
) -> socket_table::WithoutScan {
    socket_table::lookup_without_scan(
        netmetrics::SocketOwnerCache::shared(),
        protocol,
        endpoint,
        context.received_at,
        wait_for_scan,
    )
}

/// Runs a lookup that may scan on this thread, first stepping off the async
/// worker on a multi-threaded runtime so its other tasks keep running.
fn scan_here(
    protocol: netmetrics::Protocol,
    endpoint: netmetrics::LocalEndpoint,
    received_at: std::time::Instant,
    wait_for_scan: bool,
) -> Option<Ownership> {
    let lookup =
        || socket_table::lookup_socket_owner(protocol, endpoint, received_at, wait_for_scan);
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::CurrentThread => {
            tokio::task::block_in_place(lookup)
        }
        _ => lookup(),
    }
}

/// Maximum time since arrival for the native reader to catch up. A Windows
/// marker normally wakes the worker sooner. Keep the old delivery window
/// when the session cannot establish progress.
pub(crate) const RECORDED_OWNER_TIMEOUT: std::time::Duration = if cfg!(windows) {
    std::time::Duration::from_millis(1_250)
} else {
    std::time::Duration::from_millis(50)
};

/// Owner of the socket `context`'s query came from, as the event source
/// recorded it for the client endpoint when the query arrived.
///
/// The recorded owner is exact even after the client's socket has closed or
/// its port has gone to another process, so this runs after the answer is
/// sent. Only when the source has no answer, such as for a socket opened
/// before it started, does it fall back to a socket table lookup, which then
/// sees the socket only if it is still bound. Blocks until
/// [`RECORDED_OWNER_TIMEOUT`] after the query arrived at the latest, plus that
/// lookup; call it off the reply path.
///
/// The table fallback is skipped where it would name another socket than the
/// client's: for a job that waited in a backlog past the query deadline, when
/// the client has given up and its port may belong to another process; and
/// when the record names an owner of the endpoint now that it did not name
/// for the query, a socket bound there since.
pub(crate) fn deferred_query_owner(context: &DnsQueryContext, purpose: Purpose) -> Ownership {
    deferred_query_owner_from(context, purpose, |protocol, endpoint, at, wait| {
        if let Some(connection) = &context.tcp
            && at == context.received_at
        {
            return connection.owner_at(endpoint, at, wait);
        }
        netmetrics::endpoint_owner::owner_at(protocol, endpoint, at, wait)
    })
}

/// [`deferred_query_owner`], reading recorded owners from `recorded`, which
/// is given how long it may wait for the event source to catch up.
fn deferred_query_owner_from(
    context: &DnsQueryContext,
    purpose: Purpose,
    recorded: impl Fn(
        netmetrics::Protocol,
        netmetrics::LocalEndpoint,
        std::time::Instant,
        std::time::Duration,
    ) -> netmetrics::endpoint_owner::EndpointOwner,
) -> Ownership {
    let (protocol, endpoint) = client_endpoint(context);
    // The wait is counted from when the query arrived, not from now: the
    // worker runs lookups one after another, so a fresh wait each would let a
    // stalled source hold every queued lookup up by the whole timeout again.
    let wait = RECORDED_OWNER_TIMEOUT.saturating_sub(context.received_at.elapsed());
    let at_query = recorded(protocol, endpoint, context.received_at, wait);
    STATS.count_recorded(at_query, endpoint.address.is_loopback());
    // Off the reply path, so the fallback can wait for a scan in progress.
    let owner = prefer_recorded(at_query, || {
        if port_may_be_reused(context.received_at) {
            STATS.table_skipped.fetch_add(1, Ordering::Relaxed);
            return Ownership::NotFound;
        }
        // The record named no owner for the query; one it names now was bound
        // since, and the table would name that socket for this query.
        if let netmetrics::endpoint_owner::EndpointOwner::Resolved(_) = recorded(
            protocol,
            endpoint,
            std::time::Instant::now(),
            std::time::Duration::ZERO,
        ) {
            STATS.table_rebound.fetch_add(1, Ordering::Relaxed);
            return Ownership::NotFound;
        }
        let owner = table_query_owner(context, purpose);
        let answered = if owner.resolved_pid().is_some() {
            &STATS.table_resolved
        } else {
            &STATS.table_unresolved
        };
        answered.fetch_add(1, Ordering::Relaxed);
        owner
    });
    STATS.log_periodically();
    owner
}

/// How deferred client attribution was answered, so the share of lookups that
/// fall through to a socket-table scan, and why, shows in the debug log.
struct AttributionStats {
    recorded: AtomicU64,
    not_found: AtomicU64,
    untrusted: AtomicU64,
    behind: AtomicU64,
    unavailable: AtomicU64,
    /// Lookups the event source did not answer for a loopback client.
    loopback_misses: AtomicU64,
    table_resolved: AtomicU64,
    table_unresolved: AtomicU64,
    /// Fallbacks skipped because the query was already past its deadline.
    table_skipped: AtomicU64,
    /// Fallbacks skipped because the record names a socket bound to the
    /// endpoint after the query.
    table_rebound: AtomicU64,
    /// Provisional owners the record named again once it caught up.
    provisional_confirmed: AtomicU64,
    /// Provisional owners it then named differently, or not at all.
    provisional_overturned: AtomicU64,
    last_log: parking_lot::Mutex<Option<std::time::Instant>>,
}

const STATS_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

static STATS: AttributionStats = AttributionStats {
    recorded: AtomicU64::new(0),
    not_found: AtomicU64::new(0),
    untrusted: AtomicU64::new(0),
    behind: AtomicU64::new(0),
    unavailable: AtomicU64::new(0),
    loopback_misses: AtomicU64::new(0),
    table_resolved: AtomicU64::new(0),
    table_unresolved: AtomicU64::new(0),
    table_skipped: AtomicU64::new(0),
    table_rebound: AtomicU64::new(0),
    provisional_confirmed: AtomicU64::new(0),
    provisional_overturned: AtomicU64::new(0),
    last_log: parking_lot::Mutex::new(None),
};

impl AttributionStats {
    fn count_recorded(&self, recorded: netmetrics::endpoint_owner::EndpointOwner, loopback: bool) {
        use netmetrics::endpoint_owner::EndpointOwner;
        let counter = match recorded {
            EndpointOwner::Resolved(_) => {
                self.recorded.fetch_add(1, Ordering::Relaxed);
                return;
            }
            EndpointOwner::NotFound => &self.not_found,
            EndpointOwner::Untrusted => &self.untrusted,
            EndpointOwner::Behind => &self.behind,
            EndpointOwner::Unavailable => &self.unavailable,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if loopback {
            self.loopback_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts whether `confirmed` names the provisional owner `pid` again.
    fn count_provisional(&self, pid: u32, confirmed: Ownership) {
        let counter = if confirmed == Ownership::Resolved(pid) {
            &self.provisional_confirmed
        } else {
            &self.provisional_overturned
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn log_periodically(&self) {
        let now = std::time::Instant::now();
        {
            let mut last = self.last_log.lock();
            if last.is_some_and(|at| now.duration_since(at) < STATS_LOG_INTERVAL) {
                return;
            }
            *last = Some(now);
        }
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        tracing::debug!(
            recorded = load(&self.recorded),
            not_found = load(&self.not_found),
            untrusted = load(&self.untrusted),
            behind = load(&self.behind),
            unavailable = load(&self.unavailable),
            loopback_misses = load(&self.loopback_misses),
            table_resolved = load(&self.table_resolved),
            table_unresolved = load(&self.table_unresolved),
            table_skipped = load(&self.table_skipped),
            table_rebound = load(&self.table_rebound),
            provisional_confirmed = load(&self.provisional_confirmed),
            provisional_overturned = load(&self.provisional_overturned),
            shared_table_scans = shared_table_scans(),
            "dns client attribution totals"
        );
    }
}

/// Socket-table scans the process-wide owner cache has run, for DNS lookups
/// and for every other user of it.
pub(crate) fn shared_table_scans() -> u64 {
    netmetrics::SocketOwnerCache::shared().scans()
}

/// When a query received at `received_at` reaches its deadline.
fn query_deadline(received_at: std::time::Instant) -> std::time::Instant {
    received_at
        .checked_add(antiwire_tuning::DNS_QUERY_DEADLINE)
        .unwrap_or(received_at)
}

/// Whether a query received at `received_at` is past its deadline, after which
/// the client's port may have gone to another process.
fn port_may_be_reused(received_at: std::time::Instant) -> bool {
    received_at.elapsed() > antiwire_tuning::DNS_QUERY_DEADLINE
}

fn prefer_recorded(
    recorded: netmetrics::endpoint_owner::EndpointOwner,
    fallback: impl FnOnce() -> Ownership,
) -> Ownership {
    match recorded {
        netmetrics::endpoint_owner::EndpointOwner::Resolved(pid) => Ownership::Resolved(pid),
        _ => fallback(),
    }
}

/// The client endpoint `context`'s query came from. A redirected query
/// arrives from a synthetic endpoint; its flow belongs to the one it replaced.
fn client_endpoint(context: &DnsQueryContext) -> (netmetrics::Protocol, netmetrics::LocalEndpoint) {
    let protocol = match context.transport {
        Transport::Tcp => netmetrics::Protocol::Tcp,
        Transport::Udp => netmetrics::Protocol::Udp,
    };
    let endpoint = netmetrics::LocalEndpoint {
        address: context.client_addr,
        port: context.client_port,
    };
    let endpoint =
        netmetrics::dns_divert::original_endpoint(protocol, endpoint).unwrap_or(endpoint);
    (protocol, endpoint)
}

#[cfg(all(windows, feature = "bench-internals"))]
pub(crate) fn run_snapshot_benchmark() {
    socket_table::run_snapshot_benchmark();
}

#[cfg(test)]
mod refine_tests {
    use super::*;
    use netmetrics::endpoint_owner::EndpointOwner;

    fn context_for(
        socket: &std::net::UdpSocket,
        received_at: std::time::Instant,
    ) -> DnsQueryContext {
        let local = socket.local_addr().expect("local address");
        DnsQueryContext {
            tcp: None,
            client_addr: local.ip(),
            client_port: local.port(),
            transport: crate::query_context::Transport::Udp,
            received_at,
        }
    }

    /// A lookup handed off a receive loop comes back with its reply, to run
    /// elsewhere, and names the owner to whoever waits on its promise.
    #[test]
    fn a_lookup_handed_off_the_receive_loop_keeps_its_promise() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let context = context_for(&socket, std::time::Instant::now());
        let (protocol, endpoint) = client_endpoint(&context);
        assert!(
            HandedOffLookups::default().any().is_none(),
            "a reply with nothing handed off carries no lookups"
        );
        let lookups = HandedOffLookups::default();
        let promise = lookups.hand_off(protocol, endpoint, context.received_at);
        lookups.any().expect("the lookup comes back").run();
        assert_eq!(
            promise.wait(&context),
            Some(Ownership::Resolved(std::process::id()))
        );
    }

    /// A lookup that is never run, as when the receive loop holds as many
    /// replies as it may, breaks its promise, and the waiter looks the owner
    /// up itself instead of waiting out the query deadline.
    #[test]
    fn a_dropped_hand_off_lets_the_waiter_look_the_owner_up_itself() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let context = context_for(&socket, std::time::Instant::now());
        let (protocol, endpoint) = client_endpoint(&context);
        let lookups = HandedOffLookups::default();
        let promise = lookups.hand_off(protocol, endpoint, context.received_at);
        drop(lookups);
        let started = std::time::Instant::now();
        assert_eq!(promise.wait(&context), None);
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    /// A handed-off lookup whose scan could not read the socket tables has no
    /// owner to send: the waiter is not told "not found", and looks the owner
    /// up itself at once.
    #[test]
    fn a_hand_off_without_an_owner_lets_the_waiter_look_it_up_itself() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let context = context_for(&socket, std::time::Instant::now());
        let (protocol, endpoint) = client_endpoint(&context);
        let lookups = HandedOffLookups::default();
        let promise = lookups.hand_off(protocol, endpoint, context.received_at);
        let lookup = lookups
            .0
            .into_inner()
            .pop()
            .expect("the lookup was handed off");
        lookup.keep(None);
        let started = std::time::Instant::now();
        assert_eq!(promise.wait(&context), None);
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    /// The regression this guards: the attribution worker runs its lookups
    /// one after another, and each gave the event source a fresh
    /// [`RECORDED_OWNER_TIMEOUT`] to catch up. With the source stalled, every
    /// queued lookup waited that long again, so the backlog grew by 50 ms a
    /// job. A query is owed that wait once, counted from when it arrived.
    #[test]
    fn a_stalled_event_source_delays_queued_lookups_once_not_once_each() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        const JOBS: usize = 10;
        // Each waits out what it is given, as a source that never catches up does.
        fn stalled(
            _: netmetrics::Protocol,
            _: netmetrics::LocalEndpoint,
            _: std::time::Instant,
            wait: std::time::Duration,
        ) -> EndpointOwner {
            std::thread::sleep(wait);
            EndpointOwner::Behind
        }
        // Past the deadline, so no lookup goes on to the socket table.
        let received_at = std::time::Instant::now()
            .checked_sub(antiwire_tuning::DNS_QUERY_DEADLINE + std::time::Duration::from_secs(1))
            .expect("instant supports subtraction");
        let context = DnsQueryContext {
            tcp: None,
            client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            client_port: 50_000,
            transport: crate::query_context::Transport::Udp,
            received_at,
        };
        let worker = crate::bounded_worker::BoundedWorker::for_closures(JOBS);
        let done = Arc::new(AtomicUsize::new(0));
        let started = std::time::Instant::now();
        for _ in 0..JOBS {
            let context = context.clone();
            let done = Arc::clone(&done);
            assert!(
                worker
                    .submit(Box::new(move || {
                        let owner =
                            deferred_query_owner_from(&context, Purpose::BlockedQuery, stalled);
                        assert_eq!(owner, Ownership::NotFound);
                        done.fetch_add(1, Ordering::Relaxed);
                    }))
                    .is_ok()
            );
        }
        while done.load(Ordering::Relaxed) < JOBS {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "worker stuck"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let drained = started.elapsed();
        worker.shutdown();
        eprintln!("{JOBS} lookups behind a stalled event source drained in {drained:?}");
        assert!(
            drained < RECORDED_OWNER_TIMEOUT,
            "lookups past their wait must not wait again: {drained:?}"
        );
    }

    #[test]
    fn only_an_unavailable_reader_selects_the_table_on_the_reply_path() {
        assert_eq!(reply_path_source(false), ReplyPathSource::Table);
        let active = if cfg!(windows) {
            ReplyPathSource::RecordFirst
        } else {
            ReplyPathSource::Recorded
        };
        assert_eq!(reply_path_source(true), active);
    }

    /// The record read on the reply path names a provisional owner, or leaves
    /// the lookup to finish later; it never turns to the socket table.
    #[test]
    fn the_record_first_reply_path_never_scans() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let context = context_for(&socket, std::time::Instant::now());
        assert!(matches!(
            PendingOwner::record_first(context.clone(), |_, _, _| EndpointOwner::Resolved(7)),
            PendingOwner::Provisional(7, _)
        ));
        for miss in [
            EndpointOwner::Behind,
            EndpointOwner::NotFound,
            EndpointOwner::Untrusted,
            EndpointOwner::Unavailable,
        ] {
            assert!(matches!(
                PendingOwner::record_first(context.clone(), |_, _, _| miss),
                PendingOwner::Deferred(_)
            ));
        }
    }

    /// A provisional owner is not the answer: the record read once it caught
    /// up is, as when the provisional owner's socket had closed and the port
    /// gone to another process before the query, both delivered late.
    #[test]
    fn the_record_once_caught_up_overrules_a_provisional_owner() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let context = context_for(&socket, std::time::Instant::now());
        let caught_up = |_, _, _, _| EndpointOwner::Resolved(8);
        assert_eq!(
            deferred_query_owner_from(&context, Purpose::BlockedQuery, caught_up),
            Ownership::Resolved(8)
        );
    }

    /// The regression this guards: a lookup the record could not answer went
    /// on to the socket table, which names whoever holds the port when it is
    /// scanned. The record knows a socket bound there since the query, so the
    /// table is not asked; a socket it never saw bound, such as one opened
    /// before the source started, still is.
    #[test]
    fn a_socket_the_record_saw_bound_after_the_query_keeps_the_table_out() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let received_at = std::time::Instant::now();
        let context = context_for(&socket, received_at);
        let rebound = |_: netmetrics::Protocol,
                       _: netmetrics::LocalEndpoint,
                       at: std::time::Instant,
                       _: std::time::Duration| {
            if at > received_at {
                EndpointOwner::Resolved(9)
            } else {
                EndpointOwner::Behind
            }
        };
        // The client's socket is open, so the table would name this process.
        assert_eq!(
            deferred_query_owner_from(&context, Purpose::BlockedQuery, rebound),
            Ownership::NotFound,
            "the table was not asked"
        );

        let never_bound = |_, _, _, _| EndpointOwner::Behind;
        assert_eq!(
            deferred_query_owner_from(&context, Purpose::BlockedQuery, never_bound),
            Ownership::Resolved(std::process::id()),
            "a socket the record never saw is the table's to name"
        );
    }

    #[test]
    fn a_recorded_owner_skips_the_socket_table() {
        assert_eq!(
            prefer_recorded(EndpointOwner::Resolved(2222), || {
                panic!("a recorded owner needs no lookup")
            }),
            Ownership::Resolved(2222)
        );
    }

    #[test]
    fn the_socket_table_answers_without_a_recorded_owner() {
        for recorded in [
            EndpointOwner::NotFound,
            EndpointOwner::Untrusted,
            EndpointOwner::Behind,
            EndpointOwner::Unavailable,
        ] {
            assert_eq!(
                prefer_recorded(recorded, || Ownership::Resolved(1111)),
                Ownership::Resolved(1111)
            );
        }
    }

    /// A scan off Windows stalls the receive loop for tens of milliseconds, so only a
    /// blocked query's row may ask for one there.
    #[test]
    fn a_served_answer_is_worth_a_scan_only_where_one_is_cheap() {
        assert!(Purpose::BlockedQuery.may_scan());
        assert_eq!(Purpose::ServedAnswer.may_scan(), cfg!(windows));
        if !Purpose::ServedAnswer.may_scan() {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let local = socket.local_addr().expect("local address");
            let context = DnsQueryContext {
                tcp: None,
                client_addr: local.ip(),
                client_port: local.port(),
                transport: crate::query_context::Transport::Udp,
                received_at: std::time::Instant::now(),
            };
            let scans = shared_table_scans();
            assert!(matches!(
                reply_path_query_owner(QueryClient::scanned_here(&context), Purpose::ServedAnswer),
                ReplyPathOwner::Known(Ownership::NotFound)
            ));
            assert_eq!(
                deferred_query_owner(&context, Purpose::ServedAnswer),
                Ownership::NotFound
            );
            assert_eq!(shared_table_scans(), scans, "neither lookup scanned");
        }
    }

    #[test]
    fn only_a_query_past_its_deadline_may_have_lost_its_port() {
        assert!(!port_may_be_reused(std::time::Instant::now()));
        let late = std::time::Instant::now()
            .checked_sub(antiwire_tuning::DNS_QUERY_DEADLINE + std::time::Duration::from_secs(1))
            .expect("instant supports subtraction");
        assert!(port_may_be_reused(late));
    }
}

#[cfg(test)]
mod reply_path_tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use netmetrics::owner_cache::{Pending, Wait};
    use netmetrics::{LocalEndpoint, Protocol, SocketOwnerCache, SocketOwnerSnapshot};

    use super::Ownership;
    use super::socket_table::{WithoutScan, fresh_socket_owner, lookup_without_scan, reported};

    /// The refresh interval of the caches under test, which is the shared cache's.
    const REFRESH: Duration = Duration::from_millis(250);

    fn local(port: u16) -> LocalEndpoint {
        LocalEndpoint {
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        }
    }

    /// The regression this guards: every reply-path lookup stepped off its
    /// async worker, though only a scan blocks and one is due at most once
    /// per refresh interval.
    #[test]
    fn a_lookup_blocks_only_for_a_scan_it_will_run_or_wait_for() {
        let scans = AtomicUsize::new(0);
        let cache = SocketOwnerCache::with_scanner(REFRESH, |_| {
            scans.fetch_add(1, Ordering::Relaxed);
            let mut owners = SocketOwnerSnapshot::default();
            owners.insert_udp(local(50_000), 7);
            owners
        });
        let without_scan = |port, wait_for_scan| {
            lookup_without_scan(
                &cache,
                Protocol::Udp,
                local(port),
                Instant::now(),
                wait_for_scan,
            )
        };

        assert_eq!(
            without_scan(50_000, false),
            WithoutScan::Blocks,
            "nothing is scanned yet, so the lookup has to scan"
        );
        assert_eq!(
            cache.owner(Protocol::Udp, local(50_000), Instant::now(), Wait::Never),
            Ok(Ownership::Resolved(7))
        );

        assert_eq!(
            without_scan(50_000, false),
            WithoutScan::Owner(Ownership::Resolved(7)),
            "a socket in the snapshot is answered from it"
        );
        assert_eq!(
            without_scan(50_001, false),
            WithoutScan::Busy,
            "the reply path does not wait for a scan that is not due"
        );
        assert_eq!(
            without_scan(50_001, true),
            WithoutScan::Blocks,
            "a caller that may wait blocks for that scan"
        );
        assert_eq!(scans.load(Ordering::Relaxed), 1, "asking scans nothing");
    }

    /// The regression this guards: a lookup handed off the receive loop
    /// waited as one off the reply path does, for the refresh interval to
    /// allow its scan, though its reply is held back until it answers. It is
    /// handed off when a scan is due, so a scan started since usually answers
    /// it; when the one that took the slot left nothing newer than its query,
    /// as a scan that panicked does, the reply waited out the interval.
    /// A scan that could not read the socket tables says nothing about the
    /// client, so its lookup has no owner and is answered another way; a
    /// passed deadline still finds none.
    #[test]
    fn a_failed_scan_reports_no_owner_and_a_passed_deadline_none_found() {
        assert_eq!(reported(Err(Pending::ScanFailed)), None);
        assert_eq!(reported(Err(Pending::Busy)), None);
        assert_eq!(
            reported(Err(Pending::DeadlinePassed)),
            Some(Ownership::NotFound)
        );
        assert_eq!(
            reported(Ok(Ownership::Resolved(7))),
            Some(Ownership::Resolved(7))
        );
    }

    #[test]
    fn a_handed_off_lookup_never_waits_for_the_refresh_interval() {
        let scans = AtomicUsize::new(0);
        let cache = SocketOwnerCache::with_scanner(REFRESH, |_| {
            scans.fetch_add(1, Ordering::Relaxed);
            SocketOwnerSnapshot::default()
        });
        // This scan takes the slot but predates the query, so it cannot say
        // whether the client's socket, bound later, is open.
        let _ = cache.owner(Protocol::Udp, local(50_001), Instant::now(), Wait::Never);
        std::thread::sleep(Duration::from_millis(5));
        let received_at = Instant::now();

        let started = Instant::now();
        assert_eq!(
            fresh_socket_owner(&cache, Protocol::Udp, local(50_000), received_at),
            Some(Ownership::NotFound)
        );
        assert!(
            started.elapsed() < REFRESH / 2,
            "the lookup scanned at once: {:?}",
            started.elapsed()
        );
        assert_eq!(scans.load(Ordering::Relaxed), 2);
    }
}

/// Elevated measurement of client attribution, from the socket tables alone and with
/// recorded owners.
#[cfg(all(test, windows, feature = "bench-internals"))]
mod live_attribution;
