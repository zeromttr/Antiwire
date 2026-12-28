#[cfg(test)]
use crate::Result;
use crate::processor::{FlowProcessor, NameRequest, Naming, Opening};
use crate::store::FlowStore;
use antiwire_events::CollectorHealth;
use antiwire_store::{ConnectionLogAttribution, NewConnectionLog};
#[cfg(test)]
use antiwire_tuning::{
    FLOW_ACTIVE_FLOWS_HARD_CAP, FLOW_FLUSH_FAILURES_BEFORE_DEGRADED, UNOWNED_FLOW_WRITE_DELAY,
};
use antiwire_tuning::{
    FLOW_BYTE_SAVE_INTERVAL, FLOW_EVICTED_OWNERS_CAP, FLOW_IDLE_TIMEOUT_MS,
    FLOW_PENDING_ATTRIBUTION_HARD_CAP, FLOW_PENDING_WRITE_HARD_CAP, FLOW_WRITE_BATCH_SIZE,
    FLOW_WRITE_COALESCE_WINDOW,
};
#[cfg(test)]
use netmetrics_core::FlowEvent;
use netmetrics_core::expiring_map::ExpiringMap;
#[cfg(test)]
use netmetrics_core::{ByteDelta, DegradeReason, FlowMeta, ProcessIdentity, Protocol};
use netmetrics_core::{FlowKey, SocketCookie, Timestamp};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
#[cfg(test)]
use tokio::sync::mpsc;

mod attribution;
mod degradation;
use degradation::AttributionReport;
mod lifecycle;
mod persistence;
#[cfg(test)]
mod test_hooks;
use attribution::application_identity;

#[cfg(test)]
#[path = "tracker/attribution_tests.rs"]
mod attribution_tests;

const RECEIVE_BATCH_LIMIT: usize = 256;

/// When the supervisor decides the tracker has stalled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WatchdogTiming {
    /// How often the supervisor samples the tracker's progress counter.
    interval: Duration,
    /// Consecutive samples without progress before a stall is reported.
    stall_ticks: u32,
}

impl Default for WatchdogTiming {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            stall_ticks: 4,
        }
    }
}

/// Distinct applications whose finished-flow bytes are remembered for rates.
/// Beyond this, new applications simply start from their live flows.
const CLOSED_APP_BYTES_CAP: usize = 4_096;
/// Destinations reported per application.
const TOP_DESTINATIONS: usize = 3;

/// One application owning live flows (see [`FlowTracker::active_applications`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveApplication {
    /// Stable identity (see `application_identity`), for pairing snapshots.
    pub key: String,
    pub app_name: String,
    pub app_path: String,
    /// Its tracked flows, leaving out those whose connection is no longer
    /// established and has not closed yet.
    pub connection_count: u32,
    /// Bytes moved since the daemon started, finished flows included, so two
    /// snapshots give a rate. Only a flow re-attributed away can lower it.
    pub total_sent: u64,
    pub total_received: u64,
    /// Busiest destinations first (domain once known, else the IP).
    pub top_destinations: Vec<String>,
    pub destination_count: u32,
    /// When its newest live flow opened.
    pub newest_opened_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CachedGeo {
    pub(super) country_code: String,
    pub(super) isp: String,
}

#[derive(Debug, Clone)]
struct ActiveFlow {
    /// Tracker-assigned session id. One `ActiveFlow` owns exactly one value,
    /// so the store can tell repeats from the same connection apart from a new
    /// connection reusing the tuple. Superseded and reopened flows get fresh ids.
    conn_id: u64,
    /// Pid observed when the flow opened, pinned as the store identity's pid
    /// component. The live `pid` may resolve afterwards (unknown flows) or be
    /// re-attributed, so it must not feed the identity: every flush of one
    /// connection has to carry the same triple.
    open_pid: u32,
    app_id: i32,
    app_path: String,
    app_name: String,
    pid: u32,
    bytes_sent: u64,
    bytes_received: u64,
    /// Byte totals already persisted for this active session (upsert deltas).
    persisted_sent: u64,
    persisted_received: u64,
    byte_saves: ByteSaves,
    /// Whether a `connection_logs` row exists for this flow key.
    db_row_created: bool,
    /// Application identity used by the row already in `connection_logs`.
    persisted_app_id: i32,
    /// Last `dst_domain` written for this active session.
    persisted_domain: String,
    /// Cached `GeoIP` result for this flow's remote address so periodic flushes
    /// do not repeat `MaxMind` lookups.
    geo: Option<CachedGeo>,
    name_lookup: NameLookup,
    traffic_template: Option<Arc<antiwire_events::TrafficEvent>>,
    /// Per-socket identity, when a backend resolved one for this flow.
    cookie: Option<SocketCookie>,
    /// Creation timestamp of `pid`, when netmet gave one. A later owner
    /// netmet names for the flow is checked against it, so another process
    /// that took the PID over cannot rename the flow.
    process_start_ts: Option<u64>,
    /// When that process started, and when the backend saw the flow open, as DNS hints
    /// are stamped ([`netmetrics::counting_sleep`]).
    process_started: Option<Instant>,
    open_at: Instant,
    /// Set once the backend reports the flow's connection no longer established
    /// (`FlowEvent::Finishing`). The flow is then no longer one of its
    /// application's connections, and still takes bytes until it closes.
    finishing: bool,
    /// When it opened, was heard of and was last heard from. How long ago is asked of the
    /// `Instant`s alone: the system clock can be set in between. The dates are its row's.
    opened_at: OffsetDateTime,
    heard_at: Instant,
    last_seen: OffsetDateTime,
    active_at: Instant,
}

impl ActiveFlow {
    /// The flow was heard from just now. Its row does not say so of a time before it
    /// opened, though the system clock was set back in between.
    fn touch(&mut self) {
        self.last_seen = OffsetDateTime::now_utc().max(self.opened_at);
        self.active_at = Instant::now();
    }
}

/// What names a flow's owner: its process, the application that process is filed under, and
/// its socket.
#[derive(Debug)]
struct FlowOwner {
    pid: u32,
    process_start_ts: Option<u64>,
    /// When the process started, as [`ActiveFlow::process_started`].
    process_started: Option<Instant>,
    app_id: i32,
    app_path: String,
    app_name: String,
    cookie: Option<SocketCookie>,
}

/// When an active flow's name should be looked up again, and what the
/// answer may then do to the name already written.
///
/// A lookup is judged at the time the flow opened, so its answer changes only
/// when DNS evidence arrives for the flow's address or the flow turns out to
/// belong to another process or application. Until one of those happens the
/// flow is left alone.
///
/// The last lookup's [`Naming`] says what arriving evidence means. While the
/// answer is provisional the evidence may be from before the flow opened, and
/// the next answer replaces the name. After that it can only confirm a name
/// that is not final, and a final name is left alone whatever arrives.
#[derive(Debug, Clone, Default)]
struct NameLookup {
    /// The PID and application the last lookup was made for, and what it said
    /// of its answer; `None` before the first.
    last: Option<((u32, i32), Naming)>,
    /// When the first DNS evidence that could change the answer arrived, of
    /// what has been noticed since that lookup.
    evidence_at: Option<Instant>,
}

impl NameLookup {
    /// DNS evidence for the flow's address arrived at `arrived`. It is noticed
    /// a flush tick later or more, and what it may do to the name goes by when
    /// it arrived.
    fn note_evidence(&mut self, arrived: Instant) {
        if self.last.is_some_and(|(_, naming)| naming.open_at(arrived)) {
            self.evidence_at.get_or_insert(arrived);
        }
    }

    /// What the last lookup said of its answer, unless it was made for
    /// another owner than `pid` and `app_id`, or there was none.
    fn naming_for(&self, pid: u32, app_id: i32) -> Option<Naming> {
        self.last
            .filter(|(owner, _)| *owner == (pid, app_id))
            .map(|(_, naming)| naming)
    }

    /// Whether a lookup for a flow of `pid` and `app_id` could find more than
    /// the last one did.
    fn due(&self, pid: u32, app_id: i32) -> bool {
        self.naming_for(pid, app_id).is_none() || self.evidence_at.is_some()
    }

    /// What to ask of the name of a flow of `pid` and `app_id`, opened at
    /// `opening`, as its row is written.
    fn request(&self, pid: u32, app_id: i32, opening: Opening) -> NameRequest {
        let Some(naming) = self.naming_for(pid, app_id) else {
            // The name, if there is one, was judged for another owner.
            return NameRequest::replacing(opening);
        };
        match self.evidence_at {
            Some(noticed) => NameRequest::Judge {
                opening,
                replaces: naming.provisional_at(noticed),
            },
            None => NameRequest::Keep,
        }
    }

    /// [`Self::request`] for a flow that closes at `now`. Its row is not
    /// written again, so the name is looked up once more whether or not
    /// evidence has been noticed, unless it is final.
    fn closing_request(
        &self,
        pid: u32,
        app_id: i32,
        opening: Opening,
        now: Instant,
    ) -> NameRequest {
        let Some(naming) = self.naming_for(pid, app_id) else {
            return NameRequest::replacing(opening);
        };
        let noticed = self.evidence_at.unwrap_or(now);
        if !naming.open_at(noticed) {
            return NameRequest::Keep;
        }
        NameRequest::Judge {
            opening,
            replaces: naming.provisional_at(noticed),
        }
    }

    /// A lookup for a flow of `pid` and `app_id` was made, said `naming` of
    /// its answer, and the answer was kept.
    fn made(&mut self, pid: u32, app_id: i32, naming: Naming) {
        self.last = Some(((pid, app_id), naming));
        self.evidence_at = None;
    }
}

/// When the bytes an active flow carries are written to its row.
///
/// Adding bytes to a row costs a page write however few they are, so a flow that keeps
/// carrying them has them written once per [`FLOW_BYTE_SAVE_INTERVAL`]. The bytes that
/// follow a quiet interval, and the first a row takes, are written by the next pass.
#[derive(Debug, Clone, Default)]
struct ByteSaves {
    /// When bytes were last written; `None` before the first.
    saved_at: Option<Instant>,
    /// Whether the flow has carried bytes since a pass over the active flows last wrote
    /// or put off its bytes.
    fresh: bool,
    /// How many passes put off fresh bytes since the row was last written.
    put_off: u32,
}

impl ByteSaves {
    /// Whether bytes not yet written are due at `now` without waiting for the pass that
    /// writes every flow's.
    fn due(&self, now: Instant) -> bool {
        self.saved_at
            .is_none_or(|at| now.saturating_duration_since(at) >= FLOW_BYTE_SAVE_INTERVAL)
    }

    /// A pass left the flow's row as it is.
    fn note_put_off(&mut self) {
        if std::mem::take(&mut self.fresh) {
            self.put_off = self.put_off.saturating_add(1);
        }
    }

    /// The flow's row was written, with bytes last at `saved_at`.
    fn note_saved(&mut self, saved_at: Option<Instant>) {
        *self = Self {
            saved_at,
            ..Self::default()
        };
    }

    /// The updates that writing the flow's row now stands for: those put off, and one
    /// more if it has fresh bytes or, as `other_change` says, something else to write.
    fn updates(&self, other_change: bool) -> u32 {
        self.put_off
            .saturating_add(u32::from(self.fresh || other_change))
    }
}

/// Aggregates [`FlowEvent`]s and writes connection logs in batches.
///
/// [`Self::run`] does one unit of work at a time, and [`Self::save_unsaved`] comes
/// between two, so the tracker's state has one writer. The other mutexes are there for
/// the readers on other threads.
pub struct FlowTracker<S: FlowStore> {
    /// Held for each unit of work.
    unit: Mutex<()>,
    store: S,
    processor: Option<Arc<FlowProcessor>>,
    active: Mutex<HashMap<FlowKey, ActiveFlow>>,
    /// The owners of the flows evicted while netmet still had them open, by when each was.
    /// netmet names a flow's owner when it learns one, not again when the flow carries
    /// bytes after being idle here, so an evicted flow could not be named again. Each is
    /// kept until its flow is tracked again or closes; past the cap the oldest goes first.
    evicted_owners: Mutex<ExpiringMap<FlowKey, FlowOwner, Instant>>,
    /// Bytes of finished flows per application identity, so an application's
    /// running total survives its connections closing.
    closed_app_bytes: Mutex<HashMap<String, (u64, u64)>>,
    pending_attributions: Mutex<VecDeque<ConnectionLogAttribution>>,
    pending: Mutex<Vec<NewConnectionLog>>,
    /// Degradation reasons already reported, so a backend restart loop cannot spam the log.
    reported_degradations: Mutex<HashSet<String>>,
    /// When attribution was last reported at info level, and what it showed.
    attribution_report: Mutex<AttributionReport>,
    /// Capability status shared with the IPC layer, when the daemon wired one in.
    collector_health: Option<Arc<CollectorHealth>>,
    /// Consecutive failures of the queued-write flush (closed logs and
    /// re-attributions), for degradation reporting.
    queue_flush_failures: AtomicU32,
    /// Consecutive failures of the active-flow byte flush. Kept apart from the
    /// queued-write streak so one path succeeding cannot hide the other failing.
    active_flush_failures: AtomicU32,
    /// Records shed because the backlog was already at its cap.
    shed_records: AtomicU64,
    /// Source for per-connection session ids handed to the store.
    next_conn_id: AtomicU64,
    /// Monotonic event-loop iteration counter, sampled by the stall watchdog.
    progress: AtomicU64,
    watchdog: WatchdogTiming,
    /// Closed connections by the kind of owner they ended with.
    closed_owners: [AtomicU64; 5],
    /// Flows opened on their first bytes, because no open was heard for them, not counting
    /// those evicted before. Such a flow has no owner until netmet names one.
    inferred_opens: AtomicU64,
    batch_size: usize,
    pending_cap: usize,
    attribution_cap: usize,
    coalesce: Duration,
    idle_timeout: Duration,
}

impl<S: FlowStore + Send + Sync + 'static> antiwire_dns::DnsHintSink for FlowTracker<S> {
    fn record_hint(
        &self,
        pid: u32,
        query: &str,
        answers: &[std::net::IpAddr],
        ttl_ms: u64,
        answered_at: Timestamp,
    ) {
        self.record_dns_hint(pid, query, answers, ttl_ms, answered_at);
    }

    fn record_resolution(&self, query: &str, answers: &[std::net::IpAddr]) {
        if let Some(processor) = &self.processor {
            processor.record_stub_resolution(query, answers);
        }
    }
}

impl<S: FlowStore> FlowTracker<S> {
    /// Forwards a stub answer, served at `answered_at`, into the
    /// process-scoped DNS hint map.
    pub fn record_dns_hint(
        &self,
        pid: u32,
        query: &str,
        answers: &[std::net::IpAddr],
        ttl_ms: u64,
        answered_at: Timestamp,
    ) {
        if let Some(processor) = &self.processor {
            processor.record_stub_hint(pid, query, answers, ttl_ms, answered_at);
        }
    }

    #[must_use]
    pub fn new(store: S) -> Self {
        Self::with_processor(store, None)
    }

    #[must_use]
    pub fn with_processor(store: S, processor: Option<Arc<FlowProcessor>>) -> Self {
        Self {
            unit: Mutex::new(()),
            store,
            processor,
            active: Mutex::new(HashMap::new()),
            evicted_owners: Mutex::new(ExpiringMap::new(FLOW_EVICTED_OWNERS_CAP)),
            closed_app_bytes: Mutex::new(HashMap::new()),
            pending_attributions: Mutex::new(VecDeque::new()),
            pending: Mutex::new(Vec::new()),
            reported_degradations: Mutex::new(HashSet::new()),
            attribution_report: Mutex::default(),
            collector_health: None,
            queue_flush_failures: AtomicU32::new(0),
            active_flush_failures: AtomicU32::new(0),
            shed_records: AtomicU64::new(0),
            // Zero is reserved for legacy/unattributed rows that must never
            // match another row, so session ids start at one.
            next_conn_id: AtomicU64::new(1),
            progress: AtomicU64::new(0),
            watchdog: WatchdogTiming::default(),
            closed_owners: Default::default(),
            inferred_opens: AtomicU64::new(0),
            batch_size: FLOW_WRITE_BATCH_SIZE as usize,
            pending_cap: FLOW_PENDING_WRITE_HARD_CAP,
            attribution_cap: usize::try_from(FLOW_PENDING_ATTRIBUTION_HARD_CAP)
                .unwrap_or(usize::MAX),
            coalesce: FLOW_WRITE_COALESCE_WINDOW,
            idle_timeout: Duration::from_millis(FLOW_IDLE_TIMEOUT_MS as u64),
        }
    }

    /// Shares collector capability status with the IPC layer so the UI can explain a
    /// degraded collector instead of silently showing zeros.
    #[must_use]
    pub fn with_collector_health(mut self, collector_health: Arc<CollectorHealth>) -> Self {
        self.collector_health = Some(collector_health);
        self
    }

    /// Closed connections by the kind of owner they ended with: an
    /// application with a real executable path, `System`, a process known by
    /// name only, no owner, and a process that had exited.
    #[must_use]
    pub(crate) fn closed_owner_stats(&self) -> [u64; 5] {
        self.closed_owners
            .each_ref()
            .map(|count| count.load(Ordering::Relaxed))
    }

    /// Flows opened on their first bytes, with no open heard for them.
    #[must_use]
    pub(crate) fn inferred_opens(&self) -> u64 {
        self.inferred_opens.load(Ordering::Relaxed)
    }

    /// Returns the number of flows currently tracked for connection logging.
    #[must_use]
    pub fn tracked_flow_count(&self) -> u32 {
        u32::try_from(self.active.lock().len()).unwrap_or(u32::MAX)
    }

    /// Returns how many distinct applications own at least one tracked flow.
    ///
    /// Flows still waiting on attribution (no path, a synthetic placeholder,
    /// or the unknown application) are left out rather than counted as one "unknown"
    /// application.
    #[must_use]
    pub fn active_application_count(&self) -> u32 {
        let active = self.active.lock();
        let apps: HashSet<String> = active
            .values()
            .filter_map(|flow| application_identity(&flow.app_path, &flow.app_name))
            .collect();
        u32::try_from(apps.len()).unwrap_or(u32::MAX)
    }

    /// Applications owning at least one tracked flow, with running byte totals
    /// and their busiest destinations. Unattributed flows are left out, as in
    /// [`Self::active_application_count`].
    #[must_use]
    pub fn active_applications(&self) -> Vec<ActiveApplication> {
        struct Acc {
            app_name: String,
            app_path: String,
            count: u32,
            sent: u64,
            received: u64,
            destinations: HashMap<String, u64>,
            newest: OffsetDateTime,
        }

        let mut apps: HashMap<String, Acc> = HashMap::new();
        {
            let active = self.active.lock();
            for (flow_key, flow) in active.iter() {
                let Some(key) = application_identity(&flow.app_path, &flow.app_name) else {
                    continue;
                };
                let acc = apps.entry(key).or_insert_with(|| Acc {
                    app_name: flow.app_name.clone(),
                    app_path: flow.app_path.clone(),
                    count: 0,
                    sent: 0,
                    received: 0,
                    destinations: HashMap::new(),
                    newest: flow.opened_at,
                });
                if !flow.finishing {
                    acc.count = acc.count.saturating_add(1);
                }
                acc.sent = acc.sent.saturating_add(flow.bytes_sent);
                acc.received = acc.received.saturating_add(flow.bytes_received);
                let destination = if flow.persisted_domain.is_empty() {
                    flow_key.remote_addr.to_string()
                } else {
                    flow.persisted_domain.clone()
                };
                let bytes = flow.bytes_sent.saturating_add(flow.bytes_received);
                let slot = acc.destinations.entry(destination).or_default();
                *slot = slot.saturating_add(bytes);
                if flow.opened_at > acc.newest {
                    acc.newest = flow.opened_at;
                }
            }
        }

        let closed = self.closed_app_bytes.lock();
        apps.into_iter()
            .map(|(key, acc)| {
                let (closed_sent, closed_received) = closed.get(&key).copied().unwrap_or((0, 0));
                let mut destinations: Vec<(String, u64)> = acc.destinations.into_iter().collect();
                destinations.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                ActiveApplication {
                    key,
                    app_name: acc.app_name,
                    app_path: acc.app_path,
                    connection_count: acc.count,
                    total_sent: closed_sent.saturating_add(acc.sent),
                    total_received: closed_received.saturating_add(acc.received),
                    destination_count: u32::try_from(destinations.len()).unwrap_or(u32::MAX),
                    top_destinations: destinations
                        .into_iter()
                        .take(TOP_DESTINATIONS)
                        .map(|(destination, _)| destination)
                        .collect(),
                    newest_opened_at: acc.newest,
                }
            })
            .collect()
    }

    /// Keys of the live flows owned by the application at `app_path`. Empty
    /// when the path does not identify an application (see `application_identity`).
    #[must_use]
    pub fn application_flows(&self, app_path: &str) -> Vec<FlowKey> {
        let Some(wanted) = application_identity(app_path, "") else {
            return Vec::new();
        };
        let active = self.active.lock();
        active
            .iter()
            .filter(|(_, flow)| {
                application_identity(&flow.app_path, &flow.app_name).as_deref()
                    == Some(wanted.as_str())
            })
            .map(|(key, _)| *key)
            .collect()
    }
}

#[cfg(test)]
mod tests;
