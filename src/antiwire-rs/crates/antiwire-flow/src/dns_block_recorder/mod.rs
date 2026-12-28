//! Records blocked DNS queries: their history rows, SIEM events and notifications.
//!
//! Attribution prefers the ETW DNS-Client caller. When that evidence is
//! exhausted, the query's socket owner becomes the record's identity — the
//! requesting application for direct DNS and the system resolver (e.g.
//! Dnscache) for mediated queries — so a block is labelled unattributed only
//! when the platform offered no owner at all.
//!
//! One lookup reaches the resolver as several queries, so history gets one row
//! for a process's blocks of a name inside [`DNS_BLOCK_COLLAPSE_WINDOW`], not one
//! per query. A block with no owner always gets its row: nothing tells one
//! application's second query from another application's lookup.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use antiwire_dns::DnsBlockSink;
use antiwire_events::AlertPublisher;
use antiwire_platform::SiemExporter;
use antiwire_store::Store;
use antiwire_tuning::{DNS_BLOCK_COLLAPSE_WINDOW, DNS_BLOCK_RECONCILIATION_DELAY};
use netmetrics::Ownership;
use netmetrics_core::Timestamp;
use netmetrics_core::time_between;
use parking_lot::Mutex;
use tracing::warn;

use crate::app_resolver::AppIdResolver;
use crate::correlator::DnsQueryCorrelator;
use crate::history::HistoryWriter;
use crate::sanitize;
use crate::sightings::DomainSightings;
use crate::worker_join::join_stopped;

mod attribution;
mod worker;

/// Blocks that wait for the worker, and as many again for late evidence of who asked.
const BLOCK_QUEUE_CAPACITY: usize = 8192;

#[derive(Debug, Clone)]
struct PendingBlock {
    domain: String,
    ownership: Ownership,
    blocklist_names: Vec<String>,
    blocked_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsBlockKey {
    pid: u32,
    domain: String,
}

/// Records blocked DNS queries, off the DNS reply path.
pub struct DnsBlockRecorder {
    /// The worker's queue, `None` once the recorder has shut down.
    blocks: Mutex<Option<SyncSender<PendingBlock>>>,
    settings: Arc<RuntimeSettings>,
    worker: Mutex<Option<JoinHandle<()>>>,
    history: HistoryWriter,
    dropped: AtomicU64,
    #[cfg(test)]
    pending_reconciliations: Arc<AtomicU64>,
}

struct RuntimeSettings {
    log_daemon_connections: AtomicBool,
    notify_threat_detected: AtomicBool,
}

struct DnsBlockWorker {
    app_resolver: Arc<AppIdResolver>,
    history: HistoryWriter,
    sightings: DomainSightings,
    alerts: AlertPublisher,
    siem: SiemExporter,
    settings: Arc<RuntimeSettings>,
    correlator: Arc<DnsQueryCorrelator>,
    reconciliation_delay: Duration,
    pending_reconciliations: Arc<AtomicU64>,
    /// Canonical path of the running daemon, so its own blocks are identified by
    /// where it is installed rather than by a file name any process can adopt.
    daemon_path: Option<PathBuf>,
    /// Blocks recorded before their reconciliation delay ran out because too
    /// many were waiting, so late ETW evidence could not attribute them.
    early_reconciliations: AtomicU64,
}

impl DnsBlockRecorder {
    #[must_use]
    pub fn with_correlator(
        app_resolver: Arc<AppIdResolver>,
        store: Arc<Store>,
        history: HistoryWriter,
        alerts: AlertPublisher,
        siem: SiemExporter,
        correlator: Arc<DnsQueryCorrelator>,
    ) -> Arc<Self> {
        Self::with_correlator_and_delay(
            app_resolver,
            store,
            history,
            alerts,
            siem,
            correlator,
            DNS_BLOCK_RECONCILIATION_DELAY,
        )
    }

    fn with_correlator_and_delay(
        app_resolver: Arc<AppIdResolver>,
        store: Arc<Store>,
        history: HistoryWriter,
        alerts: AlertPublisher,
        siem: SiemExporter,
        correlator: Arc<DnsQueryCorrelator>,
        reconciliation_delay: Duration,
    ) -> Arc<Self> {
        let settings = Arc::new(RuntimeSettings {
            log_daemon_connections: AtomicBool::new(false),
            notify_threat_detected: AtomicBool::new(true),
        });
        let pending_reconciliations = Arc::new(AtomicU64::new(0));
        let (blocks, queued) = mpsc::sync_channel(BLOCK_QUEUE_CAPACITY);
        let state = DnsBlockWorker {
            app_resolver,
            history: history.clone(),
            sightings: DomainSightings::new(store, siem.clone()),
            alerts,
            siem,
            settings: Arc::clone(&settings),
            correlator,
            reconciliation_delay,
            pending_reconciliations: Arc::clone(&pending_reconciliations),
            daemon_path: daemon_executable_path(),
            early_reconciliations: AtomicU64::new(0),
        };
        let worker = std::thread::Builder::new()
            .name("antiwire-dns-block-recorder".to_owned())
            .spawn(move || state.run(&queued));
        let (blocks, worker) = match worker {
            Ok(worker) => (Some(blocks), Some(worker)),
            Err(error) => {
                warn!(%error, "failed to start the dns block recorder");
                (None, None)
            }
        };

        Arc::new(Self {
            blocks: Mutex::new(blocks),
            settings,
            worker: Mutex::new(worker),
            history,
            dropped: AtomicU64::new(0),
            #[cfg(test)]
            pending_reconciliations,
        })
    }

    /// Number of block events currently waiting for late correlation evidence.
    #[cfg(test)]
    #[must_use]
    pub fn pending_reconciliation_count(&self) -> u64 {
        self.pending_reconciliations.load(Ordering::Relaxed)
    }

    pub fn update_settings(&self, log_daemon_connections: bool, notify_threat_detected: bool) {
        self.settings
            .log_daemon_connections
            .store(log_daemon_connections, Ordering::Relaxed);
        self.settings
            .notify_threat_detected
            .store(notify_threat_detected, Ordering::Relaxed);
    }

    /// Hands over the blocks still queued and waits a bounded time for that.
    ///
    /// Idempotent. A block that comes later is dropped and counted. Dropping the recorder
    /// does the same without waiting.
    pub async fn shutdown(&self) {
        // The worker ends once the queue is closed and empty.
        self.blocks.lock().take();
        let worker = self.worker.lock().take();
        if let Some(worker) = worker {
            join_stopped(worker, "dns block recorder").await;
        }
    }
}

impl DnsBlockSink for DnsBlockRecorder {
    fn record_blocked_query(
        &self,
        domain: &str,
        ownership: Ownership,
        blocklist_names: &[String],
        blocked_at: Timestamp,
    ) {
        self.enqueue(domain, ownership, blocklist_names, blocked_at);
    }

    fn update_runtime_settings(&self, log_daemon_connections: bool, notify_threat_detected: bool) {
        self.update_settings(log_daemon_connections, notify_threat_detected);
    }
}

impl DnsBlockRecorder {
    fn enqueue(
        &self,
        domain: &str,
        ownership: Ownership,
        blocklist_names: &[String],
        blocked_at: Timestamp,
    ) {
        // A blocked name may be attacker-crafted, and it is written to `SQLite`,
        // SIEM, notifications, and tracing: sanitize once at the boundary.
        let domain = sanitize::trimmed(domain, sanitize::MAX_DOMAIN_CHARS);
        if domain.is_empty() {
            return;
        }
        let blocklist_names = sanitize_labels(blocklist_names);
        let block = PendingBlock {
            domain,
            ownership,
            blocklist_names,
            blocked_at,
        };
        let queued = self
            .blocks
            .lock()
            .as_ref()
            .is_some_and(|blocks| blocks.try_send(block).is_ok());
        if !queued {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                warn!(
                    dropped,
                    "blocked dns queries come faster than they are recorded; dropping some"
                );
            }
            self.history.note_shed();
        }
    }
}

/// Canonical path of the running daemon executable, or `None` when unavailable.
///
/// `None` disables daemon suppression rather than falling back to a name match,
/// which a local process could forge.
fn daemon_executable_path() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?;
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

/// Returns true when `app_path` is the running daemon's own executable.
///
/// Identity comes from the canonical install path, never the file name: an
/// unprivileged process can copy itself to `%TEMP%\antiwire-daemon.exe` and must
/// not be able to suppress its own blocked-DNS audit trail by doing so.
fn is_daemon_executable(daemon_path: Option<&Path>, app_path: &str) -> bool {
    let Some(daemon_path) = daemon_path else {
        return false;
    };
    if app_path.contains("::") {
        return false;
    }
    let candidate = Path::new(app_path);
    if !candidate.is_absolute() {
        return false;
    }
    let paths_equal = |left: &Path, right: &Path| {
        #[cfg(windows)]
        {
            left.as_os_str().eq_ignore_ascii_case(right.as_os_str())
        }
        #[cfg(not(windows))]
        {
            left == right
        }
    };
    if paths_equal(candidate, daemon_path) {
        return true;
    }
    // Reject non-matching file names before touching the filesystem with `canonicalize`.
    match (candidate.file_name(), daemon_path.file_name()) {
        (Some(candidate_name), Some(daemon_name)) => {
            #[cfg(windows)]
            let same_name = candidate_name.eq_ignore_ascii_case(daemon_name);
            #[cfg(not(windows))]
            let same_name = candidate_name == daemon_name;
            if !same_name {
                return false;
            }
        }
        _ => return false,
    }
    let candidate = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    paths_equal(&candidate, daemon_path)
}

/// What the worker remembers of a caller's blocks of a name.
#[derive(Clone, Copy, Default)]
struct RecentBlock {
    /// When the block of the row last written was.
    recorded: Option<Instant>,
    /// When a block last notified the user.
    notified: Option<Instant>,
}

struct RecentLru {
    map: lru::LruCache<DnsBlockKey, RecentBlock>,
}

impl RecentLru {
    fn new(capacity: usize) -> Self {
        Self {
            map: lru::LruCache::new(
                std::num::NonZeroUsize::new(capacity.max(1)).expect("positive capacity"),
            ),
        }
    }

    /// Whether a block at `at` belongs to a lookup that already has its row:
    /// one was written for `key` less than [`DNS_BLOCK_COLLAPSE_WINDOW`] before or
    /// after it. A block that does not is remembered as that row.
    ///
    /// A block with no owner never does. Its row names no application, so two
    /// of them may be two applications' lookups, and both are kept.
    ///
    /// The blocks' own times are compared, not when the worker reached them:
    /// of two queries sent together, one can wait out the reconciliation delay.
    /// A repeat does not move the remembered time, so an application that asks
    /// without pause still gets a row for every window.
    fn repeats_recorded(&mut self, key: &DnsBlockKey, at: Instant) -> bool {
        if key.pid == 0 {
            return false;
        }
        let recent = self.map.peek(key).copied().unwrap_or_default();
        if recent
            .recorded
            .is_some_and(|recorded| time_between(at, recorded) < DNS_BLOCK_COLLAPSE_WINDOW)
        {
            return true;
        }
        let recorded = Some(at);
        self.map
            .put(key.clone(), RecentBlock { recorded, ..recent });
        false
    }

    fn should_admit(&mut self, key: DnsBlockKey, now: Instant, window: Duration) -> bool {
        // A suppressed duplicate must not refresh the admission window or recency.
        let recent = self.map.peek(&key).copied().unwrap_or_default();
        if recent
            .notified
            .is_some_and(|seen| now.saturating_duration_since(seen) < window)
        {
            return false;
        }
        let notified = Some(now);
        self.map.put(key, RecentBlock { notified, ..recent });
        true
    }
}

/// Sanitizes blocklist labels before they are persisted or interpolated.
///
/// Labels cannot be trusted to be control-free: they are joined with `,` into
/// notification text and with a newline by [`antiwire_store::encode_blocklist_names`],
/// so a label containing either must not be able to forge records.
fn sanitize_labels(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| sanitize::trimmed(name, sanitize::MAX_LABEL_CHARS))
        .filter(|name| !name.is_empty())
        .collect()
}

#[cfg(all(test, windows))]
mod live_tests;
#[cfg(test)]
mod tests;
