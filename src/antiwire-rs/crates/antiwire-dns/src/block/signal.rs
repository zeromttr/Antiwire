//! Throttled logging when the DNS policy filter blocks a query.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use antiwire_policy::RecentLru;
use antiwire_tuning::{BLOCK_SIGNAL_THROTTLE, DNS_BLOCK_SIGNAL_QUEUE_CAPACITY};
use hickory_proto::rr::RecordType;
use netmetrics::{OwnerLookup, Ownership, TableUse};
use netmetrics_core::Timestamp;
use parking_lot::Mutex;
use tracing::{info, warn};

use super::response::BlockResponseMode;
use super::sink::DnsBlockSink;
use crate::bounded_worker::BoundedWorker;
use crate::port_mapper::QueryClient;

struct BlockSignalEvent {
    domain: String,
    /// `None` when nothing is known of the client.
    owner: Option<OwnerLookup>,
    blocked_at: Timestamp,
    blocklist_names: Vec<String>,
}

/// Rate-limits block log lines and dispatches persistence off the query hot path.
pub(crate) struct BlockSignalLogger {
    recent: Mutex<RecentLru<String>>,
    /// `None` without a sink.
    worker: Option<BoundedWorker<BlockSignalEvent>>,
    dropped: AtomicU64,
}

impl BlockSignalLogger {
    #[must_use]
    pub(crate) fn new(sink: Option<Arc<dyn DnsBlockSink>>) -> Self {
        let worker = sink.map(|sink| {
            BoundedWorker::new(
                "antiwire-dns-block-signal",
                DNS_BLOCK_SIGNAL_QUEUE_CAPACITY as usize,
                move |event| record_blocked_query(sink.as_ref(), event),
            )
        });
        Self {
            recent: Mutex::new(RecentLru::new(antiwire_tuning::RECENT_BLOCK_SIGNALS_CAP)),
            worker,
            dropped: AtomicU64::new(0),
        }
    }

    /// Stops the attribution worker, abandoning anything still queued, and
    /// joins it. Blocks on the in-progress event; call it from a blocking
    /// thread.
    pub(crate) fn shutdown(&self) {
        if let Some(worker) = &self.worker {
            worker.shutdown();
        }
    }

    /// Logs a blocked DNS query when the domain has not been logged recently.
    pub(crate) fn signal_block<F>(
        &self,
        domain: &str,
        qtype: RecordType,
        source: Option<&str>,
        mode: BlockResponseMode,
        client: Option<QueryClient<'_>>,
        resolve_blocklist_names: F,
    ) where
        F: FnOnce() -> Vec<String>,
    {
        if domain.is_empty() {
            return;
        }

        // Throttling logs by domain before attribution suppressed other applications
        // requests for that same domain. Separate log throttling from per-caller persistence.
        let should_log = self.should_signal(domain);
        let has_sink = self.worker.is_some();
        if !should_log && !has_sink {
            return;
        }

        let blocklist_names = resolve_blocklist_names();
        if should_log {
            let mode = mode.as_str();
            let source = source.unwrap_or("policy");
            if let Some(ctx) = client
                .map(|client| client.context)
                .filter(|ctx| ctx.client_port > 0)
            {
                info!(
                    domain,
                    ?qtype,
                    source,
                    blocklists = ?blocklist_names,
                    mode,
                    client_port = ctx.client_port,
                    "blocked dns query"
                );
            } else {
                info!(
                    domain,
                    ?qtype,
                    source,
                    blocklists = ?blocklist_names,
                    mode,
                    "blocked dns query"
                );
            }
        }

        let Some(worker) = &self.worker else {
            return;
        };
        // Begun while the client still waits for this response: its socket may
        // be gone once it has it. The owner is what the user reads in this
        // query's row, and the client loses nothing when a refusal comes late,
        // so it is worth a read of the socket tables on any platform.
        let owner = client.map(|client| client.owner(TableUse::Everywhere));
        let event = BlockSignalEvent {
            domain: domain.to_owned(),
            owner,
            blocked_at: Timestamp::now(),
            blocklist_names,
        };
        if worker.submit(event).is_err() {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                warn!(
                    domain,
                    dropped, "dns block attribution queue full; dropping events"
                );
            }
        }
    }

    fn should_signal(&self, domain: &str) -> bool {
        let now = Instant::now();
        // Borrowed probe: a throttled repeat of the same domain allocates
        // nothing; the owned key is created only when it is admitted.
        self.recent
            .lock()
            .should_admit_borrowed(domain, now, BLOCK_SIGNAL_THROTTLE)
    }
}

fn record_blocked_query(sink: &dyn DnsBlockSink, event: BlockSignalEvent) {
    sink.record_blocked_query(
        &event.domain,
        event.owner.map_or(Ownership::NotFound, OwnerLookup::finish),
        &event.blocklist_names,
        event.blocked_at,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settle(logger: &BlockSignalLogger) {
        logger
            .worker
            .as_ref()
            .expect("a sink starts a worker")
            .settle();
    }

    #[derive(Default)]
    struct OwnershipSink {
        ownership: Mutex<Option<Ownership>>,
    }

    impl DnsBlockSink for OwnershipSink {
        fn record_blocked_query(
            &self,
            _domain: &str,
            ownership: Ownership,
            _blocklist_names: &[String],
            _blocked_at: Timestamp,
        ) {
            *self.ownership.lock() = Some(ownership);
        }
    }

    #[derive(Default)]
    struct CountingSink {
        recorded: AtomicU64,
    }

    /// The regression this guards, off Windows: the lookup was compiled only there, and
    /// everywhere else answered that the socket had no owner without looking.
    #[test]
    fn signal_block_records_the_sender_even_after_its_socket_closes() {
        let (socket, context) = crate::port_mapper::tests::waiting_client();
        let sink = Arc::new(OwnershipSink::default());
        let logger = BlockSignalLogger::new(Some(Arc::clone(&sink) as Arc<dyn DnsBlockSink>));

        logger.signal_block(
            "cursor.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            Some(QueryClient::scanned_here(&context)),
            Vec::new,
        );
        drop(socket);
        // `shutdown` discards records the worker has not picked up yet, so
        // wait for delivery first; the owner was captured before the drop.
        settle(&logger);
        logger.shutdown();

        assert_eq!(
            *sink.ownership.lock(),
            Some(Ownership::Resolved(std::process::id()))
        );
    }

    impl DnsBlockSink for CountingSink {
        fn record_blocked_query(
            &self,
            _domain: &str,
            _ownership: Ownership,
            _blocklist_names: &[String],
            _blocked_at: Timestamp,
        ) {
            self.recorded.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn dropping_on_a_runtime_thread_releases_the_worker() {
        let sink = Arc::new(CountingSink::default());
        let logger = BlockSignalLogger::new(Some(sink as Arc<dyn DnsBlockSink>));
        settle(&logger);
        // Must neither panic nor park the runtime thread on a join.
        drop(logger);
        tokio::task::yield_now().await;
    }

    #[test]
    fn throttles_repeated_domain_within_window() {
        let logger = BlockSignalLogger::new(None);
        assert!(logger.should_signal("ads.example"));
        assert!(!logger.should_signal("ads.example"));
        assert!(logger.should_signal("other.example"));
    }

    #[test]
    fn resolves_blocklist_names_only_for_admitted_events() {
        let logger = BlockSignalLogger::new(None);
        let resolutions = AtomicU64::new(0);

        logger.signal_block(
            "ads.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            None,
            || {
                resolutions.fetch_add(1, Ordering::Relaxed);
                vec!["catalog-one".to_owned()]
            },
        );
        logger.signal_block(
            "ads.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            None,
            || {
                resolutions.fetch_add(1, Ordering::Relaxed);
                vec!["catalog-one".to_owned()]
            },
        );

        assert_eq!(resolutions.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn forwards_to_sink_even_when_log_is_throttled() {
        let sink = Arc::new(CountingSink::default());
        let logger = BlockSignalLogger::new(Some(Arc::clone(&sink) as Arc<dyn DnsBlockSink>));

        logger.signal_block(
            "ads.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            None,
            || vec!["catalog-one".to_owned()],
        );
        logger.signal_block(
            "ads.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            None,
            || vec!["catalog-one".to_owned()],
        );

        settle(&logger);
        assert_eq!(sink.recorded.load(Ordering::Relaxed), 2);
    }
}
