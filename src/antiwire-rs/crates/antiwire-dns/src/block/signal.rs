//! Throttled logging when the DNS policy filter blocks a query.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antiwire_policy::RecentLru;
use antiwire_tuning::{BLOCK_SIGNAL_THROTTLE_MS, DNS_BLOCK_SIGNAL_QUEUE_CAPACITY};
use hickory_proto::rr::RecordType;
use parking_lot::Mutex;
use tracing::{info, warn};

use super::response::BlockResponseMode;
use super::sink::DnsBlockSink;
use crate::bounded_worker::BoundedWorker;
use crate::listener::Transport;
use crate::port_mapper::{Ownership, PendingOwner, Purpose, QueryClient};
use std::net::IpAddr;

/// Optional per-query client metadata for block attribution.
#[derive(Debug, Clone)]
pub(crate) struct DnsQueryContext {
    pub(crate) tcp: Option<Arc<netmetrics::endpoint_owner::TcpConnection>>,
    pub(crate) client_addr: IpAddr,
    pub(crate) client_port: u16,
    pub(crate) transport: Transport,
    pub(crate) received_at: Instant,
}

struct BlockSignalEvent {
    domain: String,
    owner: PendingOwner,
    timestamp: time::OffsetDateTime,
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
        // Without recorded owners, resolve while the client is still waiting
        // for this response. The socket is gone once the block answer is
        // delivered, and a lookup on the worker then records Unknown (No Owner).
        // A lookup that has to scan the socket table still runs before the
        // answer goes out, but off the UDP receive loop (see
        // `port_mapper::Scans`).
        let owner = client.map_or(PendingOwner::Resolved(Ownership::NotFound), |client| {
            PendingOwner::of(client, Purpose::BlockedQuery)
        });
        let event = BlockSignalEvent {
            domain: domain.to_owned(),
            owner,
            timestamp: time::OffsetDateTime::now_utc(),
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
        let throttle = Duration::from_millis(BLOCK_SIGNAL_THROTTLE_MS as u64);
        let now = Instant::now();
        // Borrowed probe: a throttled repeat of the same domain allocates
        // nothing; the owned key is created only when it is admitted.
        self.recent
            .lock()
            .should_admit_borrowed(domain, now, throttle)
    }
}

fn record_blocked_query(sink: &dyn DnsBlockSink, event: BlockSignalEvent) {
    sink.record_blocked_query(
        &event.domain,
        event.owner.resolve(Purpose::BlockedQuery),
        &event.blocklist_names,
        event.timestamp,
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
        ownership: Mutex<Option<crate::port_mapper::Ownership>>,
    }

    impl DnsBlockSink for OwnershipSink {
        fn record_blocked_query(
            &self,
            _domain: &str,
            ownership: crate::port_mapper::Ownership,
            _blocklist_names: &[String],
            _timestamp: time::OffsetDateTime,
        ) {
            *self.ownership.lock() = Some(ownership);
        }
    }

    #[derive(Default)]
    struct CountingSink {
        recorded: AtomicU64,
    }

    #[test]
    fn worker_keeps_the_owner_captured_before_the_socket_closes() {
        let sink = OwnershipSink::default();
        record_blocked_query(
            &sink,
            BlockSignalEvent {
                domain: "blocked.example".to_owned(),
                owner: PendingOwner::Resolved(Ownership::Resolved(4242)),
                timestamp: time::OffsetDateTime::now_utc(),
                blocklist_names: Vec::new(),
            },
        );

        assert_eq!(*sink.ownership.lock(), Some(Ownership::Resolved(4242)));
    }

    /// The regression this guards, off Windows: the lookup was compiled only there, and
    /// everywhere else answered that the socket had no owner without looking.
    #[test]
    fn signal_block_records_the_sender_even_after_its_socket_closes() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = socket.local_addr().expect("local addr");
        let sink = Arc::new(OwnershipSink::default());
        let logger = BlockSignalLogger::new(Some(Arc::clone(&sink) as Arc<dyn DnsBlockSink>));

        logger.signal_block(
            "cursor.example",
            RecordType::A,
            Some("blocklist"),
            BlockResponseMode::NxDomain,
            Some(QueryClient::scanned_here(&DnsQueryContext {
                tcp: None,
                client_addr: addr.ip(),
                client_port: addr.port(),
                transport: Transport::Udp,
                received_at: Instant::now(),
            })),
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
            _ownership: netmetrics::Ownership,
            _blocklist_names: &[String],
            _timestamp: time::OffsetDateTime,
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
