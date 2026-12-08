use crate::config::{CollectorBuilder, CollectorConfig};
mod reconcile;
mod supervisor;
#[cfg(test)]
use netmetrics_core::DnsResolutionAttribution;
use netmetrics_core::unix_now_ms;
use netmetrics_core::{
    DegradeReason, FlowEvent, FlowTable, IngressCoalescer, MetricsError, ProcessTable,
};
#[cfg(test)]
use netmetrics_sys::BackendEvent;
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, EventSink, MAX_FLOWS, OrderedIngress, StopFlag, WakeState,
};
#[cfg(test)]
use reconcile::effective_dns_ttl;
use reconcile::{OpenFallbacks, process_backend_event};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use supervisor::{BackendRun, spawn_backend};

/// Longest wait between backend restarts, however often a backend keeps failing.
const MAX_BACKEND_BACKOFF: Duration = Duration::from_secs(30);
/// A backend that ran this long before failing is not in a crash loop, so the
/// next restart waits only the configured base delay.
const BACKEND_STABLE_UPTIME: Duration = Duration::from_secs(60);
/// Name of the collector's worker thread.
const WORKER_THREAD_NAME: &str = "netmetrics-collector";
/// Capacity of the non-blocking native data ingress queue.
const INGRESS_CAPACITY: usize = 8_192;
/// Capacity of the lifecycle reserve beside it, which byte bursts cannot fill.
const INGRESS_CONTROL_CAPACITY: usize = 1_024;
/// Most native events processed before the collector checks its timers and drains again.
const INGRESS_DRAIN_BATCH: usize = 1_024;
/// Most events delivered in one consumer call.
const BATCH_SIZE: usize = 256;
/// Pending bytes at which one flow is flushed before the coalescing interval ends.
const COALESCE_BYTE_THRESHOLD: u64 = 1024 * 1024;

pub(crate) type BackendFactory = Arc<dyn Fn() -> Box<dyn Backend> + Send + Sync>;

/// Consumer of normalized flow events.
pub trait FlowConsumer: Send + 'static {
    /// Takes a bounded batch of events, in order.
    ///
    /// `events` is the collector's own buffer, which it fills again for the next batch.
    /// Drain it to take the events without cloning them. The collector drops whatever is
    /// left in it when this returns, so no event is handed over twice.
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>);
}

/// Owns one native backend, accounting state, watchdog, and consumer worker.
pub struct Collector {
    config: CollectorConfig,
    backend_factory: BackendFactory,
    stop: StopFlag,
    /// Native session restarts the watchdog has started.
    backend_restarts: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Collector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Collector")
            .field("config", &self.config)
            .field("running", &self.is_running())
            .field(
                "backend_restarts",
                &self.backend_restarts.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Collector {
    /// Begins fluent collector configuration.
    pub fn builder() -> CollectorBuilder {
        CollectorBuilder::new()
    }

    pub(crate) fn new(config: CollectorConfig, backend_factory: Option<BackendFactory>) -> Self {
        Self {
            config,
            backend_factory: backend_factory.unwrap_or_else(default_backend_factory),
            stop: StopFlag::new(),
            backend_restarts: Arc::new(AtomicU64::new(0)),
            worker: None,
        }
    }

    /// Starts collection. Native callbacks never execute consumer code.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError::AlreadyRunning`] if already started or
    /// [`MetricsError::Backend`] if the worker thread cannot be created. Returns
    /// [`MetricsError::ThreadPanic`] when reaping a previously failed worker.
    pub fn start(&mut self, consumer: Box<dyn FlowConsumer>) -> Result<(), MetricsError> {
        if self.is_running() {
            return Err(MetricsError::AlreadyRunning);
        }
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| MetricsError::ThreadPanic)?;
        }
        // Each run has its own flag. A backend thread the last run left behind still holds
        // that run's flag, which stays stopped.
        self.stop = StopFlag::new();
        let config = self.config.clone();
        let factory = Arc::clone(&self.backend_factory);
        let stop = self.stop.clone();
        let backend_restarts = Arc::clone(&self.backend_restarts);
        let worker = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                let _stop_guard = StopOnDrop(stop.clone());
                collector_loop(&config, &factory, &stop, &backend_restarts, consumer);
            })
            .map_err(|error| MetricsError::Backend(error.to_string()))?;
        self.worker = Some(worker);
        Ok(())
    }

    /// Signals all workers, waits for shutdown, and flushes pending byte events.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError::NotRunning`] if stopped and
    /// [`MetricsError::ThreadPanic`] if the collector or consumer panicked.
    pub fn stop(&mut self) -> Result<(), MetricsError> {
        let Some(worker) = self.worker.take() else {
            return Err(MetricsError::NotRunning);
        };
        self.stop.stop();
        worker.join().map_err(|_| MetricsError::ThreadPanic)
    }

    /// Returns whether collection is active and its worker has not terminated.
    pub fn is_running(&self) -> bool {
        !self.stop.is_stop_requested()
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
    }

    /// Native session restarts the watchdog has started since this collector was built.
    #[cfg(feature = "test-support")]
    pub fn backend_restarts(&self) -> u64 {
        self.backend_restarts.load(Ordering::Relaxed)
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.stop();
        }
    }
}

struct StopOnDrop(StopFlag);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Marks collection as failed as soon as a consumer panic begins unwinding.
///
/// The collector thread can still have auxiliary resources to tear down at this point. Keeping
/// this signal separate from `JoinHandle::is_finished` lets callers observe the failure promptly;
/// `Collector::start` still joins and reaps the old worker before allowing a restart.
struct StopOnPanicConsumer {
    inner: Box<dyn FlowConsumer>,
    stop: StopFlag,
}

impl FlowConsumer for StopOnPanicConsumer {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        let _guard = StopOnPanic(&self.stop);
        self.inner.on_batch(events);
    }
}

struct StopOnPanic<'a>(&'a StopFlag);

impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.stop();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn collector_loop(
    config: &CollectorConfig,
    factory: &BackendFactory,
    stop: &StopFlag,
    backend_restarts: &AtomicU64,
    consumer: Box<dyn FlowConsumer>,
) {
    let mut consumer = StopOnPanicConsumer {
        inner: consumer,
        stop: stop.clone(),
    };
    let (wake_sender, wake_receiver) = mpsc::sync_channel(1);
    let wake_state = WakeState::new();
    let ingress_dropped = Arc::new(AtomicU64::new(0));
    let (sink, mut ingress) = EventSink::ordered(
        INGRESS_CAPACITY,
        INGRESS_CONTROL_CAPACITY,
        wake_sender,
        wake_state.clone(),
        Arc::clone(&ingress_dropped),
    );
    let backend_config = BackendConfig {
        session_name: config.session_name.clone(),
        poll_interval_ms: config.poll_interval_ms,
        dns_hints: config.dns_hints,
    };
    let mut backend = spawn_backend(factory, &backend_config, &sink, stop.clone()).ok();
    let mut restart_at = None;
    let mut consecutive_failures = 0_u32;
    let mut backend_terminal = false;
    let mut flow_table = FlowTable::new(MAX_FLOWS);
    let mut process_table = ProcessTable::new(config.process_grace_ms, MAX_FLOWS);
    let mut coalescer = IngressCoalescer::new(config.coalesce_interval_ms, COALESCE_BYTE_THRESHOLD);
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    let mut batch_output = Vec::with_capacity(BATCH_SIZE);
    let mut open_fallbacks = OpenFallbacks::default();
    let mut last_dropped = 0;
    let mut last_evicted = 0;
    let mut last_batch_flush = Instant::now();
    let receive_timeout = Duration::from_millis(config.coalesce_interval_ms.clamp(1, 25));
    let maintenance_interval = Duration::from_millis(config.maintenance_interval_ms);
    let mut next_maintenance = next_deadline(Instant::now(), maintenance_interval);

    while !stop.is_stop_requested() {
        let drained = drain_ingress(
            &mut ingress,
            INGRESS_DRAIN_BATCH,
            config,
            &mut flow_table,
            &mut process_table,
            &mut coalescer,
            &mut batch,
            &mut open_fallbacks,
        );
        let ingress_backlogged = drained == INGRESS_DRAIN_BATCH;

        let timestamp = unix_now_ms();
        for (key, delta) in coalescer.drain_due(Instant::now()) {
            batch.push(FlowEvent::Bytes(key, delta));
        }

        let now = Instant::now();
        if now >= next_maintenance {
            process_table.sweep(timestamp);
            publish_ingress_drop_report(&ingress_dropped, &mut last_dropped, &mut batch);
            publish_eviction_report(&flow_table, &mut last_evicted, &mut batch);
            next_maintenance = next_deadline(now, maintenance_interval);
        }

        let completed = backend
            .as_ref()
            .and_then(|run| match run.status.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Err(BackendError::new(
                    netmetrics_sys::BackendErrorKind::SessionLost,
                    run.name,
                    "backend thread exited without reporting status",
                ))),
                Err(TryRecvError::Empty) => None,
            });
        if let Some(result) = completed {
            if let Some(run) = backend.as_ref() {
                let name = run.name;
                let run = backend.take().expect("backend was present");
                if run.started.elapsed() >= BACKEND_STABLE_UPTIME {
                    consecutive_failures = 0;
                }
                run.gate.revoke();
                let _ = run.handle.join();
                loop {
                    let drained = drain_ingress(
                        &mut ingress,
                        usize::MAX,
                        config,
                        &mut flow_table,
                        &mut process_table,
                        &mut coalescer,
                        &mut batch,
                        &mut open_fallbacks,
                    );
                    if drained == 0 {
                        break;
                    }
                }
                for (key, delta) in coalescer.drain_all() {
                    batch.push(FlowEvent::Bytes(key, delta));
                }
                for record in flow_table.close_all() {
                    batch.push(FlowEvent::Closed(record.key, record.meta));
                }
                process_table = ProcessTable::new(config.process_grace_ms, MAX_FLOWS);
                if !stop.is_stop_requested() {
                    let retryable = match &result {
                        Ok(()) => true,
                        Err(error) => error.kind != netmetrics_sys::BackendErrorKind::Unsupported,
                    };
                    let reason = result.as_ref().map_or_else(
                        |error| error.degrade_reason(name),
                        |()| DegradeReason::SessionLost {
                            backend: name.to_owned(),
                            detail: "backend exited unexpectedly".to_owned(),
                        },
                    );
                    batch.push(FlowEvent::Degraded { reason });
                    if retryable {
                        backend_restarts.fetch_add(1, Ordering::Relaxed);
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        restart_at = Some(next_deadline(
                            Instant::now(),
                            restart_backoff(config.watchdog_backoff_ms, consecutive_failures),
                        ));
                    } else {
                        backend_terminal = true;
                        restart_at = None;
                    }
                }
            }
        } else if backend.is_none()
            && !backend_terminal
            && restart_at.is_none_or(|deadline| Instant::now() >= deadline)
        {
            match spawn_backend(factory, &backend_config, &sink, stop.clone()) {
                Ok(run) => {
                    backend = Some(run);
                    restart_at = None;
                }
                Err(error) => {
                    batch.push(FlowEvent::Degraded {
                        reason: DegradeReason::SessionLost {
                            backend: "backend-thread".to_owned(),
                            detail: error.to_string(),
                        },
                    });
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    restart_at = Some(next_deadline(
                        Instant::now(),
                        restart_backoff(config.watchdog_backoff_ms, consecutive_failures),
                    ));
                }
            }
        }
        if drained > 0 {
            flush_full_batches(&mut batch, &mut batch_output, &mut consumer, BATCH_SIZE);
        }
        if last_batch_flush.elapsed() >= receive_timeout {
            flush_batch(&mut batch, &mut consumer);
            last_batch_flush = Instant::now();
        }

        if ingress_backlogged {
            continue;
        }
        if !recheck_or_park(&mut ingress, &wake_state, &wake_receiver, receive_timeout) {
            break;
        }
    }

    stop.stop();
    if let Some(run) = backend {
        let BackendRun { handle, gate, .. } = run;
        let _ = handle.join();
        gate.revoke();
    }
    loop {
        let drained = drain_ingress(
            &mut ingress,
            usize::MAX,
            config,
            &mut flow_table,
            &mut process_table,
            &mut coalescer,
            &mut batch,
            &mut open_fallbacks,
        );
        if drained == 0 {
            break;
        }
    }
    for (key, delta) in coalescer.drain_all() {
        batch.push(FlowEvent::Bytes(key, delta));
    }
    let timestamp = unix_now_ms();
    process_table.sweep(timestamp);
    publish_ingress_drop_report(&ingress_dropped, &mut last_dropped, &mut batch);
    publish_eviction_report(&flow_table, &mut last_evicted, &mut batch);
    flush_batch(&mut batch, &mut consumer);
}

/// Delay before restarting a backend after its `failures`-th consecutive failure:
/// the configured base, doubled for each failure after the first, capped at
/// [`MAX_BACKEND_BACKOFF`] (or the base, if that is larger).
fn restart_backoff(base_ms: u64, failures: u32) -> Duration {
    let base = Duration::from_millis(base_ms);
    let doublings = failures.saturating_sub(1).min(16);
    base.saturating_mul(1 << doublings)
        .min(MAX_BACKEND_BACKOFF.max(base))
}

fn next_deadline(now: Instant, interval: Duration) -> Instant {
    now.checked_add(interval).unwrap_or(now)
}

/// Clears the wake flag, rechecks both ingress queues and any locally buffered
/// event, then parks on the wake channel only when nothing is pending.
///
/// Returns `false` when the wake channel disconnects.
fn recheck_or_park(
    ingress: &mut OrderedIngress,
    wake_state: &WakeState,
    wake_receiver: &Receiver<()>,
    timeout: Duration,
) -> bool {
    wake_state.clear();
    if ingress.has_pending() {
        return true;
    }
    match wake_receiver.recv_timeout(timeout) {
        Ok(()) | Err(RecvTimeoutError::Timeout) => true,
        Err(RecvTimeoutError::Disconnected) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_ingress(
    ingress: &mut OrderedIngress,
    budget: usize,
    config: &CollectorConfig,
    flow_table: &mut FlowTable,
    process_table: &mut ProcessTable,
    coalescer: &mut IngressCoalescer,
    batch: &mut Vec<FlowEvent>,
    open_fallbacks: &mut OpenFallbacks,
) -> usize {
    let mut drained = 0;
    while drained < budget {
        let Some(event) = ingress.try_recv() else {
            break;
        };
        if open_fallbacks.admit(&event) {
            process_backend_event(event, config, flow_table, process_table, coalescer, batch);
        }
        drained += 1;
    }
    drained
}

fn publish_ingress_drop_report(
    ingress_dropped: &AtomicU64,
    last_dropped: &mut u64,
    batch: &mut Vec<FlowEvent>,
) {
    let dropped = ingress_dropped.load(Ordering::Relaxed);
    if dropped > *last_dropped {
        let delta = dropped - *last_dropped;
        *last_dropped = dropped;
        batch.push(FlowEvent::Degraded {
            reason: DegradeReason::BufferOverflow { dropped: delta },
        });
    }
}

fn publish_eviction_report(
    flow_table: &FlowTable,
    last_evicted: &mut u64,
    batch: &mut Vec<FlowEvent>,
) {
    let evicted = flow_table.evicted();
    if evicted > *last_evicted {
        let delta = evicted - *last_evicted;
        *last_evicted = evicted;
        batch.push(FlowEvent::Degraded {
            reason: DegradeReason::CapacityExceeded { evicted: delta },
        });
    }
}

fn flush_full_batches(
    batch: &mut Vec<FlowEvent>,
    output: &mut Vec<FlowEvent>,
    consumer: &mut dyn FlowConsumer,
    batch_size: usize,
) {
    let complete = (batch.len() / batch_size) * batch_size;
    if complete == 0 {
        return;
    }
    debug_assert_eq!(output.as_slice(), []);
    for event in batch.drain(..complete) {
        output.push(event);
        if output.len() == batch_size {
            flush_batch(output, consumer);
        }
    }
    debug_assert_eq!(output.as_slice(), []);
}

fn flush_batch(batch: &mut Vec<FlowEvent>, consumer: &mut dyn FlowConsumer) {
    if batch.is_empty() {
        return;
    }
    consumer.on_batch(batch);
    batch.clear();
}

#[cfg(windows)]
fn default_backend_factory() -> BackendFactory {
    Arc::new(|| Box::new(netmetrics_windows::WindowsBackend))
}

#[cfg(target_os = "linux")]
fn default_backend_factory() -> BackendFactory {
    Arc::new(|| Box::new(netmetrics_linux::LinuxBackend))
}

#[cfg(target_os = "macos")]
fn default_backend_factory() -> BackendFactory {
    Arc::new(|| Box::new(netmetrics_macos::MacosBackend))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CollectorConfig;

    #[test]
    fn restart_backoff_doubles_to_a_cap() {
        let delays: Vec<_> = (1..=9)
            .map(|failures| restart_backoff(500, failures))
            .collect();
        assert_eq!(
            delays[0],
            Duration::from_millis(500),
            "the first retry waits the base"
        );
        assert_eq!(delays[1], Duration::from_secs(1));
        assert_eq!(delays[2], Duration::from_secs(2));
        assert_eq!(delays[6], Duration::from_secs(30), "capped");
        assert_eq!(delays[8], MAX_BACKEND_BACKOFF);
        // A base above the cap is honoured rather than shortened.
        assert_eq!(restart_backoff(45_000, 5), Duration::from_secs(45));
        // Extreme failure counts cannot overflow.
        assert_eq!(restart_backoff(500, u32::MAX), MAX_BACKEND_BACKOFF);
    }
    use netmetrics_core::{ByteDelta, FlowKey, ProcessIdentity, ProcessInfo, Protocol};
    use netmetrics_sys::BackendErrorKind;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::mpsc::sync_channel;
    use std::sync::{Barrier, Mutex};

    struct EachEvent<F>(F);

    impl<F: FnMut(FlowEvent) + Send + 'static> FlowConsumer for EachEvent<F> {
        fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
            for event in events.drain(..) {
                (self.0)(event);
            }
        }
    }

    /// A consumer that hands `handle` the events one at a time.
    fn each_event(handle: impl FnMut(FlowEvent) + Send + 'static) -> Box<dyn FlowConsumer> {
        Box::new(EachEvent(handle))
    }

    fn test_key(loopback: bool, port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(if loopback {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::new(192, 0, 2, 10)
            }),
            local_port: port,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            remote_port: 443,
        }
    }

    fn handshake_bytes() -> BackendEvent {
        BackendEvent::Bytes {
            key: test_key(false, 50_000),
            pid: 1,
            delta: ByteDelta {
                sent: 1,
                received: 0,
            },
            timestamp: 1,
            cookie: None,
        }
    }

    fn handshake_closed() -> BackendEvent {
        BackendEvent::Closed {
            pid: 0,
            key: test_key(false, 50_000),
            timestamp: 2,
        }
    }

    fn handshake_fixture() -> (EventSink, OrderedIngress, WakeState, Receiver<()>) {
        let (wake_sender, wake_receiver) = sync_channel(1);
        let wake_state = WakeState::new();
        let (sink, ingress) = EventSink::ordered(
            16,
            16,
            wake_sender,
            wake_state.clone(),
            Arc::new(AtomicU64::new(0)),
        );
        (sink, ingress, wake_state, wake_receiver)
    }

    fn racing_enqueue(sink: EventSink, event: BackendEvent) -> std::thread::JoinHandle<()> {
        let start = Arc::new(Barrier::new(2));
        let ready = Arc::clone(&start);
        let producer = thread::spawn(move || {
            ready.wait();
            assert!(sink.emit(event));
        });
        start.wait();
        producer
    }

    #[test]
    fn handshake_sees_a_racing_data_enqueue_without_joining_first() {
        let (sink, mut ingress, wake_state, wake_receiver) = handshake_fixture();
        let producer = racing_enqueue(sink, handshake_bytes());
        assert!(recheck_or_park(
            &mut ingress,
            &wake_state,
            &wake_receiver,
            Duration::from_millis(200),
        ));
        assert!(
            ingress.has_pending(),
            "data enqueue must be visible after clear/recheck/park"
        );
        producer.join().expect("producer");
    }

    #[test]
    fn handshake_sees_a_racing_control_enqueue_without_joining_first() {
        let (sink, mut ingress, wake_state, wake_receiver) = handshake_fixture();
        let producer = racing_enqueue(sink, handshake_closed());
        assert!(recheck_or_park(
            &mut ingress,
            &wake_state,
            &wake_receiver,
            Duration::from_millis(200),
        ));
        assert!(
            ingress.has_pending(),
            "control enqueue must be visible after clear/recheck/park"
        );
        producer.join().expect("producer");
    }

    #[test]
    fn handshake_does_not_sleep_on_a_locally_buffered_event() {
        let (sink, mut ingress, wake_state, wake_receiver) = handshake_fixture();
        assert!(sink.emit(handshake_bytes()));
        assert!(ingress.has_pending(), "event should park in next_data");
        let started = Instant::now();
        assert!(recheck_or_park(
            &mut ingress,
            &wake_state,
            &wake_receiver,
            Duration::from_secs(5),
        ));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "a locally buffered event must skip the wake wait"
        );
        assert!(ingress.has_pending());
    }

    #[test]
    fn handshake_does_not_sleep_on_a_locally_buffered_control_event() {
        let (sink, mut ingress, wake_state, wake_receiver) = handshake_fixture();
        assert!(sink.emit(handshake_closed()));
        assert!(ingress.has_pending(), "event should park in next_control");
        let started = Instant::now();
        assert!(recheck_or_park(
            &mut ingress,
            &wake_state,
            &wake_receiver,
            Duration::from_secs(5),
        ));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "a locally buffered control event must skip the wake wait"
        );
        assert!(ingress.has_pending());
    }

    #[test]
    fn overflow_reports_are_cadenced_and_keep_cumulative_counts() {
        let ingress_dropped = AtomicU64::new(35);
        let mut last_dropped = 0;
        let mut batch = Vec::new();

        publish_ingress_drop_report(&ingress_dropped, &mut last_dropped, &mut batch);
        assert_eq!(last_dropped, 35);
        assert_eq!(
            batch,
            vec![FlowEvent::Degraded {
                reason: DegradeReason::BufferOverflow { dropped: 35 }
            }]
        );

        // Re-reporting on every collector iteration would amplify overload;
        // unchanged cumulative counts must produce no second event.
        publish_ingress_drop_report(&ingress_dropped, &mut last_dropped, &mut batch);
        assert_eq!(batch.len(), 1);

        ingress_dropped.store(100, Ordering::Relaxed);
        publish_ingress_drop_report(&ingress_dropped, &mut last_dropped, &mut batch);
        assert_eq!(last_dropped, 100);
        assert!(matches!(
            batch.last(),
            Some(FlowEvent::Degraded {
                reason: DegradeReason::BufferOverflow { dropped: 65 }
            })
        ));
    }

    /// A consumer that reads the batch and leaves it in the buffer.
    struct BorrowingConsumer(Vec<FlowEvent>);

    impl FlowConsumer for BorrowingConsumer {
        fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
            self.0.extend_from_slice(events);
        }
    }

    #[test]
    fn a_consumer_that_leaves_the_batch_in_the_buffer_gets_each_event_once() {
        let first = FlowEvent::ProcessStopped { pid: 1, stop_ts: 1 };
        let second = FlowEvent::ProcessStopped { pid: 2, stop_ts: 2 };
        let third = FlowEvent::ProcessStopped { pid: 3, stop_ts: 3 };
        let mut batch = vec![first.clone(), second.clone(), third.clone()];
        let mut output = Vec::new();
        let mut consumer = BorrowingConsumer(Vec::new());

        // The full batch takes the first two events, and the last flush the third.
        flush_full_batches(&mut batch, &mut output, &mut consumer, 2);
        flush_batch(&mut batch, &mut consumer);

        assert_eq!(batch, []);
        assert_eq!(output, []);
        assert_eq!(consumer.0, [first, second, third]);
    }

    #[test]
    fn flush_batch_hands_over_the_whole_batch() {
        let event = FlowEvent::ProcessStopped {
            pid: 7,
            stop_ts: 11,
        };
        let mut batch = vec![event.clone()];
        let mut consumer = RecordingConsumer(Vec::new());
        flush_batch(&mut batch, &mut consumer);
        assert_eq!(batch, []);
        assert_eq!(consumer.0, [event]);
    }

    #[test]
    fn burst_overload_drops_are_bounded_and_exactly_reported() {
        let attempted = 20_000_u64;
        let script = (0..attempted)
            .map(|_| BackendEvent::ProcessStopped {
                pid: 42,
                timestamp: unix_now_ms(),
                identity: None,
            })
            .collect();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.maintenance_interval_ms = 25;
        builder.config.coalesce_interval_ms = 25;
        builder.backend_factory = Some(scripted_factory(script));

        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                // Deliberately create downstream pressure. The native source
                // must remain non-blocking and the drop accounting must stay
                // exact while the bounded queue recovers.
                thread::sleep(Duration::from_micros(50));
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(100));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        let accepted = events
            .iter()
            .filter(|event| matches!(event, FlowEvent::ProcessStopped { .. }))
            .count() as u64;
        let reported = events
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Degraded {
                    reason: DegradeReason::BufferOverflow { dropped },
                } => Some(*dropped),
                _ => None,
            })
            .sum::<u64>();

        assert!(reported > 0, "slow consumer must exercise overflow");
        assert_eq!(
            accepted + reported,
            attempted,
            "every event is either delivered or reported as dropped"
        );
        assert!(
            events.len() < usize::try_from(attempted).expect("test count fits usize"),
            "the bounded test must have exercised shedding"
        );
    }

    struct ScriptedBackend {
        script: Vec<BackendEvent>,
    }

    impl Backend for ScriptedBackend {
        fn name(&self) -> &'static str {
            "scripted"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            sink: EventSink,
            stop: StopFlag,
        ) -> Result<(), BackendError> {
            for event in self.script.drain(..) {
                sink.emit(event);
            }
            while !stop.is_stop_requested() {
                stop.wait_timeout(Duration::from_millis(1));
            }
            Ok(())
        }
    }

    fn scripted_factory(script: Vec<BackendEvent>) -> BackendFactory {
        let script = Arc::new(Mutex::new(Some(script)));
        Arc::new(move || {
            let events = script
                .lock()
                .expect("script lock")
                .take()
                .unwrap_or_default();
            Box::new(ScriptedBackend { script: events })
        })
    }

    fn wait_for_backend_restarts(collector: &Collector, minimum: u64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.backend_restarts.load(Ordering::Relaxed) < minimum
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn lifecycle_attributes_coalesces_and_flushes_exact_totals() {
        let key = test_key(false, 50_000);
        let base = unix_now_ms();
        let process = ProcessInfo {
            pid: 42,
            identity: ProcessIdentity {
                executable: "example".to_owned(),
                name: "example".to_owned(),
                start_ts: base,
            },
        };
        let script = vec![
            BackendEvent::ProcessStarted(process.clone()),
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: base + 1,
            },
            BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 10,
                    received: 0,
                },
                timestamp: base + 2,
                cookie: None,
            },
            BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 5,
                    received: 7,
                },
                timestamp: base + 3,
                cookie: None,
            },
            BackendEvent::Closed {
                pid: 0,
                key,
                timestamp: base + 4,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 10_000;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(50));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        assert!(events.contains(&FlowEvent::ProcessStarted(process.clone())));
        assert!(events.contains(&FlowEvent::Opened(
            key,
            netmetrics_core::FlowMeta {
                pid: 42,
                process: Some(process.identity),
                open_ts: base + 1,
                cookie: None,
            }
        )));
        let deltas: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Bytes(event_key, delta) if *event_key == key => Some(*delta),
                _ => None,
            })
            .collect();
        assert_eq!(
            deltas,
            vec![ByteDelta {
                sent: 15,
                received: 7
            }]
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, FlowEvent::Closed(event_key, _) if *event_key == key))
        );
    }

    #[test]
    fn reversed_close_drains_canonical_bytes_before_closing() {
        let key = test_key(false, 50_004);
        let reversed = key.reverse();
        let script = vec![
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 1,
            },
            BackendEvent::Bytes {
                key: reversed,
                pid: 42,
                delta: ByteDelta {
                    sent: 3,
                    received: 4,
                },
                timestamp: 2,
                cookie: None,
            },
            BackendEvent::Bytes {
                key: reversed,
                pid: 42,
                delta: ByteDelta {
                    sent: 5,
                    received: 6,
                },
                timestamp: 3,
                cookie: None,
            },
            BackendEvent::Closed {
                pid: 0,
                key: reversed,
                timestamp: 4,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 10_000;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        let bytes = events
            .iter()
            .position(|event| {
                matches!(
                    event,
                    FlowEvent::Bytes(
                        event_key,
                        ByteDelta {
                            sent: 8,
                            received: 10
                        }
                    ) if *event_key == key
                )
            })
            .unwrap_or_else(|| panic!("canonical byte flush; events={events:?}"));
        let closed = events
            .iter()
            .position(|event| matches!(event, FlowEvent::Closed(event_key, _) if *event_key == key))
            .unwrap_or_else(|| panic!("canonical close; events={events:?}"));
        assert!(bytes < closed, "final bytes must precede close");
        assert!(
            !events[closed + 1..]
                .iter()
                .any(|event| matches!(event, FlowEvent::Bytes(event_key, _) if *event_key == key))
        );
    }

    #[test]
    fn lagged_event_timestamps_do_not_flush_before_reversed_close() {
        let key = test_key(false, 50_005);
        let reversed = key.reverse();
        let config = CollectorConfig {
            ignore_loopback: false,
            ..CollectorConfig::default()
        };
        let mut flow_table = FlowTable::new(16);
        let mut process_table = ProcessTable::new(config.process_grace_ms, 1_024);
        let mut coalescer =
            IngressCoalescer::new(config.coalesce_interval_ms, COALESCE_BYTE_THRESHOLD);
        let mut batch = Vec::new();

        for event in [
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 1,
            },
            BackendEvent::Bytes {
                key: reversed,
                pid: 42,
                delta: ByteDelta {
                    sent: 3,
                    received: 4,
                },
                timestamp: 2,
                cookie: None,
            },
        ] {
            process_backend_event(
                event,
                &config,
                &mut flow_table,
                &mut process_table,
                &mut coalescer,
                &mut batch,
            );
        }
        assert!(
            coalescer.drain_due(Instant::now()).is_empty(),
            "receive-time coalescing must ignore lagged event timestamps"
        );

        for event in [
            BackendEvent::Bytes {
                key: reversed,
                pid: 42,
                delta: ByteDelta {
                    sent: 5,
                    received: 6,
                },
                timestamp: 3,
                cookie: None,
            },
            BackendEvent::Closed {
                pid: 0,
                key: reversed,
                timestamp: 4,
            },
        ] {
            process_backend_event(
                event,
                &config,
                &mut flow_table,
                &mut process_table,
                &mut coalescer,
                &mut batch,
            );
        }

        let bytes = batch
            .iter()
            .position(|event| {
                matches!(
                    event,
                    FlowEvent::Bytes(
                        event_key,
                        ByteDelta {
                            sent: 8,
                            received: 10
                        }
                    ) if *event_key == key
                )
            })
            .unwrap_or_else(|| panic!("canonical byte flush; events={batch:?}"));
        let closed = batch
            .iter()
            .position(|event| matches!(event, FlowEvent::Closed(event_key, _) if *event_key == key))
            .unwrap_or_else(|| panic!("canonical close; events={batch:?}"));
        assert!(bytes < closed, "final bytes must precede close");
    }

    /// Mirrors the Windows sequence exactly: ETW opens the flow with no identity, the
    /// owner-module poller supplies the cookie one interval later, and traffic spans both.
    #[test]
    fn cookie_enrichment_preserves_byte_totals() {
        let key = test_key(false, 50_010);
        let base = unix_now_ms();
        let cookie = netmetrics_core::SocketCookie {
            value: 777,
            source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        };
        let script = vec![
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: base + 1,
            },
            BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 10,
                    received: 20,
                },
                timestamp: base + 2,
                cookie: None,
            },
            BackendEvent::CookieResolved {
                key,
                pid: 42,
                cookie,
                timestamp: base + 3,
            },
            BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 5,
                    received: 7,
                },
                timestamp: base + 4,
                cookie: None,
            },
            BackendEvent::Closed {
                pid: 0,
                key,
                timestamp: base + 5,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 10_000;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(50));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        let mut total = ByteDelta::default();
        for event in events.iter() {
            match event {
                FlowEvent::Bytes(event_key, delta) if *event_key == key => {
                    total.saturating_add_assign(*delta);
                }
                _ => {}
            }
        }
        assert_eq!(
            total,
            ByteDelta {
                sent: 15,
                received: 27
            },
            "learning a cookie mid-flow must not drop or double-count bytes"
        );
    }

    #[test]
    fn pid_carried_by_udp_bytes_attributes_inferred_open() {
        let mut key = test_key(false, 50_002);
        key.protocol = netmetrics_core::Protocol::Udp;
        let base = unix_now_ms();
        let process = ProcessInfo {
            pid: 42,
            identity: ProcessIdentity {
                executable: "udp-client".to_owned(),
                name: "udp-client".to_owned(),
                start_ts: base,
            },
        };
        let script = vec![
            BackendEvent::ProcessStarted(process.clone()),
            BackendEvent::Bytes {
                key,
                pid: process.pid,
                delta: ByteDelta {
                    sent: 128,
                    received: 0,
                },
                timestamp: base + 1,
                cookie: None,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        assert!(events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::Opened(event_key, meta)
                    if *event_key == key
                        && meta.pid == process.pid
                        && meta.process.as_ref() == Some(&process.identity)
            )
        }));
    }

    #[test]
    fn process_stop_identity_attributes_later_flow_without_a_start_event() {
        let key = test_key(false, 50_030);
        let identity = ProcessIdentity {
            executable: r"C:\Apps\gone.exe".to_owned(),
            name: "gone.exe".to_owned(),
            start_ts: 10,
        };
        let script = vec![
            BackendEvent::ProcessStopped {
                pid: 42,
                timestamp: 20,
                identity: Some(identity.clone()),
            },
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 25,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new().process_grace_ms(100);
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        assert!(events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::Opened(event_key, meta)
                    if *event_key == key
                        && meta.pid == 42
                        && meta.process.as_ref() == Some(&identity)
            )
        }));
    }

    #[test]
    fn late_open_republishes_pid_upgrade_for_inferred_flow() {
        let key = test_key(false, 50_003);
        let script = vec![
            BackendEvent::Bytes {
                key,
                pid: 0,
                delta: ByteDelta {
                    sent: 1,
                    received: 0,
                },
                timestamp: 1,
                cookie: None,
            },
            BackendEvent::Opened {
                key,
                pid: 99,
                cookie: None,
                timestamp: 2,
            },
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("stop");

        let events = events.lock().expect("events");
        let opened_pids: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Opened(event_key, meta) if *event_key == key => Some(meta.pid),
                _ => None,
            })
            .collect();
        assert_eq!(opened_pids, vec![0, 99]);
    }

    #[test]
    fn loopback_events_are_filtered() {
        let key = test_key(true, 1);
        let script = vec![
            BackendEvent::Opened {
                key,
                pid: 1,
                cookie: None,
                timestamp: 1,
            },
            BackendEvent::Bytes {
                key,
                pid: 1,
                delta: ByteDelta {
                    sent: 1,
                    received: 2,
                },
                timestamp: 2,
                cookie: None,
            },
        ];
        let events = collect(CollectorBuilder::new(), script);
        assert!(events.is_empty(), "{events:?}");
    }

    fn mapped(address: Ipv4Addr) -> IpAddr {
        IpAddr::V6(address.to_ipv6_mapped())
    }

    /// Runs `script` through a collector and returns what it published.
    fn collect(mut builder: CollectorBuilder, script: Vec<BackendEvent>) -> Vec<FlowEvent> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        thread::sleep(Duration::from_millis(50));
        collector.stop().expect("stop");
        events.lock().expect("events").clone()
    }

    fn bytes(key: FlowKey, sent: u64, received: u64) -> BackendEvent {
        BackendEvent::Bytes {
            key,
            pid: 7,
            delta: ByteDelta { sent, received },
            timestamp: 2,
            cookie: None,
        }
    }

    /// Linux reports loopback traffic on a dual-stack socket as `::ffff:127.0.0.1`.
    #[test]
    fn mapped_loopback_events_are_filtered() {
        let mapped_loopback = FlowKey {
            local_addr: mapped(Ipv4Addr::LOCALHOST),
            remote_addr: mapped(Ipv4Addr::LOCALHOST),
            ..test_key(true, 1)
        };
        let script = vec![
            BackendEvent::Opened {
                key: mapped_loopback,
                pid: 7,
                cookie: None,
                timestamp: 1,
            },
            bytes(mapped_loopback, 1, 2),
        ];
        let events = collect(CollectorBuilder::new(), script);
        assert!(events.is_empty(), "{events:?}");
    }

    /// One dual-stack socket's records reach the collector in more than one form: TCP
    /// lifecycle and byte records IPv4-mapped while procfs or another probe may already
    /// say IPv4, and a UDP socket bound to `::` reports `::` on receive and `0.0.0.0` on
    /// send. Each socket is one IPv4 flow, and its bind closing drains it.
    #[test]
    fn a_dual_stack_sockets_records_reach_one_ipv4_flow() {
        let tcp = test_key(false, 50_000);
        let mapped_tcp = FlowKey {
            local_addr: mapped(Ipv4Addr::new(192, 0, 2, 10)),
            remote_addr: mapped(Ipv4Addr::new(198, 51, 100, 20)),
            ..tcp
        };
        let udp = FlowKey {
            protocol: Protocol::Udp,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 50_001,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
            remote_port: 53,
        };
        let received_udp = FlowKey {
            local_addr: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            remote_addr: mapped(Ipv4Addr::new(198, 51, 100, 53)),
            ..udp
        };
        let script = vec![
            BackendEvent::Opened {
                key: mapped_tcp,
                pid: 7,
                cookie: None,
                timestamp: 1,
            },
            bytes(mapped_tcp, 10, 0),
            bytes(tcp, 0, 20),
            bytes(received_udp, 0, 30),
            bytes(udp, 40, 0),
            BackendEvent::LocalEndpointClosed {
                protocol: Protocol::Udp,
                local_addr: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                local_port: 50_001,
                cookie: None,
            },
        ];
        let mut builder = CollectorBuilder::new();
        builder.config.ignore_loopback = false;
        let events = collect(builder, script);

        let keys: std::collections::BTreeSet<_> = events
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Opened(key, _)
                | FlowEvent::Bytes(key, _)
                | FlowEvent::Closed(key, _) => Some(*key),
                _ => None,
            })
            .collect();
        assert_eq!(keys, [tcp, udp].into(), "{events:?}");
        let total = |wanted: FlowKey| {
            events
                .iter()
                .filter_map(|event| match event {
                    FlowEvent::Bytes(key, delta) if *key == wanted => Some(*delta),
                    _ => None,
                })
                .fold(ByteDelta::default(), |mut total, delta| {
                    total.saturating_add_assign(delta);
                    total
                })
        };
        assert_eq!(
            total(tcp),
            ByteDelta {
                sent: 10,
                received: 20
            }
        );
        assert_eq!(
            total(udp),
            ByteDelta {
                sent: 40,
                received: 30
            }
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, FlowEvent::Closed(key, _) if *key == udp)),
            "the `::` bind closing ends its IPv4 flow: {events:?}"
        );
    }

    struct FailingBackend;

    impl Backend for FailingBackend {
        fn name(&self) -> &'static str {
            "failing"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            _sink: EventSink,
            _stop: StopFlag,
        ) -> Result<(), BackendError> {
            Err(BackendError::new(
                BackendErrorKind::SessionLost,
                "test",
                "synthetic failure",
            ))
        }
    }

    #[test]
    fn watchdog_reports_and_restarts_failed_backend() {
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 5;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(Arc::new(|| Box::new(FailingBackend)));
        let mut collector = builder.build().expect("collector");
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        collector
            .start(each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }))
            .expect("start");
        wait_for_backend_restarts(&collector, 2);
        collector.stop().expect("stop");
        assert!(collector.backend_restarts.load(Ordering::Relaxed) >= 2);
        assert!(
            events
                .lock()
                .expect("events")
                .iter()
                .any(|event| matches!(event, FlowEvent::Degraded { .. }))
        );
    }

    #[test]
    fn a_crash_looping_backend_is_restarted_with_growing_delays() {
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 20;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(Arc::new(|| Box::new(FailingBackend)));
        let mut collector = builder.build().expect("collector");
        collector.start(each_event(|_event| {})).expect("start");
        std::thread::sleep(Duration::from_millis(500));
        collector.stop().expect("stop");
        // A fixed 20 ms delay allows about 25 restarts in this window; doubling
        // delays (20, 40, 80, 160, 320 ms) allow about five.
        let restarts = collector.backend_restarts.load(Ordering::Relaxed);
        assert!((2..=8).contains(&restarts), "{restarts} restarts in 500 ms");
    }

    /// Its first run starts the native source, falls back, and fails there; the run the
    /// collector restarts starts the native source again.
    struct FailsInFallbackThenRecovers {
        runs: Arc<AtomicU64>,
    }

    impl Backend for FailsInFallbackThenRecovers {
        fn name(&self) -> &'static str {
            "fails-in-fallback"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            sink: EventSink,
            stop: StopFlag,
        ) -> Result<(), BackendError> {
            let restored = || BackendEvent::Restored {
                source: "test-snapshot".to_owned(),
            };
            if self.runs.fetch_add(1, Ordering::SeqCst) == 0 {
                assert!(sink.emit(restored()));
                assert!(
                    sink.emit(BackendEvent::Degraded(DegradeReason::SnapshotOnly {
                        source: "test-snapshot".to_owned(),
                    }))
                );
                return Err(BackendError::new(
                    BackendErrorKind::Io,
                    "test-snapshot",
                    "the snapshot failed",
                ));
            }
            assert!(sink.emit(restored()));
            assert!(sink.emit(restored()));
            stop.wait_timeout(Duration::from_secs(5));
            Ok(())
        }
    }

    /// A backend restarted after failing in its fallback cannot know it was in one, so the
    /// collector, which outlives it, decides when its native source ends that fallback.
    #[test]
    fn restored_is_published_once_for_each_fallback_even_across_a_restart() {
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 5;
        builder.config.coalesce_interval_ms = 5;
        let runs = Arc::new(AtomicU64::new(0));
        let factory_runs = Arc::clone(&runs);
        builder.backend_factory = Some(Arc::new(move || {
            Box::new(FailsInFallbackThenRecovers {
                runs: Arc::clone(&factory_runs),
            })
        }));
        let mut collector = builder.build().expect("collector");
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        collector
            .start(each_event(move |event| {
                if matches!(
                    event,
                    FlowEvent::Restored { .. }
                        | FlowEvent::Degraded {
                            reason: DegradeReason::SnapshotOnly { .. }
                        }
                ) {
                    captured.lock().expect("event lock").push(event);
                }
            }))
            .expect("start");
        let deadline = Instant::now() + Duration::from_secs(5);
        while events.lock().expect("events").len() < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        // Long enough for the second run's repeated start to be published, were it to be.
        thread::sleep(Duration::from_millis(50));
        collector.stop().expect("stop");
        assert_eq!(
            *events.lock().expect("events"),
            vec![
                FlowEvent::Degraded {
                    reason: DegradeReason::SnapshotOnly {
                        source: "test-snapshot".to_owned()
                    }
                },
                FlowEvent::Restored {
                    source: "test-snapshot".to_owned()
                },
            ]
        );
    }

    struct TrafficThenFailure;

    impl Backend for TrafficThenFailure {
        fn name(&self) -> &'static str {
            "traffic-then-failure"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            sink: EventSink,
            _stop: StopFlag,
        ) -> Result<(), BackendError> {
            let key = test_key(false, 51_000);
            assert!(sink.emit(BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 1,
            }));
            assert!(sink.emit(BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 7,
                    received: 3,
                },
                timestamp: 2,
                cookie: None,
            }));
            Err(BackendError::new(
                BackendErrorKind::SessionLost,
                "test",
                "synthetic crash",
            ))
        }
    }

    #[test]
    fn failed_backend_flushes_bytes_and_closes_generation_flows() {
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 1_000;
        builder.config.coalesce_interval_ms = 100;
        builder.backend_factory = Some(Arc::new(|| Box::new(TrafficThenFailure)));
        let mut collector = builder.build().expect("collector");
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        collector
            .start(each_event(move |event| {
                captured.lock().unwrap().push(event);
            }))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while !events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, FlowEvent::Closed(_, _)))
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        collector.stop().unwrap();
        let events = events.lock().unwrap();
        let bytes = events
            .iter()
            .position(|event| matches!(event, FlowEvent::Bytes(_, delta) if delta.sent == 7 && delta.received == 3))
            .expect("exact final bytes");
        let closed = events
            .iter()
            .position(|event| matches!(event, FlowEvent::Closed(_, _)))
            .expect("generation close");
        assert!(bytes < closed);
    }

    struct UnsupportedBackend {
        runs: Arc<AtomicU64>,
    }

    impl Backend for UnsupportedBackend {
        fn name(&self) -> &'static str {
            "unsupported-test"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            _sink: EventSink,
            _stop: StopFlag,
        ) -> Result<(), BackendError> {
            self.runs.fetch_add(1, Ordering::Relaxed);
            Err(BackendError::new(
                BackendErrorKind::Unsupported,
                "test",
                "unsupported",
            ))
        }
    }

    #[test]
    fn unsupported_backend_is_terminal_instead_of_retrying_forever() {
        let runs = Arc::new(AtomicU64::new(0));
        let factory_runs = Arc::clone(&runs);
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 1;
        builder.config.coalesce_interval_ms = 1;
        builder.backend_factory = Some(Arc::new(move || {
            Box::new(UnsupportedBackend {
                runs: Arc::clone(&factory_runs),
            })
        }));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(|_event| {}))
            .expect("collector start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("collector stop");
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        assert_eq!(collector.backend_restarts.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn finished_panicked_worker_is_reaped_and_can_be_restarted() {
        let script = vec![BackendEvent::ProcessStopped {
            pid: 1,
            timestamp: 1,
            identity: None,
        }];
        let mut builder = CollectorBuilder::new();
        builder.config.coalesce_interval_ms = 1;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(|_event| panic!("synthetic consumer panic")))
            .expect("first start");
        let deadline = Instant::now() + Duration::from_secs(1);
        while collector.is_running() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(!collector.is_running());
        assert!(matches!(
            collector.start(each_event(|_event| {})),
            Err(MetricsError::ThreadPanic)
        ));
        collector
            .start(each_event(|_event| {}))
            .expect("restart after reaping panic");
        collector.stop().expect("stop restarted collector");
    }

    struct PanickingBatchConsumer;

    impl FlowConsumer for PanickingBatchConsumer {
        fn on_batch(&mut self, _events: &mut Vec<FlowEvent>) {
            panic!("synthetic on_batch panic");
        }
    }

    #[test]
    fn panic_guard_covers_batch_dispatch() {
        let stop = StopFlag::new();
        let mut consumer = StopOnPanicConsumer {
            inner: Box::new(PanickingBatchConsumer),
            stop: stop.clone(),
        };
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            consumer.on_batch(&mut Vec::new());
        }));
        assert!(unwind.is_err());
        assert!(stop.is_stop_requested());
    }

    #[test]
    fn panicked_on_batch_worker_is_reaped_and_can_be_restarted() {
        let script = vec![BackendEvent::ProcessStopped {
            pid: 1,
            timestamp: 1,
            identity: None,
        }];
        let mut builder = CollectorBuilder::new();
        builder.config.coalesce_interval_ms = 1;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        collector
            .start(Box::new(PanickingBatchConsumer))
            .expect("first start");
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.is_running() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !collector.is_running(),
            "on_batch panic must mark the collector stopped"
        );
        assert!(matches!(
            collector.start(each_event(|_event| {})),
            Err(MetricsError::ThreadPanic)
        ));
        collector
            .start(each_event(|_event| {}))
            .expect("restart after reaping panic");
        collector.stop().expect("stop restarted collector");
    }

    /// A backend that outlives its run: it waits on `release` instead of watching the stop
    /// flag, then reports whether its run is still stopped.
    struct LingeringBackend {
        release: Receiver<()>,
        stop_seen: mpsc::Sender<bool>,
    }

    impl Backend for LingeringBackend {
        fn name(&self) -> &'static str {
            "lingering"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            sink: EventSink,
            stop: StopFlag,
        ) -> Result<(), BackendError> {
            sink.emit(BackendEvent::ProcessStopped {
                pid: 1,
                timestamp: 1,
                identity: None,
            });
            let _ = self.release.recv();
            let _ = self.stop_seen.send(stop.is_stop_requested());
            Ok(())
        }
    }

    /// A consumer panic unwinds the worker without joining its backend thread. That thread
    /// keeps the stop flag of the run that failed, so the next run must not clear it.
    #[test]
    fn a_restart_leaves_the_backend_of_a_failed_run_stopped() {
        let (release, released) = mpsc::channel();
        let (stop_seen, stop_seen_by_first_backend) = mpsc::channel();
        let first_backend = Mutex::new(Some(LingeringBackend {
            release: released,
            stop_seen,
        }));
        let mut builder = CollectorBuilder::new();
        builder.config.coalesce_interval_ms = 1;
        builder.backend_factory = Some(Arc::new(move || -> Box<dyn Backend> {
            match first_backend.lock().expect("backend lock").take() {
                Some(backend) => Box::new(backend),
                None => Box::new(ScriptedBackend { script: Vec::new() }),
            }
        }));
        let mut collector = builder.build().expect("collector");
        collector
            .start(Box::new(PanickingBatchConsumer))
            .expect("first start");
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.is_running() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !collector.is_running(),
            "on_batch panic must mark the collector stopped"
        );
        assert!(matches!(
            collector.start(each_event(|_event| {})),
            Err(MetricsError::ThreadPanic)
        ));
        collector
            .start(each_event(|_event| {}))
            .expect("restart after reaping panic");

        release
            .send(())
            .expect("the first run's backend is still waiting");
        assert!(
            stop_seen_by_first_backend
                .recv_timeout(Duration::from_secs(5))
                .expect("the first run's backend reports"),
            "a restart must not tell the failed run's backend to carry on"
        );
        collector.stop().expect("stop restarted collector");
    }

    #[test]
    fn dns_answers_are_normalized_and_published() {
        let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let script = vec![BackendEvent::DnsResolved {
            pid: 42,
            query: "Example.TEST.".to_owned(),
            answers: vec![remote],
            ttl_ms: 10_000,
            timestamp: unix_now_ms(),
        }];
        let mut builder = CollectorBuilder::new();
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(scripted_factory(script));
        let mut collector = builder.build().expect("collector");
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        collector
            .start(each_event(move |event| {
                captured.lock().expect("events").push(event);
            }))
            .expect("collector start");
        thread::sleep(Duration::from_millis(30));
        collector.stop().expect("collector stop");
        assert!(events.lock().expect("events").iter().any(|event| matches!(
            event,
            FlowEvent::DnsResolvedWithMetadata {
                attribution: DnsResolutionAttribution::Process(42),
                query,
                answers,
                ttl_ms: 10_000,
                ..
            } if query == "example.test" && *answers == [remote.to_string()]
        )));
    }

    #[test]
    fn dns_ttl_policy_defaults_missing_values_and_caps_oversized_values() {
        assert_eq!(effective_dns_ttl(0), 60_000);
        assert_eq!(effective_dns_ttl(1_000), 1_000);
        assert_eq!(effective_dns_ttl(u64::MAX), reconcile::MAX_DNS_TTL_MS);
    }

    struct PanickingBackend;

    impl Backend for PanickingBackend {
        fn name(&self) -> &'static str {
            "panicking"
        }

        fn run(
            &mut self,
            _config: &BackendConfig,
            _sink: EventSink,
            _stop: StopFlag,
        ) -> Result<(), BackendError> {
            panic!("synthetic backend panic");
        }
    }

    #[test]
    fn watchdog_restarts_panicked_backend_threads() {
        let mut builder = CollectorBuilder::new();
        builder.config.watchdog_backoff_ms = 5;
        builder.config.coalesce_interval_ms = 5;
        builder.backend_factory = Some(Arc::new(|| Box::new(PanickingBackend)));
        let mut collector = builder.build().expect("collector");
        collector
            .start(each_event(|_event| {}))
            .expect("collector start");
        wait_for_backend_restarts(&collector, 2);
        collector.stop().expect("collector stop");
        assert!(collector.backend_restarts.load(Ordering::Relaxed) >= 2);
    }

    struct RecordingConsumer(Vec<FlowEvent>);

    impl FlowConsumer for RecordingConsumer {
        fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
            self.0.append(events);
        }
    }

    #[test]
    fn flush_full_batches_preserves_order_and_the_final_partial() {
        let mut batch = vec![
            FlowEvent::ProcessStopped { pid: 1, stop_ts: 1 },
            FlowEvent::ProcessStopped { pid: 2, stop_ts: 2 },
            FlowEvent::ProcessStopped { pid: 3, stop_ts: 3 },
            FlowEvent::ProcessStopped { pid: 4, stop_ts: 4 },
            FlowEvent::ProcessStopped { pid: 5, stop_ts: 5 },
        ];
        let original_capacity = batch.capacity();
        let mut output = Vec::with_capacity(2);
        let mut consumer = RecordingConsumer(Vec::new());
        flush_full_batches(&mut batch, &mut output, &mut consumer, 2);
        assert_eq!(
            consumer.0,
            vec![
                FlowEvent::ProcessStopped { pid: 1, stop_ts: 1 },
                FlowEvent::ProcessStopped { pid: 2, stop_ts: 2 },
                FlowEvent::ProcessStopped { pid: 3, stop_ts: 3 },
                FlowEvent::ProcessStopped { pid: 4, stop_ts: 4 },
            ]
        );
        assert_eq!(
            batch,
            vec![FlowEvent::ProcessStopped { pid: 5, stop_ts: 5 }]
        );
        assert!(batch.capacity() >= original_capacity);
        let output_capacity = output.capacity();
        assert!(output_capacity >= 2);

        batch.extend([
            FlowEvent::ProcessStopped { pid: 6, stop_ts: 6 },
            FlowEvent::ProcessStopped { pid: 7, stop_ts: 7 },
            FlowEvent::ProcessStopped { pid: 8, stop_ts: 8 },
        ]);
        flush_full_batches(&mut batch, &mut output, &mut consumer, 2);
        assert_eq!(
            consumer.0[4..],
            [
                FlowEvent::ProcessStopped { pid: 5, stop_ts: 5 },
                FlowEvent::ProcessStopped { pid: 6, stop_ts: 6 },
                FlowEvent::ProcessStopped { pid: 7, stop_ts: 7 },
                FlowEvent::ProcessStopped { pid: 8, stop_ts: 8 },
            ]
        );
        assert!(batch.is_empty());
        assert_eq!(output.capacity(), output_capacity);
    }

    fn apply_events(events: Vec<BackendEvent>) -> (Vec<FlowEvent>, FlowTable, ProcessTable) {
        let config = CollectorConfig {
            ignore_loopback: false,
            ..CollectorConfig::default()
        };
        let mut flow_table = FlowTable::new(16);
        let mut process_table = ProcessTable::new(config.process_grace_ms, 1_024);
        let mut coalescer = IngressCoalescer::new(10_000, 0);
        let mut batch = Vec::new();
        for event in events {
            process_backend_event(
                event,
                &config,
                &mut flow_table,
                &mut process_table,
                &mut coalescer,
                &mut batch,
            );
        }
        (batch, flow_table, process_table)
    }

    fn identity(start_ts: u64) -> ProcessIdentity {
        ProcessIdentity {
            executable: format!("C:/process-{start_ts}.exe"),
            name: "test".into(),
            start_ts,
        }
    }

    #[test]
    fn a_stale_stop_for_a_reused_pid_is_not_published() {
        let (batch, _, processes) = apply_events(vec![
            BackendEvent::ProcessStarted(ProcessInfo {
                pid: 42,
                identity: identity(200),
            }),
            BackendEvent::ProcessStopped {
                pid: 42,
                timestamp: 250,
                identity: Some(identity(100)),
            },
        ]);
        assert!(
            !batch
                .iter()
                .any(|event| matches!(event, FlowEvent::ProcessStopped { .. })),
            "the process still running must not be reported stopped"
        );
        assert_eq!(processes.resolve(42, 500_000).unwrap().start_ts, 200);
    }

    #[test]
    fn current_and_untracked_stops_are_published() {
        let (batch, _, _) = apply_events(vec![
            BackendEvent::ProcessStarted(ProcessInfo {
                pid: 42,
                identity: identity(200),
            }),
            BackendEvent::ProcessStopped {
                pid: 42,
                timestamp: 250,
                identity: Some(identity(200)),
            },
            // Another consumer may track a PID this table never saw.
            BackendEvent::ProcessStopped {
                pid: 43,
                timestamp: 250,
                identity: None,
            },
        ]);
        let stopped: Vec<_> = batch
            .iter()
            .filter_map(|event| match event {
                FlowEvent::ProcessStopped { pid, .. } => Some(*pid),
                _ => None,
            })
            .collect();
        assert_eq!(stopped, [42, 43]);
    }

    /// The regression this guards: a stop that named a process the collector had not
    /// heard of was recorded in its own table, and consumers were told only that a PID
    /// had stopped. They could not name the process's connections, though the collector
    /// could.
    #[test]
    fn a_stop_that_first_names_a_process_publishes_its_start_before_the_stop() {
        let key = test_key(false, 50_031);
        let (batch, flows, _) = apply_events(vec![
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 250,
            },
            BackendEvent::ProcessStopped {
                pid: 42,
                timestamp: 300,
                identity: Some(identity(200)),
            },
            // Consumers already heard of this one: its stop repeats nothing.
            BackendEvent::ProcessStarted(ProcessInfo {
                pid: 43,
                identity: identity(200),
            }),
            BackendEvent::ProcessStopped {
                pid: 43,
                timestamp: 300,
                identity: Some(identity(200)),
            },
            // A stop that names nobody has no start to publish.
            BackendEvent::ProcessStopped {
                pid: 44,
                timestamp: 300,
                identity: None,
            },
        ]);
        let started = |pid| {
            FlowEvent::ProcessStarted(ProcessInfo {
                pid,
                identity: identity(200),
            })
        };
        let stopped = |pid| FlowEvent::ProcessStopped { pid, stop_ts: 300 };
        let lifecycle: Vec<_> = batch
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    FlowEvent::ProcessStarted(_) | FlowEvent::ProcessStopped { .. }
                )
            })
            .collect();
        assert_eq!(
            lifecycle,
            [
                started(42),
                stopped(42),
                started(43),
                stopped(43),
                stopped(44)
            ]
        );
        assert_eq!(
            flows.get(&key).expect("flow").meta.process,
            Some(identity(200)),
            "the open flow of the process is named too"
        );
    }

    /// The owners the opens in `batch` announced, and how many closes it holds.
    fn opened_owners_and_closes(batch: &[FlowEvent]) -> (Vec<u32>, usize) {
        let owners = batch
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Opened(_, meta) => Some(meta.pid),
                _ => None,
            })
            .collect();
        let closes = batch
            .iter()
            .filter(|event| matches!(event, FlowEvent::Closed(..)))
            .count();
        (owners, closes)
    }

    fn windows_cookie(value: u64) -> netmetrics_core::SocketCookie {
        netmetrics_core::SocketCookie {
            value,
            source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        }
    }

    /// The regression this guards: a close was applied to whatever flow had its addresses.
    /// One delivered late, after a new socket had taken them, closed the new socket's flow,
    /// and the next bytes opened a third flow with no owner.
    #[test]
    fn a_close_from_before_the_flow_opened_does_not_close_it() {
        let key = test_key(false, 50_032);
        let opened = |pid, cookie, timestamp| BackendEvent::Opened {
            key,
            pid,
            cookie: Some(windows_cookie(cookie)),
            timestamp,
        };
        let (batch, flows, _) = apply_events(vec![
            opened(11, 1, 100),
            opened(22, 2, 200),
            // The first socket's close, delivered after the second took its addresses.
            BackendEvent::Closed {
                key,
                pid: 11,
                timestamp: 150,
            },
            BackendEvent::Bytes {
                key,
                pid: 0,
                delta: ByteDelta {
                    sent: 10,
                    received: 0,
                },
                timestamp: 210,
                cookie: None,
            },
        ]);
        assert_eq!(
            opened_owners_and_closes(&batch),
            (vec![11, 22], 1),
            "only the first socket's flow closes, when the second replaces it"
        );
        let flow = flows.get(&key).expect("the second socket's flow");
        assert_eq!(flow.meta.pid, 22);
        assert_eq!(flow.meta.cookie, Some(windows_cookie(2)));
        assert_eq!(flows.len(), 1, "the bytes opened no third flow");
    }

    /// A stale close names an earlier socket's owner, which the flow open now never had.
    #[test]
    fn a_close_from_before_the_flow_opened_does_not_name_its_owner() {
        let key = test_key(false, 50_033);
        let (batch, flows, _) = apply_events(vec![
            BackendEvent::Opened {
                key,
                pid: 0,
                cookie: None,
                timestamp: 200,
            },
            BackendEvent::Closed {
                key,
                pid: 11,
                timestamp: 150,
            },
        ]);
        assert_eq!(opened_owners_and_closes(&batch), (vec![0], 0));
        assert_eq!(flows.get(&key).expect("still open").meta.pid, 0);

        // A close at or after the opening is the flow's own, and may name its owner.
        let (batch, flows, _) = apply_events(vec![
            BackendEvent::Opened {
                key,
                pid: 0,
                cookie: None,
                timestamp: 200,
            },
            BackendEvent::Closed {
                key,
                pid: 11,
                timestamp: 200,
            },
        ]);
        let closed_owner = batch.iter().find_map(|event| match event {
            FlowEvent::Closed(_, meta) => Some(meta.pid),
            _ => None,
        });
        assert_eq!(closed_owner, Some(11));
        assert!(flows.get(&key).is_none());
    }

    #[test]
    fn a_delayed_open_does_not_take_the_identity_of_a_later_process() {
        let key = test_key(false, 50_030);
        let (_, flows, _) = apply_events(vec![
            BackendEvent::ProcessStarted(ProcessInfo {
                pid: 42,
                identity: identity(200),
            }),
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: None,
                timestamp: 100,
            },
        ]);
        let meta = flows.get(&key).expect("flow").meta;
        assert_eq!(meta.pid, 42);
        assert_eq!(meta.process, None);
    }

    #[test]
    fn byte_cookie_change_closes_then_charges_new_bytes() {
        let config = CollectorConfig {
            ignore_loopback: false,
            ..CollectorConfig::default()
        };
        let mut flow_table = FlowTable::new(16);
        let mut process_table = ProcessTable::new(config.process_grace_ms, 1_024);
        let mut coalescer = IngressCoalescer::new(10_000, 0);
        let mut batch = Vec::new();
        let key = test_key(false, 50_020);
        let first = netmetrics_core::SocketCookie {
            value: 1,
            source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        };
        let second = netmetrics_core::SocketCookie {
            value: 2,
            source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        };
        for event in [
            BackendEvent::Opened {
                key,
                pid: 42,
                cookie: Some(first),
                timestamp: 1,
            },
            BackendEvent::Bytes {
                key,
                pid: 42,
                delta: ByteDelta {
                    sent: 10,
                    received: 0,
                },
                timestamp: 2,
                cookie: Some(first),
            },
            BackendEvent::Bytes {
                key,
                pid: 43,
                delta: ByteDelta {
                    sent: 5,
                    received: 0,
                },
                timestamp: 3,
                cookie: Some(second),
            },
            BackendEvent::Closed {
                key,
                pid: 0,
                timestamp: 4,
            },
        ] {
            process_backend_event(
                event,
                &config,
                &mut flow_table,
                &mut process_table,
                &mut coalescer,
                &mut batch,
            );
        }
        let kinds: Vec<_> = batch
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Opened(_, meta) => {
                    Some(("open", meta.cookie.map(|cookie| cookie.value)))
                }
                FlowEvent::Bytes(_, delta) => Some(("bytes", Some(delta.sent))),
                FlowEvent::Closed(_, meta) => {
                    Some(("close", meta.cookie.map(|cookie| cookie.value)))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("open", Some(1)),
                ("bytes", Some(10)),
                ("close", Some(1)),
                ("open", Some(2)),
                ("bytes", Some(5)),
                ("close", Some(2)),
            ]
        );
    }

    /// Runs `events` through the collector's ingress and names what it published for
    /// flows, with the bytes of each byte event.
    fn published_lifecycle(events: Vec<BackendEvent>) -> Vec<(&'static str, u64)> {
        let config = CollectorConfig {
            ignore_loopback: false,
            ..CollectorConfig::default()
        };
        let mut flow_table = FlowTable::new(16);
        let mut process_table = ProcessTable::new(config.process_grace_ms, 1_024);
        let mut coalescer = IngressCoalescer::new(10_000, 0);
        let mut batch = Vec::new();
        for event in events {
            process_backend_event(
                event,
                &config,
                &mut flow_table,
                &mut process_table,
                &mut coalescer,
                &mut batch,
            );
        }
        batch
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Opened(..) => Some(("open", 0)),
                FlowEvent::Finishing(_) => Some(("finishing", 0)),
                FlowEvent::Bytes(_, delta) => Some(("bytes", delta.sent + delta.received)),
                FlowEvent::Closed(..) => Some(("close", 0)),
                _ => None,
            })
            .collect()
    }

    fn opened(key: netmetrics_core::FlowKey, timestamp: u64) -> BackendEvent {
        BackendEvent::Opened {
            key,
            pid: 42,
            cookie: None,
            timestamp,
        }
    }

    fn received(key: netmetrics_core::FlowKey, bytes: u64, timestamp: u64) -> BackendEvent {
        BackendEvent::Bytes {
            key,
            pid: 42,
            delta: ByteDelta {
                sent: 0,
                received: bytes,
            },
            timestamp,
            cookie: None,
        }
    }

    /// A connection that stops being established is reported finishing once, and what it
    /// still receives lands on the same flow: it is neither closed nor opened again.
    #[test]
    fn a_finishing_flow_keeps_taking_bytes_until_its_close() {
        let key = test_key(false, 50_021);
        let published = published_lifecycle(vec![
            opened(key, 1),
            received(key, 10, 2),
            BackendEvent::Finishing { key },
            received(key, 7, 4),
            BackendEvent::Finishing { key },
            BackendEvent::Closed {
                key,
                pid: 0,
                timestamp: 6,
            },
        ]);
        let lifecycle: Vec<_> = published
            .iter()
            .filter(|(kind, _)| *kind != "bytes")
            .map(|(kind, _)| *kind)
            .collect();
        assert_eq!(lifecycle, ["open", "finishing", "close"]);
        let bytes: u64 = published.iter().map(|(_, bytes)| bytes).sum();
        assert_eq!(bytes, 17);
    }

    #[test]
    fn finishing_an_untracked_flow_publishes_nothing() {
        let key = test_key(false, 50_022);
        assert_eq!(
            published_lifecycle(vec![BackendEvent::Finishing { key }]),
            []
        );
    }

    /// A backend opens a flow when its connection becomes established. One that does so on
    /// the addresses of a finishing flow is a new connection, so the old flow ends first.
    #[test]
    fn an_open_on_a_finishing_flow_closes_it_and_opens_a_new_one() {
        let key = test_key(false, 50_023);
        assert_eq!(
            published_lifecycle(vec![
                opened(key, 1),
                BackendEvent::Finishing { key },
                opened(key, 3),
            ]),
            [("open", 0), ("finishing", 0), ("close", 0), ("open", 0)]
        );
    }
}
