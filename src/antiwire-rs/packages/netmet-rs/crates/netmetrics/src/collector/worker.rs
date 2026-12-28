//! The collector's worker thread: it waits for native events, applies them, runs the
//! timers, supervises the backend, and hands what it publishes to the consumer.

use super::engine::Engine;
use super::supervisor::{BackendRun, Next, Observation, Schedule};
use super::{FlowConsumer, StopOnDrop, next_deadline};
use crate::config::CollectorConfig;
use crate::owner_cache::{CachedSnapshot, SocketOwnerCache, Wait};
use crate::owners::Owners;
use netmetrics_core::{DegradeReason, FlowEvent, Protocol};
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, BackgroundRead, EventSink, OrderedIngress, StopFlag,
};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Capacity of the non-blocking native data ingress queue.
const INGRESS_CAPACITY: usize = 8_192;
/// Capacity of the lifecycle reserve beside it, which byte bursts cannot fill. The Windows
/// sessions hand over what they buffered at once, up to a second of a busy host's opens,
/// closes, binds and owner keys, as a rundown does every running process.
const INGRESS_CONTROL_CAPACITY: usize = 4_096;
/// Most flows whose bytes are merged while the data queue is full.
const INGRESS_SPILL_CAPACITY: usize = 4_096;
/// Most native events processed before the collector checks its timers and drains again.
const INGRESS_DRAIN_BATCH: usize = 1_024;
/// Most native events the ingress holds at once: of both classes, and merged, both those
/// being received and those merged since.
const INGRESS_QUEUED: usize =
    INGRESS_CAPACITY + INGRESS_CONTROL_CAPACITY + 2 * INGRESS_SPILL_CAPACITY;
/// Most events delivered in one consumer call.
const BATCH_SIZE: usize = 256;
/// How often the flows are looked through for those nothing has been heard of.
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// How long an idle sweep's read of the TCP table waits for one another caller has under way.
const SOCKET_TABLE_WAIT: Duration = Duration::from_secs(1);

/// The native ingress, the accounting built from it, the backend run that feeds it, and
/// the consumer it publishes to.
pub(super) struct Worker<M> {
    /// Declared first, so it is dropped first: a worker that unwinds, from a consumer panic
    /// or its own, stops its run before its backend, tables and consumer are dropped, and a
    /// caller of `Collector::is_running` sees the failure without waiting for them.
    stop: StopOnDrop,
    config: CollectorConfig,
    make_backend: M,
    backend_restarts: Arc<AtomicU64>,
    consumer: Box<dyn FlowConsumer>,
    sink: EventSink,
    ingress: OrderedIngress,
    ingress_dropped: Arc<AtomicU64>,
    backend_config: BackendConfig,
    backend: Option<BackendRun>,
    schedule: Schedule,
    engine: Engine,
    next_idle_sweep: Instant,
    /// The TCP table an idle sweep asked for, while it is read on a thread of its own: on
    /// Linux and macOS that walks every process's descriptors, and the ingress cannot wait.
    tcp_table: Option<BackgroundRead<Option<Arc<CachedSnapshot>>>>,
    /// What the worker publishes, in order, until the chunker hands it to the consumer.
    staged: Vec<FlowEvent>,
    chunker: Chunker,
}

impl<B: Backend, M: FnMut() -> B> Worker<M> {
    /// A worker that runs until `stop` is requested, starting each backend run with
    /// `make_backend`. Build it on the thread that is to run it: that thread drains the
    /// ingress, so every event emitted into it wakes that thread.
    pub(super) fn new(
        config: CollectorConfig,
        owners: Owners,
        stop: StopFlag,
        backend_restarts: Arc<AtomicU64>,
        consumer: Box<dyn FlowConsumer>,
        make_backend: M,
    ) -> Self {
        let ingress_dropped = Arc::new(AtomicU64::new(0));
        let (sink, ingress) = EventSink::ordered(
            INGRESS_CAPACITY,
            INGRESS_CONTROL_CAPACITY,
            INGRESS_SPILL_CAPACITY,
            Arc::clone(&ingress_dropped),
        );
        Self {
            stop: StopOnDrop(stop),
            engine: Engine::new(&config, owners),
            next_idle_sweep: Instant::now() + IDLE_SWEEP_INTERVAL,
            tcp_table: None,
            schedule: Schedule::new(config.watchdog_backoff_ms),
            backend_config: BackendConfig {
                poll_interval_ms: config.poll_interval_ms,
                dns_hints: config.dns_hints,
                ignore_loopback: config.ignore_loopback,
            },
            config,
            make_backend,
            backend_restarts,
            consumer,
            sink,
            ingress,
            ingress_dropped,
            backend: None,
            staged: Vec::with_capacity(BATCH_SIZE),
            chunker: Chunker {
                chunk: Vec::with_capacity(BATCH_SIZE),
            },
        }
    }

    fn stop_requested(&self) -> bool {
        self.stop.0.is_stop_requested()
    }

    pub(super) fn run(mut self) {
        let receive_timeout = Duration::from_millis(self.config.coalesce_interval_ms.clamp(1, 25));
        let maintenance_interval = Duration::from_millis(self.config.maintenance_interval_ms);
        // The first backend starts before the first drain, on the path every restart takes,
        // and before the timers, so a slow start does not make the first turn's flush or
        // maintenance due.
        self.supervise();
        let mut next_maintenance = next_deadline(Instant::now(), maintenance_interval);
        let mut last_batch_flush = Instant::now();
        let mut applied = Applied::new(Instant::now());
        // A stop seen here, or after the sends, goes straight to shutting down, which alone
        // drains once the worker is stopping.
        while !self.stop_requested() {
            let drain_began = Instant::now();
            let drained = self.drain(INGRESS_DRAIN_BATCH);
            let ingress_backlogged = drained == INGRESS_DRAIN_BATCH;
            let applied_through = applied.drained(drain_began, drained, !ingress_backlogged);

            self.engine
                .on_timer(Instant::now(), applied_through, &mut self.staged);

            let now = Instant::now();
            if now >= next_maintenance {
                self.maintain(now);
                self.sweep_idle(now);
                next_maintenance = next_deadline(now, maintenance_interval);
            }

            self.supervise();
            if drained > 0 {
                self.chunker
                    .send_complete(&mut self.staged, &mut *self.consumer);
            }
            if last_batch_flush.elapsed() >= receive_timeout {
                self.chunker.send_all(&mut self.staged, &mut *self.consumer);
                last_batch_flush = Instant::now();
            }

            if !ingress_backlogged && !self.stop_requested() {
                self.ingress.wait(receive_timeout);
            }
        }
        self.shut_down();
    }

    /// Processes up to `budget` queued native events, and returns how many it took.
    pub(super) fn drain(&mut self, budget: usize) -> usize {
        let now = Instant::now();
        let mut drained = 0;
        while drained < budget {
            let Some(event) = self.ingress.try_recv() else {
                break;
            };
            self.engine.apply(event, now, &mut self.staged);
            drained += 1;
        }
        drained
    }

    /// Sweeps stopped processes and reports what was lost since the last report.
    fn maintain(&mut self, now: Instant) {
        let dropped = &self.ingress_dropped;
        self.engine
            .on_maintenance(now, || dropped.load(Ordering::Relaxed), &mut self.staged);
    }

    /// Closes the flows nothing has been heard of for long, and that are over. Whether a quiet
    /// TCP connection is, the socket table says: a sweep that finds one has the table read,
    /// and a later call closes those that are not in it. When it cannot be read they stay
    /// open, for the next sweep to ask of.
    pub(super) fn sweep_idle(&mut self, now: Instant) {
        if let Some(reading) = self.tcp_table.as_mut() {
            let read = reading.take();
            if read.is_none() && !reading.has_stopped() {
                return;
            }
            self.tcp_table = None;
            if let Some(table) = read.flatten() {
                self.engine.close_idle_tcp(
                    now,
                    |key| table.owners().contains_established_tcp(key),
                    &mut self.staged,
                );
            }
        }
        if now < self.next_idle_sweep {
            return;
        }
        self.next_idle_sweep = now + IDLE_SWEEP_INTERVAL;
        if self.engine.close_idle_udp(now, &mut self.staged)
            && let Ok(mut reading) = BackgroundRead::start("netmetrics-idle-tcp", read_tcp_table)
        {
            reading.request();
            self.tcp_table = Some(reading);
        }
    }

    /// Ends the backend run that has finished, or starts one when none runs and its restart
    /// is due. Once a stop is requested it does nothing: shutting down retires the run.
    pub(super) fn supervise(&mut self) {
        if self.stop_requested() {
            return;
        }
        if let Some(result) = self.backend.as_ref().and_then(BackendRun::completion) {
            self.finish(Some(result));
        } else if self.backend.is_none() && self.schedule.due(Instant::now()) == Next::StartNow {
            let backend = (self.make_backend)();
            // A stop that came while the backend was built leaves it unstarted.
            if self.stop_requested() {
                return;
            }
            let name = backend.name();
            self.engine.begin_generation(backend.owner_hold());
            match BackendRun::spawn(
                backend,
                name,
                &self.backend_config,
                &self.sink,
                self.stop.0.clone(),
            ) {
                Ok(run) => {
                    self.backend = Some(run);
                    self.schedule.observe(Observation::Spawned, Instant::now());
                }
                // Failing to start while stopping loses no session.
                Err(_) if self.stop_requested() => {}
                Err(error) => {
                    self.staged.push(FlowEvent::Degraded {
                        reason: DegradeReason::SessionLost {
                            backend: name.to_owned(),
                            detail: error.to_string(),
                        },
                    });
                    self.schedule
                        .observe(Observation::SpawnFailed, Instant::now());
                }
            }
        }
    }

    /// Retires the backend run, if one is going, and applies what it emitted. On a stop
    /// (`ended` is `None`) that is all: pending bytes are published and open flows stay
    /// open. A run that `ended` on its own has its flows closed, is reported, and is
    /// restarted on the schedule, unless a stop comes before that is done.
    fn finish(&mut self, ended: Option<Result<(), BackendError>>) {
        let retired = self.backend.take().map(|run| {
            let (name, uptime) = (run.name, run.uptime());
            run.retire(ended.is_none());
            (name, uptime)
        });
        self.drain(usize::MAX);
        let Some(((name, uptime), result)) = retired.zip(ended) else {
            self.engine.flush_pending(&mut self.staged);
            return;
        };
        let flushed = self.engine.end_generation(&mut self.staged);
        if self.stop_requested() {
            // The stop came while the flows were closed. It wins: the closes are withdrawn,
            // the flushed bytes stay, and nothing is reported or restarted.
            self.staged.truncate(flushed);
            return;
        }
        let reason = match result {
            Err(error) => error.degrade_reason(name),
            Ok(()) => DegradeReason::SessionLost {
                backend: name.to_owned(),
                detail: "backend exited unexpectedly".to_owned(),
            },
        };
        self.staged.push(FlowEvent::Degraded { reason });
        self.backend_restarts.fetch_add(1, Ordering::Relaxed);
        self.schedule
            .observe(Observation::Completed { uptime }, Instant::now());
    }

    /// Stops the worker, retires the backend, then publishes everything still held.
    pub(super) fn shut_down(mut self) {
        self.stop.0.stop();
        self.finish(None);
        self.maintain(Instant::now());
        self.chunker.send_all(&mut self.staged, &mut *self.consumer);
    }
}

/// The host's TCP table, read from now on, or `None` when it could not be.
fn read_tcp_table() -> Option<Arc<CachedSnapshot>> {
    let now = Instant::now();
    SocketOwnerCache::shared()
        .snapshot_since(Protocol::Tcp, now, Wait::Until(now + SOCKET_TABLE_WAIT))
        .ok()
}

/// When the worker last had applied every native event queued by then. The hold's limits
/// run by it, not by the clock: until the worker has applied what was queued by the end of
/// a limit, the events that settle what is held may still be queued, as they are behind the
/// backlog a stalled worker comes back to. It lags the clock by at most the time the worker
/// takes to drain a full queue.
#[derive(Debug)]
struct Applied {
    through: Instant,
    /// When each drain began since the last that emptied the queue, and how many events the
    /// drains had taken before it.
    began: VecDeque<(Instant, usize)>,
    /// How many events the drains have taken.
    taken: usize,
}

impl Applied {
    fn new(now: Instant) -> Self {
        Self {
            through: now,
            began: VecDeque::new(),
            taken: 0,
        }
    }

    /// Notes a drain that `began` then and took `taken` events, and returns when the worker
    /// last had applied everything queued by then. A drain that `emptied` the queue applied
    /// everything queued before it began. So did the drains that took as many events since
    /// one began as the queue holds.
    fn drained(&mut self, began: Instant, taken: usize, emptied: bool) -> Instant {
        if emptied {
            self.began.clear();
            self.through = began;
            return began;
        }
        self.began.push_back((began, self.taken));
        self.taken = self.taken.wrapping_add(taken);
        while let Some(&(began, before)) = self.began.front()
            && self.taken.wrapping_sub(before) >= INGRESS_QUEUED
        {
            self.through = began;
            self.began.pop_front();
        }
        self.through
    }
}

/// Hands staged events to the consumer in order, in calls of at most [`BATCH_SIZE`].
pub(super) struct Chunker {
    /// The buffer each call hands over. Whatever the consumer leaves in it is discarded,
    /// so no event is handed over twice.
    pub(super) chunk: Vec<FlowEvent>,
}

impl Chunker {
    /// Hands over the complete chunks in `staged`, and leaves a partial one staged.
    pub(super) fn send_complete(
        &mut self,
        staged: &mut Vec<FlowEvent>,
        consumer: &mut dyn FlowConsumer,
    ) {
        let complete = staged.len() - staged.len() % BATCH_SIZE;
        self.send(staged.drain(..complete), consumer);
    }

    /// Hands over everything in `staged`.
    pub(super) fn send_all(
        &mut self,
        staged: &mut Vec<FlowEvent>,
        consumer: &mut dyn FlowConsumer,
    ) {
        self.send(staged.drain(..), consumer);
    }

    fn send(&mut self, events: impl Iterator<Item = FlowEvent>, consumer: &mut dyn FlowConsumer) {
        for event in events {
            self.chunk.push(event);
            if self.chunk.len() == BATCH_SIZE {
                self.hand_over(consumer);
            }
        }
        if !self.chunk.is_empty() {
            self.hand_over(consumer);
        }
    }

    fn hand_over(&mut self, consumer: &mut dyn FlowConsumer) {
        consumer.on_batch(&mut self.chunk);
        self.chunk.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::{FlowKey, Timestamp};
    use netmetrics_sys::BackendEvent;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::thread;

    struct Unheard;

    impl FlowConsumer for Unheard {
        fn on_batch(&mut self, _events: &mut Vec<FlowEvent>) {}
    }

    /// The worker asks the host's own socket table: a connection this process holds stays
    /// open however long nothing is heard of it, and one the host does not have is closed.
    #[test]
    fn an_idle_connection_the_host_still_has_stays_open() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let server = listener.local_addr().expect("server address");
        let client = TcpStream::connect(server).expect("connect");
        let local = client.local_addr().expect("client address");
        let held = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.ip(),
            local_port: local.port(),
            remote_addr: server.ip(),
            remote_port: server.port(),
            sharer: 0,
        };
        let gone = FlowKey {
            remote_addr: Ipv4Addr::new(192, 0, 2, 1).into(),
            ..held
        };
        let config = CollectorConfig {
            ignore_loopback: false,
            ..CollectorConfig::default()
        };
        let mut worker = Worker::new(
            config,
            Owners::new(),
            StopFlag::new(),
            Arc::default(),
            Box::new(Unheard),
            || crate::platform::NativeBackend,
        );
        for key in [held, gone] {
            let opened = BackendEvent::Opened {
                key,
                pid: std::process::id(),
                unknown: None,
                cookie: None,
                timestamp: Timestamp::now(),
                start_key: 0,
            };
            worker
                .engine
                .apply(opened, Instant::now(), &mut worker.staged);
        }
        worker.staged.clear();

        let later = Instant::now() + Duration::from_secs(60 * 60);
        worker.sweep_idle(later);
        let deadline = Instant::now() + Duration::from_secs(10);
        while worker.tcp_table.is_some() {
            assert!(Instant::now() < deadline, "the table is read");
            thread::sleep(Duration::from_millis(1));
            worker.sweep_idle(later);
        }
        assert_eq!(worker.staged, [FlowEvent::Closed(gone)]);
    }

    /// A drain that empties the queue has applied what was queued before it began. Behind a
    /// backlog, a drain's start is applied once the drains since have taken a full queue.
    #[test]
    fn a_backlog_holds_back_what_is_applied_until_a_full_queue_is_taken() {
        let start = Instant::now();
        let at = |ms: usize| start + Duration::from_millis(u64::try_from(ms).expect("small"));
        let mut applied = Applied::new(start);
        assert_eq!(applied.drained(at(10), 3, true), at(10));
        let full = INGRESS_QUEUED.div_ceil(INGRESS_DRAIN_BATCH);
        for drain in 0..full - 1 {
            assert_eq!(
                applied.drained(at(20 + drain), INGRESS_DRAIN_BATCH, false),
                at(10),
                "drain {drain}"
            );
        }
        assert_eq!(
            applied.drained(at(20 + full - 1), INGRESS_DRAIN_BATCH, false),
            at(20),
            "the first backlogged drain's start"
        );
        assert_eq!(
            applied.drained(at(20 + full), INGRESS_DRAIN_BATCH, false),
            at(21)
        );
        assert_eq!(applied.drained(at(40), 5, true), at(40));
    }
}
