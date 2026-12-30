use super::engine::Engine;
use super::supervisor::{Next, Observation, Schedule};
use super::worker::{Chunker, Worker};
use super::*;
use netmetrics_core::test_support::{moment, owner_told};
use netmetrics_core::{
    ByteDelta, ClosedUdpSocket, DegradeReason, DnsAnswer, DnsCallerIdentity, DnsCorrelationId,
    DnsQueryObservation, FlowKey, FlowMeta, Owner, Ownership, ProcessIdentity, ProcessInfo,
    Protocol, Timestamp, UnknownCause,
};
use netmetrics_sys::{
    BackendConfig, BackendError, BackendErrorKind, BackendEvent, EventSink, MAX_FLOWS,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver};

mod set_clock;

/// Restart deadlines, as absolute times: the first run starts at once; each failure waits
/// the base doubled for every consecutive failure before it, up to 30 s or a larger base,
/// and a run that stayed up for a minute ends the streak.
#[test]
fn restarts_wait_a_doubling_capped_backoff_that_a_stable_run_resets() {
    use Observation::{Completed, SpawnFailed, Spawned};
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let up = Duration::from_millis;
    let mut schedule = Schedule::new(500);
    assert_eq!(schedule.due(at(0)), Next::StartNow);
    for (observation, now, next) in [
        (Spawned, 0, Next::Idle),
        (Completed { uptime: up(10) }, 10, Next::WaitUntil(at(510))),
        (Spawned, 510, Next::Idle),
        (
            Completed { uptime: up(10) },
            520,
            Next::WaitUntil(at(1_520)),
        ),
        (SpawnFailed, 1_520, Next::WaitUntil(at(3_520))),
        (SpawnFailed, 3_520, Next::WaitUntil(at(7_520))),
        (SpawnFailed, 7_520, Next::WaitUntil(at(15_520))),
        (SpawnFailed, 15_520, Next::WaitUntil(at(31_520))),
        (SpawnFailed, 31_520, Next::WaitUntil(at(61_520))),
        (Spawned, 61_520, Next::Idle),
        (
            Completed { uptime: up(60_000) },
            121_520,
            Next::WaitUntil(at(122_020)),
        ),
    ] {
        assert_eq!(schedule.observe(observation, at(now)), next, "at {now} ms");
    }
    assert_eq!(schedule.due(at(122_019)), Next::WaitUntil(at(122_020)));
    assert_eq!(schedule.due(at(122_020)), Next::StartNow);
    // However many failures, the doubling cannot overflow past the cap.
    for _ in 0..40 {
        schedule.observe(SpawnFailed, at(0));
    }
    assert_eq!(
        schedule.observe(SpawnFailed, at(0)),
        Next::WaitUntil(at(30_000))
    );
    // A base above the cap is honoured rather than shortened.
    let mut slow = Schedule::new(45_000);
    for _ in 0..4 {
        slow.observe(SpawnFailed, at(0));
    }
    assert_eq!(
        slow.observe(SpawnFailed, at(0)),
        Next::WaitUntil(at(45_000))
    );
}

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
        sharer: 0,
    }
}

/// A consumer that records the size of each call and leaves the events in its buffer.
#[derive(Default)]
struct BorrowingConsumer {
    calls: Vec<usize>,
    events: Vec<FlowEvent>,
}

impl FlowConsumer for BorrowingConsumer {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        self.calls.push(events.len());
        self.events.extend_from_slice(events);
    }
}

/// A native event the collector publishes as it is, in its order: a report numbered `number`.
fn report(number: u64) -> BackendEvent {
    BackendEvent::Degraded(DegradeReason::SourceUnavailable {
        source: "numbered".to_owned(),
        detail: number.to_string(),
    })
}

/// The number of the [`report`] `event` publishes.
fn reported(event: &FlowEvent) -> Option<u64> {
    match event {
        FlowEvent::Degraded {
            reason: DegradeReason::SourceUnavailable { source, detail },
        } if source == "numbered" => detail.parse().ok(),
        _ => None,
    }
}

/// Every consumer call carries at most 256 events, in order, each once: a drain's
/// complete chunks, a timed partial, more than 256 falling due on a quiet turn, and a
/// 65,536-flow generation end in the final flush, though the consumer leaves each chunk
/// in its buffer.
#[test]
fn every_callback_carries_at_most_256_events_in_order_each_once() {
    let numbered = |flows: std::ops::Range<usize>| -> Vec<_> {
        flows
            .map(|index| FlowEvent::Closed(numbered_flow(index)))
            .collect()
    };
    let mut chunker = Chunker { chunk: Vec::new() };
    let mut consumer = BorrowingConsumer::default();

    // After a drain, only complete chunks go.
    let mut staged = numbered(0..600);
    chunker.send_complete(&mut staged, &mut consumer);
    assert_eq!(consumer.calls, [256, 256]);
    assert_eq!(staged, numbered(512..600));
    // The timed flush sends the partial, and on a quiet turn more than one chunk.
    chunker.send_all(&mut staged, &mut consumer);
    staged.extend(numbered(600..1_600));
    chunker.send_all(&mut staged, &mut consumer);
    // A generation ends with every flow's pending bytes and close staged at once.
    let mut engine = Engine::new(&CollectorConfig::default(), Owners::new());
    let start = Instant::now();
    for index in 0..MAX_FLOWS {
        for event in [
            opened(numbered_flow(index), 1),
            traffic(numbered_flow(index), 42, 1, 0, 1),
        ] {
            engine.apply(event, start, &mut Vec::new());
        }
    }
    engine.end_generation(&mut staged);
    let ended = staged.clone();
    assert_eq!(ended.len(), 2 * MAX_FLOWS);
    chunker.send_all(&mut staged, &mut consumer);

    assert_eq!(staged, []);
    let mut calls = vec![256, 256, 88, 256, 256, 256, 232];
    calls.resize(calls.len() + 2 * MAX_FLOWS / 256, 256);
    assert_eq!(consumer.calls, calls);
    let mut expected = numbered(0..1_600);
    expected.extend(ended);
    assert!(consumer.events == expected, "each event once, in order");
}

#[test]
fn burst_overload_drops_are_bounded_and_exactly_reported() {
    let attempted = 20_000;
    let script = (0..attempted).map(report).collect();
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let mut builder = CollectorBuilder::new();
    builder.config.maintenance_interval_ms = 25;
    builder.config.coalesce_interval_ms = 25;

    let mut collector = builder.build().expect("collector");
    collector
        .start_with(
            each_event(move |event| {
                // Deliberately create downstream pressure. The native source
                // must remain non-blocking and the drop accounting must stay
                // exact while the bounded queue recovers.
                thread::sleep(Duration::from_micros(50));
                captured.lock().expect("event lock").push(event);
            }),
            scripted(script),
        )
        .expect("start");
    thread::sleep(Duration::from_millis(100));
    collector.stop().expect("stop");

    let events = events.lock().expect("events");
    let accepted = events.iter().filter_map(reported).count() as u64;
    let dropped = events
        .iter()
        .filter_map(|event| match event {
            FlowEvent::Degraded {
                reason: DegradeReason::BufferOverflow { dropped },
            } => Some(*dropped),
            _ => None,
        })
        .sum::<u64>();

    assert!(dropped > 0, "slow consumer must exercise overflow");
    assert_eq!(
        accepted + dropped,
        attempted,
        "every event is either delivered or reported as dropped"
    );
    assert!(
        events.len() < usize::try_from(attempted).expect("test count fits usize"),
        "the bounded test must have exercised shedding"
    );
}

/// The worker parks with `park_timeout`, which may return with nothing queued. Waking it
/// over and over while its backend emits neither invents an event nor loses one.
#[test]
fn wakes_with_nothing_queued_change_nothing_the_worker_publishes() {
    let script: Vec<_> = (1..=500).map(report).collect();
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let mut collector = CollectorBuilder::new().build().expect("collector");
    collector
        .start_with(
            each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }),
            scripted(script),
        )
        .expect("start");
    let worker = collector.worker.as_ref().expect("running").thread().clone();
    let deadline = Instant::now() + Duration::from_millis(100);
    while Instant::now() < deadline {
        worker.unpark();
    }
    collector.stop().expect("stop");

    let events = events.lock().expect("events");
    let numbers: Vec<_> = events.iter().filter_map(reported).collect();
    assert_eq!(numbers, (1..=500).collect::<Vec<_>>());
    assert_eq!(events.len(), 500, "nothing else was emitted");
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

/// A backend maker whose first run emits `script`, and whose later runs emit nothing.
fn scripted(script: Vec<BackendEvent>) -> impl FnMut() -> ScriptedBackend + Send + 'static {
    let mut script = Some(script);
    move || ScriptedBackend {
        script: script.take().unwrap_or_default(),
    }
}

/// Nothing is published about a flow that stays on the host, from its open to its
/// close, unless the collector is told to keep such flows.
#[test]
fn loopback_events_are_filtered() {
    let key = test_key(true, 1);
    let script = || {
        vec![
            BackendEvent::Opened {
                key,
                pid: 1,
                unknown: None,
                cookie: None,
                timestamp: moment(1),
                start_key: 0,
            },
            BackendEvent::CookieResolved {
                key,
                pid: 1,
                unknown: None,
                cookie: Some(windows_cookie(7)),
                timestamp: moment(2),
            },
            BackendEvent::Bytes {
                key,
                pid: 1,
                unknown: None,
                delta: ByteDelta {
                    sent: 1,
                    received: 2,
                },
                timestamp: moment(3),
                cookie: None,
                start_key: 0,
            },
            BackendEvent::Finishing { key },
            BackendEvent::Closed {
                key,
                pid: 1,
                at: moment(4).at,
            },
        ]
    };
    let events = collect(CollectorBuilder::new(), script());
    assert!(events.is_empty(), "{events:?}");

    let mut keeping = CollectorBuilder::new();
    keeping.config.ignore_loopback = false;
    let events = collect(keeping, script());
    assert!(
        events.contains(&FlowEvent::Finishing(key))
            && events
                .iter()
                .any(|event| matches!(event, FlowEvent::Closed(closed) if *closed == key)),
        "a kept loopback flow is reported finishing and closed: {events:?}"
    );
}

fn mapped(address: Ipv4Addr) -> IpAddr {
    IpAddr::V6(address.to_ipv6_mapped())
}

/// Runs `script` through a collector and returns what it published.
fn collect(builder: CollectorBuilder, script: Vec<BackendEvent>) -> Vec<FlowEvent> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let mut collector = builder.build().expect("collector");
    collector
        .start_with(
            each_event(move |event| {
                captured.lock().expect("event lock").push(event);
            }),
            scripted(script),
        )
        .expect("start");
    thread::sleep(Duration::from_millis(50));
    collector.stop().expect("stop");
    events.lock().expect("events").clone()
}

fn bytes(key: FlowKey, sent: u64, received: u64) -> BackendEvent {
    BackendEvent::Bytes {
        key,
        pid: 7,
        unknown: None,
        delta: ByteDelta { sent, received },
        timestamp: moment(2),
        cookie: None,
        start_key: 0,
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
            unknown: None,
            cookie: None,
            timestamp: moment(1),
            start_key: 0,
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
        sharer: 0,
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
            unknown: None,
            cookie: None,
            timestamp: moment(1),
            start_key: 0,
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
            FlowEvent::Opened(key, _) | FlowEvent::Bytes(key, _) | FlowEvent::Closed(key) => {
                Some(*key)
            }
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
            .any(|event| matches!(event, FlowEvent::Closed(key) if *key == udp)),
        "the `::` bind closing ends its IPv4 flow: {events:?}"
    );
}

/// Its first run starts the native source, falls back, and fails there; the run the
/// collector restarts starts the native source again.
struct FailsInFallbackThenRecovers {
    first_run: bool,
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
        if self.first_run {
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
    let mut collector = builder.build().expect("collector");
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let mut first_run = true;
    collector
        .start_with(
            each_event(move |event| {
                if matches!(
                    event,
                    FlowEvent::Restored { .. }
                        | FlowEvent::Degraded {
                            reason: DegradeReason::SnapshotOnly { .. }
                        }
                ) {
                    captured.lock().expect("event lock").push(event);
                }
            }),
            move || FailsInFallbackThenRecovers {
                first_run: std::mem::take(&mut first_run),
            },
        )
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

struct PanickingBatchConsumer;

impl FlowConsumer for PanickingBatchConsumer {
    fn on_batch(&mut self, _events: &mut Vec<FlowEvent>) {
        panic!("synthetic on_batch panic");
    }
}

#[test]
fn panicked_on_batch_worker_is_reaped_and_can_be_restarted() {
    let script = vec![report(1)];
    let mut builder = CollectorBuilder::new();
    builder.config.coalesce_interval_ms = 1;
    let mut collector = builder.build().expect("collector");
    collector
        .start_with(Box::new(PanickingBatchConsumer), scripted(script))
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
        collector.start_with(each_event(|_event| {}), scripted(Vec::new())),
        Err(MetricsError::ThreadPanic)
    ));
    collector
        .start_with(each_event(|_event| {}), scripted(Vec::new()))
        .expect("restart after reaping panic");
    collector.stop().expect("stop restarted collector");
}

/// Panics on its first batch, once it holds the stop flag of the run it serves, and
/// reports when it is dropped whether that run was stopped by then.
struct PanicsThenReportsStop {
    run: Arc<std::sync::OnceLock<StopFlag>>,
    stopped: mpsc::Sender<bool>,
}

impl FlowConsumer for PanicsThenReportsStop {
    fn on_batch(&mut self, _events: &mut Vec<FlowEvent>) {
        self.run.wait();
        panic!("synthetic on_batch panic");
    }
}

impl Drop for PanicsThenReportsStop {
    fn drop(&mut self) {
        let stopped = self.run.get().is_some_and(StopFlag::is_stop_requested);
        let _ = self.stopped.send(stopped);
    }
}

/// A panic in the worker stops its run before the worker's state is dropped: the
/// backend and the consumer are dropped after the flag a caller of `is_running` reads.
#[test]
fn a_panicking_worker_is_stopped_before_its_state_is_dropped() {
    let script = vec![report(1)];
    let mut builder = CollectorBuilder::new();
    builder.config.coalesce_interval_ms = 1;
    let mut collector = builder.build().expect("collector");
    let run = Arc::new(std::sync::OnceLock::new());
    let (stopped, stopped_on_drop) = mpsc::channel();
    collector
        .start_with(
            Box::new(PanicsThenReportsStop {
                run: Arc::clone(&run),
                stopped,
            }),
            scripted(script),
        )
        .expect("start");
    run.set(collector.stop.clone())
        .expect("the flag is set once");
    assert_eq!(
        stopped_on_drop.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "the consumer was dropped before its run was stopped"
    );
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
        sink.emit(report(1));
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
    let mut lingering = Some(LingeringBackend {
        release: released,
        stop_seen,
    });
    let mut builder = CollectorBuilder::new();
    builder.config.coalesce_interval_ms = 1;
    let mut collector = builder.build().expect("collector");
    collector
        .start_with(Box::new(PanickingBatchConsumer), move || {
            lingering.take().expect("the failed run starts one backend")
        })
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
        collector.start_with(each_event(|_event| {}), scripted(Vec::new())),
        Err(MetricsError::ThreadPanic)
    ));
    collector
        .start_with(each_event(|_event| {}), scripted(Vec::new()))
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

/// Its first run returns an error, its second panics, and its third runs until stopped.
struct FailsThenPanicsThenRuns {
    run: u32,
    third_started: mpsc::Sender<()>,
}

impl Backend for FailsThenPanicsThenRuns {
    fn name(&self) -> &'static str {
        "failing"
    }

    fn run(
        &mut self,
        _config: &BackendConfig,
        _sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError> {
        match self.run {
            1 => Err(BackendError::new(
                BackendErrorKind::Io,
                "test",
                "synthetic failure",
            )),
            2 => panic!("synthetic backend panic"),
            _ => {
                let _ = self.third_started.send(());
                stop.wait_timeout(Duration::from_secs(5));
                Ok(())
            }
        }
    }
}

/// A backend run that ends, by returning an error or by a panic that ends its thread with
/// no status, is reported and restarted.
#[test]
fn a_failed_or_panicked_backend_run_is_reported_and_restarted() {
    let mut builder = CollectorBuilder::new();
    builder.config.watchdog_backoff_ms = 5;
    builder.config.coalesce_interval_ms = 5;
    let mut collector = builder.build().expect("collector");
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let (third_started, third_running) = mpsc::channel();
    let mut run = 0;
    collector
        .start_with(
            each_event(move |event| captured.lock().expect("event lock").push(event)),
            move || {
                run += 1;
                FailsThenPanicsThenRuns {
                    run,
                    third_started: third_started.clone(),
                }
            },
        )
        .expect("start");
    third_running
        .recv_timeout(Duration::from_secs(5))
        .expect("the third run starts");
    collector.stop().expect("stop");

    assert_eq!(collector.backend_restarts.load(Ordering::Relaxed), 2);
    assert_eq!(
        *events.lock().expect("events"),
        [
            "synthetic failure",
            "backend thread exited without reporting status"
        ]
        .map(|detail| FlowEvent::Degraded {
            reason: DegradeReason::SessionLost {
                backend: "failing".to_owned(),
                detail: detail.to_owned(),
            },
        })
    );
}

/// A scripted backend that says when it is dropped, which is after its run has reported
/// how it ended.
struct SaysWhenDropped(ScriptedBackend, mpsc::Sender<()>);

impl Backend for SaysWhenDropped {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn run(
        &mut self,
        config: &BackendConfig,
        sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError> {
        self.0.run(config, sink, stop)
    }
}

impl Drop for SaysWhenDropped {
    fn drop(&mut self) {
        let _ = self.1.send(());
    }
}

/// A worker driven by hand on this thread, with a consumer that records what it publishes.
fn hand_driven<B: Backend>(
    stop: StopFlag,
    make_backend: impl FnMut() -> B,
) -> (Worker<impl FnMut() -> B>, Arc<Mutex<Vec<FlowEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let worker = Worker::new(
        CollectorConfig::default(),
        Owners::new(),
        stop,
        Arc::default(),
        each_event(move |event| captured.lock().expect("events").push(event)),
        make_backend,
    );
    (worker, events)
}

/// What a worker publishes when it is stopped with a flow open and bytes pending: idle,
/// when it next sees the stop at the top of its loop, or busy, when it next supervises
/// a backend that has already ended on the stop. The worker is driven step by step, so
/// nothing depends on timing.
fn stop_trace(busy: bool) -> Vec<FlowEvent> {
    let key = test_key(false, 52_000);
    let (dropped, backend_dropped) = mpsc::channel();
    let mut backend = Some(SaysWhenDropped(
        ScriptedBackend {
            script: vec![opened(key, 1), traffic(key, 42, 10, 20, 2)],
        },
        dropped,
    ));
    let stop = StopFlag::new();
    let (mut worker, events) = hand_driven(stop.clone(), move || {
        backend.take().expect("one backend run")
    });
    worker.supervise();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut applied = 0;
    while applied < 2 {
        assert!(Instant::now() < deadline, "the backend's events arrive");
        applied += worker.drain(usize::MAX);
        thread::yield_now();
    }
    stop.stop();
    if busy {
        backend_dropped
            .recv_timeout(Duration::from_secs(5))
            .expect("the backend ends on the stop and reports it");
        worker.supervise();
    }
    worker.shut_down();
    events.lock().expect("events").clone()
}

/// A requested stop publishes the pending bytes and leaves the flow open, with no close
/// and no report of a lost session, whether or not the worker saw the backend end first.
#[test]
fn an_idle_stop_and_a_busy_stop_publish_the_same_events() {
    let key = test_key(false, 52_000);
    let expected = [
        FlowEvent::Opened(key, meta(42, 1)),
        FlowEvent::Bytes(key, delta(10, 20)),
    ];
    assert_eq!(stop_trace(false), expected);
    assert_eq!(stop_trace(true), expected);
}

/// A stop that comes while a backend is being built leaves it unstarted, and reports
/// nothing: what it would emit never arrives.
#[test]
fn a_stop_while_a_backend_is_built_never_runs_it() {
    let stop = StopFlag::new();
    let stopper = stop.clone();
    let (mut worker, events) = hand_driven(stop, move || {
        stopper.stop();
        ScriptedBackend {
            script: vec![opened(test_key(false, 52_001), 1)],
        }
    });
    worker.supervise();
    worker.shut_down();
    assert_eq!(*events.lock().expect("events"), []);
}

fn identity(start_ts: u64) -> ProcessIdentity {
    ProcessIdentity {
        executable: format!("C:/process-{start_ts}.exe"),
        name: "test".into(),
        start_ts,
        replaced: false,
        start_key: 0,
    }
}

fn windows_cookie(value: u64) -> netmetrics_core::SocketCookie {
    netmetrics_core::SocketCookie {
        value,
        source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
    }
}

fn opened(key: netmetrics_core::FlowKey, ms: u64) -> BackendEvent {
    opened_keyed(key, ms, 0)
}

/// [`opened`], by `pid`, or by no process an event names for a PID of zero.
fn opened_by(key: FlowKey, pid: u32, ms: u64) -> BackendEvent {
    BackendEvent::Opened {
        key,
        pid,
        unknown: None,
        cookie: None,
        timestamp: moment(ms),
        start_key: 0,
    }
}

/// [`opened`], for the socket with this Windows creation-time cookie.
fn opened_by_socket(key: FlowKey, cookie: u64, ms: u64) -> BackendEvent {
    BackendEvent::Opened {
        key,
        pid: 42,
        unknown: None,
        cookie: Some(windows_cookie(cookie)),
        timestamp: moment(ms),
        start_key: 0,
    }
}

/// One step of an engine script. Times are milliseconds into the script, on the monotonic
/// clock and the system clock alike.
enum Step {
    /// A native event, taken by a drain at this time.
    Event(u64, BackendEvent),
    /// The byte-coalescing timer fires.
    Timer(u64),
    /// A drain that began at this time ends, having emptied the queue.
    Drained(u64),
    /// A drain ends with events still queued.
    Behind,
    /// Maintenance runs at this time, with this many native events dropped so far.
    Maintenance(u64, u64),
    /// The flows are looked through for idle ones at this time, when the socket table lists
    /// these TCP connections, or cannot be read.
    IdleSweep(u64, Option<Vec<FlowKey>>),
    /// The backend generation ended.
    BackendEnded,
    /// The collector stops.
    Stop,
}

use Step::{BackendEnded, Behind, Drained, Event, IdleSweep, Maintenance, Stop, Timer};

/// Runs `steps` through an engine with the default configuration and returns what it
/// published, in order.
fn trace(steps: Vec<Step>) -> Vec<FlowEvent> {
    trace_with(&CollectorConfig::default(), steps)
}

/// [`trace`], with `config`.
fn trace_with(config: &CollectorConfig, steps: Vec<Step>) -> Vec<FlowEvent> {
    run_steps(Engine::new(config, Owners::new()), steps)
}

/// What `events` says of who owns each flow, in order: that it opened, and each change since.
fn owners_in(events: &[FlowEvent]) -> Vec<FlowEvent> {
    events
        .iter()
        .filter(|event| owner_told(event).is_some())
        .cloned()
        .collect()
}

/// The answer `pid` was given at `ms` to a DNS question.
fn dns_answer(pid: u32, ms: u64) -> DnsAnswer {
    DnsAnswer {
        pid,
        query: "example.test".to_owned(),
        answers: Vec::new(),
        ttl_ms: 1,
        at: moment(ms).at,
    }
}

/// [`dns_answer`], as the backend reports it.
fn answered(pid: u32, ms: u64) -> BackendEvent {
    BackendEvent::DnsResolved(dns_answer(pid, ms))
}

/// [`dns_answer`], as the collector publishes it to have been `attribution`'s.
fn answer_of(attribution: Owner, ms: u64) -> FlowEvent {
    FlowEvent::DnsResolvedWithMetadata {
        attribution,
        query: "example.test".to_owned(),
        answers: Vec::new(),
        ttl_ms: 1,
        observed_at: moment(ms).at,
    }
}

fn run_steps(mut engine: Engine, steps: Vec<Step>) -> Vec<FlowEvent> {
    let at = |ms| moment(ms).at;
    let mut out = Vec::new();
    for step in steps {
        match step {
            Event(ms, event) => engine.apply(event, at(ms), &mut out),
            Timer(ms) => engine.on_timer(at(ms), &mut out),
            Drained(ms) => engine.close_udp_sockets(Some(at(ms)), &mut out),
            Behind => engine.close_udp_sockets(None, &mut out),
            Maintenance(ms, dropped) => engine.on_maintenance(at(ms), || dropped, &mut out),
            IdleSweep(ms, listed) => {
                if engine.close_idle_udp(at(ms), &mut out)
                    && let Some(listed) = listed
                {
                    engine.close_idle_tcp(at(ms), |key| listed.contains(key), &mut out);
                }
            }
            BackendEnded => {
                engine.end_generation(&mut out);
            }
            Stop => engine.flush_pending(&mut out),
        }
    }
    check_flow_order(&out);
    out
}

/// What [`FlowEvent`] promises of the events of each flow: it opens once, changes owner only
/// while it is open and only to another, and closes once, with nothing said of it before or
/// after.
fn check_flow_order(events: &[FlowEvent]) {
    let mut open: HashMap<FlowKey, &Owner> = HashMap::new();
    for event in events {
        match event {
            FlowEvent::Opened(key, meta) => {
                assert_eq!(
                    open.insert(*key, &meta.owner),
                    None,
                    "opened twice: {event:?}"
                );
            }
            FlowEvent::OwnerChanged(key, owner) => {
                let before = open.insert(*key, owner);
                assert!(before.is_some_and(|before| before != owner), "{event:?}");
            }
            FlowEvent::Bytes(key, _) | FlowEvent::Finishing(key) => {
                assert!(open.contains_key(key), "not open: {event:?}");
            }
            FlowEvent::Closed(key) => {
                assert!(open.remove(key).is_some(), "not open: {event:?}");
            }
            _ => {}
        }
    }
}

/// One of more distinct flows than one port number can tell apart.
fn numbered_flow(index: usize) -> FlowKey {
    FlowKey {
        local_port: u16::try_from(index % 50_000 + 1).expect("port"),
        remote_port: 443 + u16::try_from(index / 50_000).expect("port"),
        ..test_key(false, 0)
    }
}

/// A flow opened at `opened` by `pid`, of whose process nothing else is known, or with
/// no owner for a PID of zero.
fn meta(pid: u32, opened: u64) -> FlowMeta {
    let owner = if pid == 0 {
        Owner::Unknown(UnknownCause::NoSource)
    } else {
        Owner::Partial {
            pid,
            name: None,
            start_ts: 0,
        }
    };
    FlowMeta {
        owner,
        opened: moment(opened),
    }
}

fn named(pid: u32, identity: ProcessIdentity, opened: u64) -> FlowMeta {
    FlowMeta {
        owner: Owner::Process(ProcessInfo { pid, identity }),
        ..meta(pid, opened)
    }
}

fn traffic(key: FlowKey, pid: u32, sent: u64, received: u64, ms: u64) -> BackendEvent {
    keyed_traffic(key, ByteDelta { sent, received }, ms, (pid, 0))
}

/// Bytes moved by `pid`'s process with start key `start_key`, given as `(pid, start_key)`.
fn keyed_traffic(key: FlowKey, delta: ByteDelta, ms: u64, by: (u32, u64)) -> BackendEvent {
    let (pid, start_key) = by;
    BackendEvent::Bytes {
        key,
        pid,
        unknown: None,
        delta,
        timestamp: moment(ms),
        cookie: None,
        start_key,
    }
}

fn closed(key: FlowKey, pid: u32, ms: u64) -> BackendEvent {
    BackendEvent::Closed {
        key,
        pid,
        at: moment(ms).at,
    }
}

/// A flow delivered long after its process stopped is still named for it. A source of flows
/// can run far behind the source of process events: here the open arrives 98 seconds after
/// the stop, with maintenance run in between, as it did on a host.
#[test]
fn a_flow_delivered_long_after_its_process_stopped_is_named_for_it() {
    let key = test_key(false, 50_000);
    let events = trace(vec![
        Event(0, started(42, identity(1_000))),
        Event(0, stopped(42, 6_000, None)),
        Maintenance(104_000, 0),
        Event(0, opened(key, 2_000)),
    ]);
    assert_eq!(
        owners_in(&events),
        [FlowEvent::Opened(key, named(42, identity(1_000), 2_000))]
    );
}

/// `pid`'s process started, reported at its creation time.
fn started(pid: u32, identity: ProcessIdentity) -> BackendEvent {
    BackendEvent::ProcessStarted {
        seen: moment(identity.start_ts),
        launch: None,
        process: ProcessInfo { pid, identity },
    }
}

fn stopped(pid: u32, ms: u64, identity: Option<ProcessIdentity>) -> BackendEvent {
    BackendEvent::ProcessStopped {
        pid,
        stopped: moment(ms),
        identity,
    }
}

fn delta(sent: u64, received: u64) -> ByteDelta {
    ByteDelta { sent, received }
}

#[test]
fn a_flow_is_attributed_and_its_bytes_coalesce_until_it_closes() {
    let key = test_key(false, 50_000);
    let flow = named(42, identity(1_000), 1_001);
    let closed_named = netmetrics_core::ATTRIBUTION.snapshot().flows_process;
    assert_eq!(
        trace(vec![
            Event(1_000, started(42, identity(1_000))),
            Event(1_001, opened(key, 1_001)),
            Event(1_002, traffic(key, 42, 10, 0, 1_002)),
            Event(1_003, traffic(key, 42, 5, 7, 1_003)),
            Event(1_004, closed(key, 0, 1_004)),
        ]),
        [
            FlowEvent::Opened(key, flow.clone()),
            FlowEvent::Bytes(key, delta(15, 7)),
            FlowEvent::Closed(key),
        ]
    );
    assert!(netmetrics_core::ATTRIBUTION.snapshot().flows_process > closed_named);
}

/// Bytes are due one interval after the drain that took them, whatever their event
/// timestamps say.
#[test]
fn bytes_wait_for_their_interval_and_flush_before_the_close() {
    let key = test_key(false, 50_004);
    assert_eq!(
        trace(vec![
            Event(0, opened(key, 1)),
            Event(0, traffic(key, 42, 3, 4, 2)),
            Timer(249),
            Event(300, traffic(key, 42, 5, 6, 3)),
            Event(300, closed(key, 0, 4)),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1)),
            FlowEvent::Bytes(key, delta(8, 10)),
            FlowEvent::Closed(key),
        ]
    );
}

/// Two processes search for devices over SSDP, and a third listens for them. Windows
/// delivers each datagram to the listener as a receive whose key is the reverse of the
/// sender's: what it received is counted on flows of its own, not on the senders', whichever
/// of the two is delivered first.
#[test]
fn a_multicast_datagram_is_received_by_its_listener_and_not_by_its_sender() {
    const LISTENER: u32 = 7;
    let search = |port| FlowKey {
        protocol: Protocol::Udp,
        remote_addr: IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
        remote_port: 1_900,
        ..test_key(false, port)
    };
    let senders = [(42, search(50_020)), (43, search(50_021))];
    for receive_first in [false, true] {
        let mut steps = Vec::new();
        for (pid, key) in senders {
            for at in 1..=4 {
                let sent = Event(at, traffic(key, pid, 170, 0, at));
                let received = Event(at, traffic(key.reverse(), LISTENER, 0, 170, at));
                steps.extend(if receive_first {
                    [received, sent]
                } else {
                    [sent, received]
                });
            }
        }
        steps.push(Stop);
        let events = trace(steps);
        for (pid, key) in senders {
            for (flow, owner, moved) in [
                (key, pid, delta(680, 0)),
                (key.reverse(), LISTENER, delta(0, 680)),
            ] {
                assert_eq!(
                    owners_in(&events)
                        .into_iter()
                        .filter(|event| matches!(event, FlowEvent::Opened(at, _) if *at == flow))
                        .collect::<Vec<_>>(),
                    [FlowEvent::Opened(flow, meta(owner, 1))]
                );
                let mut total = ByteDelta::default();
                for event in &events {
                    if let FlowEvent::Bytes(at, bytes) = event
                        && *at == flow
                    {
                        total.saturating_add_assign(*bytes);
                    }
                }
                assert_eq!(total, moved, "{flow:?}, receive first: {receive_first}");
            }
        }
    }
}

/// The Windows sequence: ETW opens the flow with no socket identity, the owner-module poller
/// supplies the cookie one interval later, and traffic spans both. It is one flow, and there
/// is nothing about it to tell.
#[test]
fn a_cookie_learned_later_publishes_nothing_and_keeps_the_flows_bytes() {
    let key = test_key(false, 50_010);
    assert_eq!(
        trace(vec![
            Event(0, opened(key, 1)),
            Event(0, traffic(key, 42, 10, 20, 2)),
            Event(
                0,
                BackendEvent::CookieResolved {
                    key,
                    pid: 42,
                    unknown: None,
                    cookie: Some(windows_cookie(777)),
                    timestamp: moment(3),
                }
            ),
            Event(0, traffic(key, 42, 5, 7, 4)),
            Event(0, closed(key, 0, 5)),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1)),
            FlowEvent::Bytes(key, delta(15, 27)),
            FlowEvent::Closed(key),
        ]
    );
}

/// A cookie that gives a flow its owner names the owner's process too: from no owner, and on
/// Windows from the kernel, the System process, PID 4 (#27).
#[test]
fn a_cookie_that_gives_a_flow_its_owner_names_the_owners_process() {
    let owners = [(0, 42), (4, if cfg!(windows) { 42 } else { 4 })];
    // Linux sends the owner without a cookie on a kernel that assigns none (L7).
    let cookies = [Some(windows_cookie(777)), None];
    for ((first, expected), cookie) in owners
        .into_iter()
        .flat_map(|owner| cookies.map(|cookie| (owner, cookie)))
    {
        let key = test_key(false, 50_011);
        let events = trace(vec![
            Event(1_000, started(42, identity(1_000))),
            Event(
                1_100,
                BackendEvent::Opened {
                    key,
                    pid: first,
                    unknown: None,
                    cookie: None,
                    timestamp: moment(1_100),
                    start_key: 0,
                },
            ),
            Event(
                1_200,
                BackendEvent::CookieResolved {
                    key,
                    pid: 42,
                    unknown: None,
                    cookie,
                    timestamp: moment(1_200),
                },
            ),
            Stop,
        ]);
        let latest = events.iter().rev().find_map(owner_told);
        let expected = if expected == 42 {
            named(42, identity(1_000), 1_100).owner
        } else {
            meta(expected, 1_100).owner
        };
        assert_eq!(latest, Some((key, &expected)), "first owned by {first}");
    }
}

/// H10's Linux trace: a client connects to a listener on this host, and the listener's
/// accept reports its end, `key.reverse()`, with its own cookie before that end is tracked.
/// Each end stays its own process's: the server's records never land on the client's row,
/// though one key is the other's reverse.
#[test]
fn the_far_end_of_a_loopback_connection_never_takes_this_end() {
    let (client, server) = (4_690, 4_677);
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        local_port: 39_180,
        remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_port: 42_061,
        sharer: 0,
    };
    let linux_cookie = |value| netmetrics_core::SocketCookie {
        value,
        source: netmetrics_core::CookieSource::LinuxSockCookie,
    };
    let keeping = CollectorConfig {
        ignore_loopback: false,
        ..CollectorConfig::default()
    };
    let events = trace_with(
        &keeping,
        vec![
            Event(1_000, started(server, identity(900))),
            Event(1_000, started(client, identity(950))),
            Event(
                1_336,
                BackendEvent::Opened {
                    key,
                    pid: client,
                    unknown: None,
                    cookie: Some(linux_cookie(1)),
                    timestamp: moment(1_336),
                    start_key: 0,
                },
            ),
            Event(
                1_337,
                BackendEvent::CookieResolved {
                    key: key.reverse(),
                    pid: server,
                    unknown: None,
                    cookie: Some(linux_cookie(2)),
                    timestamp: moment(1_337),
                },
            ),
            Event(
                1_337,
                BackendEvent::Bytes {
                    key: key.reverse(),
                    pid: server,
                    unknown: None,
                    delta: delta(0, 64),
                    timestamp: moment(1_337),
                    cookie: Some(linux_cookie(2)),
                    start_key: 0,
                },
            ),
            Event(1_338, closed(key, client, 1_338)),
            Stop,
        ],
    );
    let owners: Vec<_> = events
        .iter()
        .filter_map(owner_told)
        .filter(|(at, _)| *at == key)
        .map(|(_, owner)| owner)
        .collect();
    assert_eq!(
        owners,
        [&named(client, identity(950), 1_336).owner],
        "{events:#?}"
    );
    assert!(events.contains(&FlowEvent::Closed(key)), "{events:#?}");
}

#[test]
fn bytes_from_a_known_process_open_an_attributed_flow() {
    let key = FlowKey {
        protocol: Protocol::Udp,
        ..test_key(false, 50_002)
    };
    assert_eq!(
        trace(vec![
            Event(1_000, started(42, identity(1_000))),
            Event(1_001, traffic(key, 42, 128, 0, 1_001)),
            Stop,
        ]),
        [
            FlowEvent::Opened(key, named(42, identity(1_000), 1_001)),
            FlowEvent::Bytes(key, delta(128, 0)),
        ]
    );
}

#[test]
fn a_late_open_names_the_owner_of_an_inferred_flow() {
    let key = test_key(false, 50_003);
    assert_eq!(
        trace(vec![
            Event(0, traffic(key, 0, 1, 0, 1)),
            Event(
                0,
                BackendEvent::Opened {
                    key,
                    pid: 99,
                    unknown: None,
                    cookie: None,
                    timestamp: moment(2),
                    start_key: 0,
                }
            ),
            Stop,
        ]),
        [
            FlowEvent::Opened(key, meta(0, 1)),
            FlowEvent::OwnerChanged(key, meta(99, 1).owner),
            FlowEvent::Bytes(key, delta(1, 0)),
        ]
    );
}

#[test]
fn an_ended_generation_flushes_its_bytes_before_closing_its_flows() {
    let key = test_key(false, 51_000);
    assert_eq!(
        trace(vec![
            Event(0, opened(key, 1)),
            Event(0, traffic(key, 42, 7, 3, 2)),
            BackendEnded,
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1)),
            FlowEvent::Bytes(key, delta(7, 3)),
            FlowEvent::Closed(key),
        ]
    );
}

#[test]
fn dns_answers_are_normalized_with_a_bounded_ttl() {
    let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let resolved = |pid, ttl_ms, at| {
        BackendEvent::DnsResolved(DnsAnswer {
            pid,
            query: "Example.TEST.".to_owned(),
            answers: vec![remote],
            ttl_ms,
            at: moment(at).at,
        })
    };
    let published = |attribution, ttl_ms, observed_at| FlowEvent::DnsResolvedWithMetadata {
        attribution,
        query: "example.test".to_owned(),
        answers: vec![remote.to_string()],
        ttl_ms,
        observed_at: moment(observed_at).at,
    };
    assert_eq!(
        trace(vec![
            Event(0, resolved(42, 10_000, 1)),
            // A missing lifetime gets the default, and an oversized one the cap.
            Event(0, resolved(0, 0, 2)),
            Event(0, resolved(42, u64::MAX, 3)),
        ]),
        [
            published(meta(42, 0).owner, 10_000, 1),
            published(meta(0, 0).owner, 60_000, 2),
            published(meta(42, 0).owner, 60 * 60 * 1_000, 3),
        ]
    );
}

/// A DNS answer names who asked: the process that had the PID then, or no one. On Linux, one
/// to a system resolver installed with the system is no process's, since the resolver asked
/// for another; one to a program of the same name elsewhere is that program's.
#[test]
fn dns_answers_name_who_asked_and_a_system_resolver_as_asking_for_others() {
    let program = |pid, executable: &str| ProcessInfo {
        pid,
        identity: ProcessIdentity {
            executable: executable.to_owned(),
            name: String::new(),
            start_ts: 1,
            replaced: false,
            start_key: 0,
        },
    };
    let curl = program(42, "/usr/bin/curl");
    let resolver = program(53, "/usr/lib/systemd/systemd-resolved");
    let impostor = program(54, "/tmp/dnsmasq");
    let mut steps = vec![];
    for process in [&curl, &resolver, &impostor] {
        steps.push(Event(0, started(process.pid, process.identity.clone())));
    }
    steps.extend([42, 0, 53, 54].map(|pid| Event(0, answered(pid, 10))));
    let via_resolver = || {
        netmetrics_core::ATTRIBUTION
            .snapshot()
            .dns_via_system_resolver
    };
    let before = via_resolver();
    let through = if cfg!(target_os = "linux") {
        Owner::Unknown(UnknownCause::ViaSystemResolver)
    } else {
        Owner::Process(resolver)
    };
    assert_eq!(
        trace(steps),
        [
            Owner::Process(curl),
            Owner::Unknown(UnknownCause::NoSource),
            through,
            Owner::Process(impostor),
        ]
        .map(|asker| answer_of(asker, 10))
    );
    if cfg!(target_os = "linux") {
        assert!(via_resolver() > before);
    }
}

/// A DNS query is published to no one. It is recorded for the collector's [`Owners`] to say
/// who asked, at once: a process whose start is still to come is named once it has.
#[test]
fn a_dns_query_is_recorded_for_the_owners_to_answer_from() {
    let owners = Owners::new();
    let mut engine = Engine::new(&CollectorConfig::default(), owners.clone());
    let query = BackendEvent::DnsQuery(DnsQueryObservation {
        name: "example.test".to_owned(),
        caller: DnsCallerIdentity {
            requesting_pid: Some(42),
            ..DnsCallerIdentity::default()
        },
        correlation: DnsCorrelationId::default(),
        at: moment(1_500).at,
    });
    let asker = || {
        let asked = owners.asker("example.test", Ownership::NotFound, moment(1_500).at);
        (asked.settled, asked.owner)
    };
    let mut events = Vec::new();
    engine.apply(query, moment(1_500).at, &mut events);
    assert_eq!(asker(), (false, meta(42, 0).owner));
    engine.apply(started(42, identity(1_490)), moment(1_501).at, &mut events);
    assert_eq!(asker(), (true, named(42, identity(1_490), 1_490).owner));
    assert_eq!(events, []);
}

/// A stop that names a process the collector had not heard of names the flows it opened,
/// A stop that names a process the collector had not heard of names the flows it opened,
/// before the stop was heard of and later, for as long as it is remembered.
#[test]
fn a_stop_that_first_names_a_process_names_the_flows_it_opened() {
    let key = test_key(false, 50_031);
    // Ends before `key` in key order, the order a generation's end closes flows in.
    let later = test_key(false, 50_030);
    assert_eq!(
        trace(vec![
            Event(300, opened(key, 250)),
            Event(300, stopped(42, 300, Some(identity(200)))),
            Event(325, opened(later, 325)),
            BackendEnded,
        ]),
        [
            FlowEvent::Opened(key, meta(42, 250)),
            FlowEvent::OwnerChanged(key, named(42, identity(200), 250).owner),
            FlowEvent::Opened(later, named(42, identity(200), 325)),
            FlowEvent::Closed(later),
            FlowEvent::Closed(key),
        ]
    );
}

/// The regression this guards: a close was applied to whatever flow had its addresses.
/// One delivered late, after a new socket had taken them, closed the new socket's flow,
/// and the next bytes opened a third flow with no owner. Nor may a stale close name the
/// owner of a flow it does not belong to; a close at or after the open may.
#[test]
fn a_close_from_before_the_flow_opened_neither_closes_it_nor_names_its_owner() {
    let replaced = test_key(false, 50_032);
    let unnamed = test_key(false, 50_033);
    let named_by_close = test_key(false, 50_034);
    let open = |key, pid, cookie: Option<u64>, timestamp| BackendEvent::Opened {
        key,
        pid,
        unknown: None,
        cookie: cookie.map(windows_cookie),
        timestamp: moment(timestamp),
        start_key: 0,
    };
    assert_eq!(
        trace(vec![
            Event(0, open(replaced, 11, Some(1), 100)),
            Event(0, open(replaced, 22, Some(2), 200)),
            // The first socket's close, delivered after the second took its addresses.
            Event(0, closed(replaced, 11, 150)),
            Event(0, traffic(replaced, 0, 10, 0, 210)),
            Event(0, open(unnamed, 0, None, 200)),
            Event(0, closed(unnamed, 11, 150)),
            Event(0, open(named_by_close, 0, None, 200)),
            Event(0, closed(named_by_close, 11, 200)),
            BackendEnded,
        ]),
        [
            FlowEvent::Opened(replaced, meta(11, 100)),
            FlowEvent::Closed(replaced),
            FlowEvent::Opened(replaced, meta(22, 200)),
            FlowEvent::Opened(unnamed, meta(0, 200)),
            FlowEvent::Opened(named_by_close, meta(0, 200)),
            FlowEvent::OwnerChanged(named_by_close, meta(11, 200).owner),
            FlowEvent::Closed(named_by_close),
            FlowEvent::Bytes(replaced, delta(10, 0)),
            FlowEvent::Closed(replaced),
            FlowEvent::Closed(unnamed),
        ]
    );
}

/// A flow whose close never came ends once nothing has been heard of it for half an hour: a
/// UDP one at once, a TCP one when the socket table no longer lists it, which it is asked
/// again only after another half hour. While the table cannot be read, TCP flows stay. What
/// an ended UDP flow carries later is a new flow, named by the event that brings it.
#[test]
fn a_flow_nothing_is_heard_of_ends_unless_the_socket_table_lists_it() {
    const LIMIT: u64 = 30 * 60 * 1_000;
    let udp = FlowKey {
        protocol: Protocol::Udp,
        ..test_key(false, 50_035)
    };
    let (gone, quiet, busy) = (
        test_key(false, 50_036),
        test_key(false, 50_037),
        test_key(false, 50_038),
    );
    let listed = || Some(vec![quiet]);
    let mut steps: Vec<_> = [udp, gone, quiet, busy]
        .map(|key| Event(0, opened(key, 1)))
        .into();
    steps.extend([
        IdleSweep(LIMIT, listed()),
        Event(LIMIT, traffic(busy, 42, 1, 0, LIMIT)),
        Timer(LIMIT + 1_000),
        // Read too late or not at all, the table ends no connection.
        IdleSweep(LIMIT + 1, None),
        IdleSweep(LIMIT + 2, listed()),
        // Its last answer holds for as long as an event would.
        IdleSweep(2 * LIMIT, Some(Vec::new())),
        Event(2 * LIMIT, traffic(udp, 42, 3, 0, 2 * LIMIT)),
        IdleSweep(2 * LIMIT + 2, Some(Vec::new())),
        Stop,
    ]);
    assert_eq!(
        trace(steps),
        [
            FlowEvent::Opened(udp, meta(42, 1)),
            FlowEvent::Opened(gone, meta(42, 1)),
            FlowEvent::Opened(quiet, meta(42, 1)),
            FlowEvent::Opened(busy, meta(42, 1)),
            FlowEvent::Bytes(busy, delta(1, 0)),
            FlowEvent::Closed(udp),
            FlowEvent::Closed(gone),
            FlowEvent::Closed(busy),
            FlowEvent::Opened(udp, meta(42, 2 * LIMIT)),
            FlowEvent::Closed(quiet),
            FlowEvent::Bytes(udp, delta(3, 0)),
        ]
    );
}

/// A process started over a second after a flow opened, by any clock, is a later one.
#[test]
fn a_delayed_open_does_not_take_the_identity_of_a_later_process() {
    let key = test_key(false, 50_030);
    assert_eq!(
        trace(vec![
            Event(1_200, started(42, identity(1_200))),
            Event(1_200, opened(key, 100)),
        ]),
        [FlowEvent::Opened(key, meta(42, 100)),]
    );
}

#[test]
fn a_new_cookie_on_bytes_closes_the_flow_and_charges_the_new_one() {
    let key = test_key(false, 50_020);
    let bytes = |pid, sent, timestamp, cookie| BackendEvent::Bytes {
        key,
        pid,
        unknown: None,
        delta: delta(sent, 0),
        timestamp: moment(timestamp),
        cookie: Some(windows_cookie(cookie)),
        start_key: 0,
    };
    assert_eq!(
        trace(vec![
            Event(
                0,
                BackendEvent::Opened {
                    key,
                    pid: 42,
                    unknown: None,
                    cookie: Some(windows_cookie(1)),
                    timestamp: moment(1),
                    start_key: 0,
                }
            ),
            Event(0, bytes(42, 10, 2, 1)),
            Event(0, bytes(43, 5, 3, 2)),
            Event(0, closed(key, 0, 4)),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1)),
            FlowEvent::Bytes(key, delta(10, 0)),
            FlowEvent::Closed(key),
            FlowEvent::Opened(key, meta(43, 3)),
            FlowEvent::Bytes(key, delta(5, 0)),
            FlowEvent::Closed(key),
        ]
    );
}

/// A connection that stops being established is reported finishing once, and what it
/// still receives lands on the same flow until its close. Finishing an untracked flow
/// publishes nothing. An open on the addresses of a finishing flow is a new connection,
/// so the old flow ends first.
#[test]
fn a_finishing_flow_keeps_its_bytes_until_it_closes_or_is_replaced() {
    let closing = test_key(false, 50_021);
    let untracked = test_key(false, 50_022);
    let replaced = test_key(false, 50_023);
    assert_eq!(
        trace(vec![
            Event(0, opened(closing, 1)),
            Event(0, traffic(closing, 42, 0, 10, 2)),
            Event(0, BackendEvent::Finishing { key: closing }),
            Event(0, traffic(closing, 42, 0, 7, 4)),
            Event(0, BackendEvent::Finishing { key: closing }),
            Event(0, closed(closing, 0, 6)),
            Event(0, BackendEvent::Finishing { key: untracked }),
            Event(0, opened(replaced, 1)),
            Event(0, BackendEvent::Finishing { key: replaced }),
            Event(0, opened(replaced, 3)),
        ]),
        [
            FlowEvent::Opened(closing, meta(42, 1)),
            FlowEvent::Finishing(closing),
            FlowEvent::Bytes(closing, delta(0, 17)),
            FlowEvent::Closed(closing),
            FlowEvent::Opened(replaced, meta(42, 1)),
            FlowEvent::Finishing(replaced),
            FlowEvent::Closed(replaced),
            FlowEvent::Opened(replaced, meta(42, 3)),
        ]
    );
}

fn quick(executable: &str, start_ts: u64) -> ProcessIdentity {
    ProcessIdentity {
        executable: executable.into(),
        name: "quick".into(),
        start_ts,
        replaced: false,
        start_key: 0,
    }
}

/// A flow the PID's next process was named for, the start of its own process lost, is
/// renamed for that process when its stop names it.
#[test]
fn a_stop_renames_a_flow_whose_process_start_was_lost() {
    let key = test_key(false, 50_044);
    let next = quick("/bin/next", 1_027);
    let lost = ProcessIdentity {
        start_key: 9,
        ..quick("/bin/lost", 724)
    };
    let events = trace(vec![
        Event(0, started(42, next.clone())),
        Event(1, opened(key, 728)),
        Event(400, stopped(42, 738, Some(lost.clone()))),
    ]);
    let published = owners_in(&events);
    assert_eq!(
        published,
        [
            FlowEvent::Opened(key, named(42, next, 728)),
            FlowEvent::OwnerChanged(key, named(42, lost, 728).owner),
        ],
        "{events:#?}"
    );
}

/// The regression this guards: a stop that named a process created after the one the
/// collector held for its PID, its start lost, was discarded as stale. The one held went
/// on running in the table and naming the connections the later one opened.
#[test]
fn a_stop_that_names_a_later_process_renames_its_flows() {
    let key = test_key(false, 50_045);
    let before = quick("/bin/before", 100);
    let lost = quick("/bin/lost", 500);
    assert_eq!(
        trace(vec![
            Event(100, started(42, before.clone())),
            Event(700, opened(key, 700)),
            Event(900, stopped(42, 900, Some(lost.clone()))),
        ]),
        [
            FlowEvent::Opened(key, named(42, before, 700)),
            FlowEvent::OwnerChanged(key, named(42, lost, 700).owner),
        ]
    );
}

/// A start for an earlier, older or unverified generation of a PID does not replace the
/// process the table holds.
#[test]
fn a_stale_process_start_does_not_replace_the_current_generation() {
    let key = test_key(false, 50_040);
    assert_eq!(
        trace(vec![
            Event(11, started(42, quick("/bin/earlier", 10))),
            Event(21, started(42, quick("/bin/current", 20))),
            Event(22, started(42, quick("/bin/earlier", 10))),
            Event(22, started(42, quick("/bin/old", 5))),
            Event(22, started(42, quick("quick", 0))),
            Event(22, opened(key, 22)),
        ]),
        [FlowEvent::Opened(
            key,
            named(42, quick("/bin/current", 20), 22)
        ),]
    );
}

/// A later start of the same generation, while the process is retained after its exit,
/// keeps the path already known.
#[test]
fn a_repeated_process_start_keeps_its_path_within_retention() {
    let key = test_key(false, 50_042);
    assert_eq!(
        trace(vec![
            Event(21, started(42, quick("/bin/current", 20))),
            Event(30, stopped(42, 30, None)),
            Event(50, started(42, quick("quick", 20))),
            Event(51, opened(key, 29)),
        ]),
        [FlowEvent::Opened(
            key,
            named(42, quick("/bin/current", 20), 29)
        )]
    );
}

/// The consumer can still ask who had a PID once the native source has ended, until it runs
/// again: what happened to the processes in between went unseen.
#[test]
fn processes_are_known_until_the_next_generation_begins() {
    let owners = Owners::new();
    let mut engine = Engine::new(&CollectorConfig::default(), owners.clone());
    engine.begin_generation();
    let process = quick("/bin/process", 900);
    engine.apply(
        started(42, process.clone()),
        moment(900).at,
        &mut Vec::new(),
    );
    let known = Owner::from(ProcessInfo {
        pid: 42,
        identity: process,
    });
    engine.end_generation(&mut Vec::new());
    let owner = || owners.at(Ownership::Resolved(42), moment(1_000).at);
    assert_eq!(owner(), known);
    engine.begin_generation();
    assert_ne!(owner(), known);
}

/// A late start for a process that stopped does not name a flow opened over a second after
/// it stopped; the next process with the PID does.
#[test]
fn a_late_start_does_not_name_a_flow_opened_after_its_process_stopped() {
    let key = test_key(false, 50_041);
    let (first, next) = (quick("/bin/first", 100), quick("/bin/next", 1_990));
    assert_eq!(
        trace(vec![
            Event(100, started(42, first.clone())),
            Event(150, stopped(42, 150, None)),
            Event(2_000, opened(key, 2_000)),
            Event(2_001, started(42, first.clone())),
            Event(2_002, started(42, next.clone())),
            Event(2_003, closed(key, 42, 2_003)),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 2_000)),
            FlowEvent::OwnerChanged(key, named(42, next.clone(), 2_000).owner),
            FlowEvent::Closed(key),
        ]
    );
}

/// A recycled tuple's new socket is named for the process that had the PID when it opened,
/// not when the socket it replaces did.
#[test]
fn a_recycled_tuple_is_named_for_the_process_that_opened_it_again() {
    let key = test_key(false, 50_044);
    let (first, next) = (quick("/bin/first", 1_000), quick("/bin/next", 3_000));
    let open = |cookie, timestamp| opened_by_socket(key, cookie, timestamp);
    assert_eq!(
        trace(vec![
            Event(1_000, started(42, first.clone())),
            Event(1_500, open(1, 1_500)),
            Event(2_000, stopped(42, 2_000, None)),
            Event(3_000, started(42, next.clone())),
            Event(3_500, open(2, 3_500)),
        ]),
        [
            FlowEvent::Opened(key, named(42, first.clone(), 1_500)),
            FlowEvent::Closed(key),
            FlowEvent::Opened(key, named(42, next, 3_500)),
        ]
    );
}

/// The far end of a connection is named for the process that had its PID when that end
/// opened, not when the near end did.
#[test]
fn the_far_end_of_a_connection_is_named_for_when_it_opened() {
    let near = test_key(false, 50_045);
    let far = near.reverse();
    let (client, gone, server) = (
        quick("/bin/client", 900),
        quick("/bin/gone", 500),
        quick("/bin/server", 3_000),
    );
    let open = |key, pid, timestamp| BackendEvent::Opened {
        key,
        pid,
        unknown: None,
        cookie: None,
        timestamp: moment(timestamp),
        start_key: 0,
    };
    let published = trace(vec![
        Event(900, started(10, client.clone())),
        Event(500, started(20, gone)),
        Event(1_000, open(near, 10, 1_000)),
        Event(1_500, stopped(20, 1_500, None)),
        Event(3_000, started(20, server.clone())),
        Event(3_500, open(far, 20, 3_500)),
    ]);
    let opened = owners_in(&published);
    assert_eq!(
        opened,
        [
            FlowEvent::Opened(near, named(10, client, 1_000)),
            FlowEvent::Opened(far, named(20, server, 3_500)),
        ]
    );
}

/// Both ends of a connection between two addresses of this host are seen here, each under
/// the other's addresses swapped. Windows says that an end opened again for each receive, and
/// names the start key of its process at once or a moment later. Each end is opened for its own process, moves its own bytes and closes, all once.
#[test]
fn both_ends_of_a_connection_on_this_host_are_told_apart() {
    let client_end = test_key(false, 50_046);
    let server_end = client_end.reverse();
    let client = (42, keyed(1_000, 7));
    let server = (43, keyed(1_100, 8));
    for keyed_at_open in [true, false] {
        let open = |key, (pid, process): &(u32, ProcessIdentity)| {
            let start_key = if keyed_at_open { process.start_key } else { 0 };
            let opened = BackendEvent::Opened {
                key,
                pid: *pid,
                unknown: None,
                cookie: None,
                timestamp: moment(1_500),
                start_key,
            };
            Event(1, opened)
        };
        let owner = |key, (pid, process): &(u32, ProcessIdentity)| {
            let keyed = BackendEvent::OwnerKeyed {
                key,
                pid: *pid,
                start_key: process.start_key,
                at: moment(1_500).at,
            };
            Event(3, keyed)
        };
        let events = trace(vec![
            Event(0, started(client.0, client.1.clone())),
            Event(0, started(server.0, server.1.clone())),
            open(client_end, &client),
            open(server_end, &server),
            open(server_end, &server),
            Event(2, traffic(server_end, server.0, 0, 2_000, 1_501)),
            Event(2, traffic(client_end, client.0, 2_000, 0, 1_501)),
            open(client_end, &client),
            owner(client_end, &client),
            owner(server_end, &server),
            Event(4, traffic(client_end, client.0, 0, 6_000, 1_502)),
            Event(4, traffic(server_end, server.0, 6_000, 0, 1_502)),
            Event(5, closed(client_end, client.0, 1_503)),
            Event(5, closed(server_end, server.0, 1_503)),
            Stop,
        ]);
        for (end, (pid, process), moved) in [
            (client_end, &client, delta(2_000, 6_000)),
            (server_end, &server, delta(6_000, 2_000)),
        ] {
            let of_this_end: Vec<_> = events
                .iter()
                .filter(|event| {
                    matches!(event, FlowEvent::Opened(key, _)
                        | FlowEvent::Bytes(key, _)
                        | FlowEvent::Closed(key) if *key == end)
                })
                .cloned()
                .collect();
            let flow = named(*pid, process.clone(), 1_500);
            assert_eq!(
                of_this_end,
                [
                    FlowEvent::Opened(end, flow.clone()),
                    FlowEvent::Bytes(end, moved),
                    FlowEvent::Closed(end),
                ],
                "keyed at open: {keyed_at_open}, {events:#?}"
            );
        }
    }
}

/// Clocks disagree by up to a second, so a flow timed just before its process started is
/// named for it, whether the start arrives first or after.
#[test]
fn a_flow_timed_just_before_its_process_started_is_named_for_it() {
    let (before, after) = (test_key(false, 50_042), test_key(false, 50_043));
    let process = quick("/bin/process", 1_500);
    assert_eq!(
        trace(vec![
            Event(1_000, opened(before, 1_000)),
            Event(1_500, started(42, process.clone())),
            Event(1_500, opened(after, 1_100)),
            Event(1_600, closed(before, 42, 1_600)),
        ]),
        [
            FlowEvent::Opened(before, meta(42, 1_000)),
            FlowEvent::OwnerChanged(before, named(42, process.clone(), 1_000).owner),
            FlowEvent::Opened(after, named(42, process.clone(), 1_100)),
            FlowEvent::Closed(before),
        ]
    );
}

/// Each maintenance reports the native events dropped and the flows evicted since the
/// last report, once: re-reporting unchanged counts on every turn would amplify overload.
#[test]
fn maintenance_reports_each_loss_once() {
    let overflow = |dropped| FlowEvent::Degraded {
        reason: DegradeReason::BufferOverflow { dropped },
    };
    let eviction = |evicted| FlowEvent::Degraded {
        reason: DegradeReason::CapacityExceeded { evicted },
    };
    let mut steps: Vec<_> = (0..MAX_FLOWS + 2)
        .map(|index| Event(0, opened(numbered_flow(index), 1)))
        .collect();
    steps.extend([
        Maintenance(1, 35),
        Maintenance(2, 35),
        Event(3, opened(numbered_flow(MAX_FLOWS + 2), 1)),
        Maintenance(3, 100),
    ]);

    let opens = |range: std::ops::Range<usize>| {
        range.map(|index| FlowEvent::Opened(numbered_flow(index), meta(42, 1)))
    };
    let evicting = |index: usize| {
        [
            FlowEvent::Closed(numbered_flow(index - MAX_FLOWS)),
            FlowEvent::Opened(numbered_flow(index), meta(42, 1)),
        ]
    };
    let mut expected: Vec<_> = opens(0..MAX_FLOWS).collect();
    expected.extend(evicting(MAX_FLOWS));
    expected.extend(evicting(MAX_FLOWS + 1));
    expected.extend([overflow(35), eviction(2)]);
    expected.extend(evicting(MAX_FLOWS + 2));
    expected.extend([overflow(65), eviction(1)]);
    assert!(trace(steps) == expected, "the trace differs");
}

/// One PID's generations, one after another: each starts, may exec into a second image, and
/// stops, with its stop reported late or not at all and a second source repeating its start
/// late; then the PID is reused. Each flow opens and closes within one generation, its events
/// arrive up to a second late and are timed by a clock that may put them outside its process's
/// run, though nearer it than its neighbours, and it may take over the tuple of a socket the
/// generation before opened and never closed. A flow is named for its own generation by start
/// time and one of its images, keeps that name, and is named whenever it opened before the
/// table dropped its process; only the latest process with the PID is republished.
#[test]
fn a_flow_is_named_for_its_own_generation_of_a_reused_pid() {
    use proptest::prelude::*;
    let late = proptest::option::of(0_u64..1_500);
    let generation = (1_u64..4_000, 1_u64..1_500, proptest::option::of(1_u64..100));
    let generations = proptest::collection::vec((generation, late.clone(), late), 2..6);
    let flow = (
        0_usize..8,
        0_u64..=100,
        0_u64..=100,
        0_u64..=1_000,
        -999_i64..=999,
        proptest::bool::ANY,
    );
    let flows = proptest::collection::vec(flow, 1..40);
    let image =
        |index: usize, exec: bool| format!("/bin/g{index}{}", ["", "-exec"][usize::from(exec)]);
    proptest!(|(generations in generations, flows in flows)| {
        let mut spans = Vec::new();
        let mut start = 1_000;
        for &((life, gap, _), ..) in &generations {
            spans.push((start, start + life));
            start += life + gap;
        }
        let mut arrivals = Vec::new();
        for (index, (&((life, _, exec), stop, again), &(start, end))) in
            generations.iter().zip(&spans).enumerate()
        {
            arrivals.push((start, 0, started(42, quick(&image(index, false), start))));
            if let Some(percent) = exec {
                let at = start + life * percent / 100;
                arrivals.push((at, 0, started(42, quick(&image(index, true), start))));
            }
            if let Some(late) = stop {
                arrivals.push((end + late, 0, stopped(42, end, None)));
            }
            if let Some(late) = again {
                arrivals.push((start + late, 0, started(42, quick(&image(index, false), start))));
            }
        }
        // The generation that opened each flow of a key, in order, and whether it is known.
        let mut owners = HashMap::new();
        for (flow, &(generation, open, close, late, skew, recycled)) in flows.iter().enumerate() {
            let index = generation % spans.len();
            let (start, end) = spans[index];
            let at = |percent: u64| start + (end - start) * percent / 100;
            let (open, close) = (at(open.min(close)), at(open.max(close)));
            let next = |n: usize| spans.get(index + n).map(|&(start, _)| start);
            // Opened before a third process with the PID dropped this one from the table.
            let held = next(2).is_none_or(|third| open + late < third);
            // Before the process started only once the one before reported its stop, while
            // the table held that one.
            let earliest = match index.checked_sub(1) {
                None => start - 999,
                Some(before) => match generations[before].1 {
                    Some(stop) if spans[before].1 + stop <= open + late
                        && next(1).is_none_or(|next| spans[before].1 + stop < next) =>
                    {
                        start - ((start - spans[before].1) / 2).min(999)
                    }
                    _ => start,
                },
            };
            let latest = end + next(1).map_or(999, |next| ((next - end - 1) / 2).min(999));
            let clock = |t: u64| t.saturating_add_signed(skew).clamp(earliest, latest);
            let key = test_key(false, 1_000 + u16::try_from(flow).expect("port"));
            let cookie = 2 * u64::try_from(flow).expect("flow") + 1;
            if recycled && let Some(before) = index.checked_sub(1) {
                let opened_before = spans[before].0;
                arrivals.push((opened_before, 1, opened_by_socket(key, cookie + 1, opened_before)));
                owners.entry(key).or_insert_with(Vec::new).push((before, true));
            }
            arrivals.push((open + late, 1, opened_by_socket(key, cookie, clock(open))));
            arrivals.push((close + late, 1, closed(key, 42, clock(close))));
            owners.entry(key).or_insert_with(Vec::new).push((index, held));
        }
        arrivals.sort_by_key(|&(arrival, order, _)| (arrival, order));
        let steps = arrivals.into_iter().map(|(arrival, _, event)| Event(arrival, event));
        let (mut opens, mut names, mut last) = (HashMap::new(), HashMap::new(), HashMap::new());
        let events = trace(steps.collect());
        for event in &events {
            let Some((key, owner)) = owner_told(event) else {
                continue;
            };
            let opened = opens.entry(key).or_insert(0);
            *opened += usize::from(matches!(event, FlowEvent::Opened(..)));
            let flow = (key, *opened - 1);
            last.insert(flow, owner);
            let Owner::Process(ProcessInfo { identity: process, .. }) = owner else { continue };
            let index = owners[&key][flow.1].0;
            prop_assert_eq!(process.start_ts, spans[index].0, "{:?}", key);
            let images = [image(index, false), image(index, true)];
            prop_assert!(images.contains(&process.executable), "{key:?}");
            let first = names.entry(flow).or_insert_with(|| process.executable.clone());
            prop_assert_eq!(&process.executable, first, "{:?} was renamed", key);
        }
        for ((key, nth), latest) in last {
            let (_, held) = owners[&key][nth];
            prop_assert!(!held || matches!(latest, Owner::Process(_)), "{key:?} was not named");
        }
    });
}

/// A process start that names a flow already open publishes its owner, so consumers learn it
/// without waiting for the close.
#[test]
fn a_process_start_that_names_an_open_flow_publishes_its_owner() {
    let key = test_key(false, 50_050);
    let process = quick("/bin/process", 900);
    assert_eq!(
        trace(vec![
            Event(1_000, opened(key, 1_000)),
            Event(1_001, started(42, process.clone())),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1_000)),
            FlowEvent::OwnerChanged(key, named(42, process, 1_000).owner),
        ]
    );
}

/// A flow named for its PID's earlier process, because the start of the process that ran
/// when it opened arrived late, is renamed for that process.
#[test]
fn a_late_start_renames_a_flow_named_for_the_pids_earlier_process() {
    let key = test_key(false, 50_051);
    let (earlier, current) = (quick("/bin/earlier", 100), quick("/bin/current", 850));
    assert_eq!(
        trace(vec![
            Event(100, started(42, earlier.clone())),
            Event(900, opened(key, 900)),
            Event(901, started(42, current.clone())),
        ]),
        [
            FlowEvent::Opened(key, named(42, earlier, 900)),
            FlowEvent::OwnerChanged(key, named(42, current, 900).owner),
        ]
    );
}

/// A late stop of the PID's earlier process can show that a flow it was named for opened
/// after it stopped: the flow is renamed for the next process, and the stop itself is not published, since the process consumers know of still runs.
#[test]
fn a_stale_stop_renames_a_flow_for_the_process_that_ran_when_it_opened() {
    let key = test_key(false, 50_052);
    let (earlier, current) = (quick("/bin/earlier", 100), quick("/bin/current", 1_000));
    assert_eq!(
        trace(vec![
            Event(100, started(42, earlier.clone())),
            Event(1_000, started(42, current.clone())),
            Event(1_001, opened(key, 950)),
            Event(1_002, stopped(42, 800, Some(earlier.clone()))),
        ]),
        [
            FlowEvent::Opened(key, named(42, earlier, 950)),
            FlowEvent::OwnerChanged(key, named(42, current, 950).owner),
        ]
    );
}

/// While a snapshot-only fallback reports flows, a flow it names no owner for is unknown
/// because of the fallback; once the native source is back, because no source named one.
#[test]
fn a_flow_the_fallback_names_no_owner_for_is_unknown_because_of_it() {
    let (during, after) = (test_key(false, 50_053), test_key(false, 50_054));
    let source = "test-snapshot".to_owned();
    let ownerless = |key, timestamp| BackendEvent::Opened {
        key,
        pid: 0,
        unknown: None,
        cookie: None,
        timestamp: moment(timestamp),
        start_key: 0,
    };
    let unknown = |cause, opened| FlowMeta {
        owner: Owner::Unknown(cause),
        ..meta(0, opened)
    };
    assert_eq!(
        trace(vec![
            Event(
                1,
                BackendEvent::Degraded(DegradeReason::SnapshotOnly {
                    source: source.clone()
                })
            ),
            Event(2, ownerless(during, 2)),
            Event(
                3,
                BackendEvent::Restored {
                    source: source.clone()
                }
            ),
            Event(4, ownerless(after, 4)),
        ]),
        [
            FlowEvent::Degraded {
                reason: DegradeReason::SnapshotOnly {
                    source: source.clone()
                }
            },
            FlowEvent::Opened(during, unknown(UnknownCause::FallbackMode, 2)),
            FlowEvent::Restored { source },
            FlowEvent::Opened(after, unknown(UnknownCause::NoSource, 4)),
        ]
    );
}

/// A flow whose source says why it names no owner is unknown for that reason, which a later
/// event's silence does not take back.
#[test]
fn a_flow_its_source_says_why_it_names_no_owner_for_is_unknown_for_that_reason() {
    let key = test_key(false, 50_055);
    let outside = Some(UnknownCause::OutsideNamespace);
    let unknown = |cause, opened| FlowMeta {
        owner: Owner::Unknown(cause),
        ..meta(0, opened)
    };
    assert_eq!(
        trace(vec![
            Event(
                1,
                BackendEvent::Opened {
                    key,
                    pid: 0,
                    unknown: None,
                    cookie: None,
                    timestamp: moment(1),
                    start_key: 0,
                }
            ),
            Event(
                2,
                BackendEvent::CookieResolved {
                    key,
                    pid: 0,
                    unknown: outside,
                    cookie: None,
                    timestamp: moment(2),
                }
            ),
            Event(
                3,
                BackendEvent::CookieResolved {
                    key,
                    pid: 0,
                    unknown: None,
                    cookie: None,
                    timestamp: moment(3),
                }
            ),
        ]),
        [
            FlowEvent::Opened(key, unknown(UnknownCause::NoSource, 1)),
            FlowEvent::OwnerChanged(key, unknown(UnknownCause::OutsideNamespace, 1).owner),
        ]
    );
}

/// On Windows a flow first owned by the kernel, PID 4, takes the first user process that
/// follows, known only by its PID, and that process's start then names it by its path (#27). Elsewhere PID 4 is a process like any other, and keeps the flow.
#[test]
fn a_flow_the_kernel_opened_is_named_for_the_user_process_that_follows() {
    let key = test_key(false, 50_055);
    let user = quick("/bin/user", 900);
    let events = trace(vec![
        Event(1_000, opened_by(key, 4, 1_000)),
        Event(1_001, traffic(key, 42, 1, 0, 1_001)),
        Event(1_002, started(42, user.clone())),
    ]);
    let owners: Vec<_> = events
        .iter()
        .filter_map(owner_told)
        .map(|(_, owner)| owner.clone())
        .collect();
    let expected = if cfg!(windows) {
        vec![
            Owner::Kernel,
            meta(42, 1_000).owner,
            named(42, user, 1_000).owner,
        ]
    } else {
        vec![meta(4, 1_000).owner]
    };
    assert_eq!(owners, expected, "{events:#?}");
}

/// [`identity`], for the process with start key `start_key`.
fn keyed(start_ts: u64, start_key: u64) -> ProcessIdentity {
    ProcessIdentity {
        start_key,
        ..identity(start_ts)
    }
}

/// [`opened`], by the process with start key `start_key`.
fn opened_keyed(key: FlowKey, ms: u64, start_key: u64) -> BackendEvent {
    BackendEvent::Opened {
        key,
        pid: 42,
        unknown: None,
        cookie: None,
        start_key,
        timestamp: moment(ms),
    }
}

/// A flow its bytes opened without a start key takes the key of the open that follows, and
/// is named by it, as its bytes would name it.
#[test]
fn an_open_with_a_start_key_names_a_flow_its_bytes_opened() {
    let key = test_key(false, 51_052);
    let events = trace(vec![
        Event(0, started(42, keyed(1_000, 7))),
        Event(1, started(42, keyed(1_501, 8))),
        Event(2, traffic(key, 42, 10, 0, 1_500)),
        Event(3, opened_keyed(key, 1_500, 8)),
    ]);
    assert_eq!(
        owners_in(&events),
        [
            FlowEvent::Opened(key, named(42, keyed(1_000, 7), 1_500)),
            FlowEvent::OwnerChanged(key, named(42, keyed(1_501, 8), 1_500).owner),
        ],
        "{events:#?}"
    );
}

/// A flow known by its start key, from a PID no start in the table has a key for (a
/// process started before the collector, known from its listing), cannot be matched by
/// key, and is named by the time.
#[test]
fn a_keyed_flow_of_a_process_known_by_no_key_is_named_by_the_time() {
    let key = test_key(false, 51_023);
    assert_eq!(
        trace(vec![
            Event(0, started(42, identity(1_000))),
            Event(1, opened_keyed(key, 1_500, 8)),
        ]),
        [FlowEvent::Opened(key, named(42, identity(1_000), 1_500))]
    );
}

/// A keyed flow is named for the process with its key, not for the time: its process's
/// creation time, by another clock, may come a millisecond after its first connect, which
/// the time alone would give to the process before.
#[test]
fn a_keyed_flow_is_named_for_its_key_when_the_clocks_disagree() {
    let key = test_key(false, 51_025);
    assert_eq!(
        trace(vec![
            Event(0, started(42, keyed(1_000, 7))),
            Event(1, started(42, keyed(1_501, 8))),
            Event(2, opened_keyed(key, 1_500, 8)),
        ]),
        [FlowEvent::Opened(key, named(42, keyed(1_501, 8), 1_500))]
    );
}

/// A keyed flow whose own start is lost is published for no process when the table holds
/// the PID's processes with other keys only, never for one of them, and named when its start
/// comes late, as from a rundown. A key of another process on the same addresses does not
/// rekey it.
#[test]
fn a_keyed_flow_whose_start_is_lost_is_published_for_no_process() {
    let key = test_key(false, 51_026);
    assert_eq!(
        trace(vec![
            Event(0, started(42, keyed(1_000, 7))),
            Event(1, opened_keyed(key, 1_500, 8)),
            Event(2, owner_keyed((key, 42), 7, 1_500)),
            Event(400, started(42, keyed(1_499, 8))),
        ]),
        [
            FlowEvent::Opened(key, meta(42, 1_500)),
            FlowEvent::OwnerChanged(key, named(42, keyed(1_499, 8), 1_500).owner),
        ]
    );
}

/// The start key can come after the flow's own open, as for a connection Windows accepted.
/// A key that proves its process another than the one the time named renames the flow. A
/// key of another PID on its addresses changes nothing, and one logged before the flow
/// opened, by more than the clocks can disagree, is an earlier socket's on them, and names
/// nothing.
#[test]
fn a_flow_is_named_by_a_start_key_learned_after_it_opened() {
    let key = test_key(false, 51_031);
    let stale = test_key(false, 51_032);
    assert_eq!(
        trace(vec![
            Event(0, started(42, keyed(1_000, 7))),
            Event(1, opened(key, 1_500)),
            Event(2, opened(stale, 3_000)),
            Event(3, owner_keyed((key, 43), 8, 1_500)),
            Event(4, owner_keyed((key, 42), 8, 1_500)),
            Event(5, owner_keyed((stale, 42), 8, 1_000)),
        ]),
        [
            FlowEvent::Opened(key, named(42, keyed(1_000, 7), 1_500)),
            FlowEvent::Opened(stale, named(42, keyed(1_000, 7), 3_000)),
            FlowEvent::OwnerChanged(key, meta(42, 1_500).owner),
        ]
    );
}

/// A flow whose own events named no process takes the one named for it afterwards, unless
/// that was logged before the flow opened: then it is an earlier socket's on the same
/// addresses.
#[test]
fn an_unowned_flow_takes_the_owner_named_for_it_later() {
    let key = test_key(false, 51_039);
    let stale = test_key(false, 51_040);
    assert_eq!(
        trace(vec![
            Event(0, started(42, keyed(1_000, 7))),
            Event(1, opened_by(key, 0, 1_500)),
            Event(2, opened_by(stale, 0, 3_000)),
            Event(3, owner_keyed((key, 42), 7, 1_500)),
            Event(4, owner_keyed((stale, 42), 7, 1_000)),
        ]),
        [
            FlowEvent::Opened(key, meta(0, 1_500)),
            FlowEvent::Opened(stale, meta(0, 3_000)),
            FlowEvent::OwnerChanged(key, named(42, keyed(1_000, 7), 1_500).owner),
        ]
    );
}

/// The process of the PID in `flow`, the one with start key `start_key`, opened the flow
/// there, as was logged at `ms`.
fn owner_keyed(flow: (FlowKey, u32), start_key: u64, ms: u64) -> BackendEvent {
    let (key, pid) = flow;
    BackendEvent::OwnerKeyed {
        key,
        pid,
        start_key,
        at: moment(ms).at,
    }
}

/// On Windows the System process accepts connections for others, so its flow is the kernel's
/// until TCPIP names the user process whose it is. When TCPIP names the System process
/// itself, it stays the kernel's.
#[cfg(windows)]
#[test]
fn a_flow_of_the_system_process_is_named_for_the_one_tcpip_says_opened_it() {
    let key = test_key(false, 51_074);
    let of_the_kernel = FlowMeta {
        owner: Owner::Kernel,
        ..meta(0, 1_500)
    };
    for (opener, renamed) in [
        (42, Some(named(42, keyed(1_000, 7), 1_500).owner)),
        (4, None),
    ] {
        let events = trace(vec![
            Event(1, started(42, keyed(1_000, 7))),
            Event(2, opened_by(key, 4, 1_500)),
            Event(3, traffic(key, 4, 1, 0, 1_505)),
            Event(4, owner_keyed((key, opener), 7, 1_495)),
        ]);
        let mut expected = vec![FlowEvent::Opened(key, of_the_kernel.clone())];
        expected.extend(renamed.map(|owner| FlowEvent::OwnerChanged(key, owner)));
        assert_eq!(owners_in(&events), expected);
    }
}

/// `pid`'s UDP socket on every IPv4 address closed, the last it had on `local_port`.
fn socket_closed(local_port: u16, pid: u32, ms: u64) -> BackendEvent {
    BackendEvent::UdpClosed(ClosedUdpSocket {
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port,
        pid,
        start_key: 0,
        closed_at: moment(ms).at,
    })
}

/// The flows of a UDP socket that closed close two seconds after the collector heard of it,
/// once, and after their last bytes: a datagram logged just after the close can come up to a
/// second later. While events are still queued that time does not end the wait, since it may be
/// among them. A flow the process's next socket has used since, on the same addresses, stays
/// open.
#[test]
fn a_closed_udp_sockets_flows_close_once_its_last_datagram_is_counted() {
    let udp = |remote_port| FlowKey {
        protocol: Protocol::Udp,
        remote_port,
        ..test_key(false, 51_080)
    };
    let (ended, used_again) = (udp(53), udp(54));
    let with = |ends: Vec<Step>| {
        let mut steps = vec![
            Event(0, traffic(ended, 42, 10, 0, 1_000)),
            Event(0, traffic(used_again, 42, 10, 0, 1_000)),
            Event(100, socket_closed(51_080, 42, 1_100)),
            Drained(100),
            Event(1_100, traffic(ended, 42, 0, 20, 1_150)),
            Event(1_200, traffic(used_again, 42, 5, 0, 1_151)),
        ];
        steps.extend(ends);
        trace(steps)
    };
    let opened = [
        FlowEvent::Opened(ended, meta(42, 1_000)),
        FlowEvent::Opened(used_again, meta(42, 1_000)),
    ];
    assert_eq!(with(vec![Drained(2_099)]), opened);
    assert_eq!(with(vec![Behind]), opened);
    let mut closed = opened.to_vec();
    closed.push(FlowEvent::Bytes(ended, delta(10, 20)));
    closed.push(FlowEvent::Closed(ended));
    assert_eq!(with(vec![Drained(2_100), Drained(9_000)]), closed);
}

/// More sockets close at once than are waited for: those heard of first close their flows
/// early, though the collector is behind, and the rest wait their time.
#[test]
fn a_crowd_of_closed_udp_sockets_closes_the_earliest_early() {
    let udp = |port| FlowKey {
        protocol: Protocol::Udp,
        ..test_key(false, port)
    };
    let ports = 10_000..14_098;
    let mut steps: Vec<Step> = ports
        .clone()
        .map(|port| Event(0, traffic(udp(port), 42, 10, 0, 1_000)))
        .collect();
    steps.extend(ports.map(|port| Event(1, socket_closed(port, 42, 1_100))));
    steps.push(Behind);
    let closed: Vec<_> = trace(steps)
        .into_iter()
        .filter_map(|event| match event {
            FlowEvent::Closed(key) => Some(key.local_port),
            _ => None,
        })
        .collect();
    assert_eq!(closed, [10_000, 10_001]);
}

/// Two processes that share a UDP port are each given a copy of what a peer sends to a group.
/// Each copy is counted for the process that was given it, and the flow of one ends with its
/// socket, while a close of the addresses, which names no process, ends every flow on them.
#[test]
fn processes_that_share_a_udp_port_are_counted_apart() {
    let shared = FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        ..test_key(false, 5_353)
    };
    let apart = FlowKey {
        sharer: 43,
        ..shared
    };
    let with = |ends: Vec<Step>| {
        let mut steps = vec![
            Event(0, traffic(shared, 42, 0, 10, 1_000)),
            Event(0, traffic(shared, 43, 0, 10, 1_000)),
            Event(1, traffic(shared, 42, 0, 20, 1_001)),
            Event(1, traffic(shared, 43, 0, 20, 1_001)),
        ];
        steps.extend(ends);
        trace(steps)
    };

    let events = with(vec![Event(100, closed(shared, 0, 1_100))]);
    assert_eq!(
        events,
        [
            FlowEvent::Opened(shared, meta(42, 1_000)),
            FlowEvent::Opened(apart, meta(43, 1_000)),
            FlowEvent::Bytes(shared, delta(0, 30)),
            FlowEvent::Closed(shared),
            FlowEvent::Bytes(apart, delta(0, 30)),
            FlowEvent::Closed(apart),
        ]
    );

    let events = with(vec![
        Event(100, socket_closed(5_353, 42, 1_100)),
        Drained(2_100),
        Timer(2_100),
        Event(2_200, traffic(shared, 43, 0, 5, 3_200)),
        Drained(9_000),
        Timer(9_000),
    ]);
    let closes: Vec<_> = events
        .iter()
        .filter(|event| matches!(event, FlowEvent::Closed(..)))
        .collect();
    assert_eq!(closes, [&FlowEvent::Closed(shared)]);
    assert_eq!(owners_in(&events).len(), 2);
    assert_eq!(events.last(), Some(&FlowEvent::Bytes(apart, delta(0, 5))));
}

/// A flow named by the time for a process known without a key (its start lost, its image
/// announced) keeps that name when an earlier process of its PID learns its key from a late
/// stop: the keyless one may be the one with the flow's key.
#[test]
fn a_late_stop_does_not_unname_a_flow_of_a_keyless_process() {
    let key = test_key(false, 51_038);
    let events = trace(vec![
        Event(0, started(42, identity(1_000))),
        Event(1, started(42, identity(1_400))),
        Event(2, opened_keyed(key, 1_500, 8)),
        Event(3, stopped(42, 1_300, Some(keyed(1_000, 7)))),
    ]);
    let opened = owners_in(&events);
    assert_eq!(
        opened,
        [FlowEvent::Opened(key, named(42, identity(1_400), 1_500))],
        "{events:#?}"
    );
}

/// A flow that bytes open (UDP on Windows) is named for the process with their start key,
/// as an open's is, whatever the time says; bytes of another start key on its addresses are
/// a new socket's, and a new flow.
#[test]
fn a_flow_its_bytes_open_is_named_for_their_start_key() {
    let key = test_key(false, 51_039);
    let sent = ByteDelta {
        sent: 10,
        received: 0,
    };
    let events = trace(vec![
        Event(0, started(42, keyed(1_000, 7))),
        Event(1, started(42, keyed(1_501, 8))),
        Event(2, keyed_traffic(key, sent, 1_500, (42, 8))),
        Event(3, keyed_traffic(key, sent, 1_600, (42, 7))),
        Stop,
    ]);
    let flows: Vec<_> = events
        .iter()
        .filter(|event| matches!(event, FlowEvent::Opened(..) | FlowEvent::Closed(..)))
        .cloned()
        .collect();
    assert_eq!(
        flows,
        [
            FlowEvent::Opened(key, named(42, keyed(1_501, 8), 1_500)),
            FlowEvent::Closed(key),
            FlowEvent::Opened(key, named(42, keyed(1_000, 7), 1_600)),
        ],
        "{events:#?}"
    );
}

/// An open of a row by a process with another start key than the row's is a new socket on
/// the same addresses: the row is closed, and the new flow is named for its own process.
#[test]
fn an_open_with_another_start_key_is_a_new_flow() {
    let key = test_key(false, 51_033);
    let events = trace(vec![
        Event(0, started(42, keyed(1_000, 7))),
        Event(1, opened_keyed(key, 1_500, 7)),
        Event(2, started(42, keyed(1_800, 8))),
        Event(3, opened_keyed(key, 2_000, 8)),
    ]);
    assert_eq!(
        events,
        [
            FlowEvent::Opened(key, named(42, keyed(1_000, 7), 1_500)),
            FlowEvent::Closed(key),
            FlowEvent::Opened(key, named(42, keyed(1_800, 8), 2_000)),
        ],
        "{events:#?}"
    );
}

/// A start that repeats a held creation time with another key (two sources' records of two
/// processes, joined across their clocks) neither rekeys that process nor adds one: each
/// keyed flow is still named for the process with its key.
#[test]
fn a_second_key_for_a_held_creation_time_names_no_flow() {
    let first = test_key(false, 51_034);
    let second = test_key(false, 51_035);
    let events = trace(vec![
        Event(0, started(42, keyed(1_000, 7))),
        Event(1, started(42, keyed(1_500, 8))),
        Event(2, started(42, keyed(1_500, 7))),
        Event(3, opened_keyed(first, 1_400, 7)),
        Event(4, opened_keyed(second, 1_600, 8)),
    ]);
    let opened = owners_in(&events);
    assert_eq!(
        opened,
        [
            FlowEvent::Opened(first, named(42, keyed(1_000, 7), 1_400)),
            FlowEvent::Opened(second, named(42, keyed(1_500, 8), 1_600)),
        ],
        "{events:#?}"
    );
}

/// A keyless flow named for a keyless process is not republished when that process learns
/// its key from its stop: the name stays the same.
#[test]
fn a_process_that_learns_its_key_does_not_rename_its_flows() {
    let key = test_key(false, 51_036);
    assert_eq!(
        trace(vec![
            Event(0, started(42, identity(1_000))),
            Event(1, opened(key, 1_500)),
            Event(2, stopped(42, 2_000, Some(keyed(1_000, 7)))),
        ]),
        [FlowEvent::Opened(key, named(42, identity(1_000), 1_500))]
    );
}

/// A process known before the collector by no key learns its key from its stop. A keyed
/// flow of the PID's next process, whose start is lost, is then not given to it.
#[test]
fn a_stop_keys_a_process_known_by_no_key() {
    let key = test_key(false, 51_027);
    assert_eq!(
        trace(vec![
            Event(0, started(42, identity(1_000))),
            Event(1, stopped(42, 1_400, Some(keyed(1_000, 7)))),
            Event(2, opened_keyed(key, 1_500, 8)),
        ]),
        [FlowEvent::Opened(key, meta(42, 1_500))]
    );
}
