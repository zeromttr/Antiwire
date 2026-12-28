//! Buffered collector admission; only the forwarding thread waits on Tokio capacity.
//!
//! The collector hands events to a large in-memory queue and returns at once,
//! so a slow tracker does not stall native collection. This queue drops no
//! event: byte deltas for a flow already queued merge into its pending entry,
//! and anything else that finds the queue full makes the collector wait for
//! room, as it did before the queue existed. Lifecycle events are never
//! discarded, because a lost open or close leaves the tracker with a flow it
//! cannot account for. The forwarding thread then sends each batch to the
//! tracker in queue order and waits for channel room, so one queue holds
//! everything the tracker has not taken yet.
//!
//! Evidence does not wait in that queue. What is told of a process, a DNS
//! query or its answer helps to name other events, and a blocked lookup waits
//! only a moment for it, less than the tracker can fall behind during a burst.
//! The collector hands each event to the forwarder's `take_evidence` first,
//! and queues only what that leaves.
//!
//! Stopping the collector does not wait for the tracker. The bridge lifts the
//! queue's limit first ([`QueueLimit`]), so the collector's last events are
//! queued past the capacity, and reach the tracker in order as it drains.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::thread::JoinHandle;

use netmetrics::FlowConsumer;
use netmetrics_core::{ByteDelta, FlowEvent, FlowKey};
use parking_lot::{Condvar, Mutex, MutexGuard};
use tokio::sync::mpsc;

enum Queued {
    Control(FlowEvent),
    Bytes(u64),
}

struct Queue {
    order: VecDeque<Queued>,
    bytes: HashMap<u64, (FlowKey, ByteDelta)>,
    merge: HashMap<FlowKey, u64>,
    next_id: u64,
    capacity: usize,
    /// Times the collector has had to wait for room, for throttled warnings.
    full_waits: u64,
    /// Whether a full queue makes the collector wait. Lifted as the collector
    /// stops, so its last events are queued past the capacity.
    limited: bool,
    closed: bool,
}

impl Queue {
    fn new(capacity: usize) -> Self {
        Self {
            order: VecDeque::new(),
            bytes: HashMap::new(),
            merge: HashMap::new(),
            next_id: 0,
            capacity,
            full_waits: 0,
            limited: true,
            closed: false,
        }
    }

    /// Queues `event`, or hands it back when the queue is full, its limit
    /// holds, and the event needs a slot of its own. Once the queue is closed,
    /// events are discarded.
    fn push(&mut self, event: FlowEvent) -> Option<FlowEvent> {
        if self.closed {
            return None;
        }
        match &event {
            FlowEvent::Bytes(key, delta) => {
                if delta.is_zero() {
                    return None;
                }
                if let Some(id) = self.merge.get(key) {
                    self.bytes
                        .get_mut(id)
                        .expect("queued merge token")
                        .1
                        .saturating_add_assign(*delta);
                    return None;
                }
            }
            // Bytes that follow are of the next flow on the key.
            FlowEvent::Closed(key) => {
                self.merge.remove(key);
            }
            _ => {}
        }
        if self.limited && self.order.len() >= self.capacity {
            return Some(event);
        }
        match event {
            FlowEvent::Bytes(key, delta) => {
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                self.bytes.insert(id, (key, delta));
                self.merge.insert(key, id);
                self.order.push_back(Queued::Bytes(id));
            }
            event => self.order.push_back(Queued::Control(event)),
        }
        None
    }

    fn take_batch(&mut self) -> Vec<FlowEvent> {
        let mut batch = Vec::with_capacity(256);
        while batch.len() < 256 {
            match self.order.pop_front() {
                Some(Queued::Control(event)) => batch.push(event),
                Some(Queued::Bytes(id)) => {
                    let (key, delta) = self.bytes.remove(&id).expect("queued byte token");
                    if self.merge.get(&key) == Some(&id) {
                        self.merge.remove(&key);
                    }
                    batch.push(FlowEvent::Bytes(key, delta));
                }
                None => break,
            }
        }
        batch
    }
}

struct Shared {
    queue: Mutex<Queue>,
    /// Signalled when events are queued or the queue closes.
    ready: Condvar,
    /// Signalled when the forwarding thread frees room or stops, or the limit
    /// is lifted.
    space: Condvar,
}

impl Shared {
    /// Queues `event`, waiting while the queue is full.
    fn admit(&self, queue: &mut MutexGuard<'_, Queue>, mut event: FlowEvent) {
        while let Some(waiting) = queue.push(event) {
            event = waiting;
            queue.full_waits = queue.full_waits.saturating_add(1);
            if queue.full_waits.is_power_of_two() {
                tracing::warn!(
                    waits = queue.full_waits,
                    "flow forwarding queue full; collector waiting for the tracker"
                );
            }
            self.ready.notify_one();
            self.space.wait(queue);
        }
    }
}

/// Closes the queue when the forwarding thread exits by any path, panics
/// included. A collector waiting for room would otherwise wait forever, and
/// `Collector::stop` joins that collector thread.
struct CloseOnExit(Arc<Shared>);

impl Drop for CloseOnExit {
    fn drop(&mut self) {
        self.0.queue.lock().closed = true;
        self.0.space.notify_all();
    }
}

/// The queue's limit, held by the bridge while its collector runs. Dropping it
/// lifts the limit and wakes a collector waiting for room: the bridge drops it
/// just before it stops the collector, whose last events then queue past the
/// capacity instead of waiting for the tracker.
pub(super) struct QueueLimit(Arc<Shared>);

impl Drop for QueueLimit {
    fn drop(&mut self) {
        self.0.queue.lock().limited = false;
        self.0.space.notify_all();
    }
}

pub(super) struct CollectorForwarder<E> {
    shared: Arc<Shared>,
    /// Handles an event that must not wait in the queue, and says whether it
    /// did. It runs on the collector thread, so it must not wait for the store.
    take_evidence: E,
    _worker: JoinHandle<()>,
}

impl<E: Fn(&FlowEvent) -> bool> CollectorForwarder<E> {
    /// A forwarder into `tx` of what `take_evidence` leaves, and the limit of
    /// its queue.
    pub(super) fn new(
        tx: mpsc::Sender<FlowEvent>,
        take_evidence: E,
    ) -> std::io::Result<(Self, QueueLimit)> {
        Self::with_capacity(
            tx,
            antiwire_tuning::FLOW_FORWARD_QUEUE_CAPACITY,
            take_evidence,
        )
    }

    fn with_capacity(
        tx: mpsc::Sender<FlowEvent>,
        capacity: usize,
        take_evidence: E,
    ) -> std::io::Result<(Self, QueueLimit)> {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::new(capacity)),
            ready: Condvar::new(),
            space: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("antiwire-flow-forward".into())
            .spawn(move || {
                let _close = CloseOnExit(Arc::clone(&worker_shared));
                'forward: loop {
                    let batch = {
                        let mut queue = worker_shared.queue.lock();
                        while queue.order.is_empty() && !queue.closed {
                            worker_shared.ready.wait(&mut queue);
                        }
                        if queue.order.is_empty() {
                            break;
                        }
                        let batch = queue.take_batch();
                        worker_shared.space.notify_all();
                        batch
                    };
                    // Sent in queue order, waiting for room: bytes counted
                    // before a flow's open or close reach the tracker first.
                    for event in batch {
                        if tx.blocking_send(event).is_err() {
                            tracing::debug!("flow bridge receiver closed");
                            break 'forward;
                        }
                    }
                }
            })?;
        let forwarder = Self {
            shared: Arc::clone(&shared),
            take_evidence,
            _worker: worker,
        };
        Ok((forwarder, QueueLimit(shared)))
    }
}

impl<E: Fn(&FlowEvent) -> bool + Send + 'static> FlowConsumer for CollectorForwarder<E> {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        // Before the queue is locked, and before any wait for room in it.
        events.retain(|event| !(self.take_evidence)(event));
        if events.is_empty() {
            return;
        }
        let mut queue = self.shared.queue.lock();
        for event in events.drain(..) {
            self.shared.admit(&mut queue, event);
        }
        drop(queue);
        self.shared.ready.notify_one();
    }
}

impl<E> Drop for CollectorForwarder<E> {
    fn drop(&mut self) {
        self.shared.queue.lock().closed = true;
        self.shared.ready.notify_one();
        // Do not join on the collector thread: the worker may be waiting for
        // the tracker to drain its final window. It owns the sender until then.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::owner;
    use netmetrics_core::{FlowMeta, Protocol, Timestamp};
    use std::time::{Duration, Instant};

    fn key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: "127.0.0.1".parse().unwrap(),
            local_port: 50_000,
            remote_addr: "1.1.1.1".parse().unwrap(),
            remote_port: 443,
            sharer: 0,
        }
    }

    fn meta() -> FlowMeta {
        FlowMeta {
            owner: owner(42, None),
            opened: Timestamp::now(),
        }
    }

    /// Leaves every event to the queue.
    fn queue_all(_: &FlowEvent) -> bool {
        false
    }

    /// Bytes counted before a flow's close reach the tracker ahead of it, and
    /// those of the next flow on the key never merge backwards across it.
    #[test]
    fn a_batch_reaches_the_tracker_in_collector_order() {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut forwarder, _limit) = CollectorForwarder::with_capacity(tx, 16, queue_all).unwrap();
        let bytes = |sent| FlowEvent::Bytes(key(), ByteDelta { sent, received: 0 });
        let mut events = vec![
            FlowEvent::Opened(key(), meta()),
            bytes(1),
            bytes(2),
            FlowEvent::Closed(key()),
            FlowEvent::Opened(key(), meta()),
            bytes(3),
            bytes(4),
        ];
        forwarder.on_batch(&mut events);
        assert_eq!(events, []);
        drop(forwarder);

        let mut seen = Vec::new();
        while let Some(event) = rx.blocking_recv() {
            seen.push(event);
        }
        assert!(
            matches!(
                seen[..],
                [
                    FlowEvent::Opened(..),
                    FlowEvent::Bytes(_, ByteDelta { sent: 3, .. }),
                    FlowEvent::Closed(..),
                    FlowEvent::Opened(..),
                    FlowEvent::Bytes(_, ByteDelta { sent: 7, .. }),
                ]
            ),
            "got {seen:?}"
        );
    }

    #[test]
    fn collector_stays_nonblocking_and_final_bytes_precede_close() {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut forwarder, _limit) = CollectorForwarder::with_capacity(tx, 16, queue_all).unwrap();
        let started = Instant::now();
        for _ in 0..1000 {
            forwarder.on_batch(&mut vec![FlowEvent::Bytes(
                key(),
                ByteDelta {
                    sent: 1,
                    received: 2,
                },
            )]);
        }
        forwarder.on_batch(&mut vec![FlowEvent::Closed(key())]);
        drop(forwarder);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "collector must not wait for a full Tokio channel"
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut totals = (0, 0);
            let mut closed = false;
            tokio::time::timeout(Duration::from_secs(3), async {
                while let Some(event) = rx.recv().await {
                    match event {
                        FlowEvent::Bytes(_, delta) => {
                            assert!(!closed);
                            totals.0 += delta.sent;
                            totals.1 += delta.received;
                        }
                        FlowEvent::Closed(..) => closed = true,
                        _ => panic!("unexpected event"),
                    }
                }
            })
            .await
            .unwrap();
            assert!(closed);
            assert_eq!(totals, (1000, 2000));
        });
    }

    /// An event that is of no flow, told apart by `number`.
    fn restored(number: u32) -> FlowEvent {
        FlowEvent::Restored {
            source: number.to_string(),
        }
    }

    #[test]
    fn a_full_queue_hands_events_back_but_still_merges_queued_bytes() {
        let bytes = |sent| FlowEvent::Bytes(key(), ByteDelta { sent, received: 0 });
        let mut queue = Queue::new(2);
        assert!(queue.push(bytes(1)).is_none());
        assert!(queue.push(FlowEvent::Closed(key())).is_none());
        // The flow's close ends merging into its bytes, so these need a slot.
        assert!(matches!(queue.push(bytes(2)), Some(FlowEvent::Bytes(..))));
        assert!(matches!(
            queue.push(restored(43)),
            Some(event) if event == restored(43)
        ));

        let mut queue = Queue::new(1);
        assert!(queue.push(bytes(1)).is_none());
        assert!(
            queue.push(bytes(2)).is_none(),
            "queued bytes merge when full"
        );
        let batch = queue.take_batch();
        assert!(matches!(
            batch[..],
            [FlowEvent::Bytes(_, ByteDelta { sent: 3, .. })]
        ));
    }

    /// A forwarding thread that dies must release a collector waiting for room.
    #[test]
    fn a_panicking_worker_releases_a_collector_waiting_for_room() {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::new(1)),
            ready: Condvar::new(),
            space: Condvar::new(),
        });
        let opened = |port| {
            FlowEvent::Opened(
                FlowKey {
                    local_port: port,
                    ..key()
                },
                meta(),
            )
        };
        assert!(shared.queue.lock().push(opened(1)).is_none());

        let collector_shared = Arc::clone(&shared);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let collector = std::thread::spawn(move || {
            let mut queue = collector_shared.queue.lock();
            collector_shared.admit(&mut queue, opened(2));
            done_tx.send(()).unwrap();
        });
        // Let the collector park on the full queue before the worker dies.
        while shared.queue.lock().full_waits == 0 {
            std::thread::yield_now();
        }

        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::spawn(move || {
            let _close = CloseOnExit(worker_shared);
            panic!("forwarding failed");
        });
        assert!(worker.join().is_err());

        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the collector must not stay parked after the worker dies");
        collector.join().unwrap();
    }

    /// The regression this guards: once the queue filled, opens and closes
    /// were shed, and the tracker kept flows it could never close.
    #[test]
    fn a_burst_larger_than_the_queue_loses_no_lifecycle_event() {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut forwarder, _limit) = CollectorForwarder::with_capacity(tx, 4, queue_all).unwrap();
        let receiver = std::thread::spawn(move || {
            let mut ports = Vec::new();
            while let Some(event) = rx.blocking_recv() {
                if let FlowEvent::Opened(key, _) = event {
                    ports.push(key.local_port);
                }
            }
            ports
        });
        for port in 0..200 {
            let key = FlowKey {
                local_port: port,
                ..key()
            };
            forwarder.on_batch(&mut vec![FlowEvent::Opened(key, meta())]);
        }
        drop(forwarder);
        assert_eq!(receiver.join().unwrap(), (0..200).collect::<Vec<_>>());
    }

    /// The regression this guards: evidence waited behind every event the
    /// tracker had yet to take, and the blocked lookup it was for was recorded
    /// against the DNS service before it arrived.
    #[test]
    fn evidence_does_not_wait_for_the_tracker() {
        let (tx, mut rx) = mpsc::channel(1);
        let (evidence_tx, evidence_rx) = std::sync::mpsc::channel();
        let take_even = move |event: &FlowEvent| {
            let FlowEvent::Restored { source } = event else {
                return false;
            };
            let number: u32 = source.parse().unwrap();
            let even = number.is_multiple_of(2);
            if even {
                evidence_tx.send(number).unwrap();
            }
            even
        };
        let (mut forwarder, limit) = CollectorForwarder::with_capacity(tx, 1, take_even).unwrap();
        let shared = Arc::clone(&forwarder.shared);
        // The tracker reads nothing, so the collector ends up waiting for room
        // in the middle of this batch.
        let collector = std::thread::spawn(move || {
            forwarder.on_batch(&mut (0..16).map(restored).collect());
        });
        while shared.queue.lock().full_waits == 0 {
            std::thread::yield_now();
        }
        assert_eq!(
            evidence_rx.try_iter().collect::<Vec<_>>(),
            (0..16).step_by(2).collect::<Vec<_>>(),
            "all of the batch's evidence is taken before anything waits"
        );

        drop(limit);
        collector.join().unwrap();
        let mut queued = Vec::new();
        while let Some(event) = rx.blocking_recv() {
            queued.push(event);
        }
        assert_eq!(
            queued,
            (1..16).step_by(2).map(restored).collect::<Vec<_>>(),
            "the rest reaches the tracker in order, without the evidence"
        );
    }

    /// The regression this guards: a stop waited for the tracker. A collector
    /// waiting for room is released when the limit is lifted, and the tracker
    /// still gets every event, in order, once it reads.
    #[test]
    fn lifting_the_limit_releases_a_collector_waiting_for_room_and_loses_nothing() {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut forwarder, limit) = CollectorForwarder::with_capacity(tx, 1, queue_all).unwrap();
        let shared = Arc::clone(&forwarder.shared);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let collector = std::thread::spawn(move || {
            let mut events = (0..8)
                .map(|port| {
                    let key = FlowKey {
                        local_port: port,
                        ..key()
                    };
                    FlowEvent::Opened(key, meta())
                })
                .collect();
            forwarder.on_batch(&mut events);
            done_tx.send(()).unwrap();
            forwarder
        });
        // The tracker reads nothing: the queue, the batch in flight and the
        // channel hold three of the eight events, so the collector waits.
        while shared.queue.lock().full_waits == 0 {
            std::thread::yield_now();
        }
        assert!(
            done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "the collector must wait while the limit holds"
        );

        drop(limit);
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("lifting the limit must release the collector");
        drop(collector.join().unwrap());
        let mut ports = Vec::new();
        while let Some(event) = rx.blocking_recv() {
            if let FlowEvent::Opened(key, _) = event {
                ports.push(key.local_port);
            }
        }
        assert_eq!(ports, (0..8).collect::<Vec<_>>());
    }
}
