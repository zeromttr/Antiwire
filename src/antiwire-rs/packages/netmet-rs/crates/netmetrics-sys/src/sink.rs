use crate::BackendEvent;
use crossbeam_queue::ArrayQueue;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::{self, Thread};
use std::time::Duration;

/// Non-blocking ingress handle used inside native callbacks.
#[derive(Clone, Debug)]
pub struct EventSink {
    channels: SinkChannels,
    dropped: Arc<AtomicU64>,
    enabled: Option<Arc<AtomicBool>>,
}

/// Revokes every clone of a backend-run event producer.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct EventGate(Arc<AtomicBool>);

impl EventGate {
    /// Prevents further admissions from this backend run.
    pub fn revoke(&self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone, Debug)]
enum SinkChannels {
    /// A plain channel, for backend tests that read events directly.
    Shared(SyncSender<BackendEvent>),
    /// The collector's queue, and the thread that drains it.
    Ordered {
        queue: Arc<OrderedQueue>,
        consumer: Thread,
    },
}

/// A bounded FIFO shared by native callbacks and the collector.
///
/// Events leave in the order they were admitted, across both classes. Each
/// class has its own bound, tracked by an atomic counter, so a data burst cannot
/// take the room lifecycle events need to keep flow and process state correct.
///
/// The queue is lock-free: an event is dropped only when its class is full,
/// never because another producer or the consumer is using the queue at the
/// same moment.
#[derive(Debug)]
struct OrderedQueue {
    events: ArrayQueue<(BackendEvent, bool)>,
    data: ClassBound,
    control: ClassBound,
}

/// Admission bound for one class of events.
#[derive(Debug)]
struct ClassBound {
    len: AtomicUsize,
    capacity: usize,
}

impl ClassBound {
    fn new(capacity: usize) -> Self {
        Self {
            len: AtomicUsize::new(0),
            capacity,
        }
    }

    /// Takes a slot, or returns false when the class is full.
    fn try_reserve(&self) -> bool {
        // `AtomicUsize::try_update` does this, but needs Rust 1.95.
        let mut len = self.len.load(Ordering::Acquire);
        while len < self.capacity {
            match self
                .len
                .compare_exchange_weak(len, len + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(current) => len = current,
            }
        }
        false
    }

    fn release(&self) {
        self.len.fetch_sub(1, Ordering::AcqRel);
    }
}

impl OrderedQueue {
    fn new(data_capacity: usize, control_capacity: usize) -> Self {
        Self {
            // Room for both bounds, so a reserved slot always fits.
            events: ArrayQueue::new(data_capacity.saturating_add(control_capacity)),
            data: ClassBound::new(data_capacity),
            control: ClassBound::new(control_capacity),
        }
    }

    fn class(&self, control: bool) -> &ClassBound {
        if control { &self.control } else { &self.data }
    }

    fn push(&self, event: BackendEvent) -> Result<(), BackendEvent> {
        // An owner's key is not lifecycle, but a new TCP flow without one may be held until
        // it comes, and a data burst must not cost it.
        let control = matches!(
            event,
            BackendEvent::Opened { .. }
                | BackendEvent::OwnerKeyed { .. }
                | BackendEvent::CookieResolved { .. }
                | BackendEvent::Closed { .. }
                | BackendEvent::Finishing { .. }
                | BackendEvent::LocalEndpointClosed { .. }
                | BackendEvent::ProcessStarted(_)
                | BackendEvent::ProcessStopped { .. }
                | BackendEvent::ProcessEventsReached { .. }
                | BackendEvent::Degraded(_)
                | BackendEvent::Restored { .. }
        );
        let class = self.class(control);
        if !class.try_reserve() {
            return Err(event);
        }
        self.events.push((event, control)).map_err(|(event, _)| {
            class.release();
            event
        })
    }

    fn pop(&self) -> Option<BackendEvent> {
        let (event, control) = self.events.pop()?;
        self.class(control).release();
        Some(event)
    }
}

/// Consumer half of a bounded admission-order ingress queue.
///
/// It belongs to the thread that called [`EventSink::ordered`]: that is the thread every
/// emitted event wakes, so only it may [`wait`](Self::wait).
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct OrderedIngress {
    queue: Arc<OrderedQueue>,
}

impl OrderedIngress {
    /// Returns whether an event is currently queued.
    fn has_pending(&self) -> bool {
        !self.queue.events.is_empty()
    }

    /// Parks the consumer thread until an event is queued or `timeout` passes, and returns
    /// at once when one is already queued.
    ///
    /// Every emit unparks the consumer after it queues its event. An event queued between
    /// the check here and the park is not missed: std keeps an `unpark` that comes before
    /// `park` as a token, and "if the token is already available, it will return immediately"
    /// (`std::thread::park`, <https://doc.rust-lang.org/std/thread/fn.park.html>). The same
    /// page says `unpark` synchronizes-with the `park` that takes its token, so the event the
    /// producer queued first is visible to the consumer that returns.
    ///
    /// `park_timeout` may also return with nothing queued ("spurious wake-ups"), as may a
    /// park another `unpark` of this thread ends. The caller drains what is queued, which is
    /// nothing, and waits again: an early return costs one turn of its loop.
    pub fn wait(&self, timeout: Duration) {
        if !self.has_pending() {
            thread::park_timeout(timeout);
        }
    }

    /// Removes the earliest successfully admitted event.
    pub fn try_recv(&self) -> Option<BackendEvent> {
        self.queue.pop()
    }
}

impl EventSink {
    /// A sink that sends into a channel holding up to `capacity` events, and the receiving
    /// end of that channel.
    ///
    /// Backend tests use this to read emitted events directly; the collector uses
    /// [`EventSink::ordered`].
    pub fn channel(capacity: usize) -> (Self, Receiver<BackendEvent>) {
        let (sender, receiver) = sync_channel(capacity);
        let sink = Self {
            channels: SinkChannels::Shared(sender),
            dropped: Arc::default(),
            enabled: None,
        };
        (sink, receiver)
    }

    /// Creates one bounded lock-free queue whose admission order is event order, drained by
    /// the calling thread: each event emitted unparks it.
    ///
    /// Data and lifecycle events have separate bounds, so the lifecycle reserve does not
    /// reduce the configured data capacity. Native callbacks drop an event only when its
    /// class is full.
    #[doc(hidden)]
    pub fn ordered(
        data_capacity: usize,
        control_capacity: usize,
        dropped: Arc<AtomicU64>,
    ) -> (Self, OrderedIngress) {
        assert!(data_capacity > 0);
        assert!(control_capacity > 0);
        let queue = Arc::new(OrderedQueue::new(data_capacity, control_capacity));
        (
            Self {
                channels: SinkChannels::Ordered {
                    queue: Arc::clone(&queue),
                    consumer: thread::current(),
                },
                dropped,
                enabled: None,
            },
            OrderedIngress { queue },
        )
    }

    /// Creates a producer scoped to one revocable backend run.
    #[doc(hidden)]
    pub fn revocable(&self) -> (Self, EventGate) {
        let enabled = Arc::new(AtomicBool::new(true));
        (
            Self {
                channels: self.channels.clone(),
                dropped: Arc::clone(&self.dropped),
                enabled: Some(Arc::clone(&enabled)),
            },
            EventGate(enabled),
        )
    }

    /// Attempts to enqueue without ever blocking a native callback.
    ///
    /// Every backend's events leave it here, so this is where their flow addresses are
    /// made canonical ([`netmetrics_core::FlowKey::canonical`]): one connection is one
    /// flow, and a dual-stack socket's loopback traffic is loopback, whichever form the
    /// native source used.
    ///
    /// Returns `false` when the queue is full or disconnected.
    pub fn emit(&self, mut event: BackendEvent) -> bool {
        if self
            .enabled
            .as_ref()
            .is_some_and(|enabled| !enabled.load(Ordering::Acquire))
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        event.canonicalize();
        let result = match &self.channels {
            SinkChannels::Shared(sender) => sender.try_send(event),
            SinkChannels::Ordered { queue, consumer } => {
                let result = queue.push(event).map_err(TrySendError::Full);
                if result.is_ok() {
                    consumer.unpark();
                }
                result
            }
        };
        match result {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::{ByteDelta, FlowKey, Protocol};
    use netmetrics_core::{DegradeReason, FlowEvent};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Barrier;
    use std::time::Instant;

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 1,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            remote_port: 443,
        }
    }

    fn sample_bytes(timestamp: u64) -> BackendEvent {
        BackendEvent::Bytes {
            key: sample_key(),
            pid: 1,
            unknown: None,
            delta: ByteDelta {
                sent: 1,
                received: 0,
            },
            timestamp,
            cookie: None,
            start_key: 0,
        }
    }

    fn sample_closed(timestamp: u64) -> BackendEvent {
        BackendEvent::Closed {
            key: sample_key(),
            pid: 42,
            timestamp,
        }
    }

    /// A queue this thread drains.
    fn ordered(data_capacity: usize, control_capacity: usize) -> (EventSink, OrderedIngress) {
        EventSink::ordered(data_capacity, control_capacity, Arc::default())
    }

    #[test]
    fn full_queue_is_counted_without_blocking() {
        let (sink, _receiver) = EventSink::channel(1);
        let event = BackendEvent::Degraded(DegradeReason::BufferOverflow { dropped: 1 });
        assert!(sink.emit(event.clone()));
        assert!(!sink.emit(event));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);

        // Keep the public type imported here to ensure backend and facade
        // degradation variants remain intentionally distinct.
        let _ = std::mem::size_of::<FlowEvent>();
    }

    /// Linux reports a dual-stack socket's IPv4 traffic with IPv4-mapped addresses; the
    /// collector must see the plain IPv4 form every other source uses.
    #[test]
    fn emitted_flow_addresses_are_canonical() {
        let (sink, receiver) = EventSink::channel(4);
        let plain = sample_key();
        let mapped = |address: IpAddr| match address {
            IpAddr::V4(address) => IpAddr::V6(address.to_ipv6_mapped()),
            IpAddr::V6(_) => address,
        };
        assert!(sink.emit(BackendEvent::Bytes {
            key: FlowKey {
                local_addr: mapped(plain.local_addr),
                remote_addr: mapped(plain.remote_addr),
                ..plain
            },
            pid: 1,
            unknown: None,
            delta: ByteDelta {
                sent: 1,
                received: 0,
            },
            timestamp: 1,
            cookie: None,
            start_key: 0,
        }));
        assert!(sink.emit(BackendEvent::LocalEndpointClosed {
            protocol: Protocol::Udp,
            local_addr: mapped(plain.local_addr),
            local_port: 53,
            cookie: None,
        }));
        assert_eq!(receiver.try_recv(), Ok(sample_bytes(1)));
        assert!(matches!(
            receiver.try_recv(),
            Ok(BackendEvent::LocalEndpointClosed { local_addr, .. }) if local_addr == plain.local_addr
        ));
    }

    #[test]
    fn saturated_data_class_preserves_lifecycle_capacity() {
        let (sink, ingress) = ordered(1, 1);
        assert!(sink.emit(sample_bytes(1)));
        assert!(!sink.emit(sample_bytes(2)), "the data class is full");
        assert!(sink.emit(sample_closed(3)), "lifecycle keeps its own room");
        assert!(!sink.emit(sample_closed(4)), "the lifecycle class is full");
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 2);

        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Bytes { timestamp: 1, .. })
        ));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Closed { timestamp: 3, .. })
        ));
        assert!(ingress.try_recv().is_none());
    }

    #[test]
    fn an_owner_key_is_admitted_while_the_data_class_is_full() {
        let (sink, ingress) = ordered(1, 1);
        assert!(sink.emit(sample_bytes(1)));
        assert!(!sink.emit(sample_bytes(2)), "the data class is full");
        assert!(sink.emit(BackendEvent::OwnerKeyed {
            key: sample_key(),
            pid: 42,
            start_key: 7,
            timestamp: 3,
        }));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Bytes { timestamp: 1, .. })
        ));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::OwnerKeyed { start_key: 7, .. })
        ));
    }

    #[test]
    fn a_received_event_frees_its_class_slot() {
        let (sink, ingress) = ordered(1, 1);
        assert!(sink.emit(sample_bytes(1)));
        assert!(!sink.emit(sample_bytes(2)));
        assert!(ingress.try_recv().is_some());
        assert!(sink.emit(sample_bytes(3)), "the slot is free again");
    }

    #[test]
    fn ordered_ingress_preserves_cross_class_admission_order() {
        let (sink, ingress) = ordered(2, 1);
        assert!(sink.emit(sample_bytes(1)));
        assert!(sink.emit(sample_closed(2)));
        assert!(sink.emit(sample_bytes(3)));

        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Bytes { timestamp: 1, .. })
        ));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Closed { timestamp: 2, .. })
        ));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Bytes { timestamp: 3, .. })
        ));
    }

    /// The queue used to take a lock and drop the event whenever the lock was
    /// busy, so producers racing each other or a draining consumer lost events
    /// with room to spare: up to 70% of a two-producer burst.
    #[test]
    fn concurrent_producers_and_a_draining_consumer_lose_nothing() {
        const PRODUCERS: u64 = 4;
        const PER_PRODUCER: u64 = 20_000;
        let capacity = usize::try_from(PRODUCERS * PER_PRODUCER).expect("capacity");
        let (sink, ingress) = ordered(capacity, 1);
        let start = Arc::new(Barrier::new(usize::try_from(PRODUCERS).expect("count") + 1));
        let producers: Vec<_> = (0..PRODUCERS)
            .map(|producer| {
                let sink = sink.clone();
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    for offset in 0..PER_PRODUCER {
                        sink.emit(sample_bytes(producer * PER_PRODUCER + offset));
                    }
                })
            })
            .collect();
        start.wait();
        let mut received = 0_u64;
        let mut producers = producers;
        while !producers.is_empty() || ingress.has_pending() {
            while ingress.try_recv().is_some() {
                received += 1;
            }
            producers.retain(|producer| !producer.is_finished());
        }
        assert_eq!(
            sink.dropped.load(Ordering::Relaxed),
            0,
            "no event may be lost to contention"
        );
        assert_eq!(received, PRODUCERS * PER_PRODUCER);
    }

    /// What `wait` does when the consumer finds the queue empty and an event is queued
    /// before it parks: the producer's unpark comes first, and the park returns at once.
    #[test]
    fn a_wake_sent_before_the_consumer_parks_is_not_lost() {
        let (sink, ingress) = ordered(8, 8);
        assert!(!ingress.has_pending(), "the consumer finds nothing queued");
        thread::spawn(move || assert!(sink.emit(sample_bytes(1))))
            .join()
            .expect("producer");
        let parked = Instant::now();
        thread::park_timeout(Duration::from_secs(5));
        assert!(
            parked.elapsed() < Duration::from_secs(1),
            "the wake sent before the park was lost"
        );
        assert!(ingress.try_recv().is_some());
    }

    #[test]
    fn a_waiting_consumer_wakes_when_an_event_is_emitted() {
        let (sink, ingress) = ordered(8, 8);
        let producer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            assert!(sink.emit(sample_closed(1)));
        });
        let waited = Instant::now();
        ingress.wait(Duration::from_secs(5));
        assert!(
            waited.elapsed() < Duration::from_secs(1),
            "the emit did not wake the consumer"
        );
        assert!(ingress.try_recv().is_some());
        producer.join().expect("producer");
    }

    #[test]
    fn a_consumer_with_an_event_queued_does_not_park() {
        let (sink, ingress) = ordered(8, 8);
        assert!(sink.emit(sample_bytes(1)));
        // Takes the token the emit left, so only the queued event can end the wait at once.
        thread::park_timeout(Duration::ZERO);
        let waited = Instant::now();
        ingress.wait(Duration::from_secs(5));
        assert!(waited.elapsed() < Duration::from_secs(1));
        assert!(ingress.try_recv().is_some());
    }

    #[test]
    fn revocation_rejects_every_clone_from_an_old_backend_run() {
        let (base, receiver) = EventSink::channel(2);
        let (scoped, gate) = base.revocable();
        let late = scoped.clone();
        assert!(scoped.emit(sample_bytes(1)));
        gate.revoke();
        assert!(!late.emit(sample_bytes(2)));
        assert!(base.emit(sample_bytes(3)));
        assert_eq!(receiver.try_iter().count(), 2);
        assert_eq!(base.dropped.load(Ordering::Relaxed), 1);
    }
}
