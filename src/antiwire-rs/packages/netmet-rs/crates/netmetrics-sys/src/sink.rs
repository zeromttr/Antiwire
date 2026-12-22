use crate::{BackendEvent, StopFlag};
use crossbeam_queue::ArrayQueue;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, FlowKey, SocketCookie, UnknownCause,
};
use std::collections::{HashMap, hash_map};
use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

/// How long [`EventSink::emit_until_admitted`] waits between tries. The collector drains
/// its queue at least this often while it keeps up.
const RETRY_WAIT: Duration = Duration::from_millis(10);

/// How long [`OrderedIngress::wait`] lets events gather once there is one, unless they start
/// to fill the queue. Waking a parked consumer is a system call the emitting thread makes: a
/// consumer that parked again after each event would cost the thread that reads the native
/// source one per event. Windows can round it up to its timer's tick, about 16 ms.
const GATHER: Duration = Duration::from_millis(1);

/// Non-blocking ingress handle used inside native callbacks.
#[derive(Clone, Debug)]
pub struct EventSink {
    channels: SinkChannels,
    dropped: Arc<AtomicU64>,
    /// Lifecycle events the queue had no room for, of those `dropped` counts.
    lifecycle_dropped: Arc<AtomicU64>,
    enabled: Option<Arc<AtomicBool>>,
}

/// Why an event was not queued.
enum Refused {
    /// Its class of the queue was full, so it may fit later.
    Full(BackendEvent),
    /// Nothing receives any more.
    Disconnected(BackendEvent),
    /// Its backend run was revoked.
    Revoked,
}

/// Whether `event` is lifecycle, which has room of its own in the queue: anything but byte
/// counts and DNS. What names a flow's owner apart from the flow (an owner's key, a UDP
/// socket's bind, and whether keys are given) is not lifecycle, but new flows are held until
/// it comes, each is said once, and a data burst must not cost it.
fn is_lifecycle(event: &BackendEvent) -> bool {
    matches!(
        event,
        BackendEvent::Opened { .. }
            | BackendEvent::OwnerKeyed { .. }
            | BackendEvent::UdpBound { .. }
            | BackendEvent::StartKeys { .. }
            | BackendEvent::CookieResolved { .. }
            | BackendEvent::Closed { .. }
            | BackendEvent::Finishing { .. }
            | BackendEvent::LocalEndpointClosed { .. }
            | BackendEvent::UdpClosed(_)
            | BackendEvent::ProcessStarted(_)
            | BackendEvent::ProcessStopped { .. }
            | BackendEvent::ProcessEventsReached { .. }
            | BackendEvent::Degraded(_)
            | BackendEvent::Restored { .. }
    )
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
/// The queue is lock-free: an event is refused only when its class is full,
/// never because another producer or the consumer is using the queue at the
/// same moment. Bytes the data class has no room for are merged in [`Spilled`],
/// under a lock the consumer holds only to take them all.
#[derive(Debug)]
struct OrderedQueue {
    events: ArrayQueue<Queued>,
    data: ClassBound,
    control: ClassBound,
    spilled: Mutex<Spilled>,
    /// Most entries `spilled` holds.
    spill_capacity: usize,
    /// Whether the consumer lets events gather, and is woken only once they start to fill
    /// the queue.
    gathering: AtomicBool,
}

/// What a slot of the queue holds.
#[derive(Debug)]
enum Queued {
    Event {
        event: BackendEvent,
        control: bool,
    },
    /// The place in the order of everything spilled when the consumer reaches it. One is
    /// queued while anything is spilled, in a slot kept for it.
    Spilled,
}

/// The byte counts that found the data class full, those alike in all but their amount and
/// time merged, each with the time of its first. The consumer takes them where the first of
/// them stood in the order, so none is applied after a later close of its flow. One that
/// followed such a close, on the same addresses and of the same owner, is applied before it.
type Spilled = HashMap<ByteSource, (ByteDelta, u64)>;

/// What a [`BackendEvent::Bytes`] says apart from how many bytes and when.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ByteSource {
    key: FlowKey,
    pid: u32,
    unknown: Option<UnknownCause>,
    cookie: Option<SocketCookie>,
    start_key: u64,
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

    /// Whether more than a quarter of the class is taken: a consumer that starts on it now
    /// still has room for what comes until it has.
    fn is_filling(&self) -> bool {
        self.len.load(Ordering::Relaxed) > self.capacity / 4
    }
}

impl OrderedQueue {
    fn new(data_capacity: usize, control_capacity: usize, spill_capacity: usize) -> Self {
        // Room for both bounds and for `Queued::Spilled`, so a reserved slot always fits.
        let slots = data_capacity
            .saturating_add(control_capacity)
            .saturating_add(1);
        Self {
            events: ArrayQueue::new(slots),
            data: ClassBound::new(data_capacity),
            control: ClassBound::new(control_capacity),
            spilled: Mutex::default(),
            spill_capacity,
            gathering: AtomicBool::new(false),
        }
    }

    /// Whether either class starts to fill.
    fn is_filling(&self) -> bool {
        self.data.is_filling() || self.control.is_filling()
    }

    /// Whether the consumer is to be woken for the event just pushed.
    fn wakes_consumer(&self) -> bool {
        // Pairs with the fence in `OrderedIngress::gather`: either this sees that the
        // consumer has stopped gathering, or the consumer sees the event before it parks.
        fence(Ordering::SeqCst);
        !self.gathering.load(Ordering::Relaxed) || self.is_filling()
    }

    fn class(&self, control: bool) -> &ClassBound {
        if control { &self.control } else { &self.data }
    }

    fn push(&self, event: BackendEvent) -> Result<(), BackendEvent> {
        let control = is_lifecycle(&event);
        let class = self.class(control);
        if !class.try_reserve() {
            return self.spill(event);
        }
        let Err(Queued::Event { event, .. }) = self.events.push(Queued::Event { event, control })
        else {
            return Ok(());
        };
        class.release();
        Err(event)
    }

    /// Merges the bytes of `event` into those spilled, or gives it back when it is of
    /// another kind, or its flow is new there and [`Self::spill_capacity`] are spilled.
    fn spill(&self, event: BackendEvent) -> Result<(), BackendEvent> {
        let BackendEvent::Bytes {
            key,
            pid,
            unknown,
            delta,
            timestamp,
            cookie,
            start_key,
        } = event
        else {
            return Err(event);
        };
        let source = ByteSource {
            key,
            pid,
            unknown,
            cookie,
            start_key,
        };
        let mut spilled = self.spilled();
        if let Some((waiting, _)) = spilled.get_mut(&source) {
            waiting.saturating_add_assign(delta);
            return Ok(());
        }
        // The first one queues the place of them all. The lock is held until it is stored,
        // so the consumer never finds that place with nothing spilled.
        if spilled.len() >= self.spill_capacity
            || (spilled.is_empty() && self.events.push(Queued::Spilled).is_err())
        {
            return Err(event);
        }
        spilled.insert(source, (delta, timestamp));
        Ok(())
    }

    /// The spilled bytes, whatever a panic holding them left.
    fn spilled(&self) -> MutexGuard<'_, Spilled> {
        self.spilled.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Consumer half of a bounded admission-order ingress queue.
///
/// It belongs to the thread that called [`EventSink::ordered`]: that is the thread every
/// emitted event wakes, so only it may [`wait`](Self::wait).
#[doc(hidden)]
#[derive(Debug)]
pub struct OrderedIngress {
    queue: Arc<OrderedQueue>,
    /// The spilled bytes whose place in the order was reached, until each is received.
    spilled: hash_map::IntoIter<ByteSource, (ByteDelta, u64)>,
}

impl OrderedIngress {
    /// Returns whether an event is currently queued.
    fn has_pending(&self) -> bool {
        self.spilled.len() > 0 || !self.queue.events.is_empty()
    }

    /// Parks the consumer thread until an event is queued or `timeout` passes, unless one is
    /// already queued, then lets more gather for [`GATHER`] when there is one.
    ///
    /// Unless events gather, every emit unparks the consumer after it queues its event. An
    /// event queued between the check here and the park is not missed: std keeps an `unpark`
    /// that comes before `park` as a token, and "if the token is already available, it will
    /// return immediately" (`std::thread::park`,
    /// <https://doc.rust-lang.org/std/thread/fn.park.html>). The same page says `unpark`
    /// synchronizes-with the `park` that takes its token, so the event the producer queued
    /// first is visible to the consumer that returns.
    ///
    /// `park_timeout` may also return with nothing queued ("spurious wake-ups"), as may a
    /// park another `unpark` of this thread ends. The caller drains what is queued, which is
    /// nothing, and waits again: an early return costs one turn of its loop.
    pub fn wait(&self, timeout: Duration) {
        if !self.has_pending() {
            thread::park_timeout(timeout);
        }
        if self.has_pending() {
            self.gather(GATHER);
        }
    }

    /// Parks the consumer thread for `time`, or until events start to fill the queue.
    fn gather(&self, time: Duration) {
        let began = Instant::now();
        self.queue.gathering.store(true, Ordering::Relaxed);
        // A park can end early, as on the wake of an event queued before the store.
        while !self.queue.is_filling()
            && let Some(left) = time.checked_sub(began.elapsed())
            && !left.is_zero()
        {
            thread::park_timeout(left);
        }
        self.queue.gathering.store(false, Ordering::Relaxed);
        // See `OrderedQueue::wakes_consumer`.
        fence(Ordering::SeqCst);
    }

    /// Removes the earliest successfully admitted event, which can be the merged bytes of
    /// several.
    pub fn try_recv(&mut self) -> Option<BackendEvent> {
        loop {
            if let Some((source, (delta, timestamp))) = self.spilled.next() {
                return Some(BackendEvent::Bytes {
                    key: source.key,
                    pid: source.pid,
                    unknown: source.unknown,
                    delta,
                    timestamp,
                    cookie: source.cookie,
                    start_key: source.start_key,
                });
            }
            match self.queue.events.pop()? {
                Queued::Event { event, control } => {
                    self.queue.class(control).release();
                    return Some(event);
                }
                Queued::Spilled => {
                    self.spilled = mem::take(&mut *self.queue.spilled()).into_iter();
                }
            }
        }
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
            lifecycle_dropped: Arc::default(),
            enabled: None,
        };
        (sink, receiver)
    }

    /// Creates one bounded lock-free queue whose admission order is event order, drained by
    /// the calling thread: each event emitted unparks it.
    ///
    /// Data and lifecycle events have separate bounds, so the lifecycle reserve does not
    /// reduce the configured data capacity. Byte counts that find theirs full are merged,
    /// for up to `spill_capacity` flows. Native callbacks drop any other event when its class
    /// is full, and a byte count when there is no room for its flow either.
    #[doc(hidden)]
    pub fn ordered(
        data_capacity: usize,
        control_capacity: usize,
        spill_capacity: usize,
        dropped: Arc<AtomicU64>,
    ) -> (Self, OrderedIngress) {
        assert!(data_capacity > 0);
        assert!(control_capacity > 0);
        let queue = Arc::new(OrderedQueue::new(
            data_capacity,
            control_capacity,
            spill_capacity,
        ));
        (
            Self {
                channels: SinkChannels::Ordered {
                    queue: Arc::clone(&queue),
                    consumer: thread::current(),
                },
                dropped,
                lifecycle_dropped: Arc::default(),
                enabled: None,
            },
            OrderedIngress {
                queue,
                spilled: HashMap::new().into_iter(),
            },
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
                lifecycle_dropped: Arc::clone(&self.lifecycle_dropped),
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
    pub fn emit(&self, event: BackendEvent) -> bool {
        match self.offer(event) {
            Ok(()) => true,
            Err(refused) => {
                self.count(&refused);
                false
            }
        }
    }

    /// [`Self::emit`], trying again every few milliseconds while the queue has no room for
    /// `event`, until it is admitted, its backend run is revoked, or `stop` is requested.
    /// Returns whether it was admitted.
    ///
    /// For a report whose loss would leave the consumer believing the wrong thing, such as
    /// the start or the end of a fallback. Never from a native callback, which must not wait.
    pub fn emit_until_admitted(&self, mut event: BackendEvent, stop: &StopFlag) -> bool {
        loop {
            match self.offer(event) {
                Ok(()) => return true,
                Err(Refused::Full(refused)) if !stop.is_stop_requested() => {
                    stop.wait_timeout(RETRY_WAIT);
                    event = refused;
                }
                Err(refused) => {
                    self.count(&refused);
                    return false;
                }
            }
        }
    }

    /// Lifecycle events emitted through this sink, or any sink of the same queue, that the
    /// queue had no room for. A backend that sees this grow knows that a start, a stop, an
    /// opening or a close may be missing, and can read its source again.
    pub fn lifecycle_dropped(&self) -> u64 {
        self.lifecycle_dropped.load(Ordering::Relaxed)
    }

    /// Queues `event`, or says why not.
    fn offer(&self, mut event: BackendEvent) -> Result<(), Refused> {
        if self
            .enabled
            .as_ref()
            .is_some_and(|enabled| !enabled.load(Ordering::Acquire))
        {
            return Err(Refused::Revoked);
        }
        event.canonicalize();
        match &self.channels {
            SinkChannels::Shared(sender) => sender.try_send(event).map_err(|error| match error {
                TrySendError::Full(event) => Refused::Full(event),
                TrySendError::Disconnected(event) => Refused::Disconnected(event),
            }),
            SinkChannels::Ordered { queue, consumer } => {
                queue.push(event).map_err(Refused::Full)?;
                if queue.wakes_consumer() {
                    consumer.unpark();
                }
                Ok(())
            }
        }
    }

    /// Counts an event that was not queued: lifecycle the queue had no room for apart too,
    /// but nothing a revoked run sent, which was meant to go.
    fn count(&self, refused: &Refused) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        if let Refused::Full(event) | Refused::Disconnected(event) = refused
            && is_lifecycle(event)
        {
            self.lifecycle_dropped.fetch_add(1, Ordering::Relaxed);
            AttributionCounters::count(&ATTRIBUTION.lifecycle_events_lost);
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

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 1,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            remote_port: 443,
            sharer: 0,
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

    /// A queue this thread drains, which merges no bytes.
    fn ordered(data_capacity: usize, control_capacity: usize) -> (EventSink, OrderedIngress) {
        EventSink::ordered(data_capacity, control_capacity, 0, Arc::default())
    }

    /// `sent` bytes `pid` sent at `timestamp` on the flow from local port `port`.
    fn bytes_of(pid: u32, port: u16, sent: u64, timestamp: u64) -> BackendEvent {
        BackendEvent::Bytes {
            key: FlowKey {
                local_port: port,
                ..sample_key()
            },
            pid,
            unknown: None,
            delta: ByteDelta { sent, received: 0 },
            timestamp,
            cookie: None,
            start_key: 0,
        }
    }

    /// Bytes that find their class full are merged by flow and owner, and come where the
    /// first of them stood: before the close queued after it, and before later bytes.
    #[test]
    fn bytes_without_room_are_merged_in_their_place() {
        let (sink, mut ingress) = EventSink::ordered(1, 2, 2, Arc::default());
        assert!(sink.emit(bytes_of(1, 1, 5, 1)));
        assert!(sink.emit(bytes_of(1, 1, 10, 2)), "spilled");
        assert!(sink.emit(sample_closed(3)));
        assert!(sink.emit(bytes_of(1, 1, 20, 4)), "merged");
        assert!(sink.emit(bytes_of(2, 1, 7, 5)), "another owner's");
        assert!(!sink.emit(bytes_of(1, 9, 1, 6)), "a third has no room");
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);

        assert_eq!(ingress.try_recv(), Some(bytes_of(1, 1, 5, 1)));
        assert!(sink.emit(bytes_of(1, 1, 3, 7)), "its slot is free again");
        let mut merged = [ingress.try_recv(), ingress.try_recv()];
        merged.sort_by_key(|event| matches!(event, Some(BackendEvent::Bytes { pid: 2, .. })));
        assert_eq!(
            merged,
            [Some(bytes_of(1, 1, 30, 2)), Some(bytes_of(2, 1, 7, 5))]
        );
        assert_eq!(ingress.try_recv(), Some(sample_closed(3)));
        assert_eq!(ingress.try_recv(), Some(bytes_of(1, 1, 3, 7)));
        assert_eq!(ingress.try_recv(), None);

        assert!(sink.emit(bytes_of(1, 1, 1, 8)));
        assert!(sink.emit(bytes_of(1, 1, 2, 9)), "spilled anew");
        assert_eq!(ingress.try_recv(), Some(bytes_of(1, 1, 1, 8)));
        assert!(ingress.has_pending());
        assert_eq!(ingress.try_recv(), Some(bytes_of(1, 1, 2, 9)));
        assert!(!ingress.has_pending());
    }

    /// However far the producers outrun the consumer, every byte reaches it.
    #[test]
    fn producers_that_outrun_the_consumer_lose_no_bytes() {
        const PRODUCERS: u32 = 4;
        const PER_PRODUCER: u64 = 50_000;
        let (sink, mut ingress) = EventSink::ordered(16, 1, 8, Arc::default());
        let mut producers: Vec<_> = (0..PRODUCERS)
            .map(|pid| {
                let sink = sink.clone();
                thread::spawn(move || {
                    for timestamp in 0..PER_PRODUCER {
                        assert!(sink.emit(bytes_of(pid, 1, 1, timestamp)));
                    }
                })
            })
            .collect();
        let mut sent = [0; PRODUCERS as usize];
        while !producers.is_empty() || ingress.has_pending() {
            while let Some(BackendEvent::Bytes { pid, delta, .. }) = ingress.try_recv() {
                sent[pid as usize] += delta.sent;
            }
            producers.retain(|producer| !producer.is_finished());
        }
        assert_eq!(sent, [PER_PRODUCER; PRODUCERS as usize]);
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 0);
    }

    /// Only bytes can be merged: a DNS answer that finds the data class full is dropped.
    #[test]
    fn other_data_without_room_is_dropped() {
        let (sink, _ingress) = EventSink::ordered(1, 1, 1, Arc::default());
        assert!(sink.emit(sample_bytes(1)));
        assert!(!sink.emit(BackendEvent::DnsResolved {
            pid: 1,
            query: "example.com".to_owned(),
            answers: Vec::new(),
            ttl_ms: 1,
            timestamp: 2,
        }));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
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
        let (sink, mut ingress) = ordered(1, 1);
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

    /// What names a flow's owner apart from the flow is said once, so a burst of bytes that
    /// fills its own class leaves room for it, and the loss of any of it is told.
    #[test]
    fn what_names_an_owner_is_admitted_while_the_data_class_is_full() {
        for names_an_owner in [
            BackendEvent::OwnerKeyed {
                key: sample_key(),
                pid: 42,
                start_key: 7,
                timestamp: 3,
            },
            BackendEvent::UdpBound {
                local_addr: sample_key().local_addr,
                local_port: 1,
                pid: 42,
                start_key: 7,
                timestamp: 3,
            },
            BackendEvent::StartKeys { expected: true },
        ] {
            let (sink, mut ingress) = ordered(1, 1);
            assert!(sink.emit(sample_bytes(1)));
            assert!(!sink.emit(sample_bytes(2)), "the data class is full");
            assert!(sink.emit(names_an_owner.clone()));
            assert_eq!(sink.lifecycle_dropped(), 0);
            assert!(!sink.emit(names_an_owner.clone()), "its class is full");
            assert_eq!(sink.lifecycle_dropped(), 1, "{names_an_owner:?}");
            assert_eq!(ingress.try_recv(), Some(sample_bytes(1)));
            assert_eq!(ingress.try_recv(), Some(names_an_owner));
        }
    }

    #[test]
    fn a_received_event_frees_its_class_slot() {
        let (sink, mut ingress) = ordered(1, 1);
        assert!(sink.emit(sample_bytes(1)));
        assert!(!sink.emit(sample_bytes(2)));
        assert!(ingress.try_recv().is_some());
        assert!(sink.emit(sample_bytes(3)), "the slot is free again");
    }

    #[test]
    fn ordered_ingress_preserves_cross_class_admission_order() {
        let (sink, mut ingress) = ordered(2, 1);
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
        let (sink, mut ingress) = ordered(capacity, 1);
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
        let (sink, mut ingress) = ordered(8, 8);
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
        let (sink, mut ingress) = ordered(8, 8);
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

    /// Events that come while the consumer lets them gather do not wake it, until they start
    /// to fill either class: a burst then finds it at work.
    #[test]
    fn gathering_ends_early_only_when_the_queue_starts_to_fill() {
        let gather_while_emitting = |events: Vec<BackendEvent>, time| {
            let (sink, ingress) = ordered(8, 8);
            let producer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(50));
                for event in events {
                    assert!(sink.emit(event));
                }
            });
            let began = Instant::now();
            ingress.gather(time);
            producer.join().expect("producer");
            began.elapsed()
        };
        let time = Duration::from_millis(300);
        assert!(gather_while_emitting(vec![sample_bytes(1), sample_closed(2)], time) >= time);
        for event in [sample_bytes(1), sample_closed(1)] {
            let time = Duration::from_secs(5);
            assert!(gather_while_emitting(vec![event; 3], time) < Duration::from_secs(1));
        }
    }

    #[test]
    fn a_consumer_with_an_event_queued_does_not_park() {
        let (sink, mut ingress) = ordered(8, 8);
        assert!(sink.emit(sample_bytes(1)));
        // Takes the token the emit left, so only the queued event can end the wait at once.
        thread::park_timeout(Duration::ZERO);
        let waited = Instant::now();
        ingress.wait(Duration::from_secs(5));
        assert!(waited.elapsed() < Duration::from_secs(1));
        assert!(ingress.try_recv().is_some());
    }

    /// A lifecycle event the queue had no room for is counted apart, for every sink of the
    /// queue; a byte count is not, nor is what a revoked run sent.
    #[test]
    fn lifecycle_events_without_room_are_counted_apart() {
        let (sink, _ingress) = ordered(1, 1);
        let (scoped, gate) = sink.revocable();
        assert!(sink.emit(sample_bytes(1)));
        assert!(sink.emit(sample_closed(2)));
        assert!(!sink.emit(sample_bytes(3)));
        assert!(!scoped.emit(sample_closed(4)));
        gate.revoke();
        assert!(!scoped.emit(sample_closed(5)));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 3);
        assert_eq!(sink.lifecycle_dropped(), 1);
        assert_eq!(scoped.lifecycle_dropped(), 1, "clones share the count");
    }

    /// An event that waits for room is admitted once the consumer takes what filled its
    /// class, and counts as nothing lost.
    #[test]
    fn an_event_that_waits_for_room_is_admitted_once_there_is_some() {
        let (sink, mut ingress) = ordered(1, 1);
        assert!(sink.emit(sample_closed(1)));
        let consumer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            let first = ingress.try_recv();
            (first, ingress)
        });
        assert!(sink.emit_until_admitted(sample_closed(2), &StopFlag::new()));
        let (first, mut ingress) = consumer.join().expect("consumer");
        assert!(matches!(
            first,
            Some(BackendEvent::Closed { timestamp: 1, .. })
        ));
        assert!(matches!(
            ingress.try_recv(),
            Some(BackendEvent::Closed { timestamp: 2, .. })
        ));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(sink.lifecycle_dropped(), 0);
    }

    /// Waiting for room ends, with the event counted lost once, when stop is requested, and
    /// at once when the run is revoked.
    #[test]
    fn waiting_for_room_ends_on_stop_and_at_once_when_revoked() {
        let (sink, _ingress) = ordered(1, 1);
        assert!(sink.emit(sample_closed(1)));
        let stop = StopFlag::new();
        let (report, outcome) = sync_channel(1);
        let emitter = {
            let (sink, stop) = (sink.clone(), stop.clone());
            thread::spawn(move || {
                let admitted = sink.emit_until_admitted(sample_closed(2), &stop);
                report.send(admitted).expect("the test waits");
            })
        };
        thread::sleep(Duration::from_millis(50));
        stop.stop();
        let admitted = outcome
            .recv_timeout(Duration::from_secs(5))
            .expect("stop must end the wait");
        assert!(!admitted);
        emitter.join().expect("emitter");
        assert_eq!(sink.lifecycle_dropped(), 1);

        let (scoped, gate) = sink.revocable();
        gate.revoke();
        let waited = Instant::now();
        assert!(!scoped.emit_until_admitted(sample_closed(3), &StopFlag::new()));
        assert!(waited.elapsed() < Duration::from_secs(1));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 2);
        assert_eq!(sink.lifecycle_dropped(), 1);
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
