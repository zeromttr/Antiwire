//! Lifetime and timestamp conversion for native endpoint ownership sources.

use netmetrics_core::endpoint_owner::{EndpointOwnerFeed, SocketClaim, publish, withdraw};
use netmetrics_core::{FlowKey, LocalEndpoint};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Publishes one native reader and removes it on every exit path.
#[derive(Debug)]
pub struct EndpointOwnerSource {
    feed: Arc<EndpointOwnerFeed>,
}

impl Default for EndpointOwnerSource {
    fn default() -> Self {
        Self::publishing(EndpointOwnerFeed::default())
    }
}

impl EndpointOwnerSource {
    fn publishing(feed: EndpointOwnerFeed) -> Self {
        let feed = Arc::new(feed);
        publish(&feed);
        Self { feed }
    }

    /// Publishes the reader of the ring buffer `ring`. A lookup then takes the
    /// ring being empty, once the reader waits, as proof every owner from
    /// before the query is recorded, rather than how long the reader has
    /// waited: a reader slow to wake for an event in the ring has not caught up.
    #[cfg(target_os = "linux")]
    pub fn reading(ring: std::os::fd::OwnedFd) -> Self {
        use std::os::fd::AsFd;
        Self::publishing(
            EndpointOwnerFeed::default().with_backlog(move || crate::poll::has_data(ring.as_fd())),
        )
    }

    /// Call before reading or processing a batch of native events.
    pub fn processing(&self) {
        self.feed.processing();
    }

    /// Call only after draining the native buffer, before waiting for more data.
    pub fn drained(&self) {
        self.feed.receiving(Instant::now());
    }

    /// Records an owner at the native event time, before any slow enrichment.
    ///
    /// Events must arrive in time order, since each one is also proof of
    /// progress; use [`Self::observe`] for any that may not. PID 0 names no
    /// process, so it advances progress without replacing a known owner.
    /// `cookie` is the socket's, where the source has one.
    pub fn record(&self, key: FlowKey, pid: u32, cookie: Option<u64>, event_at: Instant) {
        let established = (pid != 0).then(|| claim(key, pid, cookie));
        self.feed.received(event_at, established, Instant::now());
    }

    /// Adds an owner to history from an event that may arrive out of time
    /// order. It never lets a lookup stop waiting. PID 0 is ignored.
    pub fn observe(&self, key: FlowKey, pid: u32, cookie: Option<u64>, event_at: Instant) {
        if pid != 0 {
            self.feed
                .observed(event_at, claim(key, pid, cookie), Instant::now());
        }
    }

    /// Records that the socket of `pid` and `cookie` on `key`'s local endpoint
    /// closed at `event_at`, which ends that socket's claim to it. It may
    /// arrive out of time order.
    pub fn closed(&self, key: FlowKey, pid: u32, cookie: Option<u64>, event_at: Instant) {
        self.feed
            .ended(event_at, claim(key, pid, cookie), Instant::now());
    }
}

impl Drop for EndpointOwnerSource {
    fn drop(&mut self) {
        withdraw(&self.feed);
    }
}

/// The claim of the socket `pid` and `cookie` name to `key`'s local endpoint.
fn claim(key: FlowKey, pid: u32, cookie: Option<u64>) -> SocketClaim {
    SocketClaim {
        protocol: key.protocol,
        endpoint: local_endpoint(key),
        pid,
        cookie,
        start_key: 0,
    }
}

fn local_endpoint(key: FlowKey) -> LocalEndpoint {
    LocalEndpoint {
        address: key.local_addr,
        port: key.local_port,
    }
}

/// Lookups read one process-wide source, so the tests in this crate that publish one take
/// turns.
#[cfg(test)]
pub(crate) fn take_publishing_turn() -> std::sync::MutexGuard<'static, ()> {
    static PUBLISHING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    PUBLISHING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Maps a native timestamp to the monotonic lookup clock using a nearby sample:
/// `sampled` is the native clock's reading at `now`. Future or invalid timestamps do
/// not establish historical ownership.
fn instant_from_sample(timestamp: Duration, sampled: Duration, now: Instant) -> Option<Instant> {
    if timestamp.is_zero() {
        return None;
    }
    now.checked_sub(sampled.checked_sub(timestamp)?)
}

/// How many times [`ClockSample`] reads the clocks, at most, for a narrow bracket.
const BRACKET_TRIES: usize = 3;
/// A bracket narrow enough to keep: a few clock reads, with no preemption between them.
const NARROW_BRACKET: Duration = Duration::from_micros(20);

/// The clock a native timestamp is on and the lookup clock, read together, so that a
/// native time from no later than the reading maps onto the lookup clock. The native
/// clock is `CLOCK_MONOTONIC` for Linux eBPF records, which `bpf_ktime_get_ns` reads, and
/// Unix time for captured packets, which the kernel stamps on Linux and BPF on macOS, and
/// on Windows, whose ETW sessions keep a clock of their own that is paired with both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSample {
    pub(crate) sampled: Duration,
    pub(crate) now: Instant,
}

impl ClockSample {
    /// Reads `CLOCK_MONOTONIC` and the lookup clock, or `None` when `CLOCK_MONOTONIC`
    /// cannot be read.
    #[cfg(target_os = "linux")]
    pub fn monotonic() -> Option<Self> {
        Self::paired_with(monotonic_now)
    }

    /// Reads the Unix time and the lookup clock, or `None` when the system clock is
    /// before the Unix epoch.
    ///
    /// The Unix time can be set. A time stamped before the clock was set back looks later
    /// than this reading, and maps to nothing: [`Self::event_time`] returns `None`, and a
    /// caller then uses the time it read the event instead. One stamped before the clock
    /// was set forward maps that much earlier than it was.
    pub fn realtime() -> Option<Self> {
        Self::paired_with(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
        })
    }

    /// Pairs `read`, a reading of the native clock, with the lookup clock. The two cannot
    /// be read at once, and a thread can be preempted between them, so `read` runs between
    /// two readings of the lookup clock and is paired with their middle: a time mapped
    /// through the sample is off by at most half that bracket, either way, rather than
    /// always earlier by the whole of it. Of up to [`BRACKET_TRIES`] tries the narrowest is
    /// kept, and one within [`NARROW_BRACKET`] ends them.
    pub(crate) fn paired_with(read: impl Fn() -> Option<Duration>) -> Option<Self> {
        let mut narrowest: Option<(Duration, Self)> = None;
        for _ in 0..BRACKET_TRIES {
            let before = Instant::now();
            let sampled = read()?;
            let width = before.elapsed();
            let sample = Self {
                sampled,
                now: before + width / 2,
            };
            if narrowest.is_none_or(|(narrowest, _)| width < narrowest) {
                narrowest = Some((width, sample));
            }
            if width <= NARROW_BRACKET {
                break;
            }
        }
        narrowest.map(|(_, sample)| sample)
    }

    /// Whether the kernel time `nanos` is no later than this reading.
    #[cfg(target_os = "linux")]
    pub fn covers(&self, nanos: u64) -> bool {
        Duration::from_nanos(nanos) <= self.sampled
    }

    /// The native time `timestamp` on the lookup clock: `None` for zero, or for a time
    /// after this reading.
    pub fn event_time(&self, timestamp: Duration) -> Option<Instant> {
        instant_from_sample(timestamp, self.sampled, self.now)
    }

    /// What the native clock reads at `at`, as this reading gives it: what it read then, or
    /// will read, were it not set in between.
    #[cfg(windows)]
    pub fn reading_at(&self, at: Instant) -> Duration {
        match at.checked_duration_since(self.now) {
            Some(later) => self.sampled.saturating_add(later),
            None => self.sampled.saturating_sub(self.now.duration_since(at)),
        }
    }
}

/// Reads `CLOCK_MONOTONIC`, the clock `bpf_ktime_get_ns` reads (`bpf-helpers(7)`), or
/// `None` when the call fails.
#[cfg(target_os = "linux")]
pub fn monotonic_now() -> Option<Duration> {
    clock_now(libc::CLOCK_MONOTONIC)
}

/// Reads the system clock `clock`, or `None` when the call fails.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[expect(unsafe_code, reason = "calls clock_gettime(2)")]
pub(crate) fn clock_now(clock: libc::clockid_t) -> Option<Duration> {
    let mut sample = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime(2), clock_gettime(3) on macOS, writes one timespec through its
    // pointer and returns 0 on success, -1 on failure; `sample` is a writable timespec for
    // the duration of the call.
    if unsafe { libc::clock_gettime(clock, sample.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the call returned 0, so it initialized the complete timespec.
    let sample = unsafe { sample.assume_init() };
    Some(Duration::new(
        u64::try_from(sample.tv_sec).ok()?,
        u32::try_from(sample.tv_nsec).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A native clock read that takes a while, as one does when the thread is preempted
    /// in it, is paired with the middle of that while on the lookup clock, not its start:
    /// a time mapped through the sample is then off by at most half of it, either way.
    #[test]
    fn a_slow_clock_read_is_paired_with_the_middle_of_its_bracket() {
        const READ: Duration = Duration::from_millis(20);
        let start = Instant::now();
        let sample = ClockSample::paired_with(|| {
            std::thread::sleep(READ);
            Some(Duration::from_secs(100))
        })
        .expect("a sample");
        let end = Instant::now();
        let paired = sample
            .event_time(Duration::from_secs(100))
            .expect("the sampled time");
        let middle_of_some_read = |at: Instant| {
            // Of the tries, the narrowest read is kept: it began after `start` and ended
            // before `end`, and is at least READ long.
            at >= start + READ / 2 && at + READ / 2 <= end
        };
        assert!(
            middle_of_some_read(paired),
            "paired {:?} after the start, {:?} before the end",
            paired.duration_since(start),
            end.duration_since(paired)
        );
    }

    #[test]
    fn delayed_events_keep_capture_time_and_invalid_times_are_rejected() {
        let now = Instant::now();
        let sample = Duration::from_secs(100);
        assert_eq!(
            instant_from_sample(Duration::from_secs(98), sample, now),
            now.checked_sub(Duration::from_secs(2))
        );
        assert_eq!(
            instant_from_sample(sample + Duration::from_nanos(1), sample, now),
            None
        );
        assert_eq!(instant_from_sample(Duration::ZERO, sample, now), None);
    }

    #[cfg(windows)]
    #[test]
    fn a_reading_gives_the_native_time_of_moments_before_and_after_it() {
        let now = Instant::now();
        let sample = ClockSample {
            sampled: Duration::from_secs(100),
            now,
        };
        let second = Duration::from_secs(1);
        assert_eq!(sample.reading_at(now), Duration::from_secs(100));
        assert_eq!(sample.reading_at(now + second), Duration::from_secs(101));
        let before = now.checked_sub(second).expect("an earlier instant");
        assert_eq!(sample.reading_at(before), Duration::from_secs(99));
    }

    /// PKTAP and kernel-context records can lack a PID. That is no evidence
    /// the socket changed hands, so the known owner must still answer.
    #[test]
    fn an_event_without_a_pid_keeps_the_known_owner() {
        let _turn = take_publishing_turn();
        let source = EndpointOwnerSource::default();
        let key = FlowKey {
            protocol: netmetrics_core::Protocol::Udp,
            local_addr: "127.0.0.1".parse().unwrap(),
            local_port: 50_000,
            remote_addr: "127.0.0.1".parse().unwrap(),
            remote_port: 53,
            sharer: 0,
        };
        let now = Instant::now();
        let first = now.checked_sub(Duration::from_millis(20)).unwrap();
        let later = now.checked_sub(Duration::from_millis(10)).unwrap();
        source.record(key, 42, None, first);
        source.record(key, 0, None, later);
        source.observe(key, 0, None, later);
        source.drained();
        assert_eq!(
            netmetrics_core::endpoint_owner::endpoint_owner_at(
                key.protocol,
                local_endpoint(key),
                now,
                Duration::from_secs(1),
            ),
            netmetrics_core::EndpointOwner::Resolved(42)
        );
    }
}
