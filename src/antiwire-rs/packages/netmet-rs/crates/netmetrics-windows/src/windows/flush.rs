//! Delivers a side session's events ahead of its flush timer.
//!
//! ETW hands a real-time consumer a buffer when it fills or when the session's
//! flush timer fires, and that timer cannot be set below one second. The
//! DNS-Client and process sessions carry few events, so they nearly always wait
//! out the timer:
//!
//! - A connection is open before the DNS-Client event naming the process that
//!   asked for its address has arrived, and it is named from weaker evidence. A
//!   caller that has just answered the query the event describes asks for a
//!   flush with [`request_dns_event_flush`].
//! - A new flow arrives before the start of the process that opened it. The
//!   collector holds the flow, and asks for a flush with
//!   [`request_process_event_flush`] so the start arrives sooner, or the word
//!   that there is none: a marker ([`super::marker`]) goes before that flush.
//!
//! Requests are served by one thread per running trace, so asking never blocks,
//! and requests close together share a flush.

use super::session::{RunningTrace, control_session};
use ferrisetw::trace::UserTrace;
use netmetrics_core::DnsFlushStats;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_CONTROL_FLUSH;

/// How long a request waits before its flush. What the request is about has
/// to be logged first, by the DNS Client service or the kernel; a flush that
/// ran first would deliver nothing and leave it to the timer. Requests in this
/// window share the flush, which also bounds the flush rate.
pub(super) const FLUSH_DELAY: Duration = Duration::from_millis(25);

/// Requests made, and how the flushes went, for one kind of session.
#[derive(Debug)]
struct FlushCounts {
    requests: AtomicU64,
    flushes: AtomicU64,
    failures: AtomicU64,
}

/// The sessions of one kind that flush on request: one for each collector in
/// this process.
#[derive(Debug)]
pub(super) struct FlushTarget {
    active: Mutex<Vec<Arc<Shared>>>,
    /// Optional request and outcome counters.
    counts: Option<&'static FlushCounts>,
    thread_name: &'static str,
}

static DNS_COUNTS: FlushCounts = FlushCounts {
    requests: AtomicU64::new(0),
    flushes: AtomicU64::new(0),
    failures: AtomicU64::new(0),
};

/// The running DNS-Client traces.
pub(super) static DNS_EVENTS: FlushTarget = FlushTarget {
    active: Mutex::new(Vec::new()),
    counts: Some(&DNS_COUNTS),
    thread_name: "netmetrics-etw-dns-flush",
};

/// The running process traces.
pub(super) static PROCESS_EVENTS: FlushTarget = FlushTarget {
    active: Mutex::new(Vec::new()),
    counts: None,
    thread_name: "netmetrics-etw-process-flush",
};

/// The running TCPIP traces.
pub(super) static TCPIP_EVENTS: FlushTarget = FlushTarget {
    active: Mutex::new(Vec::new()),
    counts: None,
    thread_name: "netmetrics-etw-tcpip-flush",
};

impl FlushTarget {
    fn active(&self) -> MutexGuard<'_, Vec<Arc<Shared>>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks every running trace of this kind to flush. Returns at once; the
    /// flushes run on other threads shortly after. Does nothing when no trace of
    /// this kind is running.
    pub(super) fn request(&self) {
        // Clone out of the registry so a request never holds it while signalling.
        let flushers = self.active().clone();
        if flushers.is_empty() {
            return;
        }
        if let Some(counts) = self.counts {
            counts.requests.fetch_add(1, Ordering::Relaxed);
        }
        for shared in flushers {
            shared.request();
        }
    }

    fn flushed(&self, succeeded: bool) {
        if let Some(counts) = self.counts {
            let counter = if succeeded {
                &counts.flushes
            } else {
                &counts.failures
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Asks for the DNS-Client events logged so far to be delivered now instead
/// of on the session's flush timer, by every running DNS trace. Returns at
/// once; the flushes run on other threads shortly after. Does nothing when no
/// DNS trace is running.
pub fn request_dns_event_flush() {
    DNS_EVENTS.request();
}

/// Asks for the process starts and stops logged so far to be delivered now
/// instead of on the session's flush timer, by every running process trace,
/// followed by its word of how far it has come, though there were none.
/// Returns at once, like [`request_dns_event_flush`].
pub fn request_process_event_flush() {
    PROCESS_EVENTS.request();
}

/// Asks for the socket owners TCPIP logged so far (its connects, accepts and UDP binds) to
/// be delivered now instead of on the session's flush timer, by every running TCPIP trace.
/// Returns at once, like [`request_dns_event_flush`].
pub fn request_tcpip_event_flush() {
    TCPIP_EVENTS.request();
}

/// Cumulative flush requests and their outcomes since the process started.
#[must_use]
pub fn dns_event_flush_stats() -> DnsFlushStats {
    DnsFlushStats {
        requests: DNS_COUNTS.requests.load(Ordering::Relaxed),
        flushes: DNS_COUNTS.flushes.load(Ordering::Relaxed),
        failures: DNS_COUNTS.failures.load(Ordering::Relaxed),
    }
}

#[derive(Debug, Default)]
struct State {
    requested: bool,
    stopped: bool,
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn request(&self) {
        self.lock().requested = true;
        self.wake.notify_one();
    }

    /// Serves requests until stopped. `flush` reports whether it succeeded.
    fn run(&self, target: &FlushTarget, delay: Duration, mut flush: impl FnMut() -> bool) {
        let mut state = self.lock();
        loop {
            while !state.requested && !state.stopped {
                state = self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            // Wait out the delay even though later requests wake the thread.
            let flush_at = Instant::now().checked_add(delay);
            loop {
                if state.stopped {
                    return;
                }
                let left = flush_at.map_or(Duration::ZERO, |at| {
                    at.saturating_duration_since(Instant::now())
                });
                if left.is_zero() {
                    break;
                }
                state = self
                    .wake
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            state.requested = false;
            drop(state);
            target.flushed(flush());
            state = self.lock();
        }
    }
}

pub(super) fn flush_session(session: &str) -> bool {
    control_session(session, EVENT_TRACE_CONTROL_FLUSH) == 0
}

/// A running side trace and the thread that flushes it on request. Dropping it stops both.
pub(super) struct FlushedTrace {
    // Declared before `trace` so it stops flushing before the session it names is stopped.
    _flusher: Option<SessionFlusher>,
    pub(super) trace: RunningTrace<UserTrace>,
}

impl FlushedTrace {
    /// `trace`, the session named `name`, flushed when `target` is asked to.
    pub(super) fn new(
        trace: RunningTrace<UserTrace>,
        name: &str,
        target: &'static FlushTarget,
    ) -> Self {
        Self::with_flusher(trace, SessionFlusher::start(name, target))
    }

    pub(super) fn with_flusher(
        trace: RunningTrace<UserTrace>,
        flusher: Option<SessionFlusher>,
    ) -> Self {
        Self {
            _flusher: flusher,
            trace,
        }
    }
}

/// Flushes one trace session on request. Dropping it stops the thread.
#[derive(Debug)]
pub(super) struct SessionFlusher {
    target: &'static FlushTarget,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl SessionFlusher {
    /// Starts flushing the session named `session` on request, and adds it to
    /// the flushers a request to `target` reaches.
    ///
    /// `None` when the thread cannot be started. Events then arrive on the
    /// session's timer, as they did before, so the trace is still worth running.
    pub(super) fn start(session: &str, target: &'static FlushTarget) -> Option<Self> {
        let session = session.to_owned();
        Self::register(target, FLUSH_DELAY, move || flush_session(&session))
    }

    pub(super) fn register(
        target: &'static FlushTarget,
        delay: Duration,
        flush: impl FnMut() -> bool + Send + 'static,
    ) -> Option<Self> {
        let flusher = Self::spawn(target, delay, flush)?;
        target.active().push(Arc::clone(&flusher.shared));
        Some(flusher)
    }

    fn spawn(
        target: &'static FlushTarget,
        delay: Duration,
        flush: impl FnMut() -> bool + Send + 'static,
    ) -> Option<Self> {
        let shared = Arc::new(Shared::default());
        let worker = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name(target.thread_name.to_owned())
            .spawn(move || worker.run(target, delay, flush))
            .ok()?;
        Some(Self {
            target,
            shared,
            thread: Some(thread),
        })
    }
}

impl Drop for SessionFlusher {
    fn drop(&mut self) {
        self.target
            .active()
            .retain(|shared| !Arc::ptr_eq(shared, &self.shared));
        self.shared.lock().stopped = true;
        self.shared.wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const DELAY: Duration = Duration::from_millis(40);

    fn counting_flusher(target: &'static FlushTarget) -> (SessionFlusher, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        let flusher = SessionFlusher::spawn(target, DELAY, move || {
            counted.fetch_add(1, Ordering::SeqCst);
            true
        })
        .expect("flush thread");
        (flusher, count)
    }

    fn wait_for(count: &AtomicUsize, wanted: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while count.load(Ordering::SeqCst) < wanted {
            assert!(Instant::now() < deadline, "no flush within ten seconds");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn requests_close_together_share_one_flush_after_the_delay() {
        let (flusher, count) = counting_flusher(&DNS_EVENTS);
        let asked = Instant::now();
        for _ in 0..50 {
            flusher.shared.request();
        }
        wait_for(&count, 1);
        assert!(
            asked.elapsed() >= DELAY,
            "the flush must leave the events time to be logged"
        );
        // Long enough for a second flush, had the burst queued one.
        std::thread::sleep(DELAY * 4);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_request_after_a_flush_gets_its_own() {
        let (flusher, count) = counting_flusher(&DNS_EVENTS);
        flusher.shared.request();
        wait_for(&count, 1);
        flusher.shared.request();
        wait_for(&count, 2);
    }

    #[test]
    fn nothing_is_flushed_unasked_and_dropping_stops_a_waiting_flush() {
        let (flusher, count) = counting_flusher(&DNS_EVENTS);
        std::thread::sleep(DELAY * 2);
        assert_eq!(count.load(Ordering::SeqCst), 0);

        let count_after_drop = {
            let flusher = SessionFlusher::spawn(&DNS_EVENTS, Duration::from_secs(3_600), {
                let count = Arc::clone(&count);
                move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    true
                }
            })
            .expect("flush thread");
            flusher.shared.request();
            // Dropping joins the thread, which is inside its hour-long delay.
            drop(flusher);
            count.load(Ordering::SeqCst)
        };
        assert_eq!(count_after_drop, 0);
        drop(flusher);
    }

    /// ETW accepts the flush request as formed: the only thing wrong with it
    /// is that no session has this name, or that the caller may not control
    /// sessions. The `ControlTraceW` page documents both and does not say which
    /// is checked first
    /// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-controltracew>).
    /// Success, and the errors that mean the query was built wrongly
    /// (`ERROR_INVALID_PARAMETER`, `ERROR_BAD_LENGTH`), fail this test.
    #[test]
    fn flushing_a_session_that_does_not_exist_is_refused_for_one_of_two_documented_reasons() {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_WMI_INSTANCE_NOT_FOUND};

        let status = control_session("netmetrics-test-no-such-session", EVENT_TRACE_CONTROL_FLUSH);
        assert!(
            [ERROR_WMI_INSTANCE_NOT_FOUND.0, ERROR_ACCESS_DENIED.0].contains(&status),
            "flushing a session that does not exist returned {status}"
        );
    }

    /// What `TEST_EVENTS` counts, apart from the DNS-Client sessions' counts.
    static TEST_COUNTS: FlushCounts = FlushCounts {
        requests: AtomicU64::new(0),
        flushes: AtomicU64::new(0),
        failures: AtomicU64::new(0),
    };

    /// Targets only the test below registers with, unlike the DNS and process targets,
    /// with which the sessions of the elevated tests running beside it register too.
    static TEST_EVENTS: FlushTarget = FlushTarget {
        active: Mutex::new(Vec::new()),
        counts: Some(&TEST_COUNTS),
        thread_name: "netmetrics-test-flush",
    };
    static OTHER_TEST_EVENTS: FlushTarget = FlushTarget {
        active: Mutex::new(Vec::new()),
        counts: None,
        thread_name: "netmetrics-test-other-flush",
    };

    /// A counting flusher, registered with `target` as a running trace's flusher is.
    fn registered(target: &'static FlushTarget) -> (SessionFlusher, Arc<AtomicUsize>) {
        let (flusher, count) = counting_flusher(target);
        target.active().push(Arc::clone(&flusher.shared));
        (flusher, count)
    }

    /// Whether `flusher` is among those a request to its target reaches.
    fn is_registered(flusher: &Arc<Shared>, target: &FlushTarget) -> bool {
        target
            .active()
            .iter()
            .any(|registered| Arc::ptr_eq(registered, flusher))
    }

    /// A request reaches every running flusher of its target, and only those, and is
    /// counted only while one is running.
    #[test]
    fn a_request_reaches_every_running_flusher_of_its_target_and_none_once_they_stop() {
        let (first, first_count) = registered(&TEST_EVENTS);
        let (second, second_count) = registered(&TEST_EVENTS);
        let (other, other_count) = registered(&OTHER_TEST_EVENTS);

        OTHER_TEST_EVENTS.request();
        wait_for(&other_count, 1);
        std::thread::sleep(DELAY * 2);
        assert_eq!(first_count.load(Ordering::SeqCst), 0, "a flusher ran");
        assert_eq!(second_count.load(Ordering::SeqCst), 0, "a flusher ran");

        TEST_EVENTS.request();
        wait_for(&first_count, 1);
        wait_for(&second_count, 1);
        assert_eq!(TEST_COUNTS.requests.load(Ordering::Relaxed), 1);
        std::thread::sleep(DELAY * 2);
        assert_eq!(
            other_count.load(Ordering::SeqCst),
            1,
            "the other flusher ran"
        );
        drop(other);
        assert!(OTHER_TEST_EVENTS.active().is_empty());

        let second_shared = Arc::clone(&second.shared);
        drop(first);
        assert_eq!(
            TEST_EVENTS.active().len(),
            1,
            "the other flusher stays registered"
        );
        assert!(is_registered(&second_shared, &TEST_EVENTS));
        TEST_EVENTS.request();
        wait_for(&second_count, 2);

        drop(second);
        assert!(TEST_EVENTS.active().is_empty());
        TEST_EVENTS.request();
        assert_eq!(
            TEST_COUNTS.requests.load(Ordering::Relaxed),
            2,
            "a request with no trace running is not counted"
        );
    }

    /// Each public request reaches the flushers of its own kind of session, and dropping
    /// one takes it out of them. Running elevated tests register their own sessions too,
    /// and ask for flushes of their own, so this checks only its own flushers.
    #[test]
    fn each_kind_of_request_reaches_the_flushers_of_its_sessions() {
        let (dns, dns_count) = registered(&DNS_EVENTS);
        let (process, process_count) = registered(&PROCESS_EVENTS);
        let (tcpip, tcpip_count) = registered(&TCPIP_EVENTS);
        let dns_shared = Arc::clone(&dns.shared);
        let process_shared = Arc::clone(&process.shared);
        let tcpip_shared = Arc::clone(&tcpip.shared);

        let requests = dns_event_flush_stats().requests;
        request_dns_event_flush();
        wait_for(&dns_count, 1);
        assert!(dns_event_flush_stats().requests > requests);
        request_process_event_flush();
        wait_for(&process_count, 1);
        request_tcpip_event_flush();
        wait_for(&tcpip_count, 1);

        drop(dns);
        drop(process);
        drop(tcpip);
        assert!(!is_registered(&dns_shared, &DNS_EVENTS));
        assert!(!is_registered(&process_shared, &PROCESS_EVENTS));
        assert!(!is_registered(&tcpip_shared, &TCPIP_EVENTS));
    }
}
