//! Delivers the session's events ahead of its flush timer.
//!
//! ETW hands a real-time consumer a buffer when it fills or when the session's
//! flush timer fires, and that timer cannot be set below one second. Two kinds of
//! caller cannot wait it out:
//!
//! - One that has just answered a DNS query, and waits for the DNS-Client event that
//!   names the process that asked. It asks with [`request_dns_event_flush`]. The
//!   connection the answer leads to is logged after that event, so it is never read
//!   first, and when it opens within [`DNS_DELAY`] the same flush delivers it.
//! - One that looks up which process a local endpoint belongs to, which TCPIP's
//!   events answer. It asks with [`request_owner_flush`], and is told how far the
//!   session has come, so that a socket it finds no event of is known to have none.
//!
//! Requests are served by one thread per running session, so asking never blocks,
//! and requests of one kind close together share a flush.

use super::session::control_session;
use netmetrics_core::DnsFlushStats;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_CONTROL_FLUSH;

/// How long a DNS request waits before its flush. The DNS Client service has to log
/// the event first; a flush that ran before it would deliver nothing and leave it to
/// the timer. Requests in this window share the flush, which also bounds the flush rate.
const DNS_DELAY: Duration = Duration::from_millis(25);
/// How long an owner lookup waits before its flush: only as long as lets lookups close
/// together share it, since a client connects or binds before it sends what is looked up.
const OWNERS_DELAY: Duration = Duration::from_millis(5);

/// DNS requests made, and how their flushes went.
#[derive(Debug)]
struct FlushCounts {
    requests: AtomicU64,
    flushes: AtomicU64,
    failures: AtomicU64,
}

static DNS_COUNTS: FlushCounts = FlushCounts {
    requests: AtomicU64::new(0),
    flushes: AtomicU64::new(0),
    failures: AtomicU64::new(0),
};

/// The sessions that flush on request: one for each collector in this process.
static RUNNING: Mutex<Vec<Arc<Shared>>> = Mutex::new(Vec::new());

fn running() -> MutexGuard<'static, Vec<Arc<Shared>>> {
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Asks for the DNS-Client events logged so far to be delivered now instead
/// of on the session's flush timer, by every running session. Returns at
/// once; the flushes run on other threads shortly after. Does nothing when no
/// session is running.
pub fn request_dns_event_flush() {
    // Cloned out of the registry, so a request never holds it while signalling.
    let running = running().clone();
    if running.is_empty() {
        return;
    }
    DNS_COUNTS.requests.fetch_add(1, Ordering::Relaxed);
    for shared in running {
        shared.request_dns();
    }
}

/// Asks for the socket owners TCPIP logged so far to be delivered now instead of on the
/// session's flush timer, and for word of how far the session has come, by every running
/// session. Returns at once, like [`request_dns_event_flush`].
pub(super) fn request_owner_flush() {
    let running = running().clone();
    for shared in running {
        shared.request_owners();
    }
}

/// Cumulative DNS flush requests and their outcomes since the process started.
#[must_use]
pub fn dns_event_flush_stats() -> DnsFlushStats {
    DnsFlushStats {
        requests: DNS_COUNTS.requests.load(Ordering::Relaxed),
        flushes: DNS_COUNTS.flushes.load(Ordering::Relaxed),
        failures: DNS_COUNTS.failures.load(Ordering::Relaxed),
    }
}

/// When the flush asked for of each kind is due, if one is.
#[derive(Debug, Default)]
struct State {
    owners: Option<Instant>,
    dns: Option<Instant>,
    stopped: bool,
}

/// What a flush is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Due {
    owners: bool,
    dns: bool,
}

impl State {
    /// Takes what is due at `now`.
    fn take_due(&mut self, now: Instant) -> Due {
        let take = |at: &mut Option<Instant>| at.take_if(|at| *at <= now).is_some();
        Due {
            owners: take(&mut self.owners),
            dns: take(&mut self.dns),
        }
    }

    /// When the next flush is due.
    fn next(&self) -> Option<Instant> {
        self.owners.into_iter().chain(self.dns).min()
    }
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

    fn request_owners(&self) {
        let due = Instant::now() + OWNERS_DELAY;
        self.lock().owners.get_or_insert(due);
        self.wake.notify_one();
    }

    fn request_dns(&self) {
        let due = Instant::now() + DNS_DELAY;
        self.lock().dns.get_or_insert(due);
        self.wake.notify_one();
    }

    /// Serves requests until stopped. `flush` is told what is due, and returns whether it
    /// flushed the session. One flush serves whatever is due then, and a request it came too
    /// early for waits for its own.
    fn run(&self, mut flush: impl FnMut(Due) -> bool) {
        let mut state = self.lock();
        while !state.stopped {
            let now = Instant::now();
            let due = state.take_due(now);
            if due.owners || due.dns {
                drop(state);
                let flushed = flush(due);
                if due.dns {
                    let counter = if flushed {
                        &DNS_COUNTS.flushes
                    } else {
                        &DNS_COUNTS.failures
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                state = self.lock();
                continue;
            }
            state = match state.next() {
                Some(at) => {
                    self.wake
                        .wait_timeout(state, at.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

/// Flushes the session named `session`, and returns whether ETW did.
pub(super) fn flush_session(session: &str) -> bool {
    control_session(session, EVENT_TRACE_CONTROL_FLUSH) == 0
}

/// Flushes one session on request. Dropping it stops the thread.
#[derive(Debug)]
pub(super) struct SessionFlusher {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl SessionFlusher {
    /// Starts flushing the session named `session` on request: with [`flush_session`] for a
    /// DNS request alone, and with `flush_owners`, which returns whether it flushed the
    /// session, for an owner lookup.
    ///
    /// `None` when the thread cannot be started. Events then arrive on the session's timer
    /// alone, so the session is still worth running.
    pub(super) fn start(
        session: &str,
        mut flush_owners: impl FnMut(&str) -> bool + Send + 'static,
    ) -> Option<Self> {
        let session = session.to_owned();
        Self::serve(move |due| {
            if due.owners {
                flush_owners(&session)
            } else {
                flush_session(&session)
            }
        })
    }

    /// Serves the requests made from now on with `flush` (see [`Shared::run`]).
    fn serve(flush: impl FnMut(Due) -> bool + Send + 'static) -> Option<Self> {
        let shared = Arc::new(Shared::default());
        let worker = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("netmetrics-etw-flush".to_owned())
            .spawn(move || worker.run(flush))
            .ok()?;
        running().push(Arc::clone(&shared));
        Some(Self {
            shared,
            thread: Some(thread),
        })
    }
}

impl Drop for SessionFlusher {
    fn drop(&mut self) {
        running().retain(|shared| !Arc::ptr_eq(shared, &self.shared));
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

    const OWNERS: Due = Due {
        owners: true,
        dns: false,
    };
    const DNS: Due = Due {
        owners: false,
        dns: true,
    };

    /// A flusher that keeps what each of its flushes was for, and when it ran.
    struct Kept {
        flusher: SessionFlusher,
        flushes: Arc<Mutex<Vec<(Due, Instant)>>>,
    }

    impl Kept {
        fn start() -> Self {
            let ran = Arc::new(Mutex::new(Vec::new()));
            let kept = Arc::clone(&ran);
            let flusher = SessionFlusher::serve(move |due| {
                kept.lock().expect("kept").push((due, Instant::now()));
                true
            })
            .expect("flush thread");
            Self {
                flusher,
                flushes: ran,
            }
        }

        /// Those that were for `kind`, whatever else they were for. Other tests' requests
        /// reach every running flusher, this one too.
        fn of(&self, kind: Due) -> Vec<Instant> {
            let flushes = self.flushes.lock().expect("kept");
            flushes
                .iter()
                .filter(|(due, _)| (due.owners && kind.owners) || (due.dns && kind.dns))
                .map(|(_, at)| *at)
                .collect()
        }

        /// Waits until a flush for `kind` ran at `after` or later, and returns when it did.
        fn wait_for(&self, kind: Due, after: Instant) -> Instant {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(at) = self.of(kind).into_iter().find(|at| *at >= after) {
                    return at;
                }
                assert!(Instant::now() < deadline, "no flush within ten seconds");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// What is due is taken once, at its time and no sooner, and the earliest is waited for.
    #[test]
    fn each_kind_of_flush_is_due_once_at_its_own_time() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let nothing = Due {
            owners: false,
            dns: false,
        };
        let mut state = State {
            owners: Some(at(5)),
            dns: Some(at(25)),
            stopped: false,
        };
        assert_eq!(state.next(), Some(at(5)));
        assert_eq!(state.take_due(at(4)), nothing);
        assert_eq!(state.take_due(at(5)), OWNERS);
        assert_eq!(state.next(), Some(at(25)), "the DNS request still waits");
        assert_eq!(state.take_due(at(24)), nothing);
        state.owners = Some(at(20));
        assert_eq!(
            state.take_due(at(25)),
            Due {
                owners: true,
                dns: true,
            },
            "one flush serves both"
        );
        assert_eq!(state.next(), None);
        assert_eq!(state.take_due(at(60)), nothing);
    }

    /// Requests made while one waits share its flush, which leaves the event time to be
    /// logged, and one made after it gets its own.
    #[test]
    fn requests_close_together_share_one_flush_after_the_delay() {
        for (kind, delay) in [(DNS, DNS_DELAY), (OWNERS, OWNERS_DELAY)] {
            let shared = Shared::default();
            let request = || {
                if kind == DNS {
                    shared.request_dns();
                } else {
                    shared.request_owners();
                }
            };
            let asked = Instant::now();
            request();
            let due = shared.lock().next().expect("a flush is due");
            assert!(due >= asked + delay);
            for _ in 0..50 {
                request();
            }
            assert_eq!(shared.lock().next(), Some(due), "they share the first's");
            assert_eq!(shared.lock().take_due(due), kind);
            request();
            assert!(shared.lock().next().is_some(), "one after it gets its own");
        }
    }

    /// Dropping a flusher takes it out of those a request reaches, and stops its thread, though
    /// a flush is waiting: the thread is joined, so this would take an hour otherwise.
    #[test]
    fn dropping_stops_a_waiting_flush() {
        let kept = Kept::start();
        let shared = Arc::clone(&kept.flusher.shared);
        shared.lock().dns = Some(Instant::now() + Duration::from_secs(3_600));
        assert!(running().iter().any(|other| Arc::ptr_eq(other, &shared)));
        drop(kept.flusher);
        assert!(!running().iter().any(|other| Arc::ptr_eq(other, &shared)));
    }

    /// Each request reaches every running session, which is told what it was for, and a DNS
    /// request is counted with its flush. The flushers of other tests run beside these.
    #[test]
    fn a_request_reaches_every_running_session() {
        let sessions = [Kept::start(), Kept::start()];
        let before = dns_event_flush_stats();
        let asked = Instant::now();
        request_dns_event_flush();
        for session in &sessions {
            assert!(session.wait_for(DNS, asked) >= asked + DNS_DELAY);
        }
        assert!(dns_event_flush_stats().requests > before.requests);
        let asked = Instant::now();
        request_owner_flush();
        for session in &sessions {
            session.wait_for(OWNERS, asked);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while dns_event_flush_stats().flushes < before.flushes + 2 {
            assert!(Instant::now() < deadline, "each session's flush is counted");
            std::thread::sleep(Duration::from_millis(1));
        }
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
}
