//! Supervision of backend runs: a small driver that owns one run's thread, and a pure
//! schedule that decides when the next run starts.

use super::next_deadline;
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, BackendErrorKind, EventGate, EventSink, StopFlag,
};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Longest wait between backend restarts, however often a backend keeps failing.
const MAX_BACKEND_BACKOFF: Duration = Duration::from_secs(30);
/// A backend that ran this long before failing is not in a crash loop, so the next restart
/// waits only the configured base delay.
const BACKEND_STABLE_UPTIME: Duration = Duration::from_secs(60);

/// One backend run on its own thread.
pub(super) struct BackendRun {
    pub(super) name: &'static str,
    handle: JoinHandle<()>,
    status: Receiver<Result<(), BackendError>>,
    gate: EventGate,
    /// When this run started, to tell a crash loop from an occasional failure.
    started: Instant,
}

impl BackendRun {
    /// Starts `backend`, called `name`, on a thread of its own, emitting into a revocable
    /// clone of `sink`.
    pub(super) fn spawn<B: Backend>(
        mut backend: B,
        name: &'static str,
        config: &BackendConfig,
        sink: &EventSink,
        stop: StopFlag,
    ) -> Result<Self, std::io::Error> {
        let config = config.clone();
        let (sink, gate) = sink.revocable();
        let (status_sender, status) = mpsc::channel();
        let handle = thread::Builder::new()
            .name(format!("{name}-source"))
            .spawn(move || {
                // A stop that came before this thread ran leaves the backend unstarted.
                let result = if stop.is_stop_requested() {
                    Ok(())
                } else {
                    backend.run(&config, sink, stop)
                };
                let _ = status_sender.send(result);
            })?;
        Ok(Self {
            name,
            handle,
            status,
            gate,
            started: Instant::now(),
        })
    }

    /// How the run ended, once it has: what the backend returned, or a failure naming it
    /// when its thread ended without saying (a panic).
    pub(super) fn completion(&self) -> Option<Result<(), BackendError>> {
        match self.status.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => Some(Err(BackendError::new(
                BackendErrorKind::SessionLost,
                self.name,
                "backend thread exited without reporting status",
            ))),
            Err(TryRecvError::Empty) => None,
        }
    }

    pub(super) fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// Waits for the run's thread to end and stops admitting its events. On a stop the
    /// thread is joined first, so what the backend emits on its way out, such as its own
    /// closes, is admitted. A run that ended on its own is revoked first, so nothing it left
    /// running adds to the flows about to be closed.
    pub(super) fn retire(self, stopping: bool) {
        if stopping {
            let _ = self.handle.join();
            self.gate.revoke();
        } else {
            self.gate.revoke();
            let _ = self.handle.join();
        }
    }
}

/// What happened to the backend run, as the worker saw it.
#[derive(Clone, Copy)]
pub(super) enum Observation {
    Spawned,
    SpawnFailed,
    /// A run ended on its own after `uptime`.
    Completed {
        uptime: Duration,
    },
}

/// What the worker does about the next backend run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Next {
    StartNow,
    WaitUntil(Instant),
    /// A run is going, so there is nothing to start.
    Idle,
}

/// When the next backend run starts. It reads no clock: the worker tells it what happened
/// and when.
///
/// The first run starts at once. After a failure the next waits the configured base,
/// doubled for each consecutive failure after the first, up to [`MAX_BACKEND_BACKOFF`], or
/// the base if that is larger. A run that stayed up for [`BACKEND_STABLE_UPTIME`] ends the
/// streak.
pub(super) struct Schedule {
    base: Duration,
    consecutive_failures: u32,
    next: Next,
}

impl Schedule {
    pub(super) fn new(base_ms: u64) -> Self {
        Self {
            base: Duration::from_millis(base_ms),
            consecutive_failures: 0,
            next: Next::StartNow,
        }
    }

    /// Records `observation`, made at `now`, and returns what to do next.
    pub(super) fn observe(&mut self, observation: Observation, now: Instant) -> Next {
        self.next = match observation {
            Observation::Spawned => Next::Idle,
            Observation::SpawnFailed => self.after_failure(now),
            Observation::Completed { uptime } => {
                if uptime >= BACKEND_STABLE_UPTIME {
                    self.consecutive_failures = 0;
                }
                self.after_failure(now)
            }
        };
        self.next
    }

    /// What to do at `now`: a wait that is over is a start.
    pub(super) fn due(&self, now: Instant) -> Next {
        match self.next {
            Next::WaitUntil(deadline) if now >= deadline => Next::StartNow,
            next => next,
        }
    }

    fn after_failure(&mut self, now: Instant) -> Next {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let doublings = self.consecutive_failures.saturating_sub(1).min(16);
        let backoff = self
            .base
            .saturating_mul(1 << doublings)
            .min(MAX_BACKEND_BACKOFF.max(self.base));
        Next::WaitUntil(next_deadline(now, backoff))
    }
}
