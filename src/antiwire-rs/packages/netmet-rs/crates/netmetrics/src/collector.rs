use crate::config::{CollectorBuilder, CollectorConfig};
use crate::owners::Owners;
mod engine;
mod hold;
#[cfg(feature = "test-support")]
pub(crate) mod journal;
mod supervisor;
pub(crate) mod system_resolver;
mod worker;
use netmetrics_core::{FlowEvent, MetricsError};
use netmetrics_sys::{Backend, StopFlag};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Name of the collector's worker thread.
const WORKER_THREAD_NAME: &str = "netmetrics-collector";

/// Consumer of normalized flow events.
pub trait FlowConsumer: Send + 'static {
    /// Takes a batch of at most 256 events, in order.
    ///
    /// `events` is the collector's own buffer, which it fills again for the next batch.
    /// Drain it to take the events without cloning them. The collector drops whatever is
    /// left in it when this returns, so no event is handed over twice.
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>);
}

/// Owns one native backend, accounting state, watchdog, and consumer worker.
pub struct Collector {
    config: CollectorConfig,
    owners: Owners,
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

    pub(crate) fn new(config: CollectorConfig, owners: Owners) -> Self {
        Self {
            config,
            owners,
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
        self.start_with(consumer, || crate::platform::NativeBackend)
    }

    /// Starts collection from the backends `make_backend` builds, one for each run of the
    /// native source.
    fn start_with<B: Backend>(
        &mut self,
        consumer: Box<dyn FlowConsumer>,
        make_backend: impl FnMut() -> B + Send + 'static,
    ) -> Result<(), MetricsError> {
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
        let owners = self.owners.clone();
        let stop = self.stop.clone();
        let backend_restarts = Arc::clone(&self.backend_restarts);
        let worker = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                // Stops the run even when building the worker panics.
                let _stop_guard = StopOnDrop(stop.clone());
                worker::Worker::new(
                    config,
                    owners,
                    stop,
                    backend_restarts,
                    consumer,
                    make_backend,
                )
                .run();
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

fn next_deadline(now: Instant, interval: Duration) -> Instant {
    now.checked_add(interval).unwrap_or(now)
}

#[cfg(test)]
mod tests;
