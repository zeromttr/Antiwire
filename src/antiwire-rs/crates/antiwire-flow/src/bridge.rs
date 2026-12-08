use netmetrics::Collector;
use netmetrics_core::FlowEvent;
use tokio::sync::mpsc;

use crate::{FlowError, Result};

mod forwarder;
use forwarder::CollectorForwarder;

/// Spawns a [`Collector`] worker thread and forwards events into a Tokio channel.
pub struct NetmetBridge {
    collector: Option<Collector>,
}

impl Default for NetmetBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl NetmetBridge {
    #[must_use]
    pub fn new() -> Self {
        Self { collector: None }
    }

    /// Starts collection and returns the Tokio receiver side of the bridge.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError::InvalidConfig`] when `capacity` is zero,
    /// [`FlowError::WorkerSpawn`] when the forwarding thread cannot start,
    /// [`FlowError::AlreadyRunning`] when a live collector is already attached, and
    /// [`FlowError::Metrics`] when the backend fails to build or start its collection
    /// session.
    pub fn start(&mut self, capacity: usize) -> Result<mpsc::Receiver<FlowEvent>> {
        if capacity == 0 {
            return Err(FlowError::InvalidConfig(
                "event queue capacity must be at least 1".to_owned(),
            ));
        }
        if self.collector.as_ref().is_some_and(Collector::is_running) {
            return Err(FlowError::AlreadyRunning);
        }
        // A worker that died is reaped by `Collector::start`; clear it so the restart is
        // allowed rather than reporting a running collector that no longer exists.
        self.collector = None;

        let (tx, rx) = mpsc::channel(capacity);
        let mut collector = Collector::builder().build().map_err(FlowError::Metrics)?;
        let forwarder = CollectorForwarder::new(tx).map_err(FlowError::WorkerSpawn)?;
        collector
            .start(Box::new(forwarder))
            .map_err(FlowError::Metrics)?;

        self.collector = Some(collector);
        Ok(rx)
    }

    /// Stops collection. Idempotent: stopping an already-stopped bridge succeeds.
    /// Queued events continue draining until the returned receiver reaches EOF.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError::Metrics`] when the backend reports a failure other than
    /// "not running", which is treated as success.
    pub fn stop(&mut self) -> Result<()> {
        let Some(mut collector) = self.collector.take() else {
            return Ok(());
        };
        match collector.stop() {
            Ok(()) | Err(netmetrics_core::MetricsError::NotRunning) => Ok(()),
            Err(error) => Err(FlowError::Metrics(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_with_zero_capacity_is_rejected() {
        let mut bridge = NetmetBridge::new();
        assert!(matches!(bridge.start(0), Err(FlowError::InvalidConfig(_))));
        bridge.stop().expect("stop after a rejected start");
    }

    #[test]
    fn stop_is_idempotent() {
        let mut bridge = NetmetBridge::new();
        bridge.stop().expect("stop without a start");
        bridge.stop().expect("second stop without a start");
    }
}
