use std::sync::Arc;

use netmetrics::Collector;
use netmetrics_core::FlowEvent;
use tokio::sync::mpsc;

use crate::{FlowError, FlowProcessor, Result};

mod forwarder;
use forwarder::{CollectorForwarder, QueueLimit};

/// Spawns a [`Collector`] worker thread and forwards events into a Tokio channel,
/// except the evidence a [`FlowProcessor`] takes at once.
pub struct NetmetBridge {
    running: Option<Running>,
}

/// A started collector, and the limit of the queue it forwards into.
struct Running {
    /// Declared first, so dropping a running bridge lifts the limit before the
    /// collector is dropped, which stops it.
    limit: QueueLimit,
    collector: Collector,
}

impl Default for NetmetBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl NetmetBridge {
    #[must_use]
    pub fn new() -> Self {
        Self { running: None }
    }

    /// Starts collection and returns the Tokio receiver side of the bridge.
    ///
    /// The collector records who had each PID where `processor` asks for it.
    /// `processor` is told of DNS queries and DNS answers on the collector's thread,
    /// ahead of the events still queued for the receiver, which gets only the few of
    /// them it leaves.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError::InvalidConfig`] when `capacity` is zero,
    /// [`FlowError::WorkerSpawn`] when the forwarding thread cannot start,
    /// [`FlowError::AlreadyRunning`] when a live collector is already attached, and
    /// [`FlowError::Metrics`] when the backend fails to build or start its collection
    /// session.
    pub fn start(
        &mut self,
        capacity: usize,
        processor: Arc<FlowProcessor>,
    ) -> Result<mpsc::Receiver<FlowEvent>> {
        if capacity == 0 {
            return Err(FlowError::InvalidConfig(
                "event queue capacity must be at least 1".to_owned(),
            ));
        }
        if self
            .running
            .as_ref()
            .is_some_and(|running| running.collector.is_running())
        {
            return Err(FlowError::AlreadyRunning);
        }
        // A worker that died is reaped by `Collector::start`; clear it so the restart is
        // allowed rather than reporting a running collector that no longer exists.
        self.running = None;

        let (tx, rx) = mpsc::channel(capacity);
        let mut collector = Collector::builder()
            .owners(processor.owners())
            .build()
            .map_err(FlowError::Metrics)?;
        let (forwarder, limit) =
            CollectorForwarder::new(tx, move |event| processor.take_evidence(event))
                .map_err(FlowError::WorkerSpawn)?;
        collector
            .start(Box::new(forwarder))
            .map_err(FlowError::Metrics)?;

        self.running = Some(Running { limit, collector });
        Ok(rx)
    }

    /// Stops collection. Idempotent: stopping an already-stopped bridge succeeds.
    /// It does not wait for the receiver: the collector's last events are queued
    /// whatever the room, and continue draining until the returned receiver
    /// reaches EOF.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError::Metrics`] when the backend reports a failure other than
    /// "not running", which is treated as success.
    pub fn stop(&mut self) -> Result<()> {
        let Some(Running {
            limit,
            mut collector,
        }) = self.running.take()
        else {
            return Ok(());
        };
        // The collector publishes what it still holds as it stops. Waiting for the
        // tracker to make room for that would hold up the stop.
        drop(limit);
        match collector.stop() {
            Ok(()) | Err(netmetrics_core::MetricsError::NotRunning) => Ok(()),
            Err(error) => Err(FlowError::Metrics(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{build_processor, fixture};
    use antiwire_events::TrafficStreamingHub;
    use antiwire_policy::RuleEngine;

    #[test]
    fn start_with_zero_capacity_is_rejected() {
        let (_dir, store) = fixture();
        let hub = TrafficStreamingHub::with_capacity(4);
        let (processor, ..) = build_processor(store, hub, RuleEngine::new(), 4);
        let mut bridge = NetmetBridge::new();
        assert!(matches!(
            bridge.start(0, Arc::new(processor)),
            Err(FlowError::InvalidConfig(_))
        ));
        bridge.stop().expect("stop after a rejected start");
    }

    #[test]
    fn stop_is_idempotent() {
        let mut bridge = NetmetBridge::new();
        bridge.stop().expect("stop without a start");
        bridge.stop().expect("second stop without a start");
    }
}
