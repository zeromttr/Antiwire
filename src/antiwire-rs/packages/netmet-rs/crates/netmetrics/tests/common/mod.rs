//! Helpers the integration tests share.

use netmetrics::{Collector, CollectorBuilder, FlowConsumer, FlowEvent};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct EachEvent<F>(F);

impl<F: FnMut(FlowEvent) + Send + 'static> FlowConsumer for EachEvent<F> {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        for event in events.drain(..) {
            (self.0)(event);
        }
    }
}

/// Starts `builder`'s collector with short intervals, so a test sees its own traffic
/// quickly, and returns it with every event it reports.
pub fn start(builder: CollectorBuilder) -> (Collector, Arc<Mutex<Vec<FlowEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let mut collector = builder
        .coalesce_interval_ms(25)
        .poll_interval_ms(250)
        .build()
        .expect("collector");
    collector
        .start(Box::new(EachEvent(move |event: FlowEvent| {
            captured.lock().expect("events").push(event);
        })))
        .expect("start");
    (collector, events)
}

/// Checks `predicate` every 25 ms until it holds or `timeout` passes.
pub fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
}
