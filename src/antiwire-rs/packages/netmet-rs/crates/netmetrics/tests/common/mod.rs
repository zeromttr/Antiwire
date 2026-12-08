//! Helpers the integration tests share.

use netmetrics::{FlowConsumer, FlowEvent};

struct EachEvent<F>(F);

impl<F: FnMut(FlowEvent) + Send + 'static> FlowConsumer for EachEvent<F> {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        for event in events.drain(..) {
            (self.0)(event);
        }
    }
}

/// A consumer that hands `handle` the events one at a time.
pub fn each_event(handle: impl FnMut(FlowEvent) + Send + 'static) -> Box<dyn FlowConsumer> {
    Box::new(EachEvent(handle))
}
