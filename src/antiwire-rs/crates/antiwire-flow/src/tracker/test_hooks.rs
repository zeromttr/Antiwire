//! Test-only accessors into tracker state. Compiled only under cfg(test).

use super::FlowTracker;
use super::persistence::Leaves;
use crate::history::FlowStore;
use antiwire_tuning::UNOWNED_FLOW_WRITE_DELAY;
use netmetrics_core::FlowKey;
use std::time::Duration;

impl<S: FlowStore> FlowTracker<S> {
    /// Waits until what was handed over is written.
    pub(crate) fn flush(&self) {
        self.store.flush();
    }

    /// Makes the pass that writes every flow's bytes, and waits until it is written.
    pub(crate) fn flush_active_flows(&self) {
        self.save_active_flows(Leaves::Unowned);
        self.flush();
    }

    /// Makes the pass that puts off the bytes of flows with some written lately, and waits
    /// until it is written.
    pub(crate) fn flush_new_about_active_flows(&self) {
        self.save_active_flows(Leaves::RecentBytes);
        self.flush();
    }

    pub(crate) fn flow_pid_for_test(&self, key: &FlowKey) -> Option<u32> {
        self.active.lock().get(key).map(|flow| flow.owner.pid)
    }

    /// Says the tracker heard of the flow at `key` long enough ago that its row is no
    /// longer put off for an owner.
    pub(crate) fn expire_unknown_grace_for_test(&self, key: &FlowKey) {
        if let Some(flow) = self.active.lock().get_mut(key) {
            flow.heard_at -= UNOWNED_FLOW_WRITE_DELAY + Duration::from_millis(1);
        }
    }

    /// Says the tracker heard of the flow at `key` at `heard_ms`, in Unix epoch
    /// milliseconds, as if it had then.
    pub(crate) fn heard_of_for_test(&self, key: &FlowKey, heard_ms: u64) {
        if let Some(flow) = self.active.lock().get_mut(key) {
            flow.heard_at = crate::test_support::instant_of(heard_ms);
        }
    }

    pub(crate) fn flow_identity_for_test(&self, key: &FlowKey) -> Option<(i32, String, String)> {
        let active = self.active.lock();
        let owner = &active.get(key)?.owner;
        Some((owner.app_id, owner.app.path.clone(), owner.app.name.clone()))
    }
}
