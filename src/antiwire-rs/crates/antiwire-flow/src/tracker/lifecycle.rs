//! Flow lifecycle: event intake, the receive loop, open/byte/close handling, and the supervised task.

use super::FlowTracker;
use super::attribution::{closed_owner_kind, program_key};
use super::persistence::Leaves;
use super::{
    ActiveFlow, ByteSaves, CLOSED_APP_BYTES_CAP, FlowOwner, NameLookup, RECEIVE_BATCH_LIMIT,
};
use crate::app_resolver::ResolvedApplication;
use crate::history::FlowStore;
use crate::processor::FlowProcessor;
use crate::timestamps::from_unix_ms;
use antiwire_events::CollectorHealth;
use antiwire_tuning::{
    FLOW_BYTE_SAVE_INTERVAL, FLOW_FLUSH_INTERVAL, FLOW_OPEN_TIME_MAX_AGE, FLOW_TELEMETRY_INTERVAL,
};
use futures_util::FutureExt;
use netmetrics::{ByteDelta, FlowEvent, FlowKey, FlowMeta, Owner, Timestamp};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::time::{self as tokio_time, Instant as TokioInstant};
use tokio_util::sync::CancellationToken;

impl<S: FlowStore> FlowTracker<S> {
    pub fn handle_event(&self, event: &FlowEvent) {
        match event {
            FlowEvent::Opened(key, meta) => self.on_opened(*key, meta),
            FlowEvent::OwnerChanged(key, owner) => self.on_owner_changed(*key, owner),
            FlowEvent::Bytes(key, delta) => self.on_bytes(*key, *delta),
            FlowEvent::Finishing(key) => self.on_finishing(*key),
            FlowEvent::Closed(key) => self.on_closed(*key),
            FlowEvent::Degraded { reason } => self.on_degraded(reason),
            FlowEvent::Restored { source } => self.on_restored(source),
            // The processor takes these.
            FlowEvent::DnsResolvedWithMetadata { .. } => {}
        }
    }

    /// Drives the tracker until the event channel closes, handing over what is new on a
    /// periodic timer, and all there is once the channel has closed.
    ///
    /// Each unit of work runs on the blocking pool: an application seen for the first time
    /// is written to the store.
    pub async fn run(self: &Arc<Self>, mut rx: mpsc::Receiver<FlowEvent>)
    where
        S: 'static,
    {
        let mut telemetry = tokio_time::interval(FLOW_TELEMETRY_INTERVAL);
        telemetry.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Skip);
        let mut db_flush = tokio_time::interval(FLOW_FLUSH_INTERVAL);
        db_flush.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Skip);
        let mut byte_save_due = TokioInstant::now();
        // Drain a bounded batch per wake-up. This amortizes Tokio channel and select!
        // overhead during bursts while retaining a hard upper bound so the timers
        // remain responsive under sustained ingress.
        let mut events = Vec::with_capacity(RECEIVE_BATCH_LIMIT);

        loop {
            self.progress.fetch_add(1, Ordering::Relaxed);
            tokio::select! {
                event_count = rx.recv_many(&mut events, RECEIVE_BATCH_LIMIT) => {
                    if event_count == 0 {
                        break;
                    }
                    // Event handling names service hosts and writes application
                    // sightings; running the batch on the blocking pool keeps that off
                    // the async worker.
                    let batch = std::mem::take(&mut events);
                    let handled = self
                        .offload_blocking(move |tracker| {
                            let mut batch = batch;
                            for event in batch.drain(..) {
                                tracker.processor.handle_event(&event);
                                tracker.handle_event(&event);
                            }
                            batch
                        })
                        .await;
                    events = handled.unwrap_or_else(|| Vec::with_capacity(RECEIVE_BATCH_LIMIT));
                }
                ticked_at = db_flush.tick() => {
                    // Every flow's bytes are written on one tick, not each flow's on its
                    // own: rows side by side then share the pages they are written with.
                    let save_bytes = ticked_at >= byte_save_due;
                    if save_bytes {
                        byte_save_due = ticked_at + FLOW_BYTE_SAVE_INTERVAL;
                    }
                    let leaves = if save_bytes {
                        Leaves::Unowned
                    } else {
                        Leaves::RecentBytes
                    };
                    self.offload_blocking(move |tracker| tracker.save_active_flows(leaves))
                        .await;
                }
                _ = telemetry.tick() => self.log_identity_telemetry(),
            }
        }

        self.offload_blocking(|tracker| tracker.save_active_flows(Leaves::Nothing))
            .await;
    }

    pub(super) fn on_opened(&self, key: FlowKey, meta: &FlowMeta) {
        let opened = meta.opened;
        let owner = self.flow_owner(&key, &meta.owner, opened);
        let now = OffsetDateTime::now_utc();
        let flow = ActiveFlow {
            row: self.store.reserve_row(),
            persisted_app_id: owner.app_id,
            persisted_script_run: owner.script_run.clone(),
            owner,
            bytes_sent: 0,
            bytes_received: 0,
            persisted_sent: 0,
            persisted_received: 0,
            byte_saves: ByteSaves::default(),
            db_row_created: false,
            persisted_domain: antiwire_store::RemoteName::default(),
            geo: None,
            name_lookup: NameLookup::default(),
            traffic_template: None,
            opened,
            finishing: false,
            heard_at: Instant::now(),
            opened_at: opened_at(opened, now),
            last_seen: now,
        };
        self.active.lock().insert(key, flow);
    }

    /// The flow is this owner's from here on, which netmet knows better than the one before.
    fn on_owner_changed(&self, key: FlowKey, owner: &Owner) {
        let Some(opened) = self.active.lock().get(&key).map(|flow| flow.opened) else {
            return;
        };
        // Naming the application can write to the store, so the flows are not locked for it.
        let owner = self.flow_owner(&key, owner, opened);
        if let Some(flow) = self.active.lock().get_mut(&key) {
            flow.owner = owner;
        }
    }

    /// Who `owner` is, for the flow at `key`, which opened at `opened`.
    fn flow_owner(&self, key: &FlowKey, owner: &Owner, opened: Timestamp) -> FlowOwner {
        let ResolvedApplication {
            app_id,
            app,
            script_run,
        } = self.processor.resolve_flow_app(key, owner);
        let owners = self.processor.owners();
        FlowOwner {
            opener: owners.opener(owner, app.executable(), opened),
            app_id,
            app,
            script_run,
        }
    }

    pub(super) fn byte_template(
        &self,
        flow: &mut ActiveFlow,
        key: &FlowKey,
    ) -> Option<Arc<antiwire_events::TrafficEvent>> {
        if !self.processor.wants_byte_updates() {
            return None;
        }
        let app = &flow.owner.app;
        let matching = flow
            .traffic_template
            .as_ref()
            .is_some_and(|template| template.app_name == app.name && template.app_path == app.path);
        if !matching {
            flow.traffic_template = Some(FlowProcessor::byte_update_template(key, app));
        }
        flow.traffic_template.clone()
    }

    pub(super) fn on_bytes(&self, key: FlowKey, delta: ByteDelta) {
        let (now, template) = {
            let mut active = self.active.lock();
            let Some(flow) = active.get_mut(&key) else {
                return;
            };
            flow.bytes_sent = flow.bytes_sent.saturating_add(delta.sent);
            flow.bytes_received = flow.bytes_received.saturating_add(delta.received);
            flow.byte_saves.fresh |= !delta.is_zero();
            flow.touch();
            (flow.last_seen, self.byte_template(flow, &key))
        };
        // Publishing and protobuf construction never hold the active-flow mutex.
        if let Some(template) = template {
            self.processor
                .publish_byte_update_shared(&delta, template, now);
        } else {
            self.processor.record_byte_delta(&delta);
        }
    }

    /// Credits a finished flow's bytes to its application's running total.
    pub(super) fn record_closed_bytes(&self, flow: &ActiveFlow) {
        if flow.bytes_sent == 0 && flow.bytes_received == 0 {
            return;
        }
        let Some(key) = program_key(&flow.owner.app) else {
            return;
        };
        let mut closed = self.closed_app_bytes.lock();
        if closed.len() >= CLOSED_APP_BYTES_CAP && !closed.contains_key(&key) {
            return;
        }
        let entry = closed.entry(key).or_default();
        entry.0 = entry.0.saturating_add(flow.bytes_sent);
        entry.1 = entry.1.saturating_add(flow.bytes_received);
    }

    /// The flow's connection is no longer established. It stays tracked, and what it
    /// still carries is added to it, until it closes.
    fn on_finishing(&self, key: FlowKey) {
        if let Some(flow) = self.active.lock().get_mut(&key) {
            flow.finishing = true;
        }
    }

    /// Hands over the last of a flow that has ended.
    pub(super) fn on_closed(&self, key: FlowKey) {
        let Some(mut flow) = self.active.lock().remove(&key) else {
            return;
        };
        self.record_closed_bytes(&flow);
        // The close was observed now: stamp it so the final delta and the close
        // time both reflect the end of the connection, not its last bytes.
        flow.touch();
        self.closed_owners[closed_owner_kind(flow.owner.app.kind)].fetch_add(1, Ordering::Relaxed);
        self.save_closed_flow(key, &flow);
    }
}

impl<S: FlowStore + 'static> FlowTracker<S> {
    /// Spawns [`Self::run`] under a supervisor that reports stalls and unexpected exits.
    ///
    /// The event loop ends normally only when the bridge closes its channel during
    /// shutdown, which cancelling `shutdown` announces. Anything else — a panic, an exit
    /// while the daemon is still running, or a long stretch without progress — leaves
    /// connection logging stopped or frozen, which the dashboard has to say.
    ///
    /// A panic is caught inside this task, so the join result is always `Ok(())` and
    /// the fault is reported through `collector_health` instead.
    #[must_use]
    pub fn spawn_supervised(
        self: Arc<Self>,
        rx: mpsc::Receiver<FlowEvent>,
        collector_health: Arc<CollectorHealth>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let progress = Arc::clone(&self);
        let timing = self.watchdog;
        tokio::spawn(async move {
            let run = AssertUnwindSafe(self.run(rx)).catch_unwind();
            tokio::pin!(run);
            let mut watchdog = tokio_time::interval(timing.interval);
            watchdog.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Delay);
            // The first tick is immediate, and the tracker has not had a chance to make
            // progress yet, so it must not count toward a stall.
            watchdog.tick().await;
            let mut last_progress = progress.progress_count();
            let mut stalled_ticks = 0_u32;
            let mut stalled = false;

            loop {
                tokio::select! {
                    result = &mut run => {
                        if result.is_err() {
                            tracing::error!("flow tracker panicked");
                        }
                        if result.is_err() || !shutdown.is_cancelled() {
                            collector_health.mark_flow_tracker_stopped(
                                "Flow recording stopped unexpectedly. Connection history is no longer \
                                 being recorded; restart the daemon to resume it.",
                            );
                        }
                        return;
                    }
                    _ = watchdog.tick() => {
                        let current = progress.progress_count();
                        if current == last_progress {
                            stalled_ticks = stalled_ticks.saturating_add(1);
                            if !stalled && stalled_ticks >= timing.stall_ticks {
                                stalled = true;
                                tracing::error!(
                                    ticks = stalled_ticks,
                                    "flow tracker is not making progress"
                                );
                                collector_health.mark_flow_tracker_stalled(
                                    "Flow tracking is not making progress. Connection history will \
                                     stay incomplete until it recovers.",
                                );
                            }
                        } else {
                            last_progress = current;
                            stalled_ticks = 0;
                            if stalled {
                                stalled = false;
                                collector_health.clear_flow_tracker_stalled();
                                tracing::info!("flow tracker resumed");
                            }
                        }
                    }
                }
            }
        })
    }

    /// Runs one unit of blocking tracker work on the blocking pool.
    ///
    /// Naming a flow can write `SQLite` or ask the system; running that inline parks an async
    /// runtime worker for the duration. [`Self::run`] awaits each unit before it starts the
    /// next, and each holds `unit` against [`Self::save_unsaved`], so the tracker's state has
    /// one writer.
    ///
    /// A panic in the work is logged and yields `None`, so one bad event costs that
    /// unit of work instead of stopping connection logging.
    async fn offload_blocking<T, F>(self: &Arc<Self>, work: F) -> Option<T>
    where
        F: FnOnce(&Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        let tracker = Arc::clone(self);
        let unit = move || {
            let _held = tracker.unit.lock();
            work(&tracker)
        };
        match tokio::task::spawn_blocking(unit).await {
            Ok(value) => Some(value),
            Err(error) => {
                tracing::error!(%error, "flow tracker work panicked; continuing");
                None
            }
        }
    }

    /// Monotonic progress counter, sampled by the supervisor's stall watchdog.
    fn progress_count(&self) -> u64 {
        self.progress.load(Ordering::Relaxed)
    }
}

/// When a flow's row says it opened. Never later than `now`, since a flow is not dated
/// after it was seen, though the system clock was set back in between, nor more than
/// `FLOW_OPEN_TIME_MAX_AGE` before it, since an event that old is not believed.
///
/// The row's time is for showing and searching. What the flow's DNS hints are judged by is
/// `opened` on the clock nothing sets, and whether every hint from before the opening has
/// arrived is judged from when the tracker heard of the flow (`heard_at`), since a hint may
/// be as late as the flow.
fn opened_at(opened: Timestamp, now: OffsetDateTime) -> OffsetDateTime {
    from_unix_ms(opened.unix_ms)
        .filter(|opened| *opened >= now - FLOW_OPEN_TIME_MAX_AGE)
        .map_or(now, |opened| opened.min(now))
}
