//! Flow lifecycle: event intake, the receive loop, open/byte/close handling, and the supervised task.

use super::FlowTracker;
use super::attribution::{
    application_identity, attributable_process_start_ts, closed_owner_kind, is_unknown_attribution,
    is_unowned, should_upgrade_cookie, takes_owner,
};
use super::{
    ActiveFlow, ByteSaves, CLOSED_APP_BYTES_CAP, FlowOwner, NameLookup, RECEIVE_BATCH_LIMIT,
};
use crate::Result;
use crate::app_resolver::ResolvedApplication;
use crate::process_resolver;
use crate::processor::{FlowProcessor, ReportedOwner};
use crate::store::FlowStore;
use crate::timestamps::from_unix_ms;
use antiwire_events::CollectorHealth;
use antiwire_tuning::{
    FLOW_ACTIVE_FLOWS_HARD_CAP, FLOW_BYTE_SAVE_INTERVAL, FLOW_FLUSH_INTERVAL,
    FLOW_MAINTENANCE_INTERVAL, FLOW_OPEN_TIME_MAX_AGE,
};
use futures_util::FutureExt;
use netmetrics::counting_sleep;
use netmetrics_core::{
    ByteDelta, FlowEvent, FlowKey, FlowMeta, Owner, SocketCookie, Timestamp, UnknownCause,
};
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
            FlowEvent::Bytes(key, delta) => self.on_bytes(*key, *delta),
            FlowEvent::Finishing(key) => self.on_finishing(*key),
            FlowEvent::Closed(key, meta) => self.on_closed(*key, meta),
            FlowEvent::Degraded { reason } => self.on_degraded(reason),
            FlowEvent::Restored { source } => self.on_restored(source),
            _ => {}
        }
    }

    /// Drives the tracker until the event channel closes, flushing on a coalescing
    /// deadline, a periodic timer, and a maintenance tick.
    ///
    /// Store writes and the idle sweep's socket-table read are dispatched to the blocking pool,
    /// so a slow `SQLite` transaction cannot park an async runtime worker.
    ///
    /// Flush failures are reported through collector health and retried rather than
    /// ending the loop. Only the final flush after the channel closes is returned.
    ///
    /// # Errors
    ///
    /// Returns the store failure from the final drain. The event loop itself keeps
    /// running across transient failures until the sender is dropped.
    ///
    /// # Panics
    ///
    /// Panics if the final drain panics. Earlier work that panics is logged and
    /// skipped, but the final drain has no later pass to recover in.
    pub async fn run(self: &Arc<Self>, mut rx: mpsc::Receiver<FlowEvent>) -> Result<()>
    where
        S: 'static,
    {
        let mut flush_deadline = TokioInstant::now() + self.coalesce;
        let mut maintenance = tokio_time::interval(FLOW_MAINTENANCE_INTERVAL);
        maintenance.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Skip);
        let mut db_flush = tokio_time::interval(FLOW_FLUSH_INTERVAL);
        db_flush.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Skip);
        let mut byte_save_due = TokioInstant::now();
        // Drain a bounded batch per wake-up. This amortizes Tokio channel and select!
        // overhead during bursts while retaining a hard upper bound so flush and
        // maintenance deadlines remain responsive under sustained ingress.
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
                                if let Some(processor) = &tracker.processor {
                                    processor.handle_event(&event);
                                }
                                tracker.handle_event(&event);
                            }
                            batch
                        })
                        .await;
                    events = handled.unwrap_or_else(|| Vec::with_capacity(RECEIVE_BATCH_LIMIT));
                    if self.pending.lock().len() >= self.batch_size
                        && self.store_is_healthy()
                    {
                        if let Some(flushed) = self.offload_blocking(FlowTracker::flush).await {
                            self.note_flush_outcome("batch", flushed);
                        }
                        flush_deadline = TokioInstant::now() + self.coalesce;
                    }
                }
                () = tokio_time::sleep_until(flush_deadline) => {
                    if self.store_is_healthy()
                        && let Some(flushed) = self.offload_blocking(FlowTracker::flush).await {
                            self.note_flush_outcome("coalesce", flushed);
                        }
                    flush_deadline = TokioInstant::now() + self.coalesce;
                }
                ticked_at = db_flush.tick() => {
                    // Every flow's bytes are written on one tick, not each flow's on its
                    // own: rows side by side then share the pages they are written with.
                    let save_bytes = ticked_at >= byte_save_due;
                    if save_bytes {
                        byte_save_due = ticked_at + FLOW_BYTE_SAVE_INTERVAL;
                    }
                    self.offload_blocking(move |tracker| {
                        tracker.note_active_flush_outcome(if save_bytes {
                            tracker.flush_active_flows()
                        } else {
                            tracker.flush_new_about_active_flows()
                        });
                        // The opportunistic paths above stand down while the store is
                        // failing — a backlog stuck above the batch threshold would
                        // otherwise re-clone and re-submit itself on every single event.
                        // This slower tick is the retry.
                        if !tracker.store_is_healthy() {
                            tracker.note_flush_outcome("retry", tracker.flush());
                        }
                    })
                    .await;
                }
                _ = maintenance.tick() => {
                    self.offload_blocking(FlowTracker::evict_idle).await;
                    self.log_identity_telemetry();
                }
            }
        }

        // The final flush does surface its error: the loop is over, so there is no
        // later retry and the caller is entitled to know the last window was lost.
        // Both halves run regardless, so a failure in one cannot skip the other.
        self.offload_blocking(|tracker| {
            let active = tracker.flush_active_flows_final();
            let pending = tracker.flush();
            // A closed connection's later name waits for its row, which the
            // flush above may just have written.
            if let Some(processor) = &tracker.processor {
                processor.write_name_upgrades();
            }
            active.and(pending).map(|_| ())
        })
        .await
        .expect("final flow tracker flush panicked")
    }

    pub(super) fn on_opened(&self, key: FlowKey, meta: &FlowMeta) {
        let owner_pid = ReportedOwner::of(&meta.owner).pid;
        let (
            ResolvedApplication {
                app_id,
                app_path,
                app_name,
                ..
            },
            incoming_start_ts,
        ) = self.incoming_application(&key, meta);
        let process_started = self.process_started(meta, incoming_start_ts);
        // A contradicting cookie proves the tuple was recycled onto a different socket. Close
        // the previous flow first so the two never share byte totals or attribution.
        let superseded = self.take_superseded_flow(&key, meta.cookie);
        if superseded.is_none() {
            let mut active = self.active.lock();
            if let Some(flow) = active.get_mut(&key) {
                // netmet names an open flow again when it learns its owner better, so
                // the flow takes the owner this open names.
                if takes_owner(flow.pid, owner_pid) {
                    flow.pid = owner_pid;
                    flow.process_start_ts = incoming_start_ts;
                    flow.process_started = process_started;
                    flow.app_id = app_id;
                    flow.app_path = app_path;
                    flow.app_name = app_name;
                }
                if should_upgrade_cookie(flow.cookie, meta.cookie) {
                    flow.cookie = meta.cookie;
                }
                flow.touch();
                return;
            }
        }

        self.evicted_owners.lock().remove(&key);
        let owner = FlowOwner {
            pid: owner_pid,
            process_start_ts: incoming_start_ts,
            process_started,
            app_id,
            app_path,
            app_name,
            cookie: meta.cookie,
        };
        self.track(key, owner, meta.opened);
        if let Some(superseded) = superseded {
            self.finalize_and_queue_log(key, superseded);
        }
    }

    /// Tracks a flow owned by `owner`, which opened at `opened`, evicting the one idle
    /// longest when no more can be tracked.
    fn track(&self, key: FlowKey, owner: FlowOwner, opened: Timestamp) {
        let (now, heard_at) = (OffsetDateTime::now_utc(), Instant::now());
        let evicted = {
            let mut active = self.active.lock();
            if active.len() < FLOW_ACTIVE_FLOWS_HARD_CAP {
                None
            } else {
                let oldest = active
                    .iter()
                    .min_by_key(|(_, flow)| flow.active_at)
                    .map(|(key, _)| *key);
                oldest.and_then(|key| active.remove(&key).map(|flow| (key, flow)))
            }
        };
        let flow = ActiveFlow {
            conn_id: self.next_conn_id.fetch_add(1, Ordering::Relaxed),
            open_pid: owner.pid,
            app_id: owner.app_id,
            app_path: owner.app_path,
            app_name: owner.app_name,
            pid: owner.pid,
            bytes_sent: 0,
            bytes_received: 0,
            persisted_sent: 0,
            persisted_received: 0,
            byte_saves: ByteSaves::default(),
            db_row_created: false,
            persisted_app_id: owner.app_id,
            persisted_domain: antiwire_store::RemoteName::default(),
            geo: None,
            name_lookup: NameLookup::default(),
            traffic_template: None,
            cookie: owner.cookie,
            process_start_ts: owner.process_start_ts,
            process_started: owner.process_started,
            open_at: counting_sleep(opened.at),
            finishing: false,
            opened_at: opened_at(opened, now),
            heard_at,
            last_seen: now,
            active_at: heard_at,
        };
        self.active.lock().insert(key, flow);
        if let Some((evicted_key, evicted)) = evicted {
            self.evict(evicted_key, evicted);
        }
    }

    /// Ends the record of a flow that is no longer tracked though netmet still has it open,
    /// and keeps its owner, if it has one, for the record of what it carries later.
    pub(super) fn evict(&self, key: FlowKey, flow: ActiveFlow) {
        if !is_unowned(&flow) {
            let owner = FlowOwner {
                pid: flow.pid,
                process_start_ts: flow.process_start_ts,
                process_started: flow.process_started,
                app_id: flow.app_id,
                app_path: flow.app_path.clone(),
                app_name: flow.app_name.clone(),
                cookie: flow.cookie,
            };
            self.evicted_owners
                .lock()
                .insert(key, owner, Instant::now());
        }
        self.finalize_and_queue_log(key, flow);
    }

    pub(super) fn byte_template(
        &self,
        flow: &mut ActiveFlow,
        key: &FlowKey,
    ) -> Option<Arc<antiwire_events::TrafficEvent>> {
        self.processor.as_ref().filter(|p| p.wants_byte_updates())?;
        let matching = flow.traffic_template.as_ref().is_some_and(|template| {
            template.app_name == flow.app_name && template.app_path == flow.app_path
        });
        if !matching {
            flow.traffic_template = Some(FlowProcessor::byte_update_template(
                key,
                &flow.app_name,
                &flow.app_path,
            ));
        }
        flow.traffic_template.clone()
    }

    pub(super) fn on_bytes(&self, key: FlowKey, delta: ByteDelta) {
        self.ensure_active_flow(key);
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
        if let Some(processor) = &self.processor {
            if let Some(template) = template {
                processor.publish_byte_update_shared(&delta, template, now);
            } else {
                processor.record_byte_delta(&delta);
            }
        }
    }

    /// Credits a finished flow's bytes to its application's running total.
    pub(super) fn record_closed_bytes(&self, flow: &ActiveFlow) {
        if flow.bytes_sent == 0 && flow.bytes_received == 0 {
            return;
        }
        let Some(key) = application_identity(&flow.app_path, &flow.app_name) else {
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

    /// Removes the active flow at `key` when `cookie` proves it is a different socket.
    ///
    /// Mirrors [`netmetrics_core::FlowTable`]: an absent cookie on either side is never a
    /// mismatch, so a backend that cannot resolve one can never split a flow.
    fn take_superseded_flow(
        &self,
        key: &FlowKey,
        cookie: Option<SocketCookie>,
    ) -> Option<ActiveFlow> {
        let incoming = cookie?;
        let mut active = self.active.lock();
        let stored = active.get(key)?.cookie?;
        if !stored.contradicts(incoming) {
            return None;
        }
        active.remove(key)
    }

    /// Opens a flow on first byte when the open event was missed or reordered, or, under the
    /// owner it had, when the flow was evicted.
    fn ensure_active_flow(&self, key: FlowKey) {
        if self.active.lock().contains_key(&key) {
            return;
        }
        let evicted = self.evicted_owners.lock().remove(&key);
        if let Some(owner) = evicted {
            self.track(key, owner, Timestamp::now());
            return;
        }
        self.inferred_opens.fetch_add(1, Ordering::Relaxed);
        // An inferred open has no cookie: absent is the only honest value here, and it also
        // guarantees this path can never look like a socket change.
        self.on_opened(
            key,
            &FlowMeta {
                owner: Owner::Unknown(UnknownCause::NoSource),
                opened: Timestamp::now(),
                cookie: None,
            },
        );
    }

    /// The flow's connection is no longer established. It stays tracked, and what it
    /// still carries is added to it, until it closes.
    fn on_finishing(&self, key: FlowKey) {
        if let Some(flow) = self.active.lock().get_mut(&key) {
            flow.finishing = true;
        }
    }

    pub(super) fn on_closed(&self, key: FlowKey, meta: &FlowMeta) {
        let Some(flow) = self.active.lock().remove(&key) else {
            self.evicted_owners.lock().remove(&key);
            return;
        };
        let flow = self.take_closing_owner(flow, &key, meta);
        self.finalize_and_queue_log(key, flow);
    }

    /// Finalizes a completed flow and queues its connection log.
    pub(super) fn finalize_and_queue_log(&self, key: FlowKey, mut flow: ActiveFlow) {
        self.normalize_active_flow(&mut flow);
        self.record_closed_bytes(&flow);
        // The close was observed now: stamp it so the final delta and the close
        // time both reflect the end of the connection, not its last bytes.
        flow.touch();
        self.closed_owners[closed_owner_kind(&flow.app_path, &flow.app_name)]
            .fetch_add(1, Ordering::Relaxed);
        self.queue_closing_log(key, &flow);
    }

    /// The application `meta` names for the flow at `key`, with its name normalized, and the
    /// creation time of its process when known.
    fn incoming_application(
        &self,
        key: &FlowKey,
        meta: &FlowMeta,
    ) -> (ResolvedApplication, Option<u64>) {
        let owner_pid = ReportedOwner::of(&meta.owner).pid;
        let ResolvedApplication {
            app_id,
            app_path,
            app_name,
            start_ts,
        } = self.processor.as_ref().map_or(
            ResolvedApplication {
                app_id: i32::try_from(owner_pid).unwrap_or(0),
                app_path: String::new(),
                app_name: String::new(),
                start_ts: 0,
            },
            |processor| processor.resolve_flow_app(key, meta),
        );
        let resolved_start_ts = (owner_pid > 0 && start_ts > 0).then_some(start_ts);
        let incoming_start_ts = attributable_process_start_ts(meta).or(resolved_start_ts);
        let (app_id, app_path, app_name) = self.normalize_unattributed(app_id, app_path, app_name);
        let application = ResolvedApplication {
            app_id,
            app_path,
            app_name,
            start_ts,
        };
        (application, incoming_start_ts)
    }

    /// When the process `meta` names, which netmet dates `start_ts`, started, as DNS hints
    /// are stamped: as netmet reported it, or else by that date.
    fn process_started(&self, meta: &FlowMeta, start_ts: Option<u64>) -> Option<Instant> {
        let start_ts = start_ts?;
        let pid = ReportedOwner::of(&meta.owner).pid;
        self.processor
            .as_ref()
            .and_then(|processor| processor.process_start(pid, start_ts))
            .map(counting_sleep)
            .or_else(|| {
                // The dates count the time slept in between.
                let opened = Timestamp {
                    at: counting_sleep(meta.opened.at),
                    ..meta.opened
                };
                opened.back_to(start_ts)
            })
    }

    /// Gives the flow the owner its close names: netmet closes a flow with the owner it
    /// ended with. A close that repeats the process the flow is named for is not resolved
    /// again.
    pub(super) fn take_closing_owner(
        &self,
        mut flow: ActiveFlow,
        key: &FlowKey,
        meta: &FlowMeta,
    ) -> ActiveFlow {
        let owner_pid = ReportedOwner::of(&meta.owner).pid;
        if !takes_owner(flow.pid, owner_pid) {
            return flow;
        }
        let named = flow.app_id > 0
            && !is_unknown_attribution(&flow)
            && !process_resolver::is_recoverable_placeholder(&flow.app_path);
        if named
            && flow.pid == owner_pid
            && flow.process_start_ts == attributable_process_start_ts(meta)
        {
            return flow;
        }
        let (application, start_ts) = self.incoming_application(key, meta);
        flow.pid = owner_pid;
        flow.process_start_ts = start_ts;
        flow.process_started = self.process_started(meta, start_ts);
        flow.app_id = application.app_id;
        flow.app_path = application.app_path;
        flow.app_name = application.app_name;
        flow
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
                        let unexpected = match result {
                            Ok(Ok(())) => !shutdown.is_cancelled(),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "flow tracker stopped");
                                !shutdown.is_cancelled()
                            }
                            Err(_) => {
                                tracing::error!("flow tracker panicked");
                                true
                            }
                        };
                        if unexpected {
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
    /// A flush writes `SQLite`, and the idle sweep can read the host's whole TCP
    /// socket table; running either inline parks an async runtime worker for the
    /// duration. [`Self::run`] awaits each unit before it starts the next, and each
    /// holds `unit` against [`Self::save_unsaved`], so the tracker's state has one
    /// writer and a flush cannot interleave with a close.
    ///
    /// A panic in the work is logged and yields `None`, so one bad event or
    /// flush costs that unit of work instead of stopping connection logging.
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

/// When a flow's row says it opened. Set once, when the flow is created: it is part of the
/// key its row is found by. Never later than `now`, since a flow is not dated after it was
/// seen, though the system clock was set back in between, nor more than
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
