//! Batched connection-log persistence: pending queues, flush passes, and attribution writes.

use super::ActiveFlow;
use super::FlowTracker;
use super::attribution::is_unowned;
use super::lifecycle::event_or_receipt_ms;
use crate::Result;
use crate::store::FlowStore;
use crate::timestamps::unix_ms;
use antiwire_store::{ConnectionLogAttribution, NewConnectionLog};
use antiwire_tuning::{
    FLOW_FLUSH_FAILURES_BEFORE_DEGRADED, FLOW_ISOLATION_BUDGET, FLOW_ISOLATION_MAX_REJECTIONS,
    FLOW_MAINTENANCE_INTERVAL, UNOWNED_FLOW_WRITE_DELAY,
};
use netmetrics::SocketOwnerCache;
use netmetrics::owner_cache::{CachedSnapshot, Wait};
use netmetrics_core::{FlowKey, Protocol};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Records one write puts in one transaction. The database's only writer is
/// held for a few milliseconds at a time, not for a whole backlog.
const WRITE_CHUNK: usize = 128;

/// What a pass over the active flows leaves for a later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaves {
    /// The bytes of flows that had some written lately (see [`ByteSaves`]), and what
    /// [`Self::Unowned`] leaves.
    RecentBytes,
    /// The rows of flows netmet may still name an owner for.
    Unowned,
    /// Nothing: no later pass comes, or it would come too late.
    Nothing,
}

impl<S: FlowStore> FlowTracker<S> {
    /// Flushes queued re-attributions and closed connection logs.
    ///
    /// Returns `true` when at least one half actually contacted the store, so callers
    /// can distinguish "nothing to do" from a real recovery. Both halves are attempted
    /// even when the first fails, so one re-attribution the store keeps rejecting cannot
    /// starve connection-log writes behind it.
    ///
    /// # Errors
    ///
    /// Returns the store failure when the connection-log or re-attribution write is
    /// rejected. The affected records stay queued for the next attempt.
    pub fn flush(&self) -> Result<bool> {
        let attributions = self.flush_attributions();
        let logs = self.flush_pending_logs();
        match (attributions, logs) {
            (Ok(a), Ok(b)) => Ok(a || b),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    fn flush_pending_logs(&self) -> Result<bool> {
        let batch = std::mem::take(&mut *self.pending.lock());
        if batch.is_empty() {
            return Ok(false);
        }
        // A chunk is one transaction, so a single row the store always rejects
        // fails every retry of the chunk it sits in, and everything queued behind
        // it waits forever. Once failures have lasted long enough to report an
        // outage, a failed chunk is retried a row at a time to find that row.
        let isolate = self.queue_flush_failures.load(Ordering::Relaxed) + 1
            >= FLOW_FLUSH_FAILURES_BEFORE_DEGRADED;
        let mut remaining = batch.into_iter();
        loop {
            let chunk: Vec<_> = remaining.by_ref().take(WRITE_CHUNK).collect();
            if chunk.is_empty() {
                return Ok(true);
            }
            let failed = match self.store.insert_batch(&chunk) {
                Ok(()) => None,
                Err(_) if isolate => write_isolating(
                    chunk,
                    |row| self.store.insert_batch(row),
                    |row, error| {
                        tracing::warn!(
                            error = %error,
                            conn_id = row.conn_id,
                            "dropping a connection log the store keeps rejecting"
                        );
                    },
                )
                .err(),
                Err(error) => Some((chunk, error)),
            };
            if let Some((unwritten, error)) = failed {
                // Only failed/unattempted rows return to the front. Written rows
                // must not be replayed because their byte writes are additive.
                let mut requeued = unwritten;
                requeued.extend(remaining);
                let mut pending = self.pending.lock();
                requeued.append(&mut pending);
                *pending = requeued;
                return Err(error);
            }
            std::thread::yield_now();
        }
    }

    /// Whether both write paths last succeeded, gating the opportunistic flush paths.
    pub(super) fn store_is_healthy(&self) -> bool {
        self.queue_flush_failures.load(Ordering::Relaxed) == 0
            && self.active_flush_failures.load(Ordering::Relaxed) == 0
    }

    /// Records a flush outcome and keeps the tracker running across failures.
    ///
    /// Returning the error from [`Self::run`] used to end the event loop for good:
    /// the task logged one line and exited, and from then on every connection went
    /// unrecorded while the UI showed zeros with nothing to explain them. Flush
    /// failures are usually transient — a busy database, a momentarily full disk —
    /// and the batch is retained for the next attempt, so the loop keeps going and
    /// reports a sustained outage instead of dying on the first one.
    ///
    /// `Ok(false)` means the flush had nothing to persist and never touched the store.
    /// That must not be read as recovery: a tick with an empty backlog would otherwise
    /// clear an outage that a still-pending `flush()` keeps re-reporting, making the
    /// health signal flap while records are being shed.
    ///
    /// This counts the queued-write flush; [`Self::note_active_flush_outcome`] counts
    /// the active-flow flush. Each path clears only its own streak, and recovery is
    /// reported once neither is failing, so a successful active-flow write cannot
    /// keep resetting an outage the queued writes are still in.
    pub(super) fn note_flush_outcome(&self, phase: &'static str, result: Result<bool>) {
        self.note_streak_outcome(&self.queue_flush_failures, phase, result);
    }

    /// Records an active-flow flush outcome; see [`Self::note_flush_outcome`].
    pub(super) fn note_active_flush_outcome(&self, result: Result<bool>) {
        self.note_streak_outcome(&self.active_flush_failures, "active-flows", result);
    }

    fn note_streak_outcome(&self, streak: &AtomicU32, phase: &'static str, result: Result<bool>) {
        match result {
            Ok(false) => {}
            Ok(true) => {
                if streak.swap(0, Ordering::Relaxed) > 0 && self.store_is_healthy() {
                    tracing::info!(phase, "flow store writes recovered");
                    self.report_store_recovered();
                }
            }
            Err(error) => {
                let failures = streak.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    phase,
                    failures,
                    error = %error,
                    "flow store flush failed; retrying on the next tick"
                );

                // Reporting is idempotent, and a tick can charge more than one failure,
                // so this is a threshold rather than an equality check.
                if failures >= FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
                    self.report_store_unavailable(
                        "Traffic could not be written to the local database. Connection history \
                         and sent/received totals will stay incomplete until the daemon can write \
                         again.",
                    );
                }
            }
        }
    }

    /// Queues a finished connection log, shedding it when the backlog is at its cap.
    pub(super) fn push_pending_log(&self, log: NewConnectionLog) {
        let mut pending = self.pending.lock();
        if pending.len() < self.pending_cap {
            pending.push(log);
            return;
        }
        drop(pending);
        self.note_shed_record("connection log");
    }

    fn note_shed_record(&self, kind: &'static str) {
        let shed = self.shed_records.fetch_add(1, Ordering::Relaxed) + 1;
        if shed.is_power_of_two() {
            tracing::warn!(
                shed,
                kind,
                "flow write backlog is at capacity; shedding records until the store recovers"
            );
        }
    }

    /// Persists byte deltas for still-active flows, with everything
    /// [`Self::flush_new_about_active_flows`] does.
    ///
    /// Returns `true` when the store was actually contacted. A re-attribution rejection
    /// is reported but does not abort the byte persistence behind it: the two halves are
    /// independent, and a single permanently-rejected attribution must not freeze every
    /// active flow's byte totals. The attribution stays queued for the next attempt.
    ///
    /// # Errors
    ///
    /// Returns the store failure when a re-attribution or byte-delta write is rejected.
    /// A rejected re-attribution is returned only after the byte persistence behind it
    /// has been attempted.
    pub fn flush_active_flows(&self) -> Result<bool> {
        self.persist_active_flows(Leaves::Unowned)
    }

    /// Persists what is new about still-active flows on the periodic flush: rows, names,
    /// owners, and the bytes of flows that have had none written lately. The bytes of the
    /// others wait for [`Self::flush_active_flows`].
    ///
    /// # Errors
    ///
    /// As [`Self::flush_active_flows`].
    pub(super) fn flush_new_about_active_flows(&self) -> Result<bool> {
        self.persist_active_flows(Leaves::RecentBytes)
    }

    /// Saves everything known of the flows so far, on the caller's thread and between
    /// two units of [`Self::run`]'s work, so that deleting history afterwards deletes it
    /// too. A write the store rejects stays queued for the next tick, as any does.
    pub fn save_unsaved(&self) {
        let _held = self.unit.lock();
        self.note_active_flush_outcome(self.flush_active_flows_final());
        self.note_flush_outcome("before a deletion", self.flush());
    }

    /// Persists every active flow's byte deltas with nothing left for a later pass, at
    /// shutdown and before history is deleted.
    ///
    /// Unlike the periodic flush, an unowned flow whose row is still being put off
    /// is written as it stands. At shutdown there is no later tick to wait for, so
    /// deferring it would lose its bytes; after a deletion a later tick would bring
    /// back what was deleted.
    ///
    /// # Errors
    ///
    /// As [`Self::flush_active_flows`].
    pub(super) fn flush_active_flows_final(&self) -> Result<bool> {
        self.persist_active_flows(Leaves::Nothing)
    }

    /// Writes the owners found for active flows since their rows were written.
    ///
    /// Returns whether the store took any, and the first of its rejections.
    fn reattribute_active_flows(&self) -> (bool, Option<crate::FlowError>) {
        let (keys, attributions): (Vec<FlowKey>, Vec<ConnectionLogAttribution>) = self
            .active
            .lock()
            .iter()
            .filter_map(|(key, flow)| {
                attribution_update(flow).map(|attribution| (*key, attribution))
            })
            .unzip();
        let mut touched_store = false;
        let mut first_error: Option<crate::FlowError> = None;
        let mut write = |keys: &[FlowKey], attributions: &[ConnectionLogAttribution]| {
            if let Err(error) = self.store.reattribute(attributions) {
                first_error.get_or_insert(error);
                return false;
            }
            self.note_reattributed(keys, attributions);
            touched_store = true;
            true
        };
        // One correction the store rejects fails its whole chunk, on every pass
        // while its flow lives, so the rest of the chunk is then written without
        // it. That ends when the rejections read as an outage (see
        // [`isolation_spent`]), and the next pass tries again.
        'chunks: for (keys, chunk) in keys
            .chunks(WRITE_CHUNK)
            .zip(attributions.chunks(WRITE_CHUNK))
        {
            if write(keys, chunk) {
                continue;
            }
            let mut failing_since = Instant::now();
            let mut rejections = 0;
            for (key, attribution) in keys.iter().zip(chunk) {
                if write(std::slice::from_ref(key), std::slice::from_ref(attribution)) {
                    failing_since = Instant::now();
                    rejections = 0;
                } else {
                    rejections += 1;
                    if isolation_spent(failing_since, rejections) {
                        break 'chunks;
                    }
                }
            }
        }
        (touched_store, first_error)
    }

    /// Records that the rows of the flows at `keys` have the owners
    /// `attributions` gave them, except where a flow has changed since.
    fn note_reattributed(&self, keys: &[FlowKey], attributions: &[ConnectionLogAttribution]) {
        let mut active = self.active.lock();
        for (key, attribution) in keys.iter().zip(attributions) {
            if let Some(flow) = active.get_mut(key)
                && conn_id_to_i64(flow.conn_id) == attribution.conn_id
                && pid_to_i32(flow.open_pid) == attribution.conn_pid
                && flow.opened_at == attribution.conn_start
                && flow.persisted_app_id == attribution.from_app_id
                && flow.app_id == attribution.to_app_id
            {
                flow.persisted_app_id = attribution.to_app_id;
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "attribution, enrichment, and byte checkpoints share one persistence pass"
    )]
    fn persist_active_flows(&self, leaves: Leaves) -> Result<bool> {
        let (mut touched_store, reattribute_error) = self.reattribute_active_flows();

        // A connection whose address DNS evidence has just arrived for may
        // now be named, or named better. Nothing else prompts another lookup.
        // Closed connections are looked up here and now; open ones as their
        // rows are written, below.
        if let Some(processor) = &self.processor {
            let named = processor.take_newly_named();
            processor.settle_closed_names(&named);
            if !named.is_empty() {
                for (key, flow) in self.active.lock().iter_mut() {
                    if let Some(arrived_ms) = named.arrived_at(key.remote_addr) {
                        flow.name_lookup.note_evidence(arrived_ms);
                    }
                }
            }
        }

        let now = Instant::now();
        let bytes_due = |flow: &ActiveFlow| {
            unwritten_bytes(flow) != (0, 0)
                && (leaves != Leaves::RecentBytes || flow.byte_saves.due(now))
        };
        let mut pending: Vec<(FlowKey, ActiveFlow)> = {
            let mut active = self.active.lock();
            active
                .iter_mut()
                .filter_map(|(key, flow)| {
                    // Decide before cloning and enriching. The previous shape cloned
                    // every active flow and ran the full enrich pipeline only to hit
                    // the skip check below, which discarded most of the work.
                    if !flow_may_need_active_persist(flow, bytes_due(flow)) {
                        flow.byte_saves.note_put_off();
                        return None;
                    }
                    Some((*key, flow.clone()))
                })
                .collect()
        };
        // Written in the order they opened, rows that open together lie together
        // in the table and its indexes. In the map's order each lands on pages of
        // its own, and a burst takes several times as long to write.
        pending.sort_unstable_by_key(|(_, flow)| flow.conn_id);

        let mut batch = Vec::new();
        let mut flushed = Vec::new();
        for (key, flow) in pending {
            if leaves != Leaves::Nothing && should_defer_unknown_persist(&flow) {
                continue;
            }
            let mut log = Self::build_connection_log(&key, &flow);
            let request = flow
                .name_lookup
                .request(flow.pid, flow.app_id, opening(&flow));
            // What a lookup made on this pass said of its answer, if one was made.
            let looked_up = self.processor.as_ref().and_then(|processor| {
                processor.enrich_connection_log_with_geo(
                    crate::processor::EnrichContext {
                        key: &key,
                        flow_pid: flow.pid,
                        app_path: &flow.app_path,
                        app_name: &flow.app_name,
                        request,
                        geo_resolved: flow.geo.is_some(),
                    },
                    &mut log,
                )
            });
            // Enrichment leaves the log with the name the row should have,
            // and marks it where the store would not take that name unasked.
            let accepted_domain = log.dst_domain.clone();
            let domain_changed = accepted_domain != flow.persisted_domain;
            let other_change = !flow.db_row_created || domain_changed;
            let row_changed = other_change || bytes_due(&flow);
            if let Some(live) = self
                .active
                .lock()
                .get_mut(&key)
                .filter(|live| live.conn_id == flow.conn_id)
            {
                if live.geo.is_none() && self.processor.is_some() {
                    live.geo = Some(super::CachedGeo {
                        country_code: log.country_code.clone(),
                        isp: log.isp.clone(),
                    });
                }
                // A name that changed is settled once its row is written, below.
                if let Some(naming) = looked_up.filter(|_| !domain_changed) {
                    live.name_lookup.made(flow.pid, flow.app_id, naming);
                }
                if !row_changed {
                    live.byte_saves.note_put_off();
                }
            }
            if !row_changed {
                continue;
            }
            flushed.push((
                key,
                flow.bytes_sent,
                flow.bytes_received,
                log.app_id,
                accepted_domain,
                looked_up,
            ));
            // Enrichment uses lifetime totals to distinguish transferred traffic
            // from a blocked attempt. The additive store receives only new bytes.
            set_to_unwritten(&mut log, &flow, other_change);
            batch.push(log);
        }

        // A chunk is one transaction, and a chunk the store keeps rejecting is
        // met first on every pass. The pass goes on to the chunks behind it, so
        // they are not starved, until the failures since the last accepted
        // chunk read as an outage (see [`isolation_spent`]).
        let mut write_error: Option<crate::FlowError> = None;
        let mut failing: Option<(Instant, usize)> = None;
        let mut saved_late = None;
        let mut planned = batch.into_iter().zip(flushed);
        loop {
            if failing.is_some_and(|(since, failures)| isolation_spent(since, failures)) {
                break;
            }
            let (logs, checkpoints): (Vec<_>, Vec<_>) = planned.by_ref().take(WRITE_CHUNK).unzip();
            if logs.is_empty() {
                break;
            }
            if let Err(error) = self.store.insert_batch(&logs) {
                // The checkpoints stay where they were, so these flows are
                // still dirty and their deltas are written by a later pass.
                write_error.get_or_insert(error);
                let (_, failures) = failing.get_or_insert_with(|| (Instant::now(), 0));
                *failures += 1;
            } else {
                failing = None;
                touched_store = true;
                let mut active = self.active.lock();
                for (key, sent, received, app_id, domain, looked_up) in checkpoints {
                    let Some(flow) = active.get_mut(&key) else {
                        continue;
                    };
                    if let Some(naming) = looked_up {
                        let (pid, owner) = (flow.pid, flow.app_id);
                        flow.name_lookup.made(pid, owner, naming);
                    }
                    if (flow.persisted_sent, flow.persisted_received) == (sent, received) {
                        flow.byte_saves.note_saved(flow.byte_saves.saved_at);
                    } else {
                        if saved_late.is_none() && flow.byte_saves.put_off > 0 {
                            saved_late = self.byte_template(flow, &key);
                        }
                        flow.byte_saves.note_saved(Some(now));
                    }
                    flow.persisted_sent = sent;
                    flow.persisted_received = received;
                    // Only the write that creates a row gives it an owner. A
                    // later one leaves the owner alone, so a correction the
                    // store has not taken is still owed.
                    if !flow.db_row_created {
                        flow.db_row_created = true;
                        flow.persisted_app_id = app_id;
                    }
                    flow.persisted_domain = domain;
                }
            }
            std::thread::yield_now();
        }
        if let Some(processor) = &self.processor
            && let Some(template) = saved_late
        {
            processor.publish_late_save(template);
        }

        match write_error.or(reattribute_error) {
            Some(error) => Err(error),
            None => Ok(touched_store),
        }
    }

    /// Queues the last log of a flow that has closed. It always queues: a fully
    /// flushed connection still has to record its end, even when the final
    /// delta is empty.
    pub(super) fn queue_closing_log(&self, key: FlowKey, flow: &ActiveFlow) {
        if let Some(attribution) = attribution_update(flow) {
            self.queue_attribution(attribution);
        }
        let mut log = Self::build_connection_log(&key, flow);
        log.is_close = true;

        if let Some(processor) = &self.processor {
            // The last log for the row: look once more unless the name is final.
            // Evidence that arrived since the last flush has been noticed by
            // nothing yet, and no later flush will find this flow to tell.
            let mut name_lookup = flow.name_lookup.clone();
            if let Some(arrived_ms) = processor.evidence_not_yet_taken(key.remote_addr) {
                name_lookup.note_evidence(arrived_ms);
            }
            let request = name_lookup.closing_request(
                flow.pid,
                flow.app_id,
                opening(flow),
                netmetrics_core::unix_now_ms(),
            );
            let naming = processor.enrich_connection_log_with_geo(
                crate::processor::EnrichContext {
                    key: &key,
                    flow_pid: flow.pid,
                    app_path: &flow.app_path,
                    app_name: &flow.app_name,
                    request,
                    geo_resolved: flow.geo.is_some(),
                },
                &mut log,
            );
            processor.publish_closed_flow(&flow.app_path, &flow.app_name, &log);
            processor.await_final_name(
                flow.pid,
                key.remote_addr,
                &flow.app_name,
                opening(flow),
                naming,
                &log,
            );
        }

        // The close is a change of its own.
        set_to_unwritten(&mut log, flow, true);
        self.push_pending_log(log);
    }

    pub(super) fn queue_attribution(&self, attribution: ConnectionLogAttribution) -> bool {
        let mut pending = self.pending_attributions.lock();
        if pending.contains(&attribution) {
            return true;
        }
        if pending.len() >= self.attribution_cap {
            drop(pending);
            self.note_shed_record("re-attribution");
            return false;
        }
        pending.push_back(attribution);
        true
    }

    /// Drains queued re-attributions, bounding one pass by the entries present at its
    /// start so a producer that keeps enqueueing cannot extend the loop indefinitely.
    /// Anything queued during the pass waits for the next flush.
    ///
    /// Once failures have lasted long enough to report an outage, the entries of a
    /// rejected chunk are tried one at a time, as connection logs are, so the one at
    /// fault is dropped instead of blocking the queue (see [`write_isolating`]).
    fn flush_attributions(&self) -> Result<bool> {
        let isolate = self.queue_flush_failures.load(Ordering::Relaxed) + 1
            >= FLOW_FLUSH_FAILURES_BEFORE_DEGRADED;
        let mut left = self.pending_attributions.lock().len();
        let mut flushed = false;
        loop {
            let chunk: Vec<ConnectionLogAttribution> = {
                let pending = self.pending_attributions.lock();
                pending
                    .iter()
                    .take(left.min(WRITE_CHUNK))
                    .cloned()
                    .collect()
            };
            if chunk.is_empty() {
                return Ok(flushed);
            }
            left -= chunk.len();
            match self.store.reattribute(&chunk) {
                Ok(()) => self.remove_pending_attributions(&chunk),
                Err(_) if isolate => {
                    let isolated = write_isolating(
                        chunk.clone(),
                        |entry| self.store.reattribute(entry),
                        |entry, error| {
                            tracing::warn!(
                                error = %error,
                                conn_id = entry.conn_id,
                                "dropping a re-attribution the store keeps rejecting"
                            );
                        },
                    );
                    let unwritten = isolated.as_ref().err().map_or(0, |(rows, _)| rows.len());
                    self.remove_pending_attributions(&chunk[..chunk.len() - unwritten]);
                    if let Err((_, error)) = isolated {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
            flushed = true;
        }
    }

    fn remove_pending_attributions(&self, settled: &[ConnectionLogAttribution]) {
        let mut pending = self.pending_attributions.lock();
        for attribution in settled {
            // Almost always the front: the queue is flushed in order.
            if pending.front() == Some(attribution) {
                pending.pop_front();
            } else if let Some(index) = pending.iter().position(|item| item == attribution) {
                pending.remove(index);
            }
        }
    }

    pub(super) fn evict_idle(&self) {
        let cutoff = OffsetDateTime::now_utc() - self.idle_timeout;
        let stale_keys: Vec<FlowKey> = self
            .active
            .lock()
            .iter()
            .filter_map(|(key, flow)| (flow.last_seen < cutoff).then_some(*key))
            .collect();

        // A recent positive can keep an idle connection another sweep.
        // A missing row needs a read started during this sweep. On failure
        // leave TCP alone and retry next time. UDP has no such dependency.
        let established = idle_tcp_snapshot(&stale_keys, SocketOwnerCache::shared());
        for key in stale_keys {
            if key.protocol == Protocol::Tcp
                && established
                    .as_ref()
                    .is_none_or(|table| table.owners().contains_established_tcp(&key))
            {
                continue;
            }
            // A let-else drops the guard at the end of its statement; an if-let
            // would hold it through finalization in the body.
            let Some(flow) = self.active.lock().remove(&key) else {
                continue;
            };
            self.evict(key, flow);
        }
    }

    /// Builds a lifetime-total log for enrichment and close publication.
    /// Convert bytes to persistence deltas only after those steps.
    pub(super) fn build_connection_log(key: &FlowKey, flow: &ActiveFlow) -> NewConnectionLog {
        NewConnectionLog {
            timestamp: flow.opened_at,
            app_id: flow.app_id,
            app_path: flow.app_path.clone(),
            protocol: crate::processor::protocol_label(key.protocol).to_owned(),
            src_ip: key.local_addr.to_string(),
            src_port: i32::from(key.local_port),
            dst_ip: key.remote_addr.to_string(),
            dst_port: i32::from(key.remote_port),
            // Seed the stored value, which enrichment weighs a newly judged
            // name against.
            dst_domain: flow.persisted_domain.clone(),
            bytes_sent: i64::try_from(flow.bytes_sent).unwrap_or(i64::MAX),
            bytes_received: i64::try_from(flow.bytes_received).unwrap_or(i64::MAX),
            action_taken: "ALLOWED".to_owned(),
            last_seen: flow.last_seen,
            country_code: flow
                .geo
                .as_ref()
                .map_or_else(String::new, |geo| geo.country_code.clone()),
            isp: flow
                .geo
                .as_ref()
                .map_or_else(String::new, |geo| geo.isp.clone()),
            blocklist_names: String::new(),
            conn_id: conn_id_to_i64(flow.conn_id),
            conn_pid: pid_to_i32(flow.open_pid),
            // Set by `queue_closing_log` for the log that ends a closed flow.
            is_close: false,
            replace_domain: false,
            // Set, as the bytes are, by `set_to_unwritten`.
            updates: 1,
        }
    }
}

fn attribution_update(flow: &ActiveFlow) -> Option<ConnectionLogAttribution> {
    (flow.db_row_created
        && flow.persisted_app_id != flow.app_id
        && flow.persisted_app_id > 0
        && flow.app_id > 0)
        .then(|| ConnectionLogAttribution {
            from_app_id: flow.persisted_app_id,
            to_app_id: flow.app_id,
            conn_id: conn_id_to_i64(flow.conn_id),
            conn_pid: pid_to_i32(flow.open_pid),
            conn_start: flow.opened_at,
        })
}

/// Gives `write` the `rows` one at a time, in order, each its own transaction.
///
/// A rejected row is dropped, and `dropped` told, once a row after it is
/// accepted: the store is evidently writable, so the fault is the row's. Any
/// number of rows side by side can be dropped that way. Rows rejected with
/// none accepted after them are handed back unwritten with the rows not tried,
/// because that is what an outage looks like too, and so are rejections that
/// use up the pass's time (see [`isolation_spent`]). What is handed back is
/// always the end of `rows`.
fn write_isolating<T>(
    rows: Vec<T>,
    write: impl Fn(&[T]) -> Result<()>,
    dropped: impl Fn(&T, &crate::FlowError),
) -> std::result::Result<(), (Vec<T>, crate::FlowError)> {
    let started = Instant::now();
    let mut rows = rows.into_iter();
    // The rows rejected since the last one accepted, and the first of their
    // errors.
    let mut rejected: Vec<T> = Vec::new();
    let mut error: Option<crate::FlowError> = None;
    for row in rows.by_ref() {
        match write(std::slice::from_ref(&row)) {
            Ok(()) => {
                if let Some(error) = error.take() {
                    for bad in rejected.drain(..) {
                        dropped(&bad, &error);
                    }
                }
            }
            Err(rejection) => {
                rejected.push(row);
                error.get_or_insert(rejection);
                if isolation_spent(started, rejected.len()) {
                    break;
                }
            }
        }
    }
    match error {
        Some(error) => {
            rejected.extend(rows);
            Err((rejected, error))
        }
        None => Ok(()),
    }
}

/// Whether a pass writing a failing queue an entry at a time, begun at
/// `started`, has seen enough of the store saying no: `rejections` in a row,
/// or rejections slow enough to use up the pass's time. Either reads as an
/// outage, which the next flush tries again.
fn isolation_spent(started: Instant, rejections: usize) -> bool {
    rejections >= FLOW_ISOLATION_MAX_REJECTIONS || started.elapsed() >= FLOW_ISOLATION_BUDGET
}

/// Maps a tracker session id onto the store's `conn_id` column.
///
/// The store reserves 0 for legacy/unattributed rows that must never match,
/// and session ids start at one, so the mapping is exact in practice.
pub(super) fn conn_id_to_i64(conn_id: u64) -> i64 {
    i64::try_from(conn_id).unwrap_or(i64::MAX)
}

/// Maps a pid onto the store's `conn_pid` identity component.
pub(super) fn pid_to_i32(pid: u32) -> i32 {
    i32::try_from(pid).unwrap_or(0)
}

/// The bytes `flow` has sent and received that its row does not have yet.
fn unwritten_bytes(flow: &ActiveFlow) -> (u64, u64) {
    (
        flow.bytes_sent.saturating_sub(flow.persisted_sent),
        flow.bytes_received.saturating_sub(flow.persisted_received),
    )
}

/// Turns a `log` of `flow` from its lifetime totals into what the store is to add.
/// `other_change` says whether the log changes more than the row's bytes.
fn set_to_unwritten(log: &mut NewConnectionLog, flow: &ActiveFlow, other_change: bool) {
    let (sent, received) = unwritten_bytes(flow);
    log.bytes_sent = i64::try_from(sent).unwrap_or(i64::MAX);
    log.bytes_received = i64::try_from(received).unwrap_or(i64::MAX);
    log.updates = flow.byte_saves.updates(other_change);
}

/// Whether an active flow can still produce a writable row change.
///
/// Any real update requires bytes that are due, a row that does not exist yet, or a
/// name that a lookup could now judge differently. Enrichment on a tick without due
/// bytes is otherwise discarded by the post-enrich skip.
fn flow_may_need_active_persist(flow: &ActiveFlow, bytes_due: bool) -> bool {
    bytes_due || !flow.db_row_created || flow.name_lookup.due(flow.pid, flow.app_id)
}

/// Whether the row of `flow` is put off: nothing names its owner yet, and the tracker
/// heard of it less than [`UNOWNED_FLOW_WRITE_DELAY`] ago, so netmet may still name it.
pub(super) fn should_defer_unknown_persist(flow: &ActiveFlow) -> bool {
    is_unowned(flow) && OffsetDateTime::now_utc() - flow.heard_at < UNOWNED_FLOW_WRITE_DELAY
}

/// Limit the whole sweep to one wait for another caller's in-flight read.
const SOCKET_TABLE_WAIT: Duration = Duration::from_secs(1);

/// Reuse the shared table for up to half a maintenance period. One
/// missing tuple triggers a single fresh read for the whole sweep.
pub(super) fn idle_tcp_snapshot<S>(
    keys: &[FlowKey],
    cache: &SocketOwnerCache<S>,
) -> Option<Arc<CachedSnapshot>>
where
    S: Fn(Protocol) -> netmetrics_core::SocketOwnerSnapshot,
{
    let tcp = || keys.iter().filter(|key| key.protocol == Protocol::Tcp);
    tcp().next()?;
    let since = Instant::now();
    let wait = since
        .checked_add(SOCKET_TABLE_WAIT)
        .map_or(Wait::Never, Wait::Until);
    let read = |at| cache.snapshot_since(Protocol::Tcp, at, wait).ok();
    let recent = read(
        since
            .checked_sub(FLOW_MAINTENANCE_INTERVAL / 2)
            .unwrap_or(since),
    )?;
    if recent.captured_at() < since
        && tcp().any(|key| !recent.owners().contains_established_tcp(key))
    {
        return read(since);
    }
    Some(recent)
}

/// When `flow` opened, on the clock its DNS hints are stamped by
/// ([`event_or_receipt_ms`]), when the tracker heard of it, and when its process started,
/// for judging the hints that name it.
fn opening(flow: &ActiveFlow) -> crate::processor::Opening {
    let heard_ms = unix_ms(flow.heard_at);
    crate::processor::Opening {
        at_ms: event_or_receipt_ms(flow.open_ts, heard_ms),
        heard_at: heard_ms,
        process_started_ms: flow.process_start_ts.unwrap_or(0),
    }
}
