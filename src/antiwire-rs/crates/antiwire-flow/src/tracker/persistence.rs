//! What each flow's row is to be given, and when.

use super::{ActiveFlow, FlowOwner, FlowTracker};
use crate::history::{FlowStore, RowChange};
use antiwire_events::TrafficEvent;
use antiwire_store::NewConnectionLog;
use antiwire_tuning::UNOWNED_FLOW_WRITE_DELAY;
use netmetrics_core::FlowKey;
use std::sync::Arc;
use std::time::Instant;

/// What a pass over the active flows leaves for a later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Leaves {
    /// The bytes of flows that had some written lately (see [`ByteSaves`]), and what
    /// [`Self::Unowned`] leaves.
    RecentBytes,
    /// The rows of flows netmet may still name an owner for.
    Unowned,
    /// Nothing. At shutdown no later pass comes, so an unowned flow whose row is still
    /// being put off would lose its bytes; after history is deleted a later pass would
    /// bring back what was deleted.
    Nothing,
}

impl<S: FlowStore> FlowTracker<S> {
    /// Hands over everything known of the flows so far and waits until it is written, on the
    /// caller's thread and between two units of [`Self::run`]'s work, so that deleting
    /// history afterwards deletes it too. What the store rejects is written later, as ever.
    pub fn save_unsaved(&self) {
        {
            let _held = self.unit.lock();
            self.save_active_flows(Leaves::Nothing);
        }
        self.store.flush();
    }

    /// Hands over what is new about the active flows, but for what `leaves` says to leave.
    pub(super) fn save_active_flows(&self, leaves: Leaves) {
        self.note_new_evidence();

        let now = Instant::now();
        let bytes_due = |flow: &ActiveFlow| {
            unwritten_bytes(flow) != (0, 0)
                && (leaves != Leaves::RecentBytes || flow.byte_saves.due(now))
        };
        let mut flows: Vec<(FlowKey, ActiveFlow)> = {
            let mut active = self.active.lock();
            active
                .iter_mut()
                .filter_map(|(key, flow)| {
                    // Decided before cloning and enriching, which most flows need neither
                    // of on most passes.
                    if !flow_may_need_active_persist(flow, bytes_due(flow)) {
                        flow.byte_saves.note_put_off();
                        return None;
                    }
                    if leaves != Leaves::Nothing && should_defer_unknown_persist(flow) {
                        return None;
                    }
                    Some((*key, flow.clone()))
                })
                .collect()
        };

        // As they are written, by when they opened.
        flows.sort_unstable_by_key(|(_, flow)| flow.row);

        let mut changes: Vec<RowChange> = Vec::new();
        // The last change of a flow whose bytes were published a while ago, and its record.
        let mut published_before: Option<(usize, Arc<TrafficEvent>)> = None;
        for (key, flow) in flows {
            let mut log = Self::build_connection_log(&key, &flow);
            let FlowOwner {
                pid, app_id, app, ..
            } = &flow.owner;
            let request = flow.name_lookup.request(*pid, *app_id, opening(&flow));
            // What a lookup made on this pass said of its answer, if one was made.
            let looked_up = self.processor.enrich_connection_log_with_geo(
                crate::processor::EnrichContext {
                    key: &key,
                    flow_pid: *pid,
                    app,
                    request,
                    geo_resolved: flow.geo.is_some(),
                },
                &mut log,
            );
            // Enrichment leaves the log with the name the row should have.
            let other_change = !flow.db_row_created
                || log.dst_domain != flow.persisted_domain
                || owner_changed(&flow);
            let row_changed = other_change || bytes_due(&flow);
            let mut active = self.active.lock();
            let Some(live) = active.get_mut(&key).filter(|live| live.row == flow.row) else {
                continue;
            };
            if live.geo.is_none() {
                live.geo = Some(super::CachedGeo {
                    country_code: log.country_code.clone(),
                    isp: log.isp.clone(),
                });
            }
            if let Some(naming) = looked_up {
                live.name_lookup.made(*pid, *app_id, naming);
            }
            if !row_changed {
                live.byte_saves.note_put_off();
                continue;
            }
            if unwritten_bytes(&flow) == (0, 0) {
                live.byte_saves.note_saved(live.byte_saves.saved_at);
            } else {
                if live.byte_saves.put_off > 0
                    && let Some(record) = self.byte_template(live, &key)
                {
                    published_before = Some((changes.len(), record));
                }
                live.byte_saves.note_saved(Some(now));
            }
            live.persisted_sent = flow.bytes_sent;
            live.persisted_received = flow.bytes_received;
            live.db_row_created = true;
            live.persisted_app_id = *app_id;
            live.persisted_domain = log.dst_domain.clone();
            drop(active);
            // Enrichment uses lifetime totals to distinguish transferred traffic
            // from a blocked attempt. The additive store receives only new bytes.
            set_to_unwritten(&mut log, &flow, other_change);
            changes.push(RowChange::new(log, app));
        }
        if let Some((index, record)) = published_before {
            let processor = Arc::clone(&self.processor);
            changes[index].then(Box::new(move || processor.publish_late_save(record)));
        }
        if !changes.is_empty() {
            self.store.save(changes);
        }
    }

    /// Has the connections looked up again whose address DNS evidence has just arrived for:
    /// they may now be named, or named better. Nothing else prompts another lookup. Closed
    /// ones are looked up here and now, and open ones as their rows are written.
    fn note_new_evidence(&self) {
        let named = self.processor.take_newly_named();
        self.processor.settle_closed_names(&named);
        if named.is_empty() {
            return;
        }
        for (key, flow) in self.active.lock().iter_mut() {
            if let Some(arrived) = named.arrived_at(key.remote_addr) {
                flow.name_lookup.note_evidence(arrived);
            }
        }
    }

    /// Hands over the last log of a flow that has closed. There always is one: a
    /// connection with nothing new to write still has to record its end.
    pub(super) fn save_closed_flow(&self, key: FlowKey, flow: &ActiveFlow) {
        let mut log = Self::build_connection_log(&key, flow);
        log.is_close = true;

        let FlowOwner {
            pid, app_id, app, ..
        } = &flow.owner;
        // The last log for the row: look once more unless the name is final. Evidence that
        // arrived since the last flush has been noticed by nothing yet, and no later flush
        // will find this flow to tell.
        let mut name_lookup = flow.name_lookup.clone();
        if let Some(arrived) = self.processor.evidence_not_yet_taken(key.remote_addr) {
            name_lookup.note_evidence(arrived);
        }
        let request = name_lookup.closing_request(*pid, *app_id, opening(flow), Instant::now());
        let naming = self.processor.enrich_connection_log_with_geo(
            crate::processor::EnrichContext {
                key: &key,
                flow_pid: *pid,
                app,
                request,
                geo_resolved: flow.geo.is_some(),
            },
            &mut log,
        );
        self.processor.publish_closed_flow(app, &log);
        self.processor
            .await_final_name(*pid, key.remote_addr, app, opening(flow), naming, &log);

        // The close is a change of its own.
        set_to_unwritten(&mut log, flow, true);
        self.store.save(vec![RowChange::new(log, app)]);
    }

    /// Builds a lifetime-total log for enrichment and close publication.
    /// Convert bytes to persistence deltas only after those steps.
    pub(super) fn build_connection_log(key: &FlowKey, flow: &ActiveFlow) -> NewConnectionLog {
        NewConnectionLog {
            id: flow.row,
            timestamp: flow.opened_at,
            app_id: flow.owner.app_id,
            app_path: flow.owner.app.path.clone(),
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
            // Set by `save_closed_flow` for the log that ends a closed flow.
            is_close: false,
            // Set, as the bytes are, by `set_to_unwritten`.
            updates: 1,
        }
    }
}

/// Whether the row of `flow` names another owner than the flow has now.
fn owner_changed(flow: &ActiveFlow) -> bool {
    flow.persisted_app_id != flow.owner.app_id
}

/// The bytes `flow` has sent and received that have not been handed over.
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
/// Any real update requires bytes that are due, a row that does not exist yet, an owner
/// the row does not have, or a name that a lookup could now judge differently. Enrichment
/// on a tick without due bytes is otherwise discarded by the post-enrich skip.
fn flow_may_need_active_persist(flow: &ActiveFlow, bytes_due: bool) -> bool {
    bytes_due
        || !flow.db_row_created
        || owner_changed(flow)
        || flow.name_lookup.due(flow.owner.pid, flow.owner.app_id)
}

/// Whether the row of `flow` is put off: nothing names its owner yet, and the tracker
/// heard of it less than [`UNOWNED_FLOW_WRITE_DELAY`] ago, so netmet may still name it.
pub(super) fn should_defer_unknown_persist(flow: &ActiveFlow) -> bool {
    flow.owner.app.is_unknown() && flow.heard_at.elapsed() < UNOWNED_FLOW_WRITE_DELAY
}

/// When `flow` opened, when the tracker heard of it, and when its process started, for
/// judging the hints that name it.
fn opening(flow: &ActiveFlow) -> crate::processor::Opening {
    crate::processor::Opening {
        at: flow.opened.at,
        heard_at: flow.heard_at,
        process_started: flow.owner.process_started,
    }
}
