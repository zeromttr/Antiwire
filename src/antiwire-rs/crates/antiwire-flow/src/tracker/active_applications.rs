//! Which applications have live flows, which scripts of theirs those belong to, and what they
//! amount to.

use std::collections::{HashMap, HashSet};

use antiwire_policy::AppIdentity;
use antiwire_store::Script;
use netmetrics::FlowKey;
use time::OffsetDateTime;

use super::attribution::program_key;
use super::{ActiveFlow, FlowTracker};
use crate::history::FlowStore;

/// Distinct applications whose finished-flow bytes are remembered for rates.
/// Beyond this, new applications simply start from their live flows.
const CLOSED_APP_BYTES_CAP: usize = 4_096;
/// Scripts of one application whose finished-flow bytes are remembered. Beyond this all of them
/// are forgotten: scripts come and go, and those long gone must not keep out the next.
const CLOSED_SCRIPT_BYTES_CAP: usize = 256;
/// Destinations reported per application, and per script.
const TOP_DESTINATIONS: usize = 3;

/// One application owning live flows (see [`FlowTracker::active_applications`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActiveApplication {
    /// Stable identity (see [`program_key`]), for pairing snapshots.
    pub key: String,
    pub app_name: String,
    pub app_path: String,
    pub totals: FlowTotals,
    /// The same by script, when any live flow is a known script's. `None` has the rest.
    pub scripts: Vec<(Option<Script>, FlowTotals)>,
}

/// What some live flows amount to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlowTotals {
    /// The flows, leaving out those whose connection is no longer
    /// established and has not closed yet.
    pub connection_count: u32,
    /// Bytes moved since the daemon started, finished flows included, so two
    /// snapshots give a rate. It is lower than before only when a flow was
    /// re-attributed away or the finished ones were forgotten.
    pub total_sent: u64,
    pub total_received: u64,
    /// Busiest destinations first (domain once known, else the IP).
    pub top_destinations: Vec<String>,
    pub destination_count: u32,
    /// When the newest live flow opened.
    pub newest_opened_at: Option<OffsetDateTime>,
}

/// Bytes sent and received.
type Bytes = (u64, u64);

fn add(total: &mut Bytes, bytes: Bytes) {
    total.0 = total.0.saturating_add(bytes.0);
    total.1 = total.1.saturating_add(bytes.1);
}

/// The bytes of an application's finished flows, in all and by script.
#[derive(Debug, Default)]
pub(super) struct ClosedBytes {
    all: Bytes,
    by_script: HashMap<Option<Script>, Bytes>,
}

impl ClosedBytes {
    fn add(&mut self, script: Option<Script>, bytes: Bytes) {
        add(&mut self.all, bytes);
        if self.by_script.len() >= CLOSED_SCRIPT_BYTES_CAP && !self.by_script.contains_key(&script)
        {
            self.by_script.clear();
        }
        add(self.by_script.entry(script).or_default(), bytes);
    }
}

/// Adds up live flows.
#[derive(Default)]
struct Tally {
    count: u32,
    bytes: Bytes,
    destinations: HashMap<String, u64>,
    newest: Option<OffsetDateTime>,
}

impl Tally {
    fn add(&mut self, key: &FlowKey, flow: &ActiveFlow) {
        if !flow.finishing {
            self.count = self.count.saturating_add(1);
        }
        add(&mut self.bytes, (flow.bytes_sent, flow.bytes_received));
        let destination = if flow.persisted_domain.is_empty() {
            key.remote_addr.to_string()
        } else {
            flow.persisted_domain.as_str().to_owned()
        };
        self.visit(
            destination,
            flow.bytes_sent.saturating_add(flow.bytes_received),
        );
        self.newest = self.newest.max(Some(flow.opened_at));
    }

    fn add_all(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        add(&mut self.bytes, other.bytes);
        for (destination, bytes) in &other.destinations {
            self.visit(destination.clone(), *bytes);
        }
        self.newest = self.newest.max(other.newest);
    }

    fn visit(&mut self, destination: String, bytes: u64) {
        let visited = self.destinations.entry(destination).or_default();
        *visited = visited.saturating_add(bytes);
    }

    /// What was added up, with the bytes of the flows that finished before.
    fn totals(self, closed: Bytes) -> FlowTotals {
        let mut destinations: Vec<(String, u64)> = self.destinations.into_iter().collect();
        destinations.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        FlowTotals {
            connection_count: self.count,
            total_sent: closed.0.saturating_add(self.bytes.0),
            total_received: closed.1.saturating_add(self.bytes.1),
            destination_count: u32::try_from(destinations.len()).unwrap_or(u32::MAX),
            top_destinations: destinations
                .into_iter()
                .take(TOP_DESTINATIONS)
                .map(|(destination, _)| destination)
                .collect(),
            newest_opened_at: self.newest,
        }
    }
}

impl<S: FlowStore> FlowTracker<S> {
    /// Returns how many distinct applications own at least one tracked flow.
    ///
    /// Flows whose program is not known are left out rather than counted as one "unknown"
    /// application.
    #[must_use]
    pub fn active_application_count(&self) -> u32 {
        let active = self.active.lock();
        let apps: HashSet<String> = active
            .values()
            .filter_map(|flow| program_key(&flow.owner.app))
            .collect();
        u32::try_from(apps.len()).unwrap_or(u32::MAX)
    }

    /// Applications owning at least one tracked flow, with running byte totals
    /// and their busiest destinations. Unattributed flows are left out, as in
    /// [`Self::active_application_count`].
    #[must_use]
    pub(crate) fn active_applications(&self) -> Vec<ActiveApplication> {
        let mut apps: HashMap<String, (AppIdentity, HashMap<Option<Script>, Tally>)> =
            HashMap::new();
        {
            let active = self.active.lock();
            for (flow_key, flow) in active.iter() {
                let Some(key) = program_key(&flow.owner.app) else {
                    continue;
                };
                let (_, by_script) = apps
                    .entry(key)
                    .or_insert_with(|| (flow.owner.app.clone(), HashMap::new()));
                by_script
                    .entry(flow.owner.script())
                    .or_default()
                    .add(flow_key, flow);
            }
        }

        let closed = self.closed_app_bytes.lock();
        apps.into_iter()
            .map(|(key, (app, by_script))| {
                let closed = closed.get(&key);
                let mut all = Tally::default();
                for part in by_script.values() {
                    all.add_all(part);
                }
                let any_script = by_script.keys().any(Option::is_some);
                let scripts = by_script.into_iter().filter(|_| any_script);
                ActiveApplication {
                    totals: all.totals(closed.map(|closed| closed.all).unwrap_or_default()),
                    scripts: scripts
                        .map(|(script, part)| {
                            let closed = closed.and_then(|closed| closed.by_script.get(&script));
                            let totals = part.totals(closed.copied().unwrap_or_default());
                            (script, totals)
                        })
                        .collect(),
                    key,
                    app_name: app.name,
                    app_path: app.path,
                }
            })
            .collect()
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
        closed
            .entry(key)
            .or_default()
            .add(flow.owner.script(), (flow.bytes_sent, flow.bytes_received));
    }
}
