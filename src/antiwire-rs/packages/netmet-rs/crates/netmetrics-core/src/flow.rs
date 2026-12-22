//! Capacity-bounded flow storage shared by every platform backend.

use crate::attribution_stats::{ATTRIBUTION, AttributionCounters};
use crate::{FlowKey, FlowMeta, FlowRecord};
use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::net::IpAddr;

mod attribution;
mod lifecycle;
#[cfg(test)]
mod tests;

#[derive(Debug)]
struct FlowEntry {
    meta: FlowMeta,
    /// When the latest event on it happened, in Unix epoch milliseconds.
    last_ts: u64,
    generation: u64,
    /// True once the backend reported the connection no longer established
    /// ([`FlowTable::finish`]).
    finishing: bool,
    /// The start key of the process that opened it, or zero when unknown
    /// ([`FlowTable::name_by_start_key`]).
    start_key: u64,
}

impl FlowEntry {
    fn record(&self, key: FlowKey) -> FlowRecord {
        FlowRecord {
            key,
            meta: self.meta.clone(),
        }
    }
}

/// A UDP socket that closed, the last its process had bound to that endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClosedUdpSocket {
    /// Local address; unspecified covers every address that wildcard receives for.
    pub local_addr: IpAddr,
    /// Local port.
    pub local_port: u16,
    /// The PID of the process that had bound it.
    pub pid: u32,
    /// That process's start key ([`crate::ProcessIdentity::start_key`]), or zero when unknown.
    pub start_key: u64,
    /// When it closed, in Unix epoch milliseconds.
    pub closed_at: u64,
}

/// Result of inserting or implicitly creating a flow row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpsertOutcome {
    /// Canonical key used by the table after tuple-orientation reconciliation.
    pub key: FlowKey,
    /// Whether the requested key was newly inserted.
    pub inserted: bool,
    /// Whether a pre-existing flow gained or changed PID/process attribution.
    pub attribution_changed: bool,
    /// Whether a pre-existing flow adopted a socket cookie it did not previously have.
    pub cookie_learned: bool,
    /// Least-recently-used row displaced by the insert.
    pub evicted: Option<FlowRecord>,
    /// Row displaced because its cookie proved the tuple is now a different socket.
    ///
    /// Distinct from [`UpsertOutcome::evicted`], which signals capacity pressure.
    pub superseded: Option<FlowRecord>,
}

/// Single-owner, capacity-bounded flow accounting table.
#[derive(Debug)]
pub struct FlowTable {
    entries: HashMap<FlowKey, FlowEntry>,
    lru: VecDeque<(FlowKey, u64)>,
    generation: u64,
    max_flows: usize,
    /// Entries evicted because the table was full.
    evicted: u64,
    /// Where naming flows is counted: [`ATTRIBUTION`], or a test's own.
    counters: &'static AttributionCounters,
}

impl FlowTable {
    /// Creates a table.
    ///
    /// # Panics
    ///
    /// Panics when `max_flows` is zero.
    pub fn new(max_flows: usize) -> Self {
        assert!(max_flows > 0, "flow capacity must be non-zero");
        Self {
            entries: HashMap::with_capacity(max_flows.min(4096)),
            lru: VecDeque::with_capacity(max_flows.min(4096)),
            generation: 0,
            max_flows,
            evicted: 0,
            counters: &ATTRIBUTION,
        }
    }

    /// [`Self::new`], counting naming flows into `counters` rather than [`ATTRIBUTION`], so
    /// a test of the crates that build on this one counts apart from the others. No
    /// compatibility promise.
    ///
    /// # Panics
    ///
    /// Panics when `max_flows` is zero.
    #[cfg(feature = "test-support")]
    pub fn counting_into(max_flows: usize, counters: &'static AttributionCounters) -> Self {
        Self {
            counters,
            ..Self::new(max_flows)
        }
    }

    /// Returns how many entries were evicted because the table was full.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Looks up a flow record.
    pub fn get(&self, key: &FlowKey) -> Option<FlowRecord> {
        self.entries.get(key).map(|entry| entry.record(*key))
    }

    fn ensure_capacity(&mut self) -> Option<FlowRecord> {
        if self.entries.len() < self.max_flows {
            return None;
        }
        while let Some((key, generation)) = self.lru.pop_front() {
            if let Entry::Occupied(entry) = self.entries.entry(key)
                && entry.get().generation == generation
            {
                self.evicted = self.evicted.saturating_add(1);
                return Some(entry.remove().record(key));
            }
        }
        None
    }

    /// Advances the table's `generation` counter. It takes the counter, not the table,
    /// so a caller can hold a row while it does.
    fn next_generation(generation: &mut u64) -> u64 {
        *generation = generation.wrapping_add(1);
        *generation
    }

    fn record_access(&mut self, key: FlowKey, generation: u64) {
        let queue_cap = self.max_flows.saturating_mul(4);
        if self.lru.len() >= queue_cap {
            let mut live: Vec<_> = self
                .entries
                .iter()
                .map(|(key, entry)| (entry.generation, *key))
                .collect();
            live.sort_unstable();
            self.lru = live
                .into_iter()
                .map(|(generation, key)| (key, generation))
                .collect();
        }
        self.lru.push_back((key, generation));
    }

    /// Maps a byte/disconnect tuple to an already-open flow when a backend reports
    /// the reverse orientation (UDP Recv, or a TCP event that missed Connect).
    ///
    /// Only for a key that may match reversed ([`FlowKey::may_match_reversed`]).
    pub fn resolve_existing_key(&self, key: FlowKey) -> FlowKey {
        if key.may_match_reversed()
            && !self.entries.contains_key(&key)
            && self.entries.contains_key(&key.reverse())
        {
            key.reverse()
        } else {
            key
        }
    }
}
