//! How the collector released what it held, for the attribution harness
//! (`tests/attribution.rs`): each held flow's release, to show beside a flow it scored badly,
//! and the releases of flows and DNS answers counted apart by why. It records nothing until
//! a test starts it.

use super::hold::HeldFlow;
pub use super::hold::Release;
use netmetrics_core::FlowKey;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Most flow releases the journal keeps; later ones are counted, not kept.
const MAX_RELEASES: usize = 65_536;

/// How a held flow was released, and what the process table said of its start key then.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldRelease {
    /// The flow.
    pub key: FlowKey,
    /// The PID its events named.
    pub pid: u32,
    /// When it opened, in Unix epoch milliseconds.
    pub open_ts: u64,
    /// The start key of the process that opened it, or zero when unknown.
    pub start_key: u64,
    /// Why it was released.
    pub why: Release,
    /// What the process table said of `start_key` at the release: `Some(true)` when it held
    /// that start, `Some(false)` when it held the PID's processes with other keys only, and
    /// `None` when the time named the flow.
    pub key_settled: Option<bool>,
    /// How long it was held, when the release had a time.
    pub held_ms: Option<u128>,
}

/// Releases counted by what was held, each indexed by its [`Release`] as `usize`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HoldCounts {
    /// Held flows released.
    pub flows: [u64; Release::ALL.len()],
    /// Held DNS answers released.
    pub dns: [u64; Release::ALL.len()],
}

/// What [`take_hold_journal`] returns.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HoldJournal {
    /// The flow releases, in order, up to the journal's bound.
    pub releases: Vec<HoldRelease>,
    /// Flow releases past the bound, counted and not kept.
    pub dropped: u64,
}

#[derive(Default)]
struct Journal {
    kept: HoldJournal,
    counts: HoldCounts,
}

static JOURNAL: Mutex<Option<Journal>> = Mutex::new(None);

/// Runs `record` on the journal while it runs.
fn with_journal(record: impl FnOnce(&mut Journal)) {
    if let Some(journal) = JOURNAL
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
    {
        record(journal);
    }
}

/// Starts recording releases, discarding any recorded before.
pub fn start_hold_journal() {
    *JOURNAL.lock().unwrap_or_else(PoisonError::into_inner) = Some(Journal::default());
}

/// The releases counted since [`start_hold_journal`], or none when the journal is not running.
pub fn hold_counts() -> HoldCounts {
    let journal = JOURNAL.lock().unwrap_or_else(PoisonError::into_inner);
    journal
        .as_ref()
        .map_or_else(HoldCounts::default, |journal| journal.counts)
}

/// Stops recording, and returns the flow releases recorded since [`start_hold_journal`].
pub fn take_hold_journal() -> HoldJournal {
    let mut journal = JOURNAL.lock().unwrap_or_else(PoisonError::into_inner);
    journal
        .take()
        .map(|journal| journal.kept)
        .unwrap_or_default()
}

/// Records the release of the flow `held`, opened at `open_ts`, while the journal runs.
pub(super) fn record_flow(
    key: FlowKey,
    held: &HeldFlow,
    open_ts: u64,
    why: Release,
    key_settled: Option<bool>,
    now: Option<Instant>,
) {
    with_journal(|journal| {
        journal.counts.flows[why as usize] += 1;
        if journal.kept.releases.len() >= MAX_RELEASES {
            journal.kept.dropped += 1;
            return;
        }
        journal.kept.releases.push(HoldRelease {
            key,
            pid: held.pid,
            open_ts,
            start_key: held.start_key,
            why,
            key_settled,
            held_ms: now.map(|now| now.saturating_duration_since(held.since).as_millis()),
        });
    });
}

/// Counts the release of a held DNS answer while the journal runs.
pub(super) fn record_dns(why: Release) {
    with_journal(|journal| journal.counts.dns[why as usize] += 1);
}
