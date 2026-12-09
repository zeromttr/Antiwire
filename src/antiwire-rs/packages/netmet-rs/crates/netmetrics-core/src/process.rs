use crate::{ProcessIdentity, ProcessInfo};
use std::collections::{BTreeSet, HashMap, hash_map::Entry};

/// The PID of the Windows System process. It sends and receives for other processes, so an
/// event that names it may be about a socket some user process owns.
pub const WINDOWS_SYSTEM_PID: u32 = 4;

/// How long a stopped process stays in the table, for its events that arrive late. A
/// source of flows can fall well behind the source of process events: on one host the
/// kernel session's flows arrived 98 seconds after the processes that opened them had
/// stopped, and a minute's retention left them with no process to be named for. A host
/// that starts ten processes a second holds some nine thousand stopped ones at this length.
const RETENTION_MS: u64 = 15 * 60_000;
/// How far an event may be timed after its process stopped, or before it started: the
/// clocks of different sources disagree by that much.
pub const PROCESS_CLOCK_SKEW_MS: u64 = 1_000;
/// The generations of one PID the table keeps, the latest first. A source of flows may
/// deliver them a second or more after the process events of their time: in the elevated
/// runs Windows gave one PID to a new process every 200 ms, and three of them had started
/// and stopped before the flows of the first arrived. This keeps the processes of well
/// over a second at that rate.
const GENERATIONS: usize = 8;

/// Whether `process` may have run at `t`: it had started by then, by the clock of whichever
/// source timed `t`.
pub(crate) fn started_by(process: &ProcessIdentity, t: u64) -> bool {
    process.start_ts <= t.saturating_add(PROCESS_CLOCK_SKEW_MS)
}

/// Whether two start keys can be of one process: they are equal, or either is unknown
/// (zero). Two different known keys are two processes.
#[must_use]
pub fn start_keys_agree(a: u64, b: u64) -> bool {
    a == 0 || b == 0 || a == b
}

/// What the process table holds of the process with a start key
/// ([`ProcessTable::with_start_key`]).
#[derive(Clone, Copy, Debug)]
pub enum StartKeyMatch<'a> {
    /// It holds that process.
    Held(&'a ProcessIdentity),
    /// It holds processes of the PID with other start keys only: the one with this key is
    /// none of them.
    Other,
    /// It holds processes of the PID with other start keys, and some without one, which
    /// may be the one with this key: the time decides among those.
    Keyless,
    /// The key is zero, or no process of the PID it holds has a start key, so the key
    /// matches against nothing.
    Unknown,
}

impl StartKeyMatch<'_> {
    /// Whether the key settles which process it is: `Some(true)` when the table holds it,
    /// `Some(false)` when it is none the table holds, and `None` when the key cannot tell.
    #[must_use]
    pub fn settled(self) -> Option<bool> {
        match self {
            Self::Held(_) => Some(true),
            Self::Other => Some(false),
            Self::Keyless | Self::Unknown => None,
        }
    }
}

/// One process that had a PID.
#[derive(Clone, Debug)]
struct Generation {
    identity: ProcessIdentity,
    stop_ts: Option<u64>,
    id: u64,
}

impl Generation {
    /// How long before the process started, or after it stopped, `t` is: zero while it ran.
    /// An unknown start bounds nothing.
    fn distance(&self, t: u64) -> u64 {
        let start = self.identity.start_ts;
        match self.stop_ts {
            _ if t < start => start - t,
            Some(stop) if t > stop => t - stop,
            _ => 0,
        }
    }
}

/// The processes one PID has had.
#[derive(Debug, Default)]
struct Holders {
    /// The latest first.
    generations: Vec<Generation>,
    /// When the latest process the table dropped while keeping a later one stopped. A time
    /// up to then, or nearer then than a later process's start, may be that process's, so it
    /// is not guessed to be a later one's.
    evicted_stop: u64,
}

impl Holders {
    fn remove(&mut self, index: usize) -> Generation {
        let gone = self.generations.remove(index);
        let stop = gone.stop_ts.unwrap_or(gone.identity.start_ts);
        self.evicted_stop = self.evicted_stop.max(stop);
        gone
    }

    /// The process with start key `start_key`, a known key.
    fn with_start_key(&self, start_key: u64) -> Option<&Generation> {
        self.generations
            .iter()
            .find(|held| held.identity.start_key == start_key)
    }
}

/// A generation's place in an [`Order`]: when it leaves or started, its id, and its PID.
type Place = (u64, u64, u32);

/// Every generation the table holds, in one of two orders: a stopped one by when it leaves
/// the table, a running one by its start, the order evictions take them in.
#[derive(Debug, Default)]
struct Order {
    stopped: BTreeSet<Place>,
    running: BTreeSet<Place>,
}

impl Order {
    fn insert(&mut self, pid: u32, generation: &Generation) {
        let (set, key) = self.place(pid, generation);
        set.insert(key);
    }

    fn remove(&mut self, pid: u32, generation: &Generation) {
        let (set, key) = self.place(pid, generation);
        set.remove(&key);
    }

    fn place(&mut self, pid: u32, generation: &Generation) -> (&mut BTreeSet<Place>, Place) {
        match generation.stop_ts {
            Some(stop) => (
                &mut self.stopped,
                (stop.saturating_add(RETENTION_MS), generation.id, pid),
            ),
            None => (
                &mut self.running,
                (generation.identity.start_ts, generation.id, pid),
            ),
        }
    }

    /// Records that `generation` stopped at `stop`, or earlier if it is already stopped.
    fn stop(&mut self, pid: u32, generation: &mut Generation, stop: u64) {
        self.remove(pid, generation);
        generation.stop_ts = Some(generation.stop_ts.map_or(stop, |held| held.min(stop)));
        self.insert(pid, generation);
    }
}

/// Places `identity`, the start of a process of `pid` created before the latest one
/// `holders` keeps, among them by creation time: it stopped by the next one's start, and the
/// one before it by its own. It is not kept when it is older than every process kept.
fn insert_earlier(
    order: &mut Order,
    next_id: &mut u64,
    holders: &mut Holders,
    pid: u32,
    identity: ProcessIdentity,
) {
    let start = identity.start_ts;
    let position = holders
        .generations
        .iter()
        .position(|held| held.identity.start_ts != 0 && held.identity.start_ts < start)
        .unwrap_or(holders.generations.len());
    let Some(next_start) = position
        .checked_sub(1)
        .filter(|_| position < GENERATIONS)
        .and_then(|next| holders.generations.get(next))
        .map(|next| next.identity.start_ts)
    else {
        return;
    };
    *next_id = next_id.wrapping_add(1);
    let mut generation = Generation {
        identity,
        stop_ts: None,
        id: *next_id,
    };
    order.insert(pid, &generation);
    order.stop(pid, &mut generation, next_start);
    if let Some(before) = holders.generations.get_mut(position) {
        order.stop(pid, before, start);
    }
    holders.generations.insert(position, generation);
    if holders.generations.len() > GENERATIONS {
        let oldest = holders.remove(GENERATIONS);
        order.remove(pid, &oldest);
    }
}

/// What [`ProcessTable::stopped_with_identity`] did with a stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    /// The PID's latest process is now stopped.
    Stopped,
    /// The stop named a process the table did not hold, its start lost, and that process
    /// is now the PID's latest, recorded from the stop's identity and stopped.
    Learned,
    /// The PID is not tracked, and the stop carries no usable identity to
    /// record. Another consumer may still track it.
    Untracked,
    /// The stop belongs to an earlier process with this PID: it ended before
    /// the latest one started, or names a different creation time. The table
    /// records it if it still holds that process; the latest is still running.
    Stale,
}

/// The processes that have had each PID: the latest few, each kept for a quarter of an hour
/// after it stops, so an event that arrives late is still attributed to the process that ran when it
/// happened rather than to the one that has the PID now.
///
/// A process is known by its creation time, so every source must give one process the same
/// `start_ts` to the millisecond (`filetime_to_unix_ms` on Windows, `BootTime` on Linux): a
/// start or stop that gave it another would be placed as an earlier process of the PID
/// beside it, pushing out the one really before it.
#[derive(Debug)]
pub struct ProcessTable {
    entries: HashMap<u32, Holders>,
    order: Order,
    next_id: u64,
    max_entries: usize,
}

impl ProcessTable {
    /// Creates a process table that holds at most `max_entries` PIDs.
    ///
    /// # Panics
    ///
    /// Panics when `max_entries` is zero.
    pub fn new(max_entries: usize) -> Self {
        assert!(max_entries > 0, "process capacity must be non-zero");
        Self {
            entries: HashMap::with_capacity(max_entries.min(1024)),
            order: Order::default(),
            next_id: 0,
            max_entries,
        }
    }

    /// Records a process start. A start for a process the table holds, by creation time (an
    /// exec, or a second source), updates it without reviving it or trading a full path for
    /// a basename. A start for an earlier process than the latest, delivered after it (the
    /// later one named first by another source), is placed among the PID's processes by its
    /// creation time ([`insert_earlier`]), so the time it ran is not given to the later one;
    /// one with no creation time while the latest has one is ignored.
    /// Returns the identity now held when the start is the PID's latest process, or `None`
    /// when it was ignored or names an earlier one.
    pub fn started(&mut self, process: ProcessInfo) -> Option<&ProcessIdentity> {
        let ProcessInfo { pid, identity } = process;
        let start = identity.start_ts;
        if let Some(holders) = self.entries.get_mut(&pid) {
            let generations = &mut holders.generations;
            let latest = &generations[0];
            let unknown_start =
                latest.identity.start_ts == 0 && latest.stop_ts.is_some_and(|stop| start <= stop);
            // A creation time the latest lacks is matched by its stop, and the keys must
            // not tell them apart.
            let unknown_start =
                unknown_start && start_keys_agree(latest.identity.start_key, identity.start_key);
            let known = generations
                .iter()
                .position(|held| held.identity.start_ts == start)
                .or_else(|| unknown_start.then_some(0))
                .filter(|_| start != 0);
            if let Some(index) = known {
                let held = &mut generations[index].identity;
                // The first key a process is given stays: a source that does not know it
                // keeps it, and one that gives another for the same creation time is wrong
                // about which process it names, which a key settles alone.
                let start_key = if held.start_key == 0 {
                    identity.start_key
                } else {
                    held.start_key
                };
                if !held.has_path() || identity.has_path() {
                    *held = identity;
                }
                held.start_key = start_key;
                // A creation time learned late for the latest still ends the one before.
                if index == 0
                    && let Some(previous) = generations.get_mut(1)
                {
                    self.order.stop(pid, previous, start);
                }
                return (index == 0).then(|| &self.entries[&pid].generations[0].identity);
            }
            let latest = generations[0].identity.start_ts;
            if latest != 0 && (start == 0 || latest > start) {
                if start != 0 {
                    insert_earlier(&mut self.order, &mut self.next_id, holders, pid, identity);
                }
                return None;
            }
        } else {
            while self.entries.len() >= self.max_entries && self.evict_one() {}
        }
        self.next_id = self.next_id.wrapping_add(1);
        let generation = Generation {
            identity,
            stop_ts: None,
            id: self.next_id,
        };
        self.order.insert(pid, &generation);
        let holders = self.entries.entry(pid).or_default();
        // The PID's reuse says the process before had ended by then.
        if let Some(previous) = holders.generations.first_mut()
            && (start != 0 || previous.stop_ts.is_none())
        {
            self.order.stop(pid, previous, start);
        }
        holders.generations.insert(0, generation);
        if holders.generations.len() > GENERATIONS {
            let oldest = holders.remove(GENERATIONS);
            self.order.remove(pid, &oldest);
        }
        Some(&holders.generations[0].identity)
    }

    /// Marks a process stopped: the one `identity`'s creation time and start key name, or
    /// else the latest that had started by `stop_ts`. The process the stop names by its
    /// creation time learns the stop's start key when it had none; one the table does not
    /// hold is recorded as its start would have been, before the latest or as the latest.
    /// Unknown PIDs are ignored unless `identity` is supplied.
    /// A stop never moves later than one already recorded, which for an earlier process is
    /// no later than the next one's start.
    ///
    /// Kernel process-end events carry an image name even when start/rundown was
    /// missed. Recording that identity here keeps delayed flow attribution from
    /// falling through to an unattributed row while the process is retained.
    pub fn stopped_with_identity(
        &mut self,
        pid: u32,
        stop_ts: u64,
        identity: Option<ProcessIdentity>,
    ) -> StopOutcome {
        let (named, named_key) = identity
            .as_ref()
            .map_or((0, 0), |identity| (identity.start_ts, identity.start_key));
        let mut usable = identity.filter(ProcessIdentity::is_usable);
        let mut learned = false;
        if !self.entries.contains_key(&pid) {
            let Some(identity) = usable.take() else {
                return StopOutcome::Untracked;
            };
            if identity.start_ts > stop_ts {
                return StopOutcome::Untracked;
            }
            self.started(ProcessInfo { pid, identity });
            learned = true;
        }
        let stopped = |holders: &Holders| {
            holders.generations.iter().position(|held| {
                let start = held.identity.start_ts;
                start <= stop_ts
                    && (named == 0 || start == 0 || start == named)
                    && start_keys_agree(held.identity.start_key, named_key)
            })
        };
        let Some(holders) = self.entries.get(&pid) else {
            return StopOutcome::Untracked;
        };
        let mut index = stopped(holders);
        // A stop that names a process the table does not hold (its start was lost) records
        // it as its start would have been, so the flows it opened can be named for it: among
        // the PID's processes when it was created before the latest, or as the latest, which
        // its reuse of the PID says had ended by then. One whose creation time a held process
        // has, with another key, names neither: the table keeps its own. Nor is it ordered
        // against a latest whose creation time is unknown.
        if index.is_none()
            && named != 0
            && named <= stop_ts
            && holders.generations[0].identity.start_ts != 0
            && holders
                .generations
                .iter()
                .all(|held| held.identity.start_ts != named)
            && let Some(identity) = usable
        {
            self.started(ProcessInfo { pid, identity });
            index = self.entries.get(&pid).and_then(stopped);
            learned = true;
        }
        let (Some(holders), Some(index)) = (self.entries.get_mut(&pid), index) else {
            return StopOutcome::Stale;
        };
        let generation = &mut holders.generations[index];
        // A process whose creation time is unknown may be another than the one stopped.
        if generation.identity.start_key == 0 && named != 0 && generation.identity.start_ts == named
        {
            generation.identity.start_key = named_key;
        }
        self.order.stop(pid, generation, stop_ts);
        match index {
            0 if learned => StopOutcome::Learned,
            0 => StopOutcome::Stopped,
            _ => StopOutcome::Stale,
        }
    }

    /// The process that had `pid` at `t`, without cloning its path and name: the one that
    /// ran then, or else the nearest that started no more than a second after `t` or stopped
    /// no more than a second before it. A time a dropped process may have had, up to its
    /// stop or nearer it than a later process's start, is not given to that later one.
    pub fn at(&self, pid: u32, t: u64) -> Option<&ProcessIdentity> {
        let holders = self.entries.get(&pid)?;
        let (_, index) = holders
            .generations
            .iter()
            .enumerate()
            .filter(|(_, held)| {
                let (start, evicted) = (held.identity.start_ts, holders.evicted_stop);
                t >= start || (t > evicted && (evicted == 0 || t - evicted >= start - t))
            })
            .map(|(index, held)| (held.distance(t), index))
            .filter(|&(distance, _)| distance <= PROCESS_CLOCK_SKEW_MS)
            .min()?;
        Some(&holders.generations[index].identity)
    }

    /// The process of `pid` whose start key is `start_key`, as far as the table knows it.
    #[must_use]
    pub fn with_start_key(&self, pid: u32, start_key: u64) -> StartKeyMatch<'_> {
        self.key_match(pid, start_key).0
    }

    /// [`Self::with_start_key`], with the generation it holds when that is
    /// [`StartKeyMatch::Held`].
    fn key_match(&self, pid: u32, start_key: u64) -> (StartKeyMatch<'_>, Option<&Generation>) {
        let Some(holders) = self.entries.get(&pid).filter(|_| start_key != 0) else {
            return (StartKeyMatch::Unknown, None);
        };
        if let Some(held) = holders.with_start_key(start_key) {
            return (StartKeyMatch::Held(&held.identity), Some(held));
        }
        let identities = || holders.generations.iter().map(|held| &held.identity);
        let keyless = identities().any(|identity| identity.start_key == 0);
        let matched = if !identities().any(|identity| identity.start_key != 0) {
            StartKeyMatch::Unknown
        } else if keyless {
            StartKeyMatch::Keyless
        } else {
            StartKeyMatch::Other
        };
        (matched, None)
    }

    /// The process of `pid` with start key `start_key` that something it did at `t` is
    /// named for: the one with that key, unless it had stopped more than the clocks can
    /// disagree before `t` (the key is then a stale one, of an earlier socket), none when
    /// the table holds others with keys only, the one that had `pid` at `t` ([`Self::at`])
    /// when the key cannot tell, and that one only if it has no key when the key could be a
    /// keyless one's.
    #[must_use]
    pub fn at_with_start_key(&self, pid: u32, start_key: u64, t: u64) -> Option<&ProcessIdentity> {
        self.match_start_key(pid, start_key, t).1
    }

    /// [`Self::with_start_key`] and [`Self::at_with_start_key`], from one lookup.
    pub(crate) fn match_start_key(
        &self,
        pid: u32,
        start_key: u64,
        t: u64,
    ) -> (StartKeyMatch<'_>, Option<&ProcessIdentity>) {
        let (matched, held) = self.key_match(pid, start_key);
        let process = match matched {
            StartKeyMatch::Held(identity) => held
                .and_then(|held| held.stop_ts)
                .is_none_or(|stop| stop.saturating_add(PROCESS_CLOCK_SKEW_MS) >= t)
                .then_some(identity),
            StartKeyMatch::Other => None,
            StartKeyMatch::Keyless => self.at(pid, t).filter(|process| process.start_key == 0),
            StartKeyMatch::Unknown => self.at(pid, t),
        };
        (matched, process)
    }

    /// Whether the table holds a process of `pid` with a start key.
    #[must_use]
    pub fn holds_start_keys(&self, pid: u32) -> bool {
        self.entries.get(&pid).is_some_and(|holders| {
            holders
                .generations
                .iter()
                .any(|held| held.identity.start_key != 0)
        })
    }

    /// Whether the table holds a process of `pid` created at `start_ts`, a known time.
    pub(crate) fn holds_start(&self, pid: u32, start_ts: u64) -> bool {
        start_ts != 0
            && self.entries.get(&pid).is_some_and(|holders| {
                holders
                    .generations
                    .iter()
                    .any(|held| held.identity.start_ts == start_ts)
            })
    }

    /// Removes the processes that stopped longer than the retention before `now`, and returns how
    /// many it removed.
    pub fn sweep(&mut self, now: u64) -> usize {
        let mut removed = 0;
        while let Some(&(leaves, id, pid)) = self.order.stopped.first()
            && leaves < now
        {
            self.order.stopped.pop_first();
            removed += usize::from(self.forget(pid, id));
        }
        removed
    }

    /// Removes the earliest to leave of the stopped processes, or else the earliest started
    /// of the running ones. Returns false when the table is empty.
    fn evict_one(&mut self) -> bool {
        let next = self.order.stopped.pop_first();
        let Some((_, id, pid)) = next.or_else(|| self.order.running.pop_first()) else {
            return false;
        };
        self.forget(pid, id);
        true
    }

    /// Removes one generation, already out of the order, and the PID with its last.
    fn forget(&mut self, pid: u32, id: u64) -> bool {
        let Entry::Occupied(mut entry) = self.entries.entry(pid) else {
            return false;
        };
        let holders = entry.get_mut();
        let Some(index) = holders.generations.iter().position(|held| held.id == id) else {
            return false;
        };
        holders.remove(index);
        if holders.generations.is_empty() {
            entry.remove();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, start_ts: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            identity: ProcessIdentity {
                executable: format!("/proc/{pid}/exe"),
                name: format!("p{pid}"),
                start_ts,
                replaced: false,
                start_key: 0,
            },
        }
    }

    fn identity(executable: &str, name: &str, start_ts: u64) -> ProcessIdentity {
        ProcessIdentity {
            executable: executable.to_owned(),
            name: name.to_owned(),
            start_ts,
            replaced: false,
            start_key: 0,
        }
    }

    fn keyed(start_ts: u64, start_key: u64) -> ProcessInfo {
        ProcessInfo {
            pid: 42,
            identity: ProcessIdentity {
                start_key,
                ..process(42, start_ts).identity
            },
        }
    }

    /// A start key matches a start of the PID with that key; against starts of the PID
    /// with other keys only it does not; against none with a key, or as zero, it cannot be
    /// matched, nor while a start without a key may be the one. A later reading of a start
    /// without its key keeps the key.
    #[test]
    fn a_start_key_is_matched_only_against_starts_with_one() {
        let mut table = ProcessTable::new(10);
        table.started(process(42, 1_000));
        assert_eq!(table.with_start_key(42, 7).settled(), None);
        assert_eq!(table.with_start_key(43, 7).settled(), None);
        table.started(keyed(2_000, 7));
        let StartKeyMatch::Held(held) = table.with_start_key(42, 7) else {
            panic!("the start with key 7 is held");
        };
        assert_eq!(held.start_ts, 2_000);
        assert!(matches!(
            table.with_start_key(42, 8),
            StartKeyMatch::Keyless
        ));
        assert_eq!(table.with_start_key(42, 8).settled(), None);
        assert_eq!(table.with_start_key(42, 0).settled(), None);
        table.started(process(42, 2_000));
        assert_eq!(table.with_start_key(42, 7).settled(), Some(true));
        let mut keyed_only = ProcessTable::new(10);
        keyed_only.started(keyed(2_000, 7));
        assert_eq!(keyed_only.with_start_key(42, 8).settled(), Some(false));
    }

    /// A key that may be a keyless process's names that one by the time, and never a
    /// process with another key.
    #[test]
    fn a_key_the_table_may_hold_without_it_is_named_by_the_time_among_keyless_processes() {
        let mut table = ProcessTable::new(10);
        table.started(keyed(1_000, 7));
        table.started(process(42, 1_400));
        assert_eq!(
            table.at_with_start_key(42, 8, 1_500).map(|p| p.start_ts),
            Some(1_400)
        );
        assert_eq!(table.at_with_start_key(42, 8, 1_100), None);
    }

    /// A start whose creation time the latest process lacks is matched to it by its stop
    /// only when their keys agree: another key is the PID's next process.
    #[test]
    fn a_start_with_another_key_is_not_matched_to_a_process_of_unknown_creation_time() {
        let mut table = ProcessTable::new(10);
        table.started(keyed(0, 7));
        table.stopped_with_identity(42, 2_000, None);
        table.started(keyed(1_999, 8));
        let StartKeyMatch::Held(earlier) = table.with_start_key(42, 7) else {
            panic!("the process of unknown creation time keeps its key");
        };
        assert_eq!(earlier.start_ts, 0);
        let StartKeyMatch::Held(next) = table.with_start_key(42, 8) else {
            panic!("the next process is held");
        };
        assert_eq!(next.start_ts, 1_999);
    }

    /// Something keyed is named for the process with its key, whatever the time says, and
    /// for none when the table holds the PID's processes with other keys only; without a
    /// match to make, the time names it.
    #[test]
    fn a_start_key_names_its_process_before_the_time_does() {
        let mut table = ProcessTable::new(10);
        table.started(process(42, 1_000));
        assert_eq!(
            table.at_with_start_key(42, 8, 1_500).map(|p| p.start_ts),
            Some(1_000)
        );
        table.started(keyed(1_000, 7));
        assert!(table.at_with_start_key(42, 8, 1_500).is_none());
        // B's creation time is a millisecond after its first connect, by another clock.
        table.started(keyed(1_501, 8));
        assert_eq!(table.at(42, 1_500).map(|p| p.start_ts), Some(1_000));
        assert_eq!(
            table.at_with_start_key(42, 8, 1_500).map(|p| p.start_ts),
            Some(1_501)
        );
        assert_eq!(
            table.at_with_start_key(42, 0, 1_500).map(|p| p.start_ts),
            Some(1_000)
        );
    }

    /// A start that gives another key for a creation time the table holds with one does not
    /// rekey it, and adds no process: A's key, joined to B's creation time by a source whose
    /// clocks disagree, neither names A's actions for B nor stops B or drops A.
    #[test]
    fn a_second_key_for_one_creation_time_changes_nothing() {
        let mut table = ProcessTable::new(10);
        table.started(keyed(1_000, 7));
        table.started(keyed(1_500, 8));
        assert!(table.started(keyed(1_500, 7)).is_some());
        let StartKeyMatch::Held(a) = table.with_start_key(42, 7) else {
            panic!("A is held by its key");
        };
        assert_eq!(a.start_ts, 1_000);
        let StartKeyMatch::Held(b) = table.with_start_key(42, 8) else {
            panic!("B keeps its key");
        };
        assert_eq!(b.start_ts, 1_500);
        // B runs: a sweep long after does not remove it.
        assert_eq!(table.sweep(1_500 + 10 * RETENTION_MS), 1);
        assert_eq!(table.with_start_key(42, 8).settled(), Some(true));
    }

    /// A stop gives its start key only to the process its creation time names, not to one
    /// whose creation time is unknown, which may be another.
    #[test]
    fn a_stop_does_not_key_a_process_of_unknown_creation_time() {
        let mut table = ProcessTable::new(10);
        table.started(process(42, 0));
        table.stopped_with_identity(42, 2_000, Some(keyed(1_000, 7).identity));
        assert_eq!(table.with_start_key(42, 7).settled(), None);
    }

    /// A stop gives its start key to the process it stops when that had none, and does not
    /// stop a process with another key.
    #[test]
    fn a_stop_keys_the_process_it_stops() {
        let mut table = ProcessTable::new(10);
        table.started(process(42, 1_000));
        let stop = |start_key| Some(keyed(1_000, start_key).identity);
        assert_eq!(
            table.stopped_with_identity(42, 2_000, stop(7)),
            StopOutcome::Stopped
        );
        assert_eq!(table.with_start_key(42, 7).settled(), Some(true));
        assert_eq!(table.with_start_key(42, 8).settled(), Some(false));
        assert_eq!(
            table.stopped_with_identity(42, 1_500, stop(8)),
            StopOutcome::Stale
        );
        assert_eq!(table.with_start_key(42, 8).settled(), Some(false));
    }

    /// A stop that names a held process's creation time with another key names another
    /// process, which the table does not place: the held one keeps its path and name.
    #[test]
    fn a_stop_with_a_held_creation_time_and_another_key_renames_nothing() {
        let mut table = ProcessTable::new(10);
        table.started(keyed(1_000, 7));
        table.started(keyed(1_200, 9));
        let held = table.at(42, 1_100).cloned();
        let other = ProcessIdentity {
            start_key: 8,
            ..identity("/apps/other", "other", 1_000)
        };
        assert_eq!(
            table.stopped_with_identity(42, 1_100, Some(other)),
            StopOutcome::Stale
        );
        assert_eq!(table.at(42, 1_100).cloned(), held);
    }

    #[test]
    fn same_instance_basename_does_not_replace_captured_path() {
        let mut table = ProcessTable::new(10);
        for executable in [r"C:\apps\quick.exe", "quick.exe"] {
            let identity = identity(executable, "quick.exe", 10_000);
            table.started(ProcessInfo {
                pid: 910_001,
                identity,
            });
        }
        let held = table.at(910_001, 10_001).expect("identity");
        assert_eq!(held.executable, r"C:\apps\quick.exe");
    }

    #[test]
    fn delayed_known_start_does_not_revive_a_stopped_unknown_generation() {
        let mut table = ProcessTable::new(4);
        table.started(ProcessInfo {
            pid: 42,
            identity: identity("quick", "quick", 0),
        });
        table.stopped_with_identity(42, 30, None);
        let known = identity("/bin/quick", "quick", 20);
        table.started(ProcessInfo {
            pid: 42,
            identity: known,
        });
        assert_eq!(table.at(42, 25).expect("running").executable, "/bin/quick");
        assert!(
            table.at(42, 1_031).is_none(),
            "the enriched process stays stopped"
        );
        assert_eq!(table.sweep(30 + RETENTION_MS), 0);
        assert_eq!(
            table.sweep(31 + RETENTION_MS),
            1,
            "enrichment cannot restart the retention"
        );
    }

    #[test]
    fn a_stopped_process_answers_for_a_second_and_stays_for_the_retention() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 10));
        table.stopped_with_identity(7, 20, None);
        assert!(table.at(7, 1_020).is_some());
        assert!(table.at(7, 1_021).is_none());
        assert!(table.at(7, 9).is_some(), "a second before it started");
        assert_eq!(table.sweep(20 + RETENTION_MS), 0);
        assert_eq!(table.sweep(21 + RETENTION_MS), 1);
        assert!(table.entries.is_empty());
    }

    /// A reused PID answers for the process that had it when the event happened, of the
    /// ones kept, whatever order the events arrive in.
    #[test]
    fn a_reused_pid_answers_for_the_process_that_had_it_at_the_time() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 10));
        table.started(process(7, 30));
        assert_eq!(table.at(7, 20).expect("the first").start_ts, 10);
        assert_eq!(table.at(7, 30).expect("the second").start_ts, 30);
        assert_eq!(table.at(7, 31).expect("the second").start_ts, 30);
        table.stopped_with_identity(7, 50, None);
        table.started(process(7, 5_000));
        assert_eq!(table.at(7, 40).expect("the second").start_ts, 30);
        assert_eq!(table.at(7, 4_000).expect("starting soon").start_ts, 5_000);
        assert!(
            table.at(7, 2_000).is_none(),
            "between the two, a second from both"
        );
        assert_eq!(table.at(7, 20).expect("the first").start_ts, 10);
        for later in 2..GENERATIONS as u64 {
            table.started(process(7, later * 5_000));
        }
        assert!(
            table.at(7, 20).is_none(),
            "the first is no longer held, and the second had not started"
        );
    }

    #[test]
    fn an_event_just_after_a_stop_is_the_stopped_process_not_the_next() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 1_000));
        table.stopped_with_identity(7, 2_000, None);
        table.started(process(7, 2_500));
        assert_eq!(table.at(7, 2_005).expect("just stopped").start_ts, 1_000);
        assert_eq!(table.at(7, 2_400).expect("about to start").start_ts, 2_500);
    }

    #[test]
    fn a_late_stop_does_not_outlast_the_next_process() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 100));
        table.started(process(7, 200));
        table.stopped_with_identity(7, 250, Some(process(7, 100).identity));
        table.stopped_with_identity(7, 210, None);
        assert_eq!(table.at(7, 230).expect("just stopped").start_ts, 200);

        table.started(process(8, 100));
        table.stopped_with_identity(8, 250, None);
        table.started(process(8, 200));
        table.stopped_with_identity(8, 210, None);
        assert_eq!(table.at(8, 230).expect("just stopped").start_ts, 200);
    }

    #[test]
    fn a_time_nearer_a_dropped_process_is_not_given_to_the_next() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 1_000));
        table.stopped_with_identity(7, 1_010, None);
        for next in 0..GENERATIONS as u64 {
            table.started(process(7, 1_110 + next * 20));
            table.stopped_with_identity(7, 1_120 + next * 20, None);
        }
        assert!(table.at(7, 1_015).is_none(), "nearer the dropped process");
        assert_eq!(table.at(7, 1_060).expect("nearer the next").start_ts, 1_110);
    }

    #[test]
    fn a_creation_time_learned_late_still_ends_the_process_before() {
        let mut table = ProcessTable::new(4);
        let unknown = |name: &str| identity(name, name, 0);
        table.started(ProcessInfo {
            pid: 7,
            identity: unknown("first"),
        });
        table.stopped_with_identity(7, 250, None);
        table.started(ProcessInfo {
            pid: 7,
            identity: unknown("second"),
        });
        table.stopped_with_identity(7, 210, None);
        let second = identity("/bin/second", "second", 200);
        table.started(ProcessInfo {
            pid: 7,
            identity: second.clone(),
        });
        assert_eq!(table.at(7, 230), Some(&second));
    }

    /// A start delivered after the start of a later process with the PID, which another
    /// source named first, is kept as the earlier process: the time it ran names it, not
    /// the later one. One older than every process kept, when the table keeps as many as it
    /// can, is not kept.
    #[test]
    fn an_earlier_start_delivered_late_is_kept_before_the_later_one() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 1_027));
        let earlier = identity("/bin/earlier", "earlier", 724);
        assert!(
            table
                .started(ProcessInfo {
                    pid: 7,
                    identity: earlier.clone(),
                })
                .is_none()
        );
        assert_eq!(table.at(7, 728), Some(&earlier));
        assert_eq!(table.at(7, 1_030).expect("the latest").start_ts, 1_027);
        assert_eq!(
            table.stopped_with_identity(7, 738, Some(earlier.clone())),
            StopOutcome::Stale
        );
        assert_eq!(table.at(7, 740), Some(&earlier), "nearer its stop");

        for later in 2..GENERATIONS as u64 {
            table.started(process(7, later * 1_000));
        }
        table.started(ProcessInfo {
            pid: 7,
            identity: identity("/bin/oldest", "oldest", 100),
        });
        assert!(!table.holds_start(7, 100));
        assert_eq!(table.at(7, 728), Some(&earlier), "still the oldest kept");
        assert_eq!(table.at(7, 1_030).expect("kept").start_ts, 1_027);
    }

    /// A start delivered late between two processes kept is placed between them: the older
    /// is stopped by its start, and each still answers for the time it ran.
    #[test]
    fn an_earlier_start_between_two_kept_stops_the_older() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 500));
        table.started(process(7, 1_027));
        let between = identity("/bin/between", "between", 724);
        table.started(ProcessInfo {
            pid: 7,
            identity: between.clone(),
        });
        assert_eq!(table.at(7, 728), Some(&between));
        assert_eq!(table.at(7, 600).expect("the older").start_ts, 500);
        assert_eq!(table.at(7, 1_030).expect("the latest").start_ts, 1_027);
        assert_eq!(
            table.stopped_with_identity(7, 1_100, None),
            StopOutcome::Stopped
        );
        assert_eq!(table.sweep(1_100 + RETENTION_MS + 1), 3);
        assert!(!table.entries.contains_key(&7));
    }

    /// A stop that names a process created before the latest one, whose start the table
    /// never had, places it among the PID's processes, so the time it ran names it.
    #[test]
    fn a_stop_names_an_earlier_process_whose_start_was_lost() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 1_027));
        assert_eq!(table.at(7, 728).expect("the slack").start_ts, 1_027);
        let lost = ProcessIdentity {
            start_key: 9,
            ..identity("/bin/lost", "lost", 724)
        };
        assert_eq!(
            table.stopped_with_identity(7, 738, Some(lost.clone())),
            StopOutcome::Stale
        );
        assert_eq!(table.at(7, 728), Some(&lost));
        assert_eq!(table.at(7, 1_030).expect("the latest").start_ts, 1_027);
        assert_eq!(
            table.stopped_with_identity(7, 1_100, None),
            StopOutcome::Stopped,
            "the latest still ran"
        );
    }

    /// A stop that names a process created after the latest one, whose start the table
    /// never had, records it as the latest: the PID's reuse ended the one before by its
    /// start, and the time since names the stopped one rather than the one before.
    #[test]
    fn a_stop_names_a_later_process_whose_start_was_lost() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 100));
        let lost = ProcessIdentity {
            start_key: 9,
            ..identity("/bin/lost", "lost", 500)
        };
        assert_eq!(
            table.stopped_with_identity(7, 900, Some(lost.clone())),
            StopOutcome::Learned
        );
        assert_eq!(table.at(7, 700), Some(&lost));
        assert_eq!(table.at_with_start_key(7, 9, 700), Some(&lost));
        assert_eq!(table.at(7, 300).expect("the one before").start_ts, 100);
        assert_eq!(
            table.at(7, 900 + PROCESS_CLOCK_SKEW_MS + 1),
            None,
            "both have stopped"
        );
        assert_eq!(
            table.stopped_with_identity(7, 950, Some(lost)),
            StopOutcome::Stopped,
            "a second stop for it finds it held"
        );
    }

    #[test]
    fn a_start_for_the_earlier_process_updates_it_without_naming_it_the_latest() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 100));
        table.started(process(7, 200));
        let full = identity("/bin/first", "first", 100);
        assert!(
            table
                .started(ProcessInfo {
                    pid: 7,
                    identity: full.clone()
                })
                .is_none()
        );
        assert_eq!(table.at(7, 150), Some(&full));
        assert_eq!(table.at(7, 250).expect("the latest").start_ts, 200);
    }

    #[test]
    fn capacity_prefers_eviction_of_stopped_processes() {
        let mut table = ProcessTable::new(2);
        table.started(process(1, 1));
        table.started(process(2, 2));
        table.stopped_with_identity(2, 3, None);
        table.started(process(3, 4));
        assert!(table.at(1, 4).is_some());
        assert!(!table.entries.contains_key(&2));
        assert!(table.at(3, 4).is_some());
    }

    #[test]
    fn pid_reuse_keeps_a_bounded_number_of_generations_in_the_order() {
        let mut table = ProcessTable::new(2);
        for start_ts in 1..10_000 {
            table.started(process(7, start_ts));
            table.stopped_with_identity(7, start_ts, None);
        }
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.entries[&7].generations.len(), GENERATIONS);
        assert!(table.order.running.is_empty());
        assert_eq!(table.order.stopped.len(), GENERATIONS);
    }

    #[test]
    fn stale_lifecycle_events_do_not_replace_or_stop_newer_process() {
        let mut table = ProcessTable::new(2);
        table.started(process(7, 30));
        assert!(table.started(process(7, 10)).is_none());
        table.stopped_with_identity(7, 20, None);
        assert_eq!(table.at(7, 40).unwrap().start_ts, 30);
    }

    #[test]
    fn stop_without_prior_start_records_identity_while_retained() {
        let mut table = ProcessTable::new(4);
        let gone = identity(r"C:\Apps\gone.exe", "gone.exe", 10);
        table.stopped_with_identity(7, 20, Some(gone.clone()));
        assert_eq!(table.at(7, 15), Some(&gone));
        assert!(table.at(7, 1_021).is_none());
    }

    #[test]
    fn stop_without_identity_still_ignores_unknown_pids() {
        let mut table = ProcessTable::new(4);
        table.stopped_with_identity(7, 20, None);
        table.stopped_with_identity(8, 20, None);
        table.stopped_with_identity(9, 20, Some(identity("", "", 0)));
        assert!(table.entries.is_empty());
    }

    #[test]
    fn stop_with_future_identity_ignores_an_unknown_pid() {
        let mut table = ProcessTable::new(4);
        let future = identity(r"C:\Apps\future.exe", "future.exe", 30);
        table.stopped_with_identity(7, 20, Some(future));
        assert!(table.entries.is_empty());
    }

    #[test]
    fn stop_identity_does_not_replace_a_newer_tracked_process() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 30));
        let old = identity(r"C:\Apps\old.exe", "old.exe", 10);
        table.stopped_with_identity(7, 20, Some(old.clone()));
        assert_eq!(table.at(7, 40).unwrap().start_ts, 30);
        assert_eq!(table.at(7, 40).unwrap().name, "p7");
        table.stopped_with_identity(7, 40, Some(old));
        assert_eq!(table.at(7, 1_141).expect("still running").start_ts, 30);
    }

    #[test]
    fn a_stop_for_an_earlier_process_with_the_pid_is_stale() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 100));
        table.started(process(7, 200));
        let earlier = Some(process(7, 100).identity);
        assert_eq!(
            table.stopped_with_identity(7, 150, earlier),
            StopOutcome::Stale,
            "a different creation time names another process"
        );
        assert_eq!(table.at(7, 1_160), Some(&process(7, 200).identity));
        assert_eq!(table.at(7, 140), Some(&process(7, 100).identity));
        assert_eq!(
            table.stopped_with_identity(7, 150, None),
            StopOutcome::Stale,
            "a stop before the latest process started cannot be its stop"
        );
        assert_eq!(table.at(7, 10_000).expect("still running").start_ts, 200);
        let current = Some(process(7, 200).identity);
        assert_eq!(
            table.stopped_with_identity(7, 300, current),
            StopOutcome::Stopped
        );
        assert!(table.at(7, 1_301).is_none());
    }

    #[test]
    fn a_stop_without_a_creation_time_still_stops_the_tracked_process() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 200));
        let unknown = identity("p7", "p7", 0);
        assert_eq!(
            table.stopped_with_identity(7, 300, Some(unknown)),
            StopOutcome::Stopped
        );
    }

    #[test]
    fn a_stop_for_an_untracked_pid_is_untracked_unless_it_names_the_process() {
        let mut table = ProcessTable::new(4);
        assert_eq!(
            table.stopped_with_identity(7, 300, None),
            StopOutcome::Untracked
        );
        assert!(!table.entries.contains_key(&7));
        assert_eq!(
            table.stopped_with_identity(8, 300, Some(process(8, 200).identity)),
            StopOutcome::Learned
        );
        assert!(
            table.entries.contains_key(&8),
            "a stopped process is still retained"
        );
        assert_eq!(table.at(8, 350).expect("retained").start_ts, 200);
    }
}
