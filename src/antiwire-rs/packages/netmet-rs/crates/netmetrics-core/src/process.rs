use crate::{ProcessIdentity, ProcessInfo};
use std::collections::{BTreeSet, HashMap, hash_map::Entry};

/// The PID of the Windows System process. It sends and receives for other processes, so an
/// event that names it may be about a socket some user process owns.
pub const WINDOWS_SYSTEM_PID: u32 = 4;

/// How long a stopped process stays in the table, for its events that arrive late.
const RETENTION_MS: u64 = 60_000;
/// How far an event may be timed after its process stopped, or before it started: the
/// clocks of different sources disagree by that much.
const SKEW_MS: u64 = 1_000;
/// The generations of one PID the table keeps: the latest and the one before it.
const GENERATIONS: usize = 2;

/// Whether `process` may have run at `t`: it had started by then, by the clock of whichever
/// source timed `t`.
pub(crate) fn started_by(process: &ProcessIdentity, t: u64) -> bool {
    process.start_ts <= t.saturating_add(SKEW_MS)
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

/// What [`ProcessTable::stopped_with_identity`] did with a stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    /// The PID's latest process is now stopped.
    Stopped,
    /// The PID is not tracked, and the stop carries no usable identity to
    /// record. Another consumer may still track it.
    Untracked,
    /// The stop belongs to an earlier process with this PID: it ended before
    /// the latest one started, or names a different creation time. The table
    /// records it if it still holds that process; the latest is still running.
    Stale,
}

/// The processes that have had each PID: the latest two, each kept for a minute after it
/// stops, so an event that arrives late is still attributed to the process that ran when it
/// happened rather than to the one that has the PID now.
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
    /// a basename; a start for an older or unverified process than the latest is ignored.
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
            let known = generations
                .iter()
                .position(|held| held.identity.start_ts == start)
                .or_else(|| unknown_start.then_some(0))
                .filter(|_| start != 0);
            if let Some(index) = known {
                let held = &mut generations[index].identity;
                if !held.executable.contains(['\\', '/'])
                    || identity.executable.contains(['\\', '/'])
                {
                    *held = identity;
                }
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

    /// Marks a process stopped: the one `identity`'s creation time names, or else the latest
    /// that had started by `stop_ts`. Unknown PIDs are ignored unless `identity` is supplied.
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
        let named = identity.as_ref().map_or(0, |identity| identity.start_ts);
        if !self.entries.contains_key(&pid) {
            let Some(identity) = identity.filter(ProcessIdentity::is_usable) else {
                return StopOutcome::Untracked;
            };
            if identity.start_ts > stop_ts {
                return StopOutcome::Untracked;
            }
            self.started(ProcessInfo { pid, identity });
        }
        let Some(holders) = self.entries.get_mut(&pid) else {
            return StopOutcome::Untracked;
        };
        let Some(index) = holders.generations.iter().position(|held| {
            let start = held.identity.start_ts;
            start <= stop_ts && (named == 0 || start == 0 || start == named)
        }) else {
            return StopOutcome::Stale;
        };
        self.order
            .stop(pid, &mut holders.generations[index], stop_ts);
        if index == 0 {
            StopOutcome::Stopped
        } else {
            StopOutcome::Stale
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
            .filter(|&(distance, _)| distance <= SKEW_MS)
            .min()?;
        Some(&holders.generations[index].identity)
    }

    /// Removes the processes that stopped more than a minute before `now`, and returns how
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

    /// Whether a process is retained for `pid`, running or stopped.
    #[must_use]
    pub fn contains(&self, pid: u32) -> bool {
        self.entries.contains_key(&pid)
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
            },
        }
    }

    fn identity(executable: &str, name: &str, start_ts: u64) -> ProcessIdentity {
        ProcessIdentity {
            executable: executable.to_owned(),
            name: name.to_owned(),
            start_ts,
        }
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
        assert_eq!(table.sweep(60_030), 0);
        assert_eq!(
            table.sweep(60_031),
            1,
            "enrichment cannot restart the retention"
        );
    }

    #[test]
    fn a_stopped_process_answers_for_a_second_and_stays_for_a_minute() {
        let mut table = ProcessTable::new(4);
        table.started(process(7, 10));
        table.stopped_with_identity(7, 20, None);
        assert!(table.at(7, 1_020).is_some());
        assert!(table.at(7, 1_021).is_none());
        assert!(table.at(7, 9).is_some(), "a second before it started");
        assert_eq!(table.sweep(60_020), 0);
        assert_eq!(table.sweep(60_021), 1);
        assert!(table.entries.is_empty());
    }

    /// A reused PID answers for the process that had it when the event happened, of the
    /// latest two, whatever order the events arrive in.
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
        table.started(process(7, 1_110));
        table.stopped_with_identity(7, 1_120, None);
        table.started(process(7, 1_130));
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
        assert!(!table.contains(2));
        assert!(table.at(3, 4).is_some());
    }

    #[test]
    fn pid_reuse_keeps_two_generations_in_the_order() {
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
        assert!(!table.contains(7));
        assert_eq!(
            table.stopped_with_identity(8, 300, Some(process(8, 200).identity)),
            StopOutcome::Stopped
        );
        assert!(table.contains(8), "a stopped process is still retained");
        assert_eq!(table.at(8, 350).expect("retained").start_ts, 200);
    }
}
