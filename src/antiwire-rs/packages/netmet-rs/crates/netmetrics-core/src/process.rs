use crate::launch::{HeldLaunch, Launches};
use crate::{Launch, ProcessIdentity, ProcessInfo, Timestamp};
use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::time::{Duration, Instant};

/// The PID of the Windows System process. It sends and receives for other processes, so an
/// event that names it may be about a socket some user process owns.
pub const WINDOWS_SYSTEM_PID: u32 = 4;

/// How long a stopped process stays in the table, for what is told or asked about it late: a
/// source of flows can fall well behind the source of process events, and a consumer asks who
/// had a PID some time ago. A host that starts ten processes a second holds some nine thousand
/// stopped ones at this length.
const RETENTION: Duration = Duration::from_secs(15 * 60);
/// How far an event may be timed after its process stopped, or before it started: the
/// clocks of different sources disagree by that much.
pub const PROCESS_CLOCK_SKEW: Duration = Duration::from_secs(1);
/// How long after its launch was logged a process may be dated to have started: both are of one
/// creation, and only the reading of the clocks lies between them.
const LAUNCH_SKEW: Duration = Duration::from_millis(100);
/// The generations of one PID the table keeps, the latest first. Windows was measured giving
/// one PID to a new process every 200 ms, and a question about one of them may come a second
/// or more after it stopped. This keeps the processes of well over a second at that rate.
const GENERATIONS: usize = 8;

/// Whether two start keys can be of one process: they are equal, or either is unknown
/// (zero). Two different known keys are two processes.
#[must_use]
pub fn start_keys_agree(a: u64, b: u64) -> bool {
    a == 0 || b == 0 || a == b
}

/// What the process table holds of the process with a start key
/// ([`ProcessTable::match_start_key`]).
#[derive(Clone, Copy, Debug)]
pub(crate) enum StartKeyMatch<'a> {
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

/// One process that had a PID.
#[derive(Clone, Debug)]
struct Generation {
    identity: ProcessIdentity,
    /// When it started, or `None` when that is unknown or from before the monotonic clock.
    started: Option<Instant>,
    /// When the report it was first known from was made.
    seen: Instant,
    stopped: Option<Instant>,
    /// How it was started, once that is known.
    launch: Option<HeldLaunch>,
    id: u64,
}

impl Generation {
    /// How long before the process started, or after it stopped, `t` is: zero while it ran.
    /// An unknown start bounds nothing.
    fn distance(&self, t: Instant) -> Duration {
        match (self.started, self.stopped) {
            (Some(started), _) if t < started => started - t,
            (_, Some(stopped)) if t > stopped => t - stopped,
            _ => Duration::ZERO,
        }
    }

    /// Whether a launch logged at `at` can be this process's: it had not stopped by then, and
    /// no other launch is.
    fn launched_at(&self, at: Instant) -> bool {
        self.launch.is_none()
            && self
                .started
                .is_none_or(|started| started <= at + LAUNCH_SKEW)
            && self.stopped.is_none_or(|stopped| at <= stopped)
    }

    /// By when it had started, and the process that had the PID before it had stopped.
    fn begun(&self) -> Instant {
        self.started.unwrap_or(self.seen)
    }

    /// Whether it had the PID before `other` did. The processes of a PID run one after
    /// another, so the one seen before the other had started did, whatever their dates say.
    /// Two that seem to have run together were reported late, one of them at least, and
    /// their creation times say.
    fn ran_before(&self, other: &Self) -> bool {
        if self.seen < other.begun() {
            true
        } else if other.seen < self.begun() {
            false
        } else {
            self.identity.start_ts < other.identity.start_ts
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
    evicted_stop: Option<Instant>,
}

impl Holders {
    fn remove(&mut self, index: usize) -> Generation {
        let gone = self.generations.remove(index);
        let stop = gone.stopped.unwrap_or(gone.begun());
        self.evicted_stop = self.evicted_stop.max(Some(stop));
        gone
    }

    /// The process with start key `start_key`, a known key.
    fn with_start_key(&self, start_key: u64) -> Option<&Generation> {
        self.generations
            .iter()
            .find(|held| held.identity.start_key == start_key)
    }
}

/// A generation's place in an [`Order`]: when it leaves or was seen, its id, and its PID.
type Place = (Instant, u64, u32);

/// Every generation the table holds, in one of two orders: a stopped one by when it leaves
/// the table, a running one by when it was first seen, the order evictions take them in.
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
        match generation.stopped {
            Some(stop) => (&mut self.stopped, (stop + RETENTION, generation.id, pid)),
            None => (&mut self.running, (generation.seen, generation.id, pid)),
        }
    }

    /// Records that `generation` stopped at `stop`, or earlier if it is already stopped.
    fn stop(&mut self, pid: u32, generation: &mut Generation, stop: Instant) {
        self.remove(pid, generation);
        generation.stopped = Some(generation.stopped.map_or(stop, |held| held.min(stop)));
        self.insert(pid, generation);
    }
}

/// Places `generation`, a process of `pid` that ran before the latest one `holders` keeps,
/// among them by when each ran: it stopped by the next one's start, and the one before it by
/// its own. It is not kept when it is older than every process kept.
fn insert_earlier(order: &mut Order, holders: &mut Holders, pid: u32, mut generation: Generation) {
    let position = holders
        .generations
        .iter()
        .position(|held| held.identity.start_ts != 0 && held.ran_before(&generation))
        .unwrap_or(holders.generations.len());
    let Some(next_begun) = position
        .checked_sub(1)
        .filter(|_| position < GENERATIONS)
        .and_then(|next| holders.generations.get(next))
        .map(Generation::begun)
    else {
        return;
    };
    order.insert(pid, &generation);
    order.stop(pid, &mut generation, next_begun);
    if let Some(before) = holders.generations.get_mut(position) {
        order.stop(pid, before, generation.begun());
    }
    holders.generations.insert(position, generation);
    if holders.generations.len() > GENERATIONS {
        let oldest = holders.remove(GENERATIONS);
        order.remove(pid, &oldest);
    }
}

/// The processes that have had each PID: the latest few, each kept for a quarter of an hour
/// after it stops, so an event that arrives late is still attributed to the process that ran when it
/// happened rather than to the one that has the PID now.
///
/// A process is known by its creation time, so every source must give one process the same
/// `start_ts` to the millisecond (`filetime_to_unix_ms` on Windows, `BootTime` on Linux): a
/// start or stop that gave it another would be placed as another process of the PID beside
/// it, pushing out the one really before it.
///
/// The creation time says which process it is, not when it ran: it is a date, and the system
/// clock may have been set since. It is placed on the monotonic clock by the clock that dated
/// the report naming it ([`Timestamp::back_to`]), and which process ran first, or at some
/// moment, goes by that.
#[derive(Debug)]
pub struct ProcessTable {
    entries: HashMap<u32, Holders>,
    order: Order,
    launches: Launches,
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
            launches: Launches::new(max_entries),
            next_id: 0,
            max_entries,
        }
    }

    /// Records a process start, or a process found running, reported at `seen`, a moment it
    /// ran at. A start for a process the table holds, by creation time (an
    /// exec, or a second source), updates it without reviving it or trading a full path for
    /// a basename. A start for an earlier process than the latest, delivered after it (the
    /// later one named first by another source), is placed among the PID's processes by when
    /// it ran ([`insert_earlier`]), so the time it ran is not given to the later one;
    /// one with no creation time while the latest has one is ignored.
    ///
    /// `launch` is how it was started, when the source of the start knows that. It takes the
    /// place of one known before: an exec gives a process another command line.
    pub fn started(&mut self, process: ProcessInfo, launch: Option<Launch>, seen: Timestamp) {
        let (pid, start_ts) = (process.pid, process.identity.start_ts);
        self.record_start(process, seen);
        let Some(launch) = launch else {
            self.settle_launch(pid);
            return;
        };
        let started = self.entries.get_mut(&pid).and_then(|holders| {
            holders
                .generations
                .iter_mut()
                .find(|held| held.identity.start_ts == start_ts)
        });
        if let Some(started) = started {
            started.launch = Some(self.launches.hold(launch));
        }
    }

    /// Records how the process that had `pid` at `at` was started. The process and its launch
    /// may be reported by two sources, in either order.
    pub fn launched(&mut self, pid: u32, launch: Launch, at: Instant) {
        self.launches.record(pid, launch, at);
        self.settle_launch(pid);
    }

    /// Gives the launch waiting for the process of `pid` to that process, if it is held.
    fn settle_launch(&mut self, pid: u32) {
        let Some(at) = self.launches.waiting(pid) else {
            return;
        };
        let launched = self.entries.get_mut(&pid).and_then(|holders| {
            holders
                .generations
                .iter_mut()
                .find(|held| held.launched_at(at))
        });
        if let Some(launched) = launched {
            launched.launch = self.launches.take(pid);
        }
    }

    /// How the process of `pid` created at `start_ts`, a known time, was started, when that
    /// was reported.
    #[must_use]
    pub fn launch_of(&self, pid: u32, start_ts: u64) -> Option<Launch> {
        let launch = self.created_at(pid, start_ts)?.launch.as_ref()?;
        Some(launch.get())
    }

    /// The process that had the PID `parent` when the process of `pid` created at `start_ts`
    /// started, which it can only have been started by if it was there first. Linux dates a
    /// start to a hundredth of a second, so one with the same date can have been.
    #[must_use]
    pub fn creator_of(&self, pid: u32, start_ts: u64, parent: u32) -> Option<&ProcessIdentity> {
        let begun = self.created_at(pid, start_ts)?.started?;
        let holders = self.entries.get(&parent)?;
        holders
            .generations
            .iter()
            .find(|held| {
                held.identity.start_ts == start_ts
                    || held.started.is_some_and(|started| started <= begun)
            })
            .filter(|held| held.distance(begun) <= PROCESS_CLOCK_SKEW)
            .map(|held| &held.identity)
    }

    /// [`Self::started`], but for the launch.
    fn record_start(&mut self, process: ProcessInfo, seen: Timestamp) {
        let ProcessInfo { pid, identity } = process;
        let start = identity.start_ts;
        let started = (start != 0).then(|| seen.back_to(start)).flatten();
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        if let Some(holders) = self.entries.get_mut(&pid) {
            let generations = &mut holders.generations;
            let latest = &generations[0];
            let unknown_start = latest.identity.start_ts == 0
                && latest
                    .stopped
                    .is_some_and(|stop| started.is_none_or(|started| started <= stop));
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
                generations[index].started = generations[index].started.or(started);
                let begun = generations[index].begun();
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
                    self.order.stop(pid, previous, begun);
                }
                return;
            }
        } else {
            while self.entries.len() >= self.max_entries && self.evict_one() {}
        }
        let generation = Generation {
            identity,
            started,
            seen: seen.at,
            stopped: None,
            launch: None,
            id,
        };
        if let Some(holders) = self.entries.get_mut(&pid) {
            let latest = &holders.generations[0];
            if latest.identity.start_ts != 0 && (start == 0 || generation.ran_before(latest)) {
                if start != 0 {
                    insert_earlier(&mut self.order, holders, pid, generation);
                }
                return;
            }
        }
        self.order.insert(pid, &generation);
        let holders = self.entries.entry(pid).or_default();
        // The PID's reuse says the process before had ended by then.
        if let Some(previous) = holders.generations.first_mut() {
            self.order.stop(pid, previous, generation.begun());
        }
        holders.generations.insert(0, generation);
        if holders.generations.len() > GENERATIONS {
            let oldest = holders.remove(GENERATIONS);
            self.order.remove(pid, &oldest);
        }
    }

    /// Marks a process stopped at `stop`: the one `identity`'s creation time and start key
    /// name, or else the latest that had started by then. The process the stop names by its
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
        stop: Timestamp,
        identity: Option<ProcessIdentity>,
    ) {
        let (named, named_key) = identity
            .as_ref()
            .map_or((0, 0), |identity| (identity.start_ts, identity.start_key));
        let mut usable = identity.filter(ProcessIdentity::is_usable);
        if !self.entries.contains_key(&pid) {
            let Some(identity) = usable.take() else {
                return;
            };
            self.started(ProcessInfo { pid, identity }, None, stop);
        }
        let stopped = |holders: &Holders| {
            holders.generations.iter().position(|held| {
                let start = held.identity.start_ts;
                let stops = if named == 0 || start == 0 {
                    held.started.is_none_or(|started| started <= stop.at)
                } else {
                    start == named
                };
                stops && start_keys_agree(held.identity.start_key, named_key)
            })
        };
        let Some(holders) = self.entries.get(&pid) else {
            return;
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
            && holders.generations[0].identity.start_ts != 0
            && holders
                .generations
                .iter()
                .all(|held| held.identity.start_ts != named)
            && let Some(identity) = usable
        {
            self.started(ProcessInfo { pid, identity }, None, stop);
            index = self.entries.get(&pid).and_then(stopped);
        }
        // Otherwise the stop is of an earlier process the table does not hold: the latest
        // started after it, or was created at another time.
        let (Some(holders), Some(index)) = (self.entries.get_mut(&pid), index) else {
            return;
        };
        let generation = &mut holders.generations[index];
        // A process whose creation time is unknown may be another than the one stopped.
        if generation.identity.start_key == 0 && named != 0 && generation.identity.start_ts == named
        {
            generation.identity.start_key = named_key;
        }
        self.order.stop(pid, generation, stop.at);
    }

    /// The process that had `pid` at `t`, without cloning its path and name: the one that
    /// ran then, or else the nearest that started no more than a second after `t` or stopped
    /// no more than a second before it. A time a dropped process may have had, up to its
    /// stop or nearer it than a later process's start, is not given to that later one.
    pub fn at(&self, pid: u32, t: Instant) -> Option<&ProcessIdentity> {
        let holders = self.entries.get(&pid)?;
        let (_, index) = holders
            .generations
            .iter()
            .enumerate()
            .filter(|(_, held)| {
                let before = held.started.filter(|&started| t < started);
                before.is_none_or(|started| {
                    holders
                        .evicted_stop
                        .is_none_or(|evicted| t > evicted && t - evicted >= started - t)
                })
            })
            .map(|(index, held)| (held.distance(t), index))
            .filter(|&(distance, _)| distance <= PROCESS_CLOCK_SKEW)
            .min()?;
        Some(&holders.generations[index].identity)
    }

    /// What the table holds of the process of `pid` whose start key is `start_key`, with the
    /// generation when that is [`StartKeyMatch::Held`].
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

    /// What the table holds of the process of `pid` with start key `start_key`, and the
    /// process that something it did at `t` is named for: the one with that key, unless it
    /// had stopped more than the clocks can disagree before `t` (the key is then a stale one,
    /// of an earlier socket), or started more than that after it, none when the table holds
    /// others with keys only, the one that had `pid` at `t` ([`Self::at`]) when the key cannot
    /// tell, and that one only if it has no key when the key could be a keyless one's.
    pub(crate) fn match_start_key(
        &self,
        pid: u32,
        start_key: u64,
        t: Instant,
    ) -> (StartKeyMatch<'_>, Option<&ProcessIdentity>) {
        let (matched, held) = self.key_match(pid, start_key);
        let process = match matched {
            StartKeyMatch::Held(identity) => held
                .is_none_or(|held| held.distance(t) <= PROCESS_CLOCK_SKEW)
                .then_some(identity),
            StartKeyMatch::Other => None,
            StartKeyMatch::Keyless => self.at(pid, t).filter(|process| process.start_key == 0),
            StartKeyMatch::Unknown => self.at(pid, t),
        };
        (matched, process)
    }

    /// Whether the table holds a process of `pid` created at `start_ts`, a known time.
    pub(crate) fn holds_start(&self, pid: u32, start_ts: u64) -> bool {
        self.created_at(pid, start_ts).is_some()
    }

    /// When the process of `pid` created at `start_ts`, a known time, started, as far as the
    /// table knows it.
    #[must_use]
    pub fn start_of(&self, pid: u32, start_ts: u64) -> Option<Instant> {
        self.created_at(pid, start_ts)?.started
    }

    fn created_at(&self, pid: u32, start_ts: u64) -> Option<&Generation> {
        self.entries
            .get(&pid)
            .filter(|_| start_ts != 0)?
            .generations
            .iter()
            .find(|held| held.identity.start_ts == start_ts)
    }

    /// Removes the processes that stopped longer than the retention before `now`, and the
    /// launches that waited too long for theirs. Returns how many processes it removed.
    pub fn sweep(&mut self, now: Instant) -> usize {
        self.launches.sweep(now);
        let mut removed = 0;
        while let Some(&(leaves, id, pid)) = self.order.stopped.first()
            && leaves < now
        {
            self.order.stopped.pop_first();
            removed += usize::from(self.forget(pid, id));
        }
        removed
    }

    /// Removes the earliest to leave of the stopped processes, or else the earliest seen of
    /// the running ones. Returns false when the table is empty.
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
impl ProcessTable {
    /// Records the start of `process` as reported when it started.
    pub(crate) fn start(&mut self, process: ProcessInfo) {
        let seen = crate::test_support::moment(process.identity.start_ts);
        self.started(process, None, seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{at, moment};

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

    /// The creation time of the process of PID 42 the table holds with start key `key`.
    fn start_with_key(table: &ProcessTable, key: u64) -> Option<u64> {
        let (_, held) = table.key_match(42, key);
        held.map(|held| held.identity.start_ts)
    }

    /// The process something PID 42 did at `t`, with start key `key`, is named for.
    fn named(table: &ProcessTable, key: u64, t: Instant) -> Option<&ProcessIdentity> {
        table.match_start_key(42, key, t).1
    }

    fn launch(parent: u32, command_line: &str) -> Launch {
        Launch {
            parent,
            command_line: Some(command_line.to_owned()),
        }
    }

    /// The process and its launch come from two sources, so either may be first.
    #[test]
    fn a_launch_is_of_the_process_it_was_logged_for_in_either_order() {
        let mut table = ProcessTable::new(8);
        table.launched(42, launch(7, "bun one.mjs"), at(1_001));
        assert_eq!(table.launch_of(42, 1_000), None);
        table.start(process(42, 1_000));
        assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "bun one.mjs")));

        table.stopped_with_identity(42, moment(2_000), None);
        table.start(process(42, 2_100));
        table.launched(42, launch(8, "bun two.mjs"), at(2_101));
        assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "bun one.mjs")));
        assert_eq!(table.launch_of(42, 2_100), Some(launch(8, "bun two.mjs")));
        assert_eq!(table.launch_of(42, 2_101), None, "no such process");
        assert_eq!(table.launch_of(43, 1_000), None, "no such PID");
    }

    /// The launch of a PID's next process is not given to the one that had it before, whether
    /// that one has stopped or its stop was lost.
    #[test]
    fn a_launch_is_not_given_to_the_process_before() {
        for stop_is_lost in [false, true] {
            let mut table = ProcessTable::new(8);
            table.start(process(42, 1_000));
            table.launched(42, launch(7, "bun one.mjs"), at(1_001));
            if !stop_is_lost {
                table.stopped_with_identity(42, moment(2_000), None);
            }
            table.launched(42, launch(8, "bun two.mjs"), at(2_100));
            assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "bun one.mjs")));
            table.start(process(42, 2_100));
            assert_eq!(table.launch_of(42, 2_100), Some(launch(8, "bun two.mjs")));
        }
    }

    /// The launches of the processes that ran when a source started are logged long after they
    /// began, and a launch whose process is never named is no later one's.
    #[test]
    fn a_launch_is_not_given_to_a_process_that_started_after_it() {
        let mut table = ProcessTable::new(8);
        table.launched(42, launch(7, "bun one.mjs"), at(60_000));
        table.start(process(42, 1_000));
        assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "bun one.mjs")));

        table.launched(43, launch(7, "bun one.mjs"), at(1_000));
        table.start(process(43, 5_000));
        assert_eq!(table.launch_of(43, 5_000), None);
    }

    /// A source that reports the start with how it came about says so for that process, again
    /// when it runs another program.
    #[test]
    fn a_start_with_its_launch_replaces_the_one_known_before() {
        let mut table = ProcessTable::new(8);
        let started = process(42, 1_000);
        table.started(
            started.clone(),
            Some(launch(7, "sh\0a.sh\0")),
            moment(1_001),
        );
        table.start(process(42, 2_000));
        assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "sh\0a.sh\0")));
        assert_eq!(table.launch_of(42, 2_000), None, "another process");

        table.started(started, Some(launch(7, "curl\0")), moment(1_500));
        assert_eq!(table.launch_of(42, 1_000), Some(launch(7, "curl\0")));
    }

    /// The creator is whoever had the PID when the process started: not the process that has
    /// it since, nor one that had ended long before.
    #[test]
    fn a_creator_had_its_pid_when_the_process_started() {
        let mut table = ProcessTable::new(8);
        table.start(process(7, 1_000));
        table.start(process(42, 5_000));
        table.stopped_with_identity(7, moment(6_000), None);
        table.start(process(7, 7_000));
        let creator = |table: &ProcessTable| table.creator_of(42, 5_000, 7).map(|p| p.start_ts);
        assert_eq!(creator(&table), Some(1_000));

        let mut table = ProcessTable::new(8);
        table.start(process(7, 1_000));
        table.stopped_with_identity(7, moment(2_000), None);
        table.start(process(42, 5_000));
        assert_eq!(creator(&table), None, "it had ended");
        table.start(process(7, 5_500));
        assert_eq!(creator(&table), None, "it was not there yet");

        // Two reports place one date a little apart on the monotonic clock.
        let mut table = ProcessTable::new(8);
        table.start(process(42, 5_000));
        let mut later = moment(6_000);
        later.at += Duration::from_micros(900);
        table.started(process(7, 5_000), None, later);
        assert_eq!(creator(&table), Some(5_000), "both have one date");
        assert_eq!(table.creator_of(42, 5_000, 8), None, "no such PID");
    }

    /// A start key matches a start of the PID with that key; against starts of the PID
    /// with other keys only it does not; against none with a key, or as zero, it cannot be
    /// matched, nor while a start without a key may be the one. A later reading of a start
    /// without its key keeps the key.
    #[test]
    fn a_start_key_is_matched_only_against_starts_with_one() {
        let mut table = ProcessTable::new(10);
        table.start(process(42, 1_000));
        let matched = |table: &ProcessTable, pid, key| match table.key_match(pid, key).0 {
            StartKeyMatch::Held(held) => format!("the start at {}", held.start_ts),
            other => format!("{other:?}"),
        };
        assert_eq!(matched(&table, 42, 7), "Unknown");
        assert_eq!(matched(&table, 43, 7), "Unknown");
        table.start(keyed(2_000, 7));
        assert_eq!(matched(&table, 42, 7), "the start at 2000");
        assert_eq!(matched(&table, 42, 8), "Keyless");
        assert_eq!(matched(&table, 42, 0), "Unknown");
        table.start(process(42, 2_000));
        assert_eq!(matched(&table, 42, 7), "the start at 2000");
        let mut keyed_only = ProcessTable::new(10);
        keyed_only.start(keyed(2_000, 7));
        assert_eq!(matched(&keyed_only, 42, 8), "Other");
    }

    /// A key that may be a keyless process's names that one by the time, and never a
    /// process with another key.
    #[test]
    fn a_key_the_table_may_hold_without_it_is_named_by_the_time_among_keyless_processes() {
        let mut table = ProcessTable::new(10);
        table.start(keyed(1_000, 7));
        table.start(process(42, 1_400));
        assert_eq!(named(&table, 8, at(1_500)).map(|p| p.start_ts), Some(1_400));
        assert_eq!(named(&table, 8, at(1_100)), None);
    }

    /// A start whose creation time the latest process lacks is matched to it by its stop
    /// only when their keys agree: another key is the PID's next process.
    #[test]
    fn a_start_with_another_key_is_not_matched_to_a_process_of_unknown_creation_time() {
        let mut table = ProcessTable::new(10);
        table.start(keyed(0, 7));
        table.stopped_with_identity(42, moment(2_000), None);
        table.start(keyed(1_999, 8));
        assert_eq!(start_with_key(&table, 7), Some(0), "it keeps its key");
        assert_eq!(start_with_key(&table, 8), Some(1_999));
    }

    /// Something keyed is named for the process with its key, whatever the time says, and
    /// for none when the table holds the PID's processes with other keys only; without a
    /// match to make, the time names it.
    #[test]
    fn a_start_key_names_its_process_before_the_time_does() {
        let mut table = ProcessTable::new(10);
        table.start(process(42, 1_000));
        assert_eq!(named(&table, 8, at(1_500)).map(|p| p.start_ts), Some(1_000));
        table.start(keyed(1_000, 7));
        assert!(named(&table, 8, at(1_500)).is_none());
        // B's creation time is a millisecond after its first connect, by another clock.
        table.start(keyed(1_501, 8));
        assert_eq!(table.at(42, at(1_500)).map(|p| p.start_ts), Some(1_000));
        assert_eq!(named(&table, 8, at(1_500)).map(|p| p.start_ts), Some(1_501));
        assert_eq!(named(&table, 0, at(1_500)).map(|p| p.start_ts), Some(1_000));
    }

    /// A start that gives another key for a creation time the table holds with one does not
    /// rekey it, and adds no process: A's key, joined to B's creation time by a source whose
    /// clocks disagree, neither names A's actions for B nor stops B or drops A.
    #[test]
    fn a_second_key_for_one_creation_time_changes_nothing() {
        let mut table = ProcessTable::new(10);
        table.start(keyed(1_000, 7));
        table.start(keyed(1_500, 8));
        table.start(keyed(1_500, 7));
        assert_eq!(start_with_key(&table, 7), Some(1_000), "A");
        assert_eq!(start_with_key(&table, 8), Some(1_500), "B keeps its key");
        // B runs: a sweep long after does not remove it.
        assert_eq!(table.sweep(at(1_500) + 10 * RETENTION), 1);
        assert_eq!(start_with_key(&table, 8), Some(1_500));
    }

    /// A stop gives its start key only to the process its creation time names, not to one
    /// whose creation time is unknown, which may be another.
    #[test]
    fn a_stop_does_not_key_a_process_of_unknown_creation_time() {
        let mut table = ProcessTable::new(10);
        table.start(process(42, 0));
        table.stopped_with_identity(42, moment(2_000), Some(keyed(1_000, 7).identity));
        assert_eq!(start_with_key(&table, 7), None);
    }

    /// A stop gives its start key to the process it stops when that had none, and does not
    /// stop a process with another key.
    #[test]
    fn a_stop_keys_the_process_it_stops() {
        let mut table = ProcessTable::new(10);
        table.start(process(42, 1_000));
        let stop = |start_key| Some(keyed(1_000, start_key).identity);
        table.stopped_with_identity(42, moment(2_000), stop(7));
        assert_eq!(start_with_key(&table, 7), Some(1_000));
        assert_eq!(start_with_key(&table, 8), None);
        table.stopped_with_identity(42, moment(1_500), stop(8));
        assert_eq!(start_with_key(&table, 8), None);
        assert!(table.at(42, at(3_000)).is_some(), "stopped at 2,000");
        assert!(table.at(42, at(3_001)).is_none());
    }

    /// A stop that names a held process's creation time with another key names another
    /// process, which the table does not place: the held one keeps its path and name.
    #[test]
    fn a_stop_with_a_held_creation_time_and_another_key_renames_nothing() {
        let mut table = ProcessTable::new(10);
        table.start(keyed(1_000, 7));
        table.start(keyed(1_200, 9));
        let held = table.at(42, at(1_100)).cloned();
        let other = ProcessIdentity {
            start_key: 8,
            ..identity("/apps/other", "other", 1_000)
        };
        table.stopped_with_identity(42, moment(1_100), Some(other));
        assert_eq!(table.at(42, at(1_100)).cloned(), held);
    }

    #[test]
    fn same_instance_basename_does_not_replace_captured_path() {
        let mut table = ProcessTable::new(10);
        for executable in [r"C:\apps\quick.exe", "quick.exe"] {
            let identity = identity(executable, "quick.exe", 10_000);
            table.start(ProcessInfo {
                pid: 910_001,
                identity,
            });
        }
        let held = table.at(910_001, at(10_001)).expect("identity");
        assert_eq!(held.executable, r"C:\apps\quick.exe");
    }

    #[test]
    fn delayed_known_start_does_not_revive_a_stopped_unknown_generation() {
        let mut table = ProcessTable::new(4);
        table.start(ProcessInfo {
            pid: 42,
            identity: identity("quick", "quick", 0),
        });
        table.stopped_with_identity(42, moment(30), None);
        let known = identity("/bin/quick", "quick", 20);
        table.start(ProcessInfo {
            pid: 42,
            identity: known,
        });
        assert_eq!(
            table.at(42, at(25)).expect("running").executable,
            "/bin/quick"
        );
        assert!(
            table.at(42, at(1_031)).is_none(),
            "the enriched process stays stopped"
        );
        assert_eq!(table.sweep(at(30) + RETENTION), 0);
        assert_eq!(
            table.sweep(at(31) + RETENTION),
            1,
            "enrichment cannot restart the retention"
        );
    }

    #[test]
    fn a_stopped_process_answers_for_a_second_and_stays_for_the_retention() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 10));
        table.stopped_with_identity(7, moment(20), None);
        assert!(table.at(7, at(1_020)).is_some());
        assert!(table.at(7, at(1_021)).is_none());
        assert!(table.at(7, at(9)).is_some(), "a second before it started");
        assert_eq!(table.sweep(at(20) + RETENTION), 0);
        assert_eq!(table.sweep(at(21) + RETENTION), 1);
        assert!(table.entries.is_empty());
    }

    /// A reused PID answers for the process that had it when the event happened, of the
    /// ones kept, whatever order the events arrive in.
    #[test]
    fn a_reused_pid_answers_for_the_process_that_had_it_at_the_time() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 10));
        table.start(process(7, 30));
        assert_eq!(table.at(7, at(20)).expect("the first").start_ts, 10);
        assert_eq!(table.at(7, at(30)).expect("the second").start_ts, 30);
        assert_eq!(table.at(7, at(31)).expect("the second").start_ts, 30);
        table.stopped_with_identity(7, moment(50), None);
        table.start(process(7, 5_000));
        assert_eq!(table.at(7, at(40)).expect("the second").start_ts, 30);
        assert_eq!(
            table.at(7, at(4_000)).expect("starting soon").start_ts,
            5_000
        );
        assert!(
            table.at(7, at(2_000)).is_none(),
            "between the two, a second from both"
        );
        assert_eq!(table.at(7, at(20)).expect("the first").start_ts, 10);
        for later in 2..GENERATIONS as u64 {
            table.start(process(7, later * 5_000));
        }
        assert!(
            table.at(7, at(20)).is_none(),
            "the first is no longer held, and the second had not started"
        );
    }

    #[test]
    fn an_event_just_after_a_stop_is_the_stopped_process_not_the_next() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 1_000));
        table.stopped_with_identity(7, moment(2_000), None);
        table.start(process(7, 2_500));
        assert_eq!(
            table.at(7, at(2_005)).expect("just stopped").start_ts,
            1_000
        );
        assert_eq!(
            table.at(7, at(2_400)).expect("about to start").start_ts,
            2_500
        );
    }

    #[test]
    fn a_late_stop_does_not_outlast_the_next_process() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 100));
        table.start(process(7, 200));
        table.stopped_with_identity(7, moment(250), Some(process(7, 100).identity));
        table.stopped_with_identity(7, moment(210), None);
        assert_eq!(table.at(7, at(230)).expect("just stopped").start_ts, 200);

        table.start(process(8, 100));
        table.stopped_with_identity(8, moment(250), None);
        table.start(process(8, 200));
        table.stopped_with_identity(8, moment(210), None);
        assert_eq!(table.at(8, at(230)).expect("just stopped").start_ts, 200);
    }

    #[test]
    fn a_time_nearer_a_dropped_process_is_not_given_to_the_next() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 1_000));
        table.stopped_with_identity(7, moment(1_010), None);
        for next in 0..GENERATIONS as u64 {
            table.start(process(7, 1_110 + next * 20));
            table.stopped_with_identity(7, moment(1_120 + next * 20), None);
        }
        assert!(
            table.at(7, at(1_015)).is_none(),
            "nearer the dropped process"
        );
        assert_eq!(
            table.at(7, at(1_060)).expect("nearer the next").start_ts,
            1_110
        );
    }

    /// The system clock is set back by an hour between two processes of a PID, so the later
    /// one has the earlier creation time. Each is still given the time it ran, whether its
    /// start is reported as it starts or the earlier one's comes last, with its stop.
    #[test]
    fn processes_on_either_side_of_a_clock_set_back_are_told_apart_by_when_they_ran() {
        const HOUR: u64 = 3_600_000;
        let set_back = |ms| Timestamp {
            at: at(ms),
            unix_ms: ms - HOUR,
        };
        let first = process(7, 2 * HOUR);
        let second = process(7, HOUR + 5_000);
        let second_seen = set_back(2 * HOUR + 5_000);
        let first_stop = set_back(2 * HOUR + 3_000);
        let mut in_order = ProcessTable::new(4);
        in_order.start(first.clone());
        in_order.stopped_with_identity(7, first_stop, None);
        in_order.started(second.clone(), None, second_seen);
        let mut first_last = ProcessTable::new(4);
        first_last.started(second.clone(), None, second_seen);
        first_last.stopped_with_identity(7, first_stop, Some(first.identity.clone()));
        for table in [in_order, first_last] {
            let named = |ms| table.at(7, at(2 * HOUR + ms));
            assert_eq!(named(2_900), Some(&first.identity));
            assert_eq!(named(5_000), Some(&second.identity));
            assert_eq!(named(60_000), Some(&second.identity));
        }
    }

    #[test]
    fn a_creation_time_learned_late_still_ends_the_process_before() {
        let mut table = ProcessTable::new(4);
        let unknown = |name: &str| identity(name, name, 0);
        table.start(ProcessInfo {
            pid: 7,
            identity: unknown("first"),
        });
        table.stopped_with_identity(7, moment(250), None);
        table.start(ProcessInfo {
            pid: 7,
            identity: unknown("second"),
        });
        table.stopped_with_identity(7, moment(210), None);
        let second = identity("/bin/second", "second", 200);
        table.start(ProcessInfo {
            pid: 7,
            identity: second.clone(),
        });
        assert_eq!(table.at(7, at(230)), Some(&second));
    }

    /// A start delivered after the start of a later process with the PID, which another
    /// source named first, is kept as the earlier process: the time it ran names it, not
    /// the later one. One older than every process kept, when the table keeps as many as it
    /// can, is not kept.
    #[test]
    fn an_earlier_start_delivered_late_is_kept_before_the_later_one() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 1_027));
        let earlier = identity("/bin/earlier", "earlier", 724);
        table.start(ProcessInfo {
            pid: 7,
            identity: earlier.clone(),
        });
        assert_eq!(table.at(7, at(728)), Some(&earlier));
        assert_eq!(table.at(7, at(1_030)).expect("the latest").start_ts, 1_027);
        table.stopped_with_identity(7, moment(738), Some(earlier.clone()));
        assert_eq!(table.at(7, at(740)), Some(&earlier), "nearer its stop");

        for later in 2..GENERATIONS as u64 {
            table.start(process(7, later * 1_000));
        }
        table.start(ProcessInfo {
            pid: 7,
            identity: identity("/bin/oldest", "oldest", 100),
        });
        assert!(!table.holds_start(7, 100));
        assert_eq!(
            table.at(7, at(728)),
            Some(&earlier),
            "still the oldest kept"
        );
        assert_eq!(table.at(7, at(1_030)).expect("kept").start_ts, 1_027);
    }

    /// A start delivered late between two processes kept is placed between them: the older
    /// is stopped by its start, and each still answers for the time it ran.
    #[test]
    fn an_earlier_start_between_two_kept_stops_the_older() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 500));
        table.start(process(7, 1_027));
        let between = identity("/bin/between", "between", 724);
        table.start(ProcessInfo {
            pid: 7,
            identity: between.clone(),
        });
        assert_eq!(table.at(7, at(728)), Some(&between));
        assert_eq!(table.at(7, at(600)).expect("the older").start_ts, 500);
        assert_eq!(table.at(7, at(1_030)).expect("the latest").start_ts, 1_027);
        table.stopped_with_identity(7, moment(1_100), None);
        assert_eq!(table.sweep(at(1_100 + 1) + RETENTION), 3);
        assert!(!table.entries.contains_key(&7));
    }

    /// A stop that names a process created before the latest one, whose start the table
    /// never had, places it among the PID's processes, so the time it ran names it.
    #[test]
    fn a_stop_names_an_earlier_process_whose_start_was_lost() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 1_027));
        assert_eq!(table.at(7, at(728)).expect("the slack").start_ts, 1_027);
        let lost = ProcessIdentity {
            start_key: 9,
            ..identity("/bin/lost", "lost", 724)
        };
        table.stopped_with_identity(7, moment(738), Some(lost.clone()));
        assert_eq!(table.at(7, at(728)), Some(&lost));
        let latest = table.at(7, at(10_000)).expect("the latest still runs");
        assert_eq!(latest.start_ts, 1_027);
    }

    /// A stop that names a process created after the latest one, whose start the table
    /// never had, records it as the latest: the PID's reuse ended the one before by its
    /// start, and the time since names the stopped one rather than the one before.
    #[test]
    fn a_stop_names_a_later_process_whose_start_was_lost() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 100));
        let lost = ProcessIdentity {
            start_key: 9,
            ..identity("/bin/lost", "lost", 500)
        };
        table.stopped_with_identity(7, moment(900), Some(lost.clone()));
        assert_eq!(table.at(7, at(700)), Some(&lost));
        assert_eq!(table.match_start_key(7, 9, at(700)).1, Some(&lost));
        assert_eq!(table.at(7, at(300)).expect("the one before").start_ts, 100);
        assert_eq!(table.at(7, at(900 + 1_001)), None, "both have stopped");
        // A second stop for it finds it held, and moves its stop no later.
        table.stopped_with_identity(7, moment(950), Some(lost));
        assert_eq!(table.entries[&7].generations.len(), 2);
        assert_eq!(table.at(7, at(900 + 1_001)), None);
    }

    #[test]
    fn a_start_for_the_earlier_process_updates_it_without_naming_it_the_latest() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 100));
        table.start(process(7, 200));
        let full = identity("/bin/first", "first", 100);
        table.start(ProcessInfo {
            pid: 7,
            identity: full.clone(),
        });
        assert_eq!(table.at(7, at(150)), Some(&full));
        assert_eq!(table.at(7, at(250)).expect("the latest").start_ts, 200);
    }

    #[test]
    fn capacity_prefers_eviction_of_stopped_processes() {
        let mut table = ProcessTable::new(2);
        table.start(process(1, 1));
        table.start(process(2, 2));
        table.stopped_with_identity(2, moment(3), None);
        table.start(process(3, 4));
        assert!(table.at(1, at(4)).is_some());
        assert!(!table.entries.contains_key(&2));
        assert!(table.at(3, at(4)).is_some());
    }

    #[test]
    fn pid_reuse_keeps_a_bounded_number_of_generations_in_the_order() {
        let mut table = ProcessTable::new(2);
        for start_ts in 1..10_000 {
            table.start(process(7, start_ts));
            table.stopped_with_identity(7, moment(start_ts), None);
        }
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.entries[&7].generations.len(), GENERATIONS);
        assert!(table.order.running.is_empty());
        assert_eq!(table.order.stopped.len(), GENERATIONS);
    }

    #[test]
    fn stale_lifecycle_events_do_not_replace_or_stop_newer_process() {
        let mut table = ProcessTable::new(2);
        table.start(process(7, 30));
        table.start(process(7, 10));
        table.stopped_with_identity(7, moment(20), None);
        assert_eq!(table.at(7, at(40)).unwrap().start_ts, 30);
    }

    #[test]
    fn stop_without_prior_start_records_identity_while_retained() {
        let mut table = ProcessTable::new(4);
        let gone = identity(r"C:\Apps\gone.exe", "gone.exe", 10);
        table.stopped_with_identity(7, moment(20), Some(gone.clone()));
        assert_eq!(table.at(7, at(15)), Some(&gone));
        assert!(table.at(7, at(1_021)).is_none());
    }

    #[test]
    fn stop_without_identity_still_ignores_unknown_pids() {
        let mut table = ProcessTable::new(4);
        table.stopped_with_identity(7, moment(20), None);
        table.stopped_with_identity(8, moment(20), None);
        table.stopped_with_identity(9, moment(20), Some(identity("", "", 0)));
        assert!(table.entries.is_empty());
    }

    /// A stop dated before its process was created, as the clock set back while it ran
    /// leaves it, names the process like any other.
    #[test]
    fn a_stop_dated_before_its_process_was_created_records_it() {
        let mut table = ProcessTable::new(4);
        let gone = identity(r"C:\Apps\gone.exe", "gone.exe", 30);
        table.stopped_with_identity(7, moment(20), Some(gone.clone()));
        assert_eq!(table.at(7, at(20)), Some(&gone));
        assert!(table.at(7, at(1_021)).is_none());
    }

    #[test]
    fn stop_identity_does_not_replace_a_newer_tracked_process() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 30));
        let old = identity(r"C:\Apps\old.exe", "old.exe", 10);
        table.stopped_with_identity(7, moment(20), Some(old.clone()));
        assert_eq!(table.at(7, at(40)).unwrap().start_ts, 30);
        assert_eq!(table.at(7, at(40)).unwrap().name, "p7");
        table.stopped_with_identity(7, moment(40), Some(old));
        assert_eq!(table.at(7, at(1_141)).expect("still running").start_ts, 30);
    }

    #[test]
    fn a_stop_for_an_earlier_process_leaves_the_latest_running() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 100));
        table.start(process(7, 200));
        let earlier = Some(process(7, 100).identity);
        // A different creation time names another process.
        table.stopped_with_identity(7, moment(150), earlier);
        assert_eq!(table.at(7, at(1_160)), Some(&process(7, 200).identity));
        assert_eq!(table.at(7, at(140)), Some(&process(7, 100).identity));
        // A stop before the latest process started cannot be its stop.
        table.stopped_with_identity(7, moment(150), None);
        assert_eq!(
            table.at(7, at(10_000)).expect("still running").start_ts,
            200
        );
        let current = Some(process(7, 200).identity);
        table.stopped_with_identity(7, moment(300), current);
        assert!(table.at(7, at(1_301)).is_none());
    }

    #[test]
    fn a_stop_without_a_creation_time_still_stops_the_tracked_process() {
        let mut table = ProcessTable::new(4);
        table.start(process(7, 200));
        let unknown = identity("p7", "p7", 0);
        table.stopped_with_identity(7, moment(300), Some(unknown));
        assert!(table.at(7, at(1_300)).is_some());
        assert!(table.at(7, at(1_301)).is_none());
    }

    #[test]
    fn a_stop_for_an_untracked_pid_is_recorded_only_when_it_names_the_process() {
        let mut table = ProcessTable::new(4);
        table.stopped_with_identity(7, moment(300), None);
        assert!(!table.entries.contains_key(&7));
        table.stopped_with_identity(8, moment(300), Some(process(8, 200).identity));
        assert!(
            table.entries.contains_key(&8),
            "a stopped process is still retained"
        );
        assert_eq!(table.at(8, at(350)).expect("retained").start_ts, 200);
    }
}
