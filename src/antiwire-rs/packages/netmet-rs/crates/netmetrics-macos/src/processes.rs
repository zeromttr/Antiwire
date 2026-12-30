//! The processes behind captured packets.
//!
//! Every PKTAP packet names its process, so a process is known from its first packet. What
//! the packet does not carry, the executable path and the start time, is read once, and
//! the kernel then says when the process execs or exits.

use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{ProcessIdentity, ProcessInfo, Timestamp};
use netmetrics_sys::{BackendEvent, EventSink};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a process found already gone is left alone. More of its packets are usually
/// still in the capture buffer, and each would otherwise cost a lookup and repeat the
/// report.
const GONE_RETRY_MS: u64 = 1_000;
/// Processes remembered as gone at once.
const MAX_GONE: usize = 1_024;

/// What the kernel reported about a watched process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessChange {
    /// It exited.
    Exited,
    /// It replaced its program, keeping its PID and start time.
    Replaced,
}

/// The answer to a request to watch a process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Watch {
    /// Its exec and exit will be reported.
    Watching,
    /// It has already exited.
    Gone,
    /// It cannot be watched, so its exit has to be looked for.
    Unavailable,
}

/// What a running process is, beyond the name its packets carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProcessDescription {
    /// Creation time, in Unix epoch milliseconds.
    pub(crate) start_ts: u64,
    /// The kernel's short name for it, which its packets carry too.
    pub(crate) name: String,
    /// Executable path, empty when it cannot be read.
    pub(crate) executable: String,
}

/// The operating system's account of processes.
pub(crate) trait ProcessSource {
    /// Describes `pid`, or returns `None` once it has exited.
    fn describe(&self, pid: u32) -> Option<ProcessDescription>;

    /// Asks to be told when `pid` execs or exits.
    fn watch(&mut self, pid: u32) -> Watch;

    /// Stops watching `pid`.
    fn unwatch(&mut self, pid: u32);

    /// Takes what watched processes have done since the last call, without blocking.
    fn take_changes(&mut self) -> Vec<(u32, ProcessChange)>;
}

#[derive(Debug)]
struct Known {
    /// What it was described as. Its `name` is the one its packets carried then.
    identity: ProcessIdentity,
    /// Set when the kernel reports an exec, so that its next packet describes it again,
    /// whatever name that packet carries.
    stale_name: bool,
    /// Whether the kernel reports its exit. If not, [`Processes::sweep`] looks for it.
    watched: bool,
}

/// The processes reported so far.
#[derive(Debug)]
pub(crate) struct Processes<S> {
    source: S,
    /// Each process, ordered by when it started, so the one that started first makes room, and
    /// of those that started together the one with the lesser PID.
    known: ExpiringMap<u32, Known, u64>,
    /// Processes found already gone: by PID, the name their packets carried and when to
    /// look again. A packet under another name is from a later process with the PID.
    gone: HashMap<u32, (String, Instant)>,
    capacity: usize,
}

impl<S: ProcessSource> Processes<S> {
    /// Tracks at most `capacity` processes, reporting the oldest as stopped beyond that.
    pub(crate) fn new(source: S, capacity: usize) -> Self {
        Self {
            source,
            known: ExpiringMap::new(usize::MAX),
            gone: HashMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// The source, for the descriptor a caller waits on.
    pub(crate) fn source(&self) -> &S {
        &self.source
    }

    /// Whether a packet `pid` sent under the name `command` at `timestamp` says nothing
    /// new about the process, so [`Self::saw`] would report nothing. It costs one map
    /// lookup.
    pub(crate) fn knows(&self, pid: u32, command: &str, timestamp: Timestamp) -> bool {
        pid == 0
            || command.is_empty()
            || self
                .known
                .get(&pid)
                .is_some_and(|known| !known.stale_name && known.identity.name == command)
            || self
                .gone
                .get(&pid)
                .is_some_and(|(name, retry_at)| name == command && timestamp.at < *retry_at)
    }

    /// Reports the process a packet named, the first time it is seen and when its name
    /// changes.
    pub(crate) fn saw(&mut self, pid: u32, command: &str, timestamp: Timestamp, sink: &EventSink) {
        if self.knows(pid, command, timestamp) {
            return;
        }
        let Some(description) = self.source.describe(pid) else {
            self.saw_gone(pid, command, timestamp, sink);
            return;
        };
        self.report(pid, command, description, timestamp, sink);
    }

    /// Reports a process the socket table lists holding a connection, the first time it is
    /// seen and after an exec, under the name the kernel gives it: while capture is down no
    /// packet names it. One gone by now is left to its packets, if capture saw any.
    pub(crate) fn saw_listed(&mut self, pid: u32, timestamp: Timestamp, sink: &EventSink) {
        if pid == 0 || self.known.get(&pid).is_some_and(|known| !known.stale_name) {
            return;
        }
        if let Some(description) = self.source.describe(pid) {
            let name = description.name.clone();
            self.report(pid, &name, description, timestamp, sink);
        }
    }

    /// Reports the process `pid`, running as `description` says under the name `command`.
    /// Describing one again takes the entry out, and puts back what it then is. A start the
    /// queue has no room for leaves it unknown, so the next packet or listing describes it
    /// again.
    fn report(
        &mut self,
        pid: u32,
        command: &str,
        description: ProcessDescription,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        self.gone.remove(&pid);
        let identity = ProcessIdentity {
            executable: description.executable,
            name: command.to_owned(),
            start_ts: description.start_ts,
            replaced: false,
            start_key: 0,
        };
        let watched = match self.known.remove(&pid) {
            // exec keeps the PID and the start time: the same process under a new program
            // replaces its identity in place and stays watched.
            Some(known) if known.identity.start_ts == identity.start_ts => Some(known.watched),
            // A later process on a reused PID. The earlier one's exit removed its watch.
            Some(known) => {
                sink.emit(BackendEvent::ProcessStopped {
                    pid,
                    stopped: timestamp,
                    identity: Some(known.identity),
                });
                None
            }
            None => None,
        };
        let watch = match watched {
            Some(true) => Watch::Watching,
            Some(false) => Watch::Unavailable,
            None => {
                self.make_room(timestamp, sink);
                self.source.watch(pid)
            }
        };
        let started = sink.emit(BackendEvent::ProcessStarted {
            process: ProcessInfo {
                pid,
                identity: identity.clone(),
            },
            seen: timestamp,
            launch: None,
        });
        if watch == Watch::Gone {
            // It exited between being described and being watched.
            sink.emit(BackendEvent::ProcessStopped {
                pid,
                stopped: timestamp,
                identity: Some(identity),
            });
            return;
        }
        if !started {
            if watch == Watch::Watching {
                self.source.unwatch(pid);
            }
            return;
        }
        let start_ts = identity.start_ts;
        self.known.insert(
            pid,
            Known {
                identity,
                stale_name: false,
                watched: watch == Watch::Watching,
            },
            start_ts,
        );
    }

    /// A packet named a process that no longer exists. Its name is all that is left, and
    /// is still reported, so its flows are not left without a process.
    fn saw_gone(&mut self, pid: u32, command: &str, timestamp: Timestamp, sink: &EventSink) {
        let identity = if let Some(known) = self.known.remove(&pid) {
            known.identity
        } else {
            let identity = ProcessIdentity {
                executable: String::new(),
                name: command.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            };
            sink.emit(BackendEvent::ProcessStarted {
                process: ProcessInfo {
                    pid,
                    identity: identity.clone(),
                },
                seen: timestamp,
                launch: None,
            });
            identity
        };
        sink.emit(BackendEvent::ProcessStopped {
            pid,
            stopped: timestamp,
            identity: Some(identity),
        });
        if self.gone.len() >= MAX_GONE {
            self.gone.clear();
        }
        self.gone.insert(
            pid,
            (
                command.to_owned(),
                timestamp.at + Duration::from_millis(GONE_RETRY_MS),
            ),
        );
    }

    /// Reports the oldest process as stopped when there is no room for another.
    fn make_room(&mut self, timestamp: Timestamp, sink: &EventSink) {
        if self.known.len() < self.capacity {
            return;
        }
        let Some((evicted, known)) = self.known.pop_soonest() else {
            return;
        };
        if known.watched {
            self.source.unwatch(evicted);
        }
        sink.emit(BackendEvent::ProcessStopped {
            pid: evicted,
            stopped: timestamp,
            identity: Some(known.identity),
        });
    }

    /// Applies the execs and exits the kernel has reported.
    pub(crate) fn apply_changes(&mut self, timestamp: Timestamp, sink: &EventSink) {
        for (pid, change) in self.source.take_changes() {
            let Some(known) = self.known.get_mut(&pid) else {
                continue;
            };
            match change {
                ProcessChange::Replaced => known.stale_name = true,
                ProcessChange::Exited => {
                    // The exit of an earlier process with this PID can arrive after a
                    // later one was described under it. That one is still running.
                    let start_ts = known.identity.start_ts;
                    if self
                        .source
                        .describe(pid)
                        .is_some_and(|description| description.start_ts == start_ts)
                    {
                        continue;
                    }
                    let stopped = sink.emit(BackendEvent::ProcessStopped {
                        pid,
                        stopped: timestamp,
                        identity: Some(known.identity.clone()),
                    });
                    if stopped {
                        self.known.remove(&pid);
                    } else {
                        // Its stop is reported by the next sweep, which looks only at the
                        // processes the kernel is not watching.
                        known.watched = false;
                    }
                }
            }
        }
    }

    /// Reports the processes the kernel is not watching that are gone, or whose PID now
    /// names another: those it could not watch, and those whose exit was reported when the
    /// queue had no room for their stop. With every process watched this looks at nothing.
    pub(crate) fn sweep(&mut self, timestamp: Timestamp, sink: &EventSink) {
        let source = &self.source;
        self.known.retain(|pid, known, _| {
            let stale = !known.watched
                && source
                    .describe(*pid)
                    .is_none_or(|description| description.start_ts != known.identity.start_ts);
            // A stop the queue has no room for is reported by the next sweep.
            !stale
                || !sink.emit(BackendEvent::ProcessStopped {
                    pid: *pid,
                    stopped: timestamp,
                    identity: Some(known.identity.clone()),
                })
        });
    }
}

/// A process source for tests: a process table the test edits, with or without exit
/// notifications.
#[cfg(test)]
pub(crate) mod fake {
    use super::{ProcessChange, ProcessDescription, ProcessSource, Watch};
    use std::collections::HashMap;

    #[derive(Default)]
    pub(crate) struct FakeSource {
        pub(crate) running: HashMap<u32, ProcessDescription>,
        pub(crate) watched: Vec<u32>,
        pub(crate) changes: Vec<(u32, ProcessChange)>,
        pub(crate) polls_only: bool,
    }

    impl FakeSource {
        pub(crate) fn run(&mut self, pid: u32, start_ts: u64, executable: &str) {
            self.running.insert(
                pid,
                ProcessDescription {
                    start_ts,
                    name: executable.rsplit('/').next().unwrap_or_default().to_owned(),
                    executable: executable.to_owned(),
                },
            );
        }

        pub(crate) fn exit(&mut self, pid: u32) {
            self.running.remove(&pid);
            if self.watched.contains(&pid) {
                self.changes.push((pid, ProcessChange::Exited));
            }
            self.watched.retain(|watched| *watched != pid);
        }
    }

    impl ProcessSource for FakeSource {
        fn describe(&self, pid: u32) -> Option<ProcessDescription> {
            self.running.get(&pid).cloned()
        }

        fn watch(&mut self, pid: u32) -> Watch {
            if self.polls_only {
                return Watch::Unavailable;
            }
            if !self.running.contains_key(&pid) {
                return Watch::Gone;
            }
            self.watched.push(pid);
            Watch::Watching
        }

        fn unwatch(&mut self, pid: u32) {
            self.watched.retain(|watched| *watched != pid);
        }

        fn take_changes(&mut self) -> Vec<(u32, ProcessChange)> {
            std::mem::take(&mut self.changes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeSource;
    use super::*;
    use netmetrics_core::test_support::moment;
    use std::sync::mpsc::Receiver;

    /// Each event as `(started, pid, name, executable, start time)`.
    fn summary(events: &Receiver<BackendEvent>) -> Vec<(bool, u32, String, String, u64)> {
        events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::ProcessStarted { process, .. } => Some((
                    true,
                    process.pid,
                    process.identity.name,
                    process.identity.executable,
                    process.identity.start_ts,
                )),
                BackendEvent::ProcessStopped {
                    pid,
                    identity: Some(identity),
                    ..
                } => Some((
                    false,
                    pid,
                    identity.name,
                    identity.executable,
                    identity.start_ts,
                )),
                _ => None,
            })
            .collect()
    }

    fn row(
        started: bool,
        pid: u32,
        name: &str,
        path: &str,
        start: u64,
    ) -> (bool, u32, String, String, u64) {
        (started, pid, name.to_owned(), path.to_owned(), start)
    }

    #[test]
    fn a_process_is_described_once_and_stopped_when_the_kernel_says_it_exited() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        processes.saw(7, "curl", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "curl", "/usr/bin/curl", 500)]
        );

        processes.source.exit(7);
        processes.apply_changes(moment(1_002), &sink);
        assert_eq!(
            summary(&events),
            [row(false, 7, "curl", "/usr/bin/curl", 500)]
        );
        assert!(processes.known.is_empty());
    }

    /// The packet is all that is left of a process that has already exited.
    #[test]
    fn a_process_already_gone_is_reported_by_the_name_its_packet_carried() {
        let (sink, events) = EventSink::channel(32);
        let mut processes = Processes::new(FakeSource::default(), 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "curl", "", 0), row(false, 7, "curl", "", 0)]
        );
        // The rest of its packets say nothing new.
        processes.saw(7, "curl", moment(1_001), &sink);
        assert!(summary(&events).is_empty());
        // A later process with the same PID is looked up once the pause is over.
        processes.source.run(7, 2_000, "/usr/bin/dig");
        processes.saw(7, "dig", moment(1_000 + GONE_RETRY_MS), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "dig", "/usr/bin/dig", 2_000)]
        );
    }

    /// The pause after a gone process covers its own late packets, not a later process
    /// that reuses its PID under another name.
    #[test]
    fn a_reused_pid_under_another_name_is_not_taken_for_the_gone_process() {
        let (sink, events) = EventSink::channel(32);
        let mut processes = Processes::new(FakeSource::default(), 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        let _ = summary(&events);

        processes.source.run(7, 1_100, "/usr/bin/dig");
        processes.saw(7, "dig", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "dig", "/usr/bin/dig", 1_100)]
        );
    }

    /// A process that can be described and is gone by the time it is watched.
    struct Vanishing(FakeSource);

    impl ProcessSource for Vanishing {
        fn describe(&self, pid: u32) -> Option<ProcessDescription> {
            self.0.describe(pid)
        }

        fn watch(&mut self, _pid: u32) -> Watch {
            Watch::Gone
        }

        fn unwatch(&mut self, pid: u32) {
            self.0.unwatch(pid);
        }

        fn take_changes(&mut self) -> Vec<(u32, ProcessChange)> {
            Vec::new()
        }
    }

    #[test]
    fn a_process_that_exits_before_it_can_be_watched_is_started_and_stopped() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(Vanishing(source), 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        assert_eq!(
            summary(&events),
            [
                row(true, 7, "curl", "/usr/bin/curl", 500),
                row(false, 7, "curl", "/usr/bin/curl", 500)
            ]
        );
        assert!(processes.known.is_empty());
    }

    #[test]
    fn exec_replaces_the_identity_without_stopping_the_process() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/bin/sh");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "sh", moment(1_000), &sink);
        processes.source.run(7, 500, "/usr/bin/curl");
        processes.saw(7, "curl", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [
                row(true, 7, "sh", "/bin/sh", 500),
                row(true, 7, "curl", "/usr/bin/curl", 500)
            ]
        );
        assert_eq!(processes.source().watched, [7], "it is watched once");

        // A new program under the same name is noticed through the kernel's report.
        processes.source.run(7, 500, "/opt/curl");
        processes.saw(7, "curl", moment(1_002), &sink);
        assert!(summary(&events).is_empty());
        processes.source.changes.push((7, ProcessChange::Replaced));
        processes.apply_changes(moment(1_003), &sink);
        processes.saw(7, "curl", moment(1_004), &sink);
        assert_eq!(summary(&events), [row(true, 7, "curl", "/opt/curl", 500)]);
    }

    #[test]
    fn a_reused_pid_stops_the_earlier_process_and_ignores_its_late_exit() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        // The first process exits and its PID is reused before the exit is applied.
        processes.source.exit(7);
        processes.source.run(7, 900, "/usr/bin/dig");
        processes.saw(7, "dig", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [
                row(true, 7, "curl", "/usr/bin/curl", 500),
                row(false, 7, "curl", "/usr/bin/curl", 500),
                row(true, 7, "dig", "/usr/bin/dig", 900)
            ]
        );
        processes.apply_changes(moment(1_002), &sink);
        assert!(
            summary(&events).is_empty(),
            "the earlier process's exit does not stop the later one"
        );
        assert!(processes.known.contains_key(&7));
    }

    #[test]
    fn the_oldest_process_makes_room_for_a_new_one() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(1, 100, "/bin/a");
        source.run(2, 200, "/bin/b");
        let mut processes = Processes::new(source, 1);
        processes.saw(1, "a", moment(1_000), &sink);
        processes.saw(2, "b", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [
                row(true, 1, "a", "/bin/a", 100),
                row(false, 1, "a", "/bin/a", 100),
                row(true, 2, "b", "/bin/b", 200)
            ]
        );
        assert_eq!(processes.source().watched, [2]);
    }

    /// The process that started first makes room, whenever it was seen; of processes that
    /// started together, the one with the lesser PID. Its watch ends with it.
    #[test]
    fn a_full_table_stops_the_process_that_started_first_then_the_lesser_pid() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        for (pid, start) in [(5, 300), (9, 100), (4, 100), (6, 400)] {
            source.run(pid, start, "/bin/p");
        }
        let mut processes = Processes::new(source, 3);
        for pid in [5, 9, 4] {
            processes.saw(pid, "p", moment(1_000), &sink);
        }
        let _ = summary(&events);

        processes.saw(6, "p", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [
                row(false, 4, "p", "/bin/p", 100),
                row(true, 6, "p", "/bin/p", 400)
            ]
        );
        processes.saw(4, "p", moment(1_002), &sink);
        assert_eq!(
            summary(&events),
            [
                row(false, 9, "p", "/bin/p", 100),
                row(true, 4, "p", "/bin/p", 100)
            ]
        );
        let mut watched = processes.source().watched.clone();
        watched.sort_unstable();
        assert_eq!(watched, [4, 5, 6]);
    }

    #[test]
    fn watched_processes_are_not_swept() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        let _ = summary(&events);
        // Gone, but the kernel has not said so yet: its report is what stops it.
        processes.source.running.clear();
        processes.sweep(moment(1_001), &sink);
        assert!(summary(&events).is_empty());
    }

    #[test]
    fn a_source_without_exit_reports_is_swept() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource {
            polls_only: true,
            ..FakeSource::default()
        };
        source.run(7, 500, "/usr/bin/curl");
        source.run(8, 600, "/usr/bin/dig");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        processes.saw(8, "dig", moment(1_000), &sink);
        let _ = summary(&events);
        processes.sweep(moment(1_001), &sink);
        assert!(summary(&events).is_empty(), "both are still running");
        processes.source.exit(7);
        processes.sweep(moment(1_002), &sink);
        assert_eq!(
            summary(&events),
            [row(false, 7, "curl", "/usr/bin/curl", 500)]
        );
    }

    /// Fills `sink`'s one slot, so the next event finds no room.
    fn fill(sink: &EventSink) {
        assert!(sink.emit(BackendEvent::Degraded(
            netmetrics_core::DegradeReason::BufferOverflow { dropped: 1 }
        )));
    }

    /// A start the queue had no room for leaves the process unknown and unwatched, so its
    /// next packet describes it again.
    #[test]
    fn a_start_the_queue_refused_is_reported_at_the_next_packet() {
        let (sink, events) = EventSink::channel(1);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        fill(&sink);
        processes.saw(7, "curl", moment(1_000), &sink);
        assert!(processes.known.is_empty());
        assert!(processes.source().watched.is_empty());
        let _ = summary(&events);

        processes.saw(7, "curl", moment(1_001), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "curl", "/usr/bin/curl", 500)]
        );
        assert_eq!(processes.source().watched, [7]);
    }

    /// An exit the kernel reported when the queue had no room for the stop is reported by
    /// the next sweep.
    #[test]
    fn a_stop_the_queue_refused_is_reported_by_the_next_sweep() {
        let (sink, events) = EventSink::channel(1);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        processes.saw(7, "curl", moment(1_000), &sink);
        let _ = summary(&events);
        processes.source.exit(7);
        fill(&sink);
        processes.apply_changes(moment(1_001), &sink);
        assert!(summary(&events).is_empty(), "the queue had no room");
        assert_eq!(processes.known.len(), 1);

        processes.sweep(moment(1_002), &sink);
        assert_eq!(
            summary(&events),
            [row(false, 7, "curl", "/usr/bin/curl", 500)]
        );
        assert!(processes.known.is_empty());
    }

    /// While capture is down no packet names a process. One the socket table lists is
    /// reported once, under the name the kernel gives it, which its packets carry too.
    #[test]
    fn a_process_the_socket_table_lists_is_reported_once() {
        let (sink, events) = EventSink::channel(32);
        let mut source = FakeSource::default();
        source.run(7, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        processes.saw_listed(7, moment(1_000), &sink);
        processes.saw_listed(7, moment(1_001), &sink);
        processes.saw(7, "curl", moment(1_002), &sink);
        processes.saw_listed(8, moment(1_003), &sink);
        processes.saw_listed(0, moment(1_003), &sink);
        assert_eq!(
            summary(&events),
            [row(true, 7, "curl", "/usr/bin/curl", 500)]
        );
        assert_eq!(processes.source().watched, [7]);
    }
}
