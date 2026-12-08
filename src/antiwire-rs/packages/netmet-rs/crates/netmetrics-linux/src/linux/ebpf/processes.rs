//! Processes seen on the network, kept current from `/proc` and from the kernel's exec and
//! exit records.

use crate::linux::process::{
    BootTime, ProcessReading, boottime_ticks, exited_process, read_process,
};
use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{ProcessInfo, unix_now_ms};
use netmetrics_sys::{BackendEvent, EventSink, MAX_FLOWS, WireProcessKind, WireProcessRecord};
use std::collections::HashMap;
use std::path::Path;

/// PIDs remembered as having used the network before `/proc` could name them.
const MAX_UNNAMED: usize = 4_096;
/// How long a PID waits for the exit record that names it, in milliseconds. The record
/// follows the process's last flow record in the ring within a read or two; one the
/// ring had no room for never comes.
const UNNAMED_WAIT_MS: u64 = 60_000;

/// Whether two start times, in clock ticks since boot, belong to one process. `None`
/// when either is unknown: nothing then says whether a PID was reused in between.
fn same_start(known: Option<u64>, seen: Option<u64>) -> Option<bool> {
    Some(known? == seen?)
}

/// The processes reported so far, and those waiting for a name.
#[derive(Debug)]
pub(super) struct Processes {
    /// At most `capacity` processes, as many as the collector keeps flows: an exit record
    /// the ring had no room for leaves its process here until a sweep or a reused PID.
    named: HashMap<u32, ProcessReading>,
    capacity: usize,
    /// PIDs that used the network and were gone from `/proc` when it was read. Their exit
    /// record comes later in the ring and names them. When it is full, the PID that has
    /// waited longest makes room, and none waits past [`UNNAMED_WAIT_MS`] once swept.
    unnamed: ExpiringMap<u32, (), u64>,
}

impl Processes {
    /// Takes over the processes the procfs fallback reported, so none is reported started
    /// again and each one's exit is reported, whether or not it uses the network again.
    pub(super) fn adopting(reported: HashMap<u32, ProcessReading>) -> Self {
        Self {
            named: reported,
            capacity: MAX_FLOWS,
            unnamed: ExpiringMap::new(MAX_UNNAMED),
        }
    }

    /// Whether `pid` has been reported and not stopped since.
    pub(super) fn knows(&self, pid: u32) -> bool {
        self.named.contains_key(&pid)
    }

    /// Reads `pid` from `/proc` and reports it when it is new or has changed.
    pub(super) fn refresh(&mut self, pid: u32, timestamp: u64, sink: &EventSink) {
        self.refresh_from(Path::new("/proc"), pid, timestamp, sink);
    }

    fn refresh_from(&mut self, proc_root: &Path, pid: u32, timestamp: u64, sink: &EventSink) {
        let Some(mut reading) = read_process(proc_root, pid, &BootTime::new(proc_root)) else {
            if !self.named.contains_key(&pid) {
                self.unnamed
                    .insert(pid, (), timestamp.saturating_add(UNNAMED_WAIT_MS));
            }
            return;
        };
        self.unnamed.remove(&pid);
        if let Some(current) = self.named.get(&pid) {
            let same_process = same_start(current.start_ticks, reading.start_ticks) == Some(true);
            if same_process {
                // The start time first reported stands. Read again it can differ: it is
                // counted from a boot time that follows the wall clock.
                reading.identity.start_ts = current.identity.start_ts;
            }
            if current.identity == reading.identity {
                return;
            }
            // exec keeps the PID and the start, so the same process under a new program
            // replaces its identity in place. Any other change is a new process on a
            // reused PID, and the one known until now has ended.
            if !same_process {
                sink.emit(BackendEvent::ProcessStopped {
                    pid,
                    timestamp,
                    identity: Some(current.identity.clone()),
                });
            }
        }
        if !self.named.contains_key(&pid) {
            self.make_room(timestamp, sink);
        }
        let identity = reading.identity.clone();
        self.named.insert(pid, reading);
        sink.emit(BackendEvent::ProcessStarted(ProcessInfo { pid, identity }));
    }

    /// Reports the process that started first as stopped when there is no room for
    /// another, as the macOS backend does.
    fn make_room(&mut self, timestamp: u64, sink: &EventSink) {
        if self.named.len() < self.capacity {
            return;
        }
        let Some(oldest) = self
            .named
            .iter()
            .min_by_key(|(pid, known)| (known.identity.start_ts, **pid))
            .map(|(pid, _)| *pid)
        else {
            return;
        };
        if let Some(known) = self.named.remove(&oldest) {
            sink.emit(BackendEvent::ProcessStopped {
                pid: oldest,
                timestamp,
                identity: Some(known.identity),
            });
        }
    }

    /// Applies an exec or exit record.
    pub(super) fn observe(&mut self, record: &WireProcessRecord, timestamp: u64, sink: &EventSink) {
        self.observe_from(Path::new("/proc"), record, timestamp, sink);
    }

    fn observe_from(
        &mut self,
        proc_root: &Path,
        record: &WireProcessRecord,
        timestamp: u64,
        sink: &EventSink,
    ) {
        let pid = record.pid;
        match record.kind {
            // Every process on the host execs. Only one already seen on the network is
            // read again; the rest are read if they ever use it.
            WireProcessKind::Exec => {
                if self.named.contains_key(&pid) || self.unnamed.contains_key(&pid) {
                    self.refresh_from(proc_root, pid, timestamp, sink);
                }
            }
            WireProcessKind::Exit => {
                // A PID is reused, and `/proc` may have been read after that happened: the
                // record then describes an earlier holder of the PID than the one known.
                // The two are compared in ticks since boot, which setting the wall clock
                // cannot move; the start times derived from them can differ for one
                // process, and an exit that went unmatched would leave it running forever.
                let exit_ticks = boottime_ticks(record.start_boottime_ns);
                let is_known = self
                    .named
                    .get(&pid)
                    .is_some_and(|known| same_start(known.start_ticks, exit_ticks) != Some(false));
                let identity = if is_known {
                    self.named.remove(&pid).map(|known| known.identity)
                } else if self.unnamed.remove(&pid).is_some() {
                    // It used the network and exited before `/proc` was read. The record
                    // still names it, so its flows are not left without a process.
                    exited_process(
                        &record.name,
                        record.start_boottime_ns,
                        &BootTime::new(proc_root),
                    )
                    .map(|exited| {
                        sink.emit(BackendEvent::ProcessStarted(ProcessInfo {
                            pid,
                            identity: exited.identity.clone(),
                        }));
                        exited.identity
                    })
                } else {
                    None
                };
                if let Some(identity) = identity {
                    sink.emit(BackendEvent::ProcessStopped {
                        pid,
                        timestamp,
                        identity: Some(identity),
                    });
                }
            }
        }
    }

    /// Reports the processes `/proc` no longer lists, and forgets the PIDs that waited too
    /// long for their exit record. For a kernel whose exits are not reported as they
    /// happen, and after the ring lost records, which may have been exits.
    pub(super) fn sweep(&mut self, sink: &EventSink) {
        self.sweep_from(Path::new("/proc"), unix_now_ms(), sink);
    }

    fn sweep_from(&mut self, proc_root: &Path, now: u64, sink: &EventSink) {
        self.named.retain(|pid, known| {
            let live = proc_root.join(pid.to_string()).exists();
            if !live {
                sink.emit(BackendEvent::ProcessStopped {
                    pid: *pid,
                    timestamp: now,
                    identity: Some(known.identity.clone()),
                });
            }
            live
        });
        self.unnamed.expire(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::process::clock_ticks_per_second;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Ten seconds after boot, in the nanoseconds an exit record carries.
    const STARTED_AT_NS: u64 = 10_000_000_000;

    /// A table with room for `capacity` named processes and nothing in it.
    fn processes(capacity: usize) -> Processes {
        Processes {
            named: HashMap::new(),
            capacity,
            unnamed: ExpiringMap::new(MAX_UNNAMED),
        }
    }

    /// A `/proc` stand-in for a host booted at second 1,000 of the epoch.
    fn proc_root() -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "netmetrics-processes-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).expect("create proc root");
        set_boot_time(&root, 1_000);
        root
    }

    /// Sets the boot time `/proc/stat` reports, as setting the wall clock does.
    fn set_boot_time(root: &Path, seconds: u64) {
        fs::write(root.join("stat"), format!("cpu 0 0 0 0\nbtime {seconds}\n"))
            .expect("write stat");
    }

    /// Adds a live process called `name` that started ten seconds after boot.
    fn add_process(root: &Path, pid: u32, name: &str) {
        let ticks_per_second = clock_ticks_per_second().expect("clock ticks");
        let directory = root.join(pid.to_string());
        fs::create_dir_all(&directory).expect("create process");
        fs::write(directory.join("comm"), format!("{name}\n")).expect("write comm");
        let start_ticks = STARTED_AT_NS / (1_000_000_000 / ticks_per_second);
        let fields = ["0"; 18].join(" ");
        fs::write(
            directory.join("stat"),
            format!("{pid} ({name}) S {fields} {start_ticks} 0\n"),
        )
        .expect("write process stat");
    }

    fn record(
        kind: WireProcessKind,
        pid: u32,
        name: &str,
        start_boottime_ns: u64,
    ) -> WireProcessRecord {
        WireProcessRecord {
            kind,
            pid,
            start_boottime_ns,
            name: name.to_owned(),
        }
    }

    fn started(event: &BackendEvent) -> Option<(u32, &str, u64)> {
        match event {
            BackendEvent::ProcessStarted(process) => Some((
                process.pid,
                process.identity.name.as_str(),
                process.identity.start_ts,
            )),
            _ => None,
        }
    }

    #[test]
    fn a_process_that_exits_is_stopped_by_its_exit_record() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        assert!(processes.knows(7));
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(started(&events[0]), Some((7, "curl", 1_010_000)));
        assert!(matches!(
            &events[1],
            BackendEvent::ProcessStopped { pid: 7, timestamp: 9, identity: Some(identity) }
                if identity.name == "curl"
        ));
        assert_eq!(events.len(), 2);
        assert!(!processes.knows(7));
    }

    /// The kernel counts a start time from boot. The time of day it becomes moves with
    /// the wall clock, so it cannot be what says whose exit this is.
    #[test]
    fn an_exit_stops_its_process_after_the_wall_clock_was_set() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        set_boot_time(&root, 5_000);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(started(&events[0]), Some((7, "curl", 1_010_000)));
        assert!(
            matches!(
                &events[1],
                BackendEvent::ProcessStopped { pid: 7, identity: Some(identity), .. }
                    if identity.start_ts == 1_010_000
            ),
            "the exit stops the process under the start time it was reported with: {events:?}"
        );
        assert!(!processes.knows(7));
    }

    #[test]
    fn a_process_read_again_after_the_wall_clock_was_set_is_not_reported_as_new() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        set_boot_time(&root, 5_000);
        processes.refresh_from(&root, 7, 6, &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(
            events.try_iter().count(),
            1,
            "only the first reading is news"
        );
    }

    /// The process sent a packet and exited before its record was read from the ring.
    #[test]
    fn a_process_gone_before_proc_was_read_is_named_by_its_exit_record() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        assert!(events.try_iter().next().is_none(), "nothing names it yet");
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(
            started(&events[0]),
            Some((7, "curl", 1_010_000)),
            "the start time is the one /proc would have given"
        );
        assert!(matches!(
            &events[1],
            BackendEvent::ProcessStopped { pid: 7, timestamp: 9, identity: Some(identity) }
                if identity.name == "curl" && identity.executable.is_empty()
        ));
    }

    /// Every process gone before `/proc` was read waits for its exit record, and only so
    /// many wait at once.
    #[test]
    fn processes_waiting_for_their_exit_record_are_bounded() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        for pid in 1..=u32::try_from(MAX_UNNAMED + 1).expect("pid") {
            processes.refresh_from(&root, pid, 5, &sink);
        }
        fs::remove_dir_all(&root).expect("remove proc root");
        assert_eq!(processes.unnamed.len(), MAX_UNNAMED);
        assert!(events.try_iter().next().is_none(), "nothing names them yet");
    }

    /// A full waiting list makes room by forgetting the PID that has waited longest, so a
    /// process that used the network after it filled is still named by its exit record.
    #[test]
    fn a_process_gone_once_the_waiting_list_is_full_is_still_named() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        let last = u32::try_from(MAX_UNNAMED + 1).expect("pid");
        for pid in 1..=last {
            processes.refresh_from(&root, pid, u64::from(pid), &sink);
        }
        for pid in [1, last] {
            processes.observe_from(
                &root,
                &record(WireProcessKind::Exit, pid, "curl", STARTED_AT_NS),
                9,
                &sink,
            );
        }
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(
            events.iter().filter_map(started).collect::<Vec<_>>(),
            [(last, "curl", 1_010_000)],
            "the first PID to wait made room for the last: {events:?}"
        );
    }

    /// An exit record the ring had no room for never comes. A sweep forgets the PIDs that
    /// waited for theirs past [`UNNAMED_WAIT_MS`], and stops the processes `/proc` no longer
    /// lists.
    #[test]
    fn a_sweep_stops_the_processes_gone_from_proc_and_forgets_overdue_waits() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        add_process(&root, 8, "sshd");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        processes.refresh_from(&root, 8, 5, &sink);
        processes.refresh_from(&root, 9, 5, &sink);
        processes.refresh_from(&root, 10, 6, &sink);
        fs::remove_dir_all(root.join("7")).expect("process 7 exits");
        processes.sweep_from(&root, 5 + UNNAMED_WAIT_MS, &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        let stopped: Vec<_> = events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::ProcessStopped { pid, timestamp, .. } => Some((pid, timestamp)),
                _ => None,
            })
            .collect();
        assert_eq!(stopped, [(7, 5 + UNNAMED_WAIT_MS)]);
        assert!(!processes.knows(7));
        assert!(processes.knows(8));
        assert!(!processes.unnamed.contains_key(&9), "waited too long");
        assert!(processes.unnamed.contains_key(&10), "still waiting");
    }

    /// The table holds as many processes as the collector holds flows. With no room for
    /// another, the process that started first is reported stopped; of two that started
    /// together, the lower PID.
    #[test]
    fn a_full_table_stops_the_process_that_started_first() {
        let root = proc_root();
        for pid in [7, 8, 9] {
            add_process(&root, pid, "curl");
        }
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(2);
        for pid in [8, 7, 9] {
            processes.refresh_from(&root, pid, 5, &sink);
        }
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events.as_slice(),
                [
                    BackendEvent::ProcessStarted(ProcessInfo { pid: 8, .. }),
                    BackendEvent::ProcessStarted(ProcessInfo { pid: 7, .. }),
                    BackendEvent::ProcessStopped {
                        pid: 7,
                        timestamp: 5,
                        identity: Some(_)
                    },
                    BackendEvent::ProcessStarted(ProcessInfo { pid: 9, .. }),
                ]
            ),
            "{events:?}"
        );
        assert!(processes.knows(8) && processes.knows(9) && !processes.knows(7));
    }

    #[test]
    fn an_exit_of_a_process_never_seen_on_the_network_is_not_reported() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "true", STARTED_AT_NS),
            9,
            &sink,
        );
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exec, 8, "true", STARTED_AT_NS),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");
        assert!(events.try_iter().next().is_none());
    }

    /// `/proc` was read after the PID had been reused, so the process known under it is
    /// the later one. The earlier one's exit must not stop it.
    #[test]
    fn an_exit_of_an_earlier_holder_of_the_pid_leaves_the_known_process_running() {
        let root = proc_root();
        add_process(&root, 7, "later");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "earlier", STARTED_AT_NS / 2),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(events.try_iter().count(), 1, "only the start was reported");
        assert!(processes.knows(7));
    }

    /// The fallback reported the process; the eBPF source that takes over neither reports it
    /// again when it uses the network nor misses its exit.
    #[test]
    fn a_process_the_fallback_reported_is_not_reported_again_and_its_exit_is() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let reported = read_process(&root, 7, &BootTime::new(&root)).expect("read process");
        let (sink, events) = EventSink::channel(16);
        let mut processes = Processes::adopting(HashMap::from([(7, reported)]));
        assert!(processes.knows(7));
        processes.refresh_from(&root, 7, 5, &sink);
        assert!(events.try_iter().next().is_none(), "already reported");
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            9,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events.as_slice(),
                [BackendEvent::ProcessStopped { pid: 7, timestamp: 9, identity: Some(identity) }]
                    if identity.name == "curl"
            ),
            "{events:?}"
        );
        assert!(!processes.knows(7));
    }

    #[test]
    fn exec_replaces_the_identity_of_a_known_process_without_stopping_it() {
        let root = proc_root();
        add_process(&root, 7, "sh");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, 5, &sink);
        add_process(&root, 7, "curl");
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exec, 7, "curl", STARTED_AT_NS),
            6,
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(
            events.iter().filter_map(started).collect::<Vec<_>>(),
            [(7, "sh", 1_010_000), (7, "curl", 1_010_000)]
        );
        assert_eq!(events.len(), 2, "the process did not stop");
    }
}
