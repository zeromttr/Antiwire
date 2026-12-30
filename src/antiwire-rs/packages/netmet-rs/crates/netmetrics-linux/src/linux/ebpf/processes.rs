//! Processes seen on the network, kept current from `/proc` and from the kernel's exec and
//! exit records.

use crate::linux::process::{
    BootTime, ProcessReading, boottime_ticks, read_process, read_start_ticks, recorded_process,
    same_start,
};
use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{Launch, ProcessInfo, Timestamp};
use netmetrics_sys::{
    BackendEvent, EventSink, ExecutableFile, MAX_FLOWS, ProcessStart, WireExec, WireProcessKind,
    WireProcessRecord,
};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// PIDs remembered as having used the network before `/proc` could name them.
const MAX_UNNAMED: usize = 4_096;
/// How long a PID waits for the exit record that names it, in milliseconds. The record
/// follows the process's last flow record in the ring within a read or two; one the
/// ring had no room for never comes.
const UNNAMED_WAIT_MS: u64 = 60_000;
/// Execs remembered, one per PID, until the process exits or the oldest makes room.
const MAX_EXECS: usize = 16_384;
/// How long an exec is remembered, and again once its process exited, in milliseconds.
const EXEC_RETENTION_MS: u64 = 600_000;
/// Execs remembered of processes that exited, which may have led to one still to be reported.
const MAX_ENDED: usize = 4_096;
/// How many of the processes that led to one are reported with it.
const MAX_CREATORS: usize = 8;
/// Programs whose path is remembered.
const MAX_PATHS: usize = 4_096;
/// How long a program's path is remembered after it was last used, in milliseconds.
const PATH_RETENTION_MS: u64 = 3_600_000;

/// What an exec record said about a process that ran a program.
#[derive(Debug)]
struct Exec {
    process: ProcessStart,
    name: String,
    /// `None` when it was given no path that names the same file for every process.
    program: Option<Program>,
    /// The process that led to it.
    creator: Option<ProcessStart>,
    arguments: Option<String>,
}

impl Exec {
    fn new(record: &WireProcessRecord, exec: &WireExec) -> Self {
        Self {
            process: record.process(),
            name: record.name.clone(),
            program: Program::of(exec),
            creator: exec.creator,
            arguments: exec.arguments.clone(),
        }
    }

    /// How its process was started, when it is known what led to it.
    fn launch(&self) -> Option<Box<Launch>> {
        Some(Box::new(Launch {
            parent: self.creator?.pid,
            command_line: self.arguments.clone(),
        }))
    }
}

/// A program as exec found it: its file, and the absolute path exec was given for it.
/// A file has a path for each hard link, and `/proc/<pid>/exe` names the one the
/// process ran, so a path read for one link is not the path of another.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Program {
    file: ExecutableFile,
    interp: String,
}

impl Program {
    /// The program `exec` ran, when it was given an absolute path for it that
    /// names the same file for every process: a relative one names a link by the
    /// process's working directory, one under `/dev/fd` (`fexecve`) by its descriptor,
    /// and one under `/proc` by a process, `self` being whichever opens it. A `..` can
    /// lead anywhere, through a link that differs between processes. The path is
    /// compared by its components, so repeated separators and `.` hide none of these.
    fn of(exec: &WireExec) -> Option<Self> {
        let interp = &exec.interp;
        let path = Path::new(interp);
        let shared = path.is_absolute()
            && !path.starts_with("/proc")
            && !path.starts_with("/dev/fd")
            && !path.components().any(|part| part == Component::ParentDir);
        let file = exec.executable?;
        shared.then(|| Self {
            file,
            interp: interp.clone(),
        })
    }
}

/// Whether `metadata` is of the program `file`: the same inode on the same device, the
/// kernel's device number converted to the one stat(2) reports (`MAJOR` and `MINOR` in
/// `include/linux/kdev_t.h`, 12 and 20 bits).
fn is_file(metadata: &fs::Metadata, file: ExecutableFile) -> bool {
    const MINOR_BITS: u32 = 20;
    let (Ok(major), Ok(minor)) = (
        u32::try_from(file.dev >> MINOR_BITS),
        u32::try_from(file.dev & ((1 << MINOR_BITS) - 1)),
    ) else {
        return false;
    };
    metadata.ino() == file.ino && metadata.dev() == libc::makedev(major, minor)
}

/// The mount namespace this process runs in, as `/proc/self/ns/mnt` shows it.
fn own_mount_namespace() -> Option<u64> {
    fs::metadata("/proc/self/ns/mnt").ok().map(|ns| ns.ino())
}

/// What `exec`'s record says of its process, which ran the program at `path`.
fn exec_reading(exec: &Exec, path: String, boot: &BootTime) -> Option<ProcessReading> {
    Some(ProcessReading {
        identity: recorded_process(path, &exec.name, exec.process.start_boottime_ns, boot)?,
        start_ticks: boottime_ticks(exec.process.start_boottime_ns),
    })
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
    unnamed: ExpiringMap<u32, ()>,
    /// The latest exec of each process, from its exec record, kept until its exit record.
    execs: ExpiringMap<u32, Exec>,
    /// The latest exec of each process that exited without having been reported, and when it
    /// did. One it led to can use the network after that, and is reported with it.
    ended: ExpiringMap<ProcessStart, (Exec, Timestamp)>,
    /// Program paths, read from `/proc/<pid>/exe` once for each program: a process whose
    /// exec ran a program here is named without reading its `/proc` entry.
    paths: ExpiringMap<Program, String>,
    /// This process's mount namespace, in which a path an exec was given names the same
    /// file as in the process that gave it.
    mount_namespace: Option<u64>,
    /// Whether the kernel reports each exit. Without that, a PID's exec says nothing of
    /// who holds the PID now.
    exits_reported: bool,
}

impl Processes {
    /// Takes over the processes the procfs fallback reported, so none is reported started
    /// again and each one's exit is reported, whether or not it uses the network again.
    pub(super) fn adopting(reported: HashMap<u32, ProcessReading>, exits_reported: bool) -> Self {
        Self {
            named: reported,
            capacity: MAX_FLOWS,
            unnamed: ExpiringMap::new(MAX_UNNAMED),
            execs: ExpiringMap::new(MAX_EXECS),
            ended: ExpiringMap::new(MAX_ENDED),
            paths: ExpiringMap::new(MAX_PATHS),
            mount_namespace: own_mount_namespace(),
            exits_reported,
        }
    }

    /// Whether `pid` has been reported and not stopped since.
    pub(super) fn knows(&self, pid: u32) -> bool {
        self.named.contains_key(&pid)
    }

    /// Reads `pid` from `/proc` and reports it when it is new or has changed.
    pub(super) fn refresh(&mut self, pid: u32, timestamp: Timestamp, sink: &EventSink) {
        self.refresh_from(Path::new("/proc"), pid, timestamp, sink);
    }

    /// What is known of `pid`: from its exec record when its program's path is known, with
    /// no read of its `/proc` entry, and otherwise from `/proc`, remembering the program's
    /// path for the next process that runs it. When `/proc` shows a later process than the
    /// exec's, the exec's is the one that had the PID where the records read so far end. When
    /// it shows no program, the process has ended and its parent has not collected it yet
    /// (`EXIT_ZOMBIE`), and its exec still names it.
    fn read(
        &mut self,
        proc_root: &Path,
        pid: u32,
        boot: &BootTime,
        now: Instant,
    ) -> Option<ProcessReading> {
        self.forget_expired(now);
        let exec = self.execs.get(&pid);
        let exec_start = exec.map(|exec| boottime_ticks(exec.process.start_boottime_ns));
        let program = exec.and_then(|exec| exec.program.clone());
        if let Some(exec) = exec
            && let Some(program) = &program
            && let Some(path) = self.paths.get(program).cloned()
        {
            self.paths
                .set_deadline(program, now + Duration::from_millis(PATH_RETENTION_MS));
            return exec_reading(exec, path, boot);
        }
        let reading = read_process(proc_root, pid, boot)?;
        let same_process = same_start(exec_start.flatten(), reading.start_ticks);
        // `/proc` is ahead of the records: the process that exec'd still had the PID where
        // they end, or its exit record would have dropped its exec. What is named for the
        // PID now is that process's. The later holder is read once that exit record is.
        if (same_process == Some(false) || reading.identity.executable.is_empty())
            && let Some(exec) = exec
        {
            return exec_reading(exec, self.exec_path(exec).unwrap_or_default(), boot);
        }
        // Only when the process read is the one that exec'd, and `exe` still links to the
        // file the exec named: the process can have run another program since, and a later
        // holder of the PID a hard link of the same file, by another path. Never the path of
        // a replaced program, which names another file or none.
        let runs = |file| {
            fs::metadata(proc_root.join(pid.to_string()).join("exe"))
                .is_ok_and(|metadata| is_file(&metadata, file))
        };
        if let Some(program) = program
            && same_process == Some(true)
            && !reading.identity.replaced
            && runs(program.file)
        {
            self.paths.insert(
                program,
                reading.identity.executable.clone(),
                now + Duration::from_millis(PATH_RETENTION_MS),
            );
        }
        Some(reading)
    }

    /// Forgets the execs and program paths kept past their retention.
    fn forget_expired(&mut self, now: Instant) {
        self.execs.expire(now);
        self.ended.expire(now);
        self.paths.expire(now);
    }

    /// The path of the program `exec` started, for a process `/proc` no longer lists: the
    /// one remembered for its file, or the path exec was given when that names the same
    /// file here, which it can only in this process's mount namespace.
    fn exec_path(&self, exec: &Exec) -> Option<String> {
        let program = exec.program.as_ref()?;
        if let Some(path) = self.paths.get(program) {
            return Some(path.clone());
        }
        if self.mount_namespace != Some(program.file.mnt_ns) {
            return None;
        }
        let path = fs::canonicalize(&program.interp).ok()?;
        is_file(&fs::metadata(&path).ok()?, program.file)
            .then(|| path.to_string_lossy().into_owned())
    }

    /// Reports `pid` when it is new or has changed, and the processes that led to it.
    fn refresh_from(&mut self, proc_root: &Path, pid: u32, timestamp: Timestamp, sink: &EventSink) {
        let boot = BootTime::new(proc_root);
        let creator = self.report(proc_root, pid, &boot, timestamp, sink);
        self.report_creators(proc_root, creator, &boot, timestamp, sink);
    }

    /// Reports `creator` and the processes that led to it, the nearest first, up to one that
    /// is reported already or whose exec is not known: one that ran before the probes were
    /// attached has none.
    fn report_creators(
        &mut self,
        proc_root: &Path,
        mut creator: Option<ProcessStart>,
        boot: &BootTime,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        for _ in 0..MAX_CREATORS {
            let Some(process) = creator else {
                return;
            };
            let runs = |exec: &Exec| exec.process == process;
            creator = if self.execs.get(&process.pid).is_some_and(runs) {
                if self.knows(process.pid) {
                    return;
                }
                self.report(proc_root, process.pid, boot, timestamp, sink)
            } else {
                self.ended.remove(&process).and_then(|(exec, ended)| {
                    self.report_ended(process, &exec.name, Some(&exec), boot, ended, sink)
                })
            };
        }
    }

    /// Reports `process`, which had exited at `ended` before it was reported, by its name and
    /// what its last exec says of it. Returns the process that led to it.
    fn report_ended(
        &self,
        process: ProcessStart,
        name: &str,
        exec: Option<&Exec>,
        boot: &BootTime,
        ended: Timestamp,
        sink: &EventSink,
    ) -> Option<ProcessStart> {
        let path = exec
            .and_then(|exec| self.exec_path(exec))
            .unwrap_or_default();
        let identity = recorded_process(path, name, process.start_boottime_ns, boot)?;
        let pid = process.pid;
        sink.emit(BackendEvent::ProcessStarted {
            process: ProcessInfo {
                pid,
                identity: identity.clone(),
            },
            seen: ended,
            launch: exec.and_then(Exec::launch),
        });
        sink.emit(BackendEvent::ProcessStopped {
            pid,
            stopped: ended,
            identity: Some(identity),
        });
        exec?.creator
    }

    /// Reports `pid` when it is new or has changed, and returns the process that led to it
    /// when it did. A process whose start the queue had no room for waits for a name again,
    /// so the next record of it reads it again, and its exit record names it if that comes
    /// first.
    fn report(
        &mut self,
        proc_root: &Path,
        pid: u32,
        boot: &BootTime,
        timestamp: Timestamp,
        sink: &EventSink,
    ) -> Option<ProcessStart> {
        let Some(mut reading) = self.read(proc_root, pid, boot, timestamp.at) else {
            if !self.named.contains_key(&pid) {
                self.wait_for_name(pid, timestamp);
            }
            return None;
        };
        self.unnamed.remove(&pid);
        let exec = self.execs.get(&pid);
        let launch = exec.and_then(Exec::launch);
        let creator = exec.and_then(|exec| exec.creator);
        if let Some(current) = self.named.get(&pid) {
            let same_process = reading.keep_known_start(current);
            // A program that runs itself again can do so with other arguments.
            if current.identity == reading.identity && launch.is_none() {
                return None;
            }
            // exec keeps the PID and the start, so the same process under a new program
            // replaces its identity in place. Any other change is a new process on a reused
            // PID, and the one known until now has ended. Should the queue have no room for
            // that, the start of the process after it bounds it.
            if !same_process {
                sink.emit(BackendEvent::ProcessStopped {
                    pid,
                    stopped: timestamp,
                    identity: Some(current.identity.clone()),
                });
            }
        } else if !self.make_room(timestamp, sink) {
            self.wait_for_name(pid, timestamp);
            return None;
        }
        let identity = reading.identity.clone();
        if !sink.emit(BackendEvent::ProcessStarted {
            process: ProcessInfo { pid, identity },
            seen: timestamp,
            launch,
        }) {
            self.named.remove(&pid);
            self.wait_for_name(pid, timestamp);
            return None;
        }
        self.named.insert(pid, reading);
        creator
    }

    /// Remembers that `pid` used the network and is not named.
    fn wait_for_name(&mut self, pid: u32, timestamp: Timestamp) {
        self.unnamed.insert(
            pid,
            (),
            timestamp.at + Duration::from_millis(UNNAMED_WAIT_MS),
        );
    }

    /// Makes room for another process when there is none, by reporting the process that
    /// started first as stopped, as the macOS backend does. Returns whether there is room,
    /// which there is not while the queue has no room for that report.
    fn make_room(&mut self, timestamp: Timestamp, sink: &EventSink) -> bool {
        if self.named.len() < self.capacity {
            return true;
        }
        let Some(oldest) = self
            .named
            .iter()
            .min_by_key(|(pid, known)| (known.identity.start_ts, **pid))
            .map(|(pid, _)| *pid)
        else {
            return true;
        };
        self.stop_named(oldest, timestamp, sink)
    }

    /// Reports `pid`'s process stopped, and forgets it once the queue has taken the report.
    /// Returns whether it did. One the queue had no room for stays, for the sweep a lost
    /// report brings on to stop it.
    fn stop_named(&mut self, pid: u32, timestamp: Timestamp, sink: &EventSink) -> bool {
        let Some(known) = self.named.get(&pid) else {
            return true;
        };
        let stopped = sink.emit(BackendEvent::ProcessStopped {
            pid,
            stopped: timestamp,
            identity: Some(known.identity.clone()),
        });
        if stopped {
            self.named.remove(&pid);
        }
        stopped
    }

    /// Applies an exec or exit record.
    pub(super) fn observe(
        &mut self,
        record: &WireProcessRecord,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        self.observe_from(Path::new("/proc"), record, timestamp, sink);
    }

    fn observe_from(
        &mut self,
        proc_root: &Path,
        record: &WireProcessRecord,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        self.forget_expired(timestamp.at);
        let pid = record.pid;
        match &record.kind {
            // Every process on the host execs. Only one already seen on the network is
            // read again; the rest are read if they ever use it, or lead to one that does.
            // An exec is kept until its process's exit only where exits are reported: without
            // them, nothing says when the PID passed to another process.
            WireProcessKind::Exec(exec) => {
                if self.exits_reported && pid != 0 {
                    self.execs.insert(
                        pid,
                        Exec::new(record, exec),
                        timestamp.at + Duration::from_millis(EXEC_RETENTION_MS),
                    );
                }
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
                // The exec of the process that exited, if it is the latest known for the
                // PID. One of an earlier holder is dropped too; a later holder's stays.
                let exec = self
                    .execs
                    .get(&pid)
                    .is_some_and(|exec| exec.process.start_boottime_ns <= record.start_boottime_ns)
                    .then(|| self.execs.remove(&pid))
                    .flatten()
                    .filter(|exec| exec.process == record.process());
                let known_start = self.named.get(&pid).map(|known| known.start_ticks);
                let exited_known =
                    known_start.is_some_and(|known| same_start(known, exit_ticks) != Some(false));
                // The process known started before the one that exited, so it had gone by
                // then, and its exit record was lost.
                let superseded = known_start
                    .flatten()
                    .zip(exit_ticks)
                    .is_some_and(|(known, exited)| known < exited);
                if exited_known || superseded {
                    self.stop_named(pid, timestamp, sink);
                }
                if exited_known {
                    return;
                }
                if self.unnamed.remove(&pid).is_some() {
                    // It used the network and exited before `/proc` was read. The record still
                    // names it, so its flows are not left without a process.
                    let boot = BootTime::new(proc_root);
                    let creator = self.report_ended(
                        record.process(),
                        &record.name,
                        exec.as_ref(),
                        &boot,
                        timestamp,
                        sink,
                    );
                    self.report_creators(proc_root, creator, &boot, timestamp, sink);
                } else if let Some(exec) = exec {
                    self.ended.insert(
                        exec.process,
                        (exec, timestamp),
                        timestamp.at + Duration::from_millis(EXEC_RETENTION_MS),
                    );
                }
            }
        }
    }

    /// Reports the processes `/proc` no longer lists, under their PID or at all, and forgets
    /// the PIDs that waited too long for their exit record. For a kernel whose exits are not
    /// reported as they happen, for processes the procfs fallback reported, which may have
    /// exited before the probes were attached, and after the ring lost records or the queue
    /// had no room for reports, which may have been exits and stops.
    pub(super) fn sweep(&mut self, sink: &EventSink) {
        self.sweep_from(Path::new("/proc"), Timestamp::now(), sink);
    }

    fn sweep_from(&mut self, proc_root: &Path, now: Timestamp, sink: &EventSink) {
        // An exit the ring lost leaves its exec behind, which would name whatever process
        // takes the PID next without a read of `/proc`.
        self.execs.retain(|_, _, _| false);
        self.named.retain(|pid, known| {
            let process = proc_root.join(pid.to_string());
            let live = process.exists()
                && same_start(known.start_ticks, read_start_ticks(&process)) != Some(false);
            // A stop the queue had no room for is reported at the next sweep.
            live || !sink.emit(BackendEvent::ProcessStopped {
                pid: *pid,
                stopped: now,
                identity: Some(known.identity.clone()),
            })
        });
        self.unnamed.expire(now.at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::process::fake_proc::{
        STARTED_AT_NS, add_process, add_process_started, proc_root, set_boot_time,
    };
    use netmetrics_core::test_support::moment;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::mpsc::Receiver;

    /// A table with room for `capacity` named processes and nothing in it.
    fn processes(capacity: usize) -> Processes {
        Processes {
            named: HashMap::new(),
            capacity,
            unnamed: ExpiringMap::new(MAX_UNNAMED),
            execs: ExpiringMap::new(MAX_EXECS),
            ended: ExpiringMap::new(MAX_ENDED),
            paths: ExpiringMap::new(MAX_PATHS),
            mount_namespace: Some(MOUNT_NAMESPACE),
            exits_reported: true,
        }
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

    /// The mount namespace the tests' processes take for their own.
    const MOUNT_NAMESPACE: u64 = 4_026_531_841;

    /// The file at `path` as an exec record names it.
    fn executable_file(path: &Path) -> ExecutableFile {
        let metadata = fs::metadata(path).expect("program metadata");
        let (major, minor) = (libc::major(metadata.dev()), libc::minor(metadata.dev()));
        ExecutableFile {
            mnt_ns: MOUNT_NAMESPACE,
            dev: (u64::from(major) << 20) | u64::from(minor),
            ino: metadata.ino(),
        }
    }

    /// The exec record of PID `pid` starting `file`, ten seconds after boot.
    fn exec_record(pid: u32, name: &str, file: ExecutableFile, interp: &str) -> WireProcessRecord {
        let exec = WireExec {
            executable: Some(file),
            interp: interp.to_owned(),
            ..WireExec::default()
        };
        record(WireProcessKind::Exec(exec), pid, name, STARTED_AT_NS)
    }

    fn started_path(event: &BackendEvent) -> Option<(u32, &str)> {
        match event {
            BackendEvent::ProcessStarted { process, .. } => {
                Some((process.pid, process.identity.executable.as_str()))
            }
            _ => None,
        }
    }

    /// The first process to run a program is read from `/proc`; the next ones are named
    /// from their exec records and the path remembered for the program's file, with no
    /// `/proc` entry to read (L4).
    #[test]
    fn a_program_read_from_proc_once_names_the_next_process_that_runs_it() {
        let root = proc_root();
        let program = root.join("bin-prog");
        fs::write(&program, "").expect("write program");
        let file = executable_file(&program);
        add_process(&root, 7, "prog");
        std::os::unix::fs::symlink(&program, root.join("7").join("exe")).expect("link exe");
        let path = program.to_string_lossy().into_owned();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, &path),
            moment(1),
            &sink,
        );
        processes.refresh_from(&root, 7, moment(2), &sink);
        processes.observe_from(
            &root,
            &exec_record(8, "prog", file, &path),
            moment(3),
            &sink,
        );
        // PID 8 has no /proc entry at all.
        processes.refresh_from(&root, 8, moment(4), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        let started: Vec<_> = events
            .try_iter()
            .filter_map(|event| started_path(&event).map(|(pid, path)| (pid, path.to_owned())))
            .collect();
        assert_eq!(started, [(7, path.clone()), (8, path)]);
        assert!(processes.knows(8));
    }

    /// The processes started in `events`, by PID and path.
    fn started_paths(events: &Receiver<BackendEvent>) -> Vec<(u32, String)> {
        events
            .try_iter()
            .filter_map(|event| started_path(&event).map(|(pid, path)| (pid, path.to_owned())))
            .collect()
    }

    /// Two programs in `root`, and the file of the first.
    fn two_programs(root: &Path) -> (String, String, ExecutableFile) {
        let (first, second) = (root.join("bin-first"), root.join("bin-second"));
        fs::write(&first, "").expect("write program");
        fs::write(&second, "x").expect("write program");
        let file = executable_file(&first);
        let path = |program: PathBuf| program.to_string_lossy().into_owned();
        (path(first), path(second), file)
    }

    /// Points `pid`'s `exe` at `program`.
    fn link_exe(root: &Path, pid: u32, program: &str) {
        let exe = root.join(pid.to_string()).join("exe");
        let _ = fs::remove_file(&exe);
        std::os::unix::fs::symlink(program, exe).expect("link exe");
    }

    /// An exec is forgotten once it has been kept for its retention, and a program's path
    /// once it has gone unused for its own: neither then names a process.
    #[test]
    fn execs_and_paths_are_forgotten_when_they_expire() {
        let path_expired = 2 + PATH_RETENTION_MS;
        let exec_expired = 1 + EXEC_RETENTION_MS;
        for (exec_at, read_at) in [(path_expired, path_expired), (1, exec_expired)] {
            let root = proc_root();
            let (first, _, file) = two_programs(&root);
            add_process(&root, 7, "prog");
            link_exe(&root, 7, &first);
            let (sink, events) = EventSink::channel(16);
            let mut processes = processes(MAX_FLOWS);

            processes.observe_from(
                &root,
                &exec_record(7, "prog", file, &first),
                moment(1),
                &sink,
            );
            processes.refresh_from(&root, 7, moment(2), &sink);
            processes.observe_from(
                &root,
                &exec_record(8, "prog", file, &first),
                moment(exec_at),
                &sink,
            );
            // PID 8 has no /proc entry.
            processes.refresh_from(&root, 8, moment(read_at), &sink);
            fs::remove_dir_all(&root).expect("remove proc root");

            assert_eq!(started_paths(&events), [(7, first)], "exec at {exec_at}");
        }
    }

    /// The path of a program unlinked while its process ran it now names another file or
    /// none (D12), so it is never remembered for the program's file.
    #[test]
    fn a_replaced_programs_path_is_not_remembered() {
        let root = proc_root();
        let (first, _, _) = two_programs(&root);
        // The kernel's link to an unlinked program, which another file now replaces.
        let running = format!("{first} (deleted)");
        fs::write(&running, "running").expect("write running program");
        let file = executable_file(Path::new(&running));
        add_process(&root, 7, "prog");
        link_exe(&root, 7, &running);
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, &first),
            moment(1),
            &sink,
        );
        processes.refresh_from(&root, 7, moment(2), &sink);
        processes.observe_from(
            &root,
            &exec_record(8, "prog", file, &first),
            moment(3),
            &sink,
        );
        // PID 8 has no /proc entry.
        processes.refresh_from(&root, 8, moment(4), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(started_paths(&events), [(7, first)]);
    }

    /// A path under `/proc/self/` or `/proc/thread-self/` names the file of whichever
    /// process opens it, so it is never remembered as a program's path.
    #[test]
    fn a_path_through_proc_self_is_not_remembered() {
        for interp in ["/proc/self/exe", "/proc/thread-self/exe"] {
            let root = proc_root();
            let (first, _, file) = two_programs(&root);
            add_process(&root, 7, "prog");
            link_exe(&root, 7, &first);
            let (sink, events) = EventSink::channel(16);
            let mut processes = processes(MAX_FLOWS);

            processes.observe_from(
                &root,
                &exec_record(7, "prog", file, interp),
                moment(1),
                &sink,
            );
            processes.refresh_from(&root, 7, moment(2), &sink);
            processes.observe_from(
                &root,
                &exec_record(8, "prog", file, interp),
                moment(3),
                &sink,
            );
            // PID 8 has no /proc entry.
            processes.refresh_from(&root, 8, moment(4), &sink);
            fs::remove_dir_all(&root).expect("remove proc root");

            assert_eq!(started_paths(&events), [(7, first)], "{interp}");
        }
    }

    /// An exec says which program ran only when it was given a path another process could
    /// share, and none is kept for PID 0.
    #[test]
    fn only_an_exec_given_a_shared_path_names_its_program() {
        let root = proc_root();
        let (first, _, file) = two_programs(&root);
        let (sink, _events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        for exec in [
            exec_record(0, "swapper", file, &first),
            exec_record(7, "prog", file, ""),
            exec_record(8, "prog", file, "bin-first"),
            exec_record(10, "prog", file, "//proc/self/exe"),
            exec_record(11, "prog", file, "/proc/./self/exe"),
            exec_record(12, "prog", file, "/proc/1/fd/3"),
            exec_record(13, "prog", file, "/proc/1/exe"),
            exec_record(14, "prog", file, "/dev//fd/3"),
            exec_record(15, "prog", file, "/usr/../proc/self/exe"),
            record(
                WireProcessKind::Exec(WireExec {
                    interp: first.clone(),
                    ..WireExec::default()
                }),
                9,
                "prog",
                STARTED_AT_NS,
            ),
        ] {
            processes.observe_from(&root, &exec, moment(1), &sink);
        }
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(processes.execs.len(), 9);
        assert!(processes.execs.values().all(|exec| exec.program.is_none()));
    }

    /// An exec whose program has no path another process shares replaces the process's
    /// earlier exec all the same: that exec no longer says what the process runs.
    #[test]
    fn an_exec_without_a_shared_path_forgets_the_programs_exec_before_it() {
        let root = proc_root();
        let (first, second, file) = two_programs(&root);
        add_process(&root, 7, "prog");
        link_exe(&root, 7, &first);
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, &first),
            moment(1),
            &sink,
        );
        processes.refresh_from(&root, 7, moment(2), &sink);
        link_exe(&root, 7, &second);
        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, "bin-second"),
            moment(3),
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(started_paths(&events), [(7, first), (7, second)]);
    }

    /// The exec record of a program without a file, which `creator` started with `arguments`
    /// `seconds` after boot.
    fn launch_record(
        pid: u32,
        name: &str,
        seconds: u64,
        creator: Option<&WireProcessRecord>,
        arguments: &str,
    ) -> WireProcessRecord {
        let exec = WireExec {
            creator: creator.map(WireProcessRecord::process),
            arguments: Some(arguments.to_owned()),
            ..WireExec::default()
        };
        record(
            WireProcessKind::Exec(exec),
            pid,
            name,
            seconds * 1_000_000_000,
        )
    }

    /// What `events` say of processes: each start by its PID with how it came about, and each
    /// stop by its PID with when it was.
    fn lineage(events: &Receiver<BackendEvent>) -> Vec<String> {
        events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::ProcessStarted {
                    process, launch, ..
                } => {
                    let launch = launch.map(|launch| {
                        let line = launch.command_line.unwrap_or_default();
                        format!(" by {}: {}", launch.parent, line.replace('\0', " "))
                    });
                    Some(format!("{}{}", process.pid, launch.unwrap_or_default()))
                }
                BackendEvent::ProcessStopped { pid, stopped, .. } => {
                    Some(format!("{pid} stopped at {}", stopped.unix_ms))
                }
                _ => None,
            })
            .collect()
    }

    /// The processes that led to one are reported with it, and only then: those that run, up
    /// to one reported already, and those that ended before it used the network, as of then.
    #[test]
    fn the_processes_that_led_to_one_are_reported_with_it() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        let shell = launch_record(7, "bash", 10, None, "bash\0");
        let script = launch_record(8, "sh", 11, Some(&shell), "sh\0a.sh\0");
        let curl = launch_record(9, "curl", 12, Some(&script), "curl\0-s\0");
        let wget = launch_record(10, "wget", 13, Some(&script), "wget\0");
        for (pid, name, started) in [(7, "bash", 10), (9, "curl", 12), (10, "wget", 13)] {
            add_process_started(&root, pid, name, started * 1_000_000_000);
        }
        for exec in [&shell, &script, &curl, &wget] {
            processes.observe_from(&root, exec, moment(1), &sink);
        }
        let exit = record(WireProcessKind::Exit, 8, "sh", 11_000_000_000);
        processes.observe_from(&root, &exit, moment(2), &sink);
        assert_eq!(lineage(&events), [] as [&str; 0]);

        processes.refresh_from(&root, 9, moment(3), &sink);
        processes.refresh_from(&root, 10, moment(4), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(
            lineage(&events),
            [
                "9 by 8: curl -s ",
                "8 by 7: sh a.sh ",
                "8 stopped at 2",
                "7",
                "10 by 8: wget ",
            ]
        );
    }

    /// A process that runs its program again with other arguments is reported again, and one
    /// that had ended when it was looked for is reported with its own.
    #[test]
    fn a_process_is_reported_with_its_latest_arguments() {
        let root = proc_root();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        let shell = launch_record(7, "sh", 10, None, "sh\0");
        add_process(&root, 8, "sh");
        processes.observe_from(&root, &shell, moment(1), &sink);
        let first = launch_record(8, "sh", 10, Some(&shell), "sh\0a.sh\0");
        let second = launch_record(8, "sh", 10, Some(&shell), "sh\0b.sh\0");
        processes.observe_from(&root, &first, moment(2), &sink);
        processes.refresh_from(&root, 8, moment(3), &sink);
        processes.observe_from(&root, &second, moment(4), &sink);
        assert_eq!(lineage(&events), ["8 by 7: sh a.sh ", "8 by 7: sh b.sh "]);

        // Neither is in /proc.
        let exec = launch_record(9, "curl", 11, Some(&shell), "curl\0");
        processes.observe_from(&root, &exec, moment(6), &sink);
        processes.refresh_from(&root, 9, moment(7), &sink);
        let exit = record(WireProcessKind::Exit, 9, "curl", 11_000_000_000);
        processes.observe_from(&root, &exit, moment(8), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");
        assert_eq!(lineage(&events), ["9 by 7: curl ", "9 stopped at 8"]);
    }

    /// An exit names its process by its own exec, never by that of another holder of the
    /// PID: an exit of an earlier holder leaves a later one's exec in place.
    #[test]
    fn an_exit_uses_only_its_own_processs_exec() {
        let root = proc_root();
        let (first, _, file) = two_programs(&root);
        let later = STARTED_AT_NS + 5_000_000_000;
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        let exec = WireProcessRecord {
            start_boottime_ns: later,
            ..exec_record(7, "prog", file, &first)
        };
        processes.observe_from(&root, &exec, moment(1), &sink);
        processes.refresh_from(&root, 7, moment(2), &sink);
        let earlier_exit = record(WireProcessKind::Exit, 7, "prog", STARTED_AT_NS);
        processes.observe_from(&root, &earlier_exit, moment(3), &sink);
        processes.refresh_from(&root, 7, moment(4), &sink);
        let exit = record(WireProcessKind::Exit, 7, "prog", later);
        processes.observe_from(&root, &exit, moment(5), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(started_paths(&events), [(7, String::new()), (7, first)]);
    }

    /// A PID `/proc` was read for, taken since by a process that never ran a program of its
    /// own, is read again: an exec is no evidence of who holds its PID now when exits go
    /// unreported, or after the ring lost records, which may have been exits.
    #[test]
    fn an_exec_is_not_trusted_once_exits_may_have_been_missed() {
        for exits_reported in [false, true] {
            let root = proc_root();
            let (first, second, file) = two_programs(&root);
            add_process(&root, 7, "prog");
            link_exe(&root, 7, &first);
            let (sink, events) = EventSink::channel(16);
            let mut processes = processes(MAX_FLOWS);
            processes.exits_reported = exits_reported;

            processes.observe_from(
                &root,
                &exec_record(7, "prog", file, &first),
                moment(1),
                &sink,
            );
            processes.refresh_from(&root, 7, moment(2), &sink);
            if exits_reported {
                processes.sweep_from(&root, moment(3), &sink);
            }
            // The process exited unseen, and a fork of another took its PID.
            add_process_started(&root, 7, "other", STARTED_AT_NS + 5_000_000_000);
            link_exe(&root, 7, &second);
            processes.refresh_from(&root, 7, moment(4), &sink);
            fs::remove_dir_all(&root).expect("remove proc root");

            assert_eq!(
                started_paths(&events),
                [(7, first), (7, second)],
                "exits reported: {exits_reported}"
            );
        }
    }

    /// The regression this guards: a PID read after the process whose exec was read had
    /// exited, and another had taken the PID, was named for the later holder `/proc`
    /// showed, and the exit record that followed was taken for an earlier holder's and
    /// ignored. The exec's process is the one that had the PID where the records end; the
    /// later holder is read once its exit record is. Nor is a path read from the later
    /// holder, which can run a hard link of the same file, remembered for the program.
    #[test]
    fn a_pid_taken_since_the_records_end_is_named_for_the_process_that_execd() {
        let root = proc_root();
        let (first, _, file) = two_programs(&root);
        let link = root.join("bin-link").to_string_lossy().into_owned();
        fs::hard_link(&first, &link).expect("link program");
        add_process_started(&root, 7, "other", STARTED_AT_NS + 5_000_000_000);
        link_exe(&root, 7, &link);
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, &first),
            moment(1),
            &sink,
        );
        processes.refresh_from(&root, 7, moment(2), &sink);
        let exit = record(WireProcessKind::Exit, 7, "prog", STARTED_AT_NS);
        processes.observe_from(&root, &exit, moment(3), &sink);
        assert!(!processes.knows(7), "its exit stopped it");
        processes.refresh_from(&root, 7, moment(4), &sink);
        processes.observe_from(
            &root,
            &exec_record(8, "prog", file, &first),
            moment(5),
            &sink,
        );
        // PID 8 has no /proc entry.
        processes.refresh_from(&root, 8, moment(6), &sink);
        let first = fs::canonicalize(&first).expect("canonical program");
        fs::remove_dir_all(&root).expect("remove proc root");

        let reported: Vec<_> = events
            .try_iter()
            .map(|event| match event {
                BackendEvent::ProcessStarted { process, .. } => {
                    (true, process.identity.name, process.identity.executable)
                }
                BackendEvent::ProcessStopped { identity, .. } => {
                    let identity = identity.expect("the stopped process");
                    (false, identity.name, identity.executable)
                }
                other => panic!("{other:?}"),
            })
            .collect();
        let first = first.to_string_lossy().into_owned();
        let event = |started, name: &str, path: &str| (started, name.to_owned(), path.to_owned());
        assert_eq!(
            reported,
            [
                event(true, "prog", &first),
                event(false, "prog", &first),
                event(true, "other", &link),
            ]
        );
    }

    /// Each hard link of a program is named by the path its own process ran: the path
    /// read for one link is not remembered for another.
    #[test]
    fn a_hard_link_is_named_by_the_path_its_process_ran() {
        let root = proc_root();
        let program = root.join("bin-prog");
        let link = root.join("bin-link");
        fs::write(&program, "").expect("write program");
        fs::hard_link(&program, &link).expect("link program");
        let file = executable_file(&program);
        for (pid, path) in [(7, &program), (8, &link)] {
            add_process(&root, pid, "prog");
            std::os::unix::fs::symlink(path, root.join(pid.to_string()).join("exe"))
                .expect("link exe");
        }
        let (program, link) = (
            program.to_string_lossy().into_owned(),
            link.to_string_lossy().into_owned(),
        );
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);

        processes.observe_from(
            &root,
            &exec_record(7, "prog", file, &program),
            moment(1),
            &sink,
        );
        processes.refresh_from(&root, 7, moment(2), &sink);
        processes.observe_from(
            &root,
            &exec_record(8, "prog", file, &link),
            moment(3),
            &sink,
        );
        processes.refresh_from(&root, 8, moment(4), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        let started: Vec<_> = events
            .try_iter()
            .filter_map(|event| started_path(&event).map(|(pid, path)| (pid, path.to_owned())))
            .collect();
        assert_eq!(started, [(7, program), (8, link)]);
    }

    /// A process that exited before `/proc` could name it is named by the path its exec
    /// was given, resolved to the file it links to, when that is the file it ran. A path
    /// that now names another file names nothing. One its parent has not collected yet is
    /// still in `/proc`, with no link to its program.
    #[test]
    fn a_process_gone_from_proc_is_named_by_its_exec_path_when_that_is_its_file() {
        let root = proc_root();
        let program = root.join("python3.12");
        fs::write(&program, "").expect("write program");
        let link = root.join("python3");
        std::os::unix::fs::symlink(&program, &link).expect("link program");
        let file = executable_file(&program);
        let replaced = ExecutableFile {
            ino: file.ino + 1,
            ..file
        };
        let interp = link.to_string_lossy().into_owned();
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        let elsewhere = ExecutableFile {
            mnt_ns: MOUNT_NAMESPACE + 1,
            ..file
        };
        add_process(&root, 12, "python3");
        for (pid, file) in [(9, file), (10, replaced), (11, elsewhere), (12, file)] {
            processes.observe_from(
                &root,
                &exec_record(pid, "python3", file, &interp),
                moment(1),
                &sink,
            );
            processes.refresh_from(&root, pid, moment(2), &sink);
            processes.observe_from(
                &root,
                &record(WireProcessKind::Exit, pid, "python3", STARTED_AT_NS),
                moment(3),
                &sink,
            );
        }
        fs::remove_dir_all(&root).expect("remove proc root");

        let started: Vec<_> = events
            .try_iter()
            .filter_map(|event| started_path(&event).map(|(pid, path)| (pid, path.to_owned())))
            .collect();
        let canonical = fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let expected = |pid, path: &str| (pid, path.to_owned());
        assert_eq!(started.len(), 4);
        assert_eq!(started[0].0, 9);
        assert!(
            started[0].1.starts_with(&*canonical.to_string_lossy())
                && started[0].1.ends_with("/python3.12"),
            "{started:?}"
        );
        assert_eq!(started[1], expected(10, ""), "another file");
        assert_eq!(started[2], expected(11, ""), "another mount namespace");
        assert_eq!(started[3], expected(12, &started[0].1), "not collected");
    }

    fn started(event: &BackendEvent) -> Option<(u32, &str, u64)> {
        match event {
            BackendEvent::ProcessStarted { process, .. } => Some((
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        assert!(processes.knows(7));
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            moment(9),
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(started(&events[0]), Some((7, "curl", 1_010_000)));
        assert!(matches!(
            &events[1],
            BackendEvent::ProcessStopped { pid: 7, stopped, identity: Some(identity) }
                if *stopped == moment(9) && identity.name == "curl"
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        set_boot_time(&root, 5_000);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            moment(9),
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        set_boot_time(&root, 5_000);
        processes.refresh_from(&root, 7, moment(6), &sink);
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        assert!(events.try_iter().next().is_none(), "nothing names it yet");
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            moment(9),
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
            BackendEvent::ProcessStopped { pid: 7, stopped, identity: Some(identity) }
                if *stopped == moment(9) && identity.name == "curl" && identity.executable.is_empty()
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
            processes.refresh_from(&root, pid, moment(5), &sink);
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
            processes.refresh_from(&root, pid, moment(u64::from(pid)), &sink);
        }
        for pid in [1, last] {
            processes.observe_from(
                &root,
                &record(WireProcessKind::Exit, pid, "curl", STARTED_AT_NS),
                moment(9),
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        processes.refresh_from(&root, 8, moment(5), &sink);
        processes.refresh_from(&root, 9, moment(5), &sink);
        processes.refresh_from(&root, 10, moment(6), &sink);
        fs::remove_dir_all(root.join("7")).expect("process 7 exits");
        processes.sweep_from(&root, moment(5 + UNNAMED_WAIT_MS), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        let stopped: Vec<_> = events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::ProcessStopped { pid, stopped, .. } => Some((pid, stopped)),
                _ => None,
            })
            .collect();
        assert_eq!(stopped, [(7, moment(5 + UNNAMED_WAIT_MS))]);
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
            processes.refresh_from(&root, pid, moment(5), &sink);
        }
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events.as_slice(),
                [
                    BackendEvent::ProcessStarted {
                        process: ProcessInfo { pid: 8, .. },
                        ..
                    },
                    BackendEvent::ProcessStarted {
                        process: ProcessInfo { pid: 7, .. },
                        ..
                    },
                    BackendEvent::ProcessStopped {
                        pid: 7,
                        stopped,
                        identity: Some(_)
                    },
                    BackendEvent::ProcessStarted {
                        process: ProcessInfo { pid: 9, .. },
                        ..
                    },
                ] if *stopped == moment(5)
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
            moment(9),
            &sink,
        );
        processes.observe_from(
            &root,
            &record(
                WireProcessKind::Exec(WireExec::default()),
                8,
                "true",
                STARTED_AT_NS,
            ),
            moment(9),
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "earlier", STARTED_AT_NS / 2),
            moment(9),
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(events.try_iter().count(), 1, "only the start was reported");
        assert!(processes.knows(7));
    }

    /// The PIDs and names of the processes `events` report stopped.
    fn stopped(events: &Receiver<BackendEvent>) -> Vec<(u32, String)> {
        events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::ProcessStopped {
                    pid,
                    identity: Some(identity),
                    ..
                } => Some((pid, identity.name)),
                _ => None,
            })
            .collect()
    }

    /// The exit record of the process known under the PID was lost, and a later process
    /// took the PID. That one's exit shows the known one had gone before it started.
    #[test]
    fn an_exit_of_a_later_holder_of_the_pid_stops_the_process_known_before_it() {
        let root = proc_root();
        add_process(&root, 7, "earlier");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, moment(5), &sink);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "later", STARTED_AT_NS * 2),
            moment(9),
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(stopped(&events), [(7, "earlier".to_owned())]);
        assert!(!processes.knows(7));
    }

    /// A sweep stops a process whose PID `/proc` now lists for a later one.
    #[test]
    fn a_sweep_stops_a_process_whose_pid_a_later_one_holds() {
        let root = proc_root();
        add_process(&root, 7, "earlier");
        let (sink, events) = EventSink::channel(16);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, moment(5), &sink);
        add_process_started(&root, 7, "later", STARTED_AT_NS * 2);
        processes.sweep_from(&root, moment(9), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(stopped(&events), [(7, "earlier".to_owned())]);
        assert!(!processes.knows(7));
    }

    /// Fills `sink`'s one slot, so the next event finds no room.
    fn fill(sink: &EventSink) {
        assert!(sink.emit(BackendEvent::Degraded(
            netmetrics_core::DegradeReason::BufferOverflow { dropped: 1 }
        )));
    }

    /// A start the queue had no room for leaves the process waiting for a name, so the next
    /// record of it reads it again.
    #[test]
    fn a_start_the_queue_refused_is_reported_with_the_next_record() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(1);
        let mut processes = processes(MAX_FLOWS);
        fill(&sink);
        processes.refresh_from(&root, 7, moment(5), &sink);
        let refused = processes.knows(7);
        let _ = events.try_iter().count();
        processes.refresh_from(&root, 7, moment(6), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert!(!refused, "not known while the collector was not told");
        assert_eq!(
            events
                .try_iter()
                .filter_map(|event| started(&event).map(|(pid, ..)| pid))
                .collect::<Vec<_>>(),
            [7]
        );
        assert!(processes.knows(7));
    }

    /// A stop the queue had no room for keeps the process, and the sweep a lost report
    /// brings on stops it.
    #[test]
    fn an_exit_the_queue_refused_is_reported_by_the_next_sweep() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(1);
        let mut processes = processes(MAX_FLOWS);
        processes.refresh_from(&root, 7, moment(5), &sink);
        let _ = events.try_iter().count();
        fill(&sink);
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            moment(9),
            &sink,
        );
        let kept = processes.knows(7);
        let _ = events.try_iter().count();
        fs::remove_dir_all(root.join("7")).expect("process 7 exits");
        processes.sweep_from(&root, moment(10), &sink);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert!(kept, "known until the collector is told it stopped");
        assert_eq!(stopped(&events), [(7, "curl".to_owned())]);
        assert!(!processes.knows(7));
    }

    /// The fallback reported the process; the eBPF source that takes over neither reports it
    /// again when it uses the network nor misses its exit.
    #[test]
    fn a_process_the_fallback_reported_is_not_reported_again_and_its_exit_is() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let reported = read_process(&root, 7, &BootTime::new(&root)).expect("read process");
        let (sink, events) = EventSink::channel(16);
        let mut processes = Processes::adopting(HashMap::from([(7, reported)]), true);
        assert!(processes.knows(7));
        processes.refresh_from(&root, 7, moment(5), &sink);
        assert!(events.try_iter().next().is_none(), "already reported");
        processes.observe_from(
            &root,
            &record(WireProcessKind::Exit, 7, "curl", STARTED_AT_NS),
            moment(9),
            &sink,
        );
        fs::remove_dir_all(&root).expect("remove proc root");

        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events.as_slice(),
                [BackendEvent::ProcessStopped { pid: 7, stopped, identity: Some(identity) }]
                    if *stopped == moment(9) && identity.name == "curl"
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
        processes.refresh_from(&root, 7, moment(5), &sink);
        add_process(&root, 7, "curl");
        processes.observe_from(
            &root,
            &record(
                WireProcessKind::Exec(WireExec::default()),
                7,
                "curl",
                STARTED_AT_NS,
            ),
            moment(6),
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
