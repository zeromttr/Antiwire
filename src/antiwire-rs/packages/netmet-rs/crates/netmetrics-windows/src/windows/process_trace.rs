//! Executable paths recorded by the OS at process creation, before a live
//! image query can lose a race with process exit, spelled as Win32 paths, and
//! process stops with the creation time that says which process with a reused
//! PID ended.
use super::session::{ManifestProvider, capture_state, report_decode_error_once};
use super::session_clock::{EventTime, SessionClock};
use crate::device_path::DevicePaths;
use crate::filetime::{filetime_field, filetime_to_unix_ms};
use crate::process_image::file_name;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use netmetrics_core::{DegradeReason, ProcessIdentity, ProcessInfo, Timestamp};
use netmetrics_sys::{BackendEvent, EventSink};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::GUID;

/// Microsoft-Windows-Kernel-Process: its starts, stops and rundown, which are informational
/// and have the keyword `WINEVENT_KEYWORD_PROCESS`.
pub(super) const PROCESS: ManifestProvider = ManifestProvider::new(
    GUID::from_u128(0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716),
    4,
    0x10,
    &[PROCESS_START, PROCESS_STOP, PROCESS_RUNDOWN],
);
const PROCESS_START: u16 = 1;
const PROCESS_STOP: u16 = 2;
/// `ProcessRundown`: a process running when the provider was asked for its state, with
/// the fields of a start (AT0's E13: every running process, protected ones included).
const PROCESS_RUNDOWN: u16 = 15;

/// Asks for the rundown of the running processes in the session named `name`, where [`PROCESS`]
/// is enabled, which names each as a start does. Reports a refusal as the source
/// `windows-process-rundown` unavailable: the processes that started before the provider was
/// enabled are then named only as far as later events name them.
pub(super) fn request_rundown(name: &str, sink: &EventSink) {
    if let Err(error) = capture_state(name, &PROCESS) {
        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
            source: "windows-process-rundown".to_owned(),
            detail: format!(
                "the rundown of running processes was refused: {}",
                error.detail()
            ),
        }));
    }
}

/// The shortest time between two rundowns. A rundown names every running process, a few hundred
/// events, so one asked for while the collector is behind can lose events of its own; that asks
/// for another, this long after.
const RUNDOWN_INTERVAL: Duration = Duration::from_secs(5);

/// When the rundown is asked for: once at first, and again after the collector's queue had no
/// room for a lifecycle event, or the session lost events of its own, as either may have been a
/// start or a stop. The rundown names each running process as a start does, so a process whose
/// start was lost is learned while it runs, and its flows renamed for it.
pub(super) struct Rundown {
    /// Whether one is wanted since the last asked for.
    wanted: bool,
    asked_at: Option<Instant>,
}

impl Rundown {
    pub(super) fn new() -> Self {
        Self {
            wanted: true,
            asked_at: None,
        }
    }

    /// Notes whether events were `lost` since the last note, and returns whether to ask for a
    /// rundown at `now`: one is wanted, and the last was asked for [`RUNDOWN_INTERVAL`] ago or
    /// more.
    pub(super) fn due(&mut self, lost: bool, now: Instant) -> bool {
        self.wanted |= lost;
        let waited = self
            .asked_at
            .is_none_or(|at| now.saturating_duration_since(at) >= RUNDOWN_INTERVAL);
        if !self.wanted || !waited {
            return false;
        }
        self.wanted = false;
        self.asked_at = Some(now);
        true
    }
}

/// The callback of [`PROCESS`], which decodes its events into `sink`, timed by `clock`,
/// spelling images with `paths`.
pub(super) fn provider(
    sink: &EventSink,
    clock: &Arc<SessionClock>,
    paths: DevicePaths,
) -> Provider {
    let sink = sink.clone();
    let clock = Arc::clone(clock);
    let mut reported = false;
    Provider::by_guid(PROCESS.guid())
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let time = clock.event_time(record.raw_timestamp());
            match decode(record, locator, time, &paths) {
                Ok(Some(event)) => {
                    sink.emit(event);
                }
                Ok(None) => {}
                Err(()) => {
                    report_decode_error_once(&sink, &mut reported, "windows-process-image", || {
                        format!("event {} version {}", record.event_id(), record.version())
                    });
                }
            }
        })
        .build()
}

/// Decodes a start, a rundown or a stop, logged at `time`. A start's image comes as an NT device path, and
/// is given its Win32 spelling from `paths`.
fn decode(
    record: &EventRecord,
    locator: &SchemaLocator,
    time: EventTime,
    paths: &DevicePaths,
) -> Result<Option<BackendEvent>, ()> {
    let started = match record.event_id() {
        PROCESS_START | PROCESS_RUNDOWN => true,
        PROCESS_STOP => false,
        _ => return Ok(None),
    };
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    // Manifest payload spelling is case-sensitive. A start's header PID is the
    // creator, not the child; it must never be used as an ownership fallback.
    let pid = parser.try_parse::<u32>("ProcessID").map_err(|_| ())?;
    let created = filetime_field(&parser, "CreateTime").and_then(filetime_to_unix_ms);
    if started {
        let start_ts = created.filter(|time| *time > 0).ok_or(())?;
        let image = parser.try_parse::<String>("ImageName").map_err(|_| ())?;
        let executable = paths.win32(&image);
        return Ok(started_process(
            pid,
            start_ts,
            executable,
            parsed_start_key(&parser),
            time.timestamp(),
        ));
    }
    // A stop carries the stopped process's creation time, which names it, and its exit
    // time, both by the system clock as it read then: how long the process ran is what
    // lies between them. It ended by the time the stop was logged, which orders it.
    if pid <= 4 {
        return Ok(None);
    }
    let logged = time.timestamp();
    let stopped = Timestamp {
        unix_ms: filetime_field(&parser, "ExitTime")
            .and_then(filetime_to_unix_ms)
            .filter(|time| *time > 0)
            .unwrap_or(logged.unix_ms),
        ..logged
    };
    let executable = parser.try_parse::<String>("ImageName").unwrap_or_default();
    let name = file_name(&executable).to_owned();
    let identity = ProcessIdentity {
        executable,
        name,
        start_ts: created.unwrap_or(0),
        replaced: false,
        start_key: parsed_start_key(&parser),
    };
    let usable = !identity.executable.is_empty() || identity.start_ts != 0;
    Ok(Some(BackendEvent::ProcessStopped {
        pid,
        stopped,
        identity: usable.then_some(identity),
    }))
}

/// The number Kernel-Process gives the process of a start or stop, unique since boot, which
/// TCPIP names each socket's process by: its start key. Zero when the event gives none.
fn parsed_start_key(parser: &Parser) -> u64 {
    start_key(parser.try_parse("ProcessSequenceNumber").unwrap_or(0))
}

/// The bits of a process's number that are Kernel-Process's `ProcessSequenceNumber`: TCPIP's
/// `ProcessStartKey` sets the rest the same for every process of one boot (AT0's E14).
const START_KEY_MASK: u64 = (1 << 48) - 1;

/// The start key of the process `raw` numbers, Kernel-Process's or TCPIP's: both sources'
/// numbers go through it, so the keys of one process are equal however either sets the
/// bits above its sequence number.
pub(super) fn start_key(raw: u64) -> u64 {
    raw & START_KEY_MASK
}

/// The start of process `pid`, created at `start_ts` from `executable`, with the start key
/// `start_key` (zero when the event gives none), as an event logged at `seen` says it. The
/// System and Idle processes (PID 4 or less) are left out, and so is a process that names no
/// image, which the collector has nothing to name by.
fn started_process(
    pid: u32,
    start_ts: u64,
    executable: String,
    start_key: u64,
    seen: Timestamp,
) -> Option<BackendEvent> {
    if pid <= 4 || executable.is_empty() {
        return None;
    }
    let name = file_name(&executable).to_owned();
    Some(BackendEvent::ProcessStarted {
        process: ProcessInfo {
            pid,
            identity: ProcessIdentity {
                executable,
                name,
                start_ts,
                replaced: false,
                start_key,
            },
        },
        seen,
        launch: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::kernel_trace::SessionOwners;
    use crate::windows::session::{RunningTrace, session_losses};
    use crate::windows::tests::live_session;
    use netmetrics_core::test_support::moment;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::Receiver;

    /// The start of a process created at `start_ts`, reported then.
    fn started_at(start_ts: u64) -> BackendEvent {
        BackendEvent::ProcessStarted {
            process: ProcessInfo {
                pid: 42,
                identity: ProcessIdentity {
                    executable: r"C:\app.exe".to_owned(),
                    name: "app.exe".to_owned(),
                    start_ts,
                    replaced: false,
                    start_key: 0,
                },
            },
            seen: moment(start_ts),
            launch: None,
        }
    }

    /// A rundown is asked for once at first, and again after a loss, but not until the interval
    /// has passed since the last; a loss meanwhile is kept for then.
    #[test]
    fn a_rundown_is_asked_for_at_first_and_after_a_loss_at_most_once_an_interval() {
        let start = Instant::now();
        let mut rundown = Rundown::new();
        assert!(rundown.due(false, start), "the first");
        assert!(!rundown.due(false, start + RUNDOWN_INTERVAL), "no loss");
        let next = start + RUNDOWN_INTERVAL * 2;
        assert!(rundown.due(true, next), "events were lost");
        let soon = next + RUNDOWN_INTERVAL / 2;
        assert!(!rundown.due(true, soon), "too soon after the last");
        assert!(
            rundown.due(false, next + RUNDOWN_INTERVAL),
            "the loss was kept"
        );
        assert!(!rundown.due(false, next + RUNDOWN_INTERVAL * 2), "answered");
    }

    /// The System and Idle processes are left out, and so is a start that names no image.
    #[test]
    fn a_start_the_collector_could_not_name_is_left_out() {
        let start =
            |pid, image: &str| started_process(pid, 1_000, image.to_owned(), 0, moment(1_000));
        assert_eq!(start(42, ""), None);
        assert_eq!(start(4, r"C:\app.exe"), None);
        assert_eq!(start(42, r"C:\app.exe"), Some(started_at(1_000)));
    }

    /// A start keeps the start key its event gives.
    #[test]
    fn a_start_keeps_its_start_key() {
        let start = started_process(42, 1_000, r"C:\app.exe".to_owned(), 0x1234, moment(1_000));
        let Some(BackendEvent::ProcessStarted { process, .. }) = start else {
            panic!("a start");
        };
        assert_eq!(process.identity.start_key, 0x1234);
    }

    /// Runs this test executable to its exit, and returns its PID and path.
    fn run_child_to_exit() -> (u32, std::path::PathBuf) {
        let executable = std::env::current_exe().expect("test executable");
        let mut child = Command::new(&executable)
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("child");
        let child_pid = child.id();
        assert!(child.wait().expect("child exit").success());
        (child_pid, executable)
    }

    /// A session that records process events, and what it delivers.
    fn process_session() -> (RunningTrace, EventSink, Receiver<BackendEvent>) {
        let (sink, receiver) = EventSink::channel(65_536);
        let session = live_session(&sink, &SessionOwners::new(), &[&PROCESS]);
        (session, sink, receiver)
    }

    /// The session names the processes that were running when it started, this one among
    /// them, with their creation time and start key, from the rundown it asks for. All of them
    /// are logged before what follows the request, so once a process started then is
    /// delivered, every one is known.
    #[test]
    #[ignore = "requires Administrator; starts its own ETW session"]
    fn the_rundown_names_the_processes_started_before_the_session() {
        let before = Timestamp::now().unix_ms;
        let (session, sink, receiver) = process_session();
        request_rundown(session.name(), &sink);
        let (child, _) = run_child_to_exit();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut running, mut child_started) = (Vec::new(), false);
        while !child_started && Instant::now() < deadline {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(BackendEvent::ProcessStarted { process, .. })
                    if process.identity.start_ts < before =>
                {
                    running.push(process);
                }
                Ok(BackendEvent::ProcessStarted { process, .. }) => {
                    child_started |= process.pid == child;
                }
                Ok(BackendEvent::Degraded(reason)) => panic!("{reason:?}"),
                _ => {}
            }
        }
        // The rundown names a process once, so none comes after the child.
        std::thread::sleep(Duration::from_millis(1_500));
        let late = receiver
            .try_iter()
            .filter(|event| {
                matches!(event, BackendEvent::ProcessStarted { process, .. }
                    if process.identity.start_ts < before)
            })
            .count();
        session.stop().expect("stop own session");
        println!("{} running processes named", running.len());
        assert!(child_started, "the child's start is delivered");
        assert_eq!(late, 0, "named after what followed the rundown");
        assert!(running.len() > 10, "{}", running.len());
        let own = running
            .into_iter()
            .find(|process| process.pid == std::process::id())
            .expect("the rundown names this process");
        let created = crate::process_image::own_creation_time()
            .and_then(filetime_to_unix_ms)
            .expect("this process's creation time");
        assert_eq!(own.identity.start_ts, created);
        assert_ne!(
            own.identity.start_key, 0,
            "Kernel-Process numbers the process"
        );
        assert_ne!(own.identity.executable, "");
    }

    /// The events of real sessions are placed where both clocks have them: a start between
    /// the instants read around the call that made it, and dated at the creation time it names.
    /// Each session takes a reading of its own as it starts, so several are tried.
    #[test]
    #[ignore = "requires Administrator; starts its own ETW sessions"]
    fn a_real_start_is_placed_where_both_clocks_have_it() {
        const SESSIONS: usize = 4;
        const STARTS: usize = 10;
        /// A tick of the system timer, in case a reading of the system clock is that coarse.
        const SLACK: Duration = Duration::from_millis(16);

        for _ in 0..SESSIONS {
            let (session, _sink, receiver) = process_session();
            let spawned: Vec<_> = (0..STARTS)
                .map(|_| {
                    let before = Instant::now();
                    let mut child = Command::new("cmd.exe")
                        .args(["/c", "exit"])
                        .spawn()
                        .expect("child");
                    let after = Instant::now();
                    child.wait().expect("child exit");
                    (child.id(), before, after)
                })
                .collect();
            let mut unseen = spawned.len();
            while unseen > 0 {
                let event = receiver
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the session delivers each start");
                let BackendEvent::ProcessStarted { process, seen, .. } = event else {
                    continue;
                };
                let Some((_, before, after)) =
                    spawned.iter().find(|(child, ..)| *child == process.pid)
                else {
                    continue;
                };
                unseen -= 1;
                let (dated, created) = (seen.unix_ms, process.identity.start_ts);
                println!(
                    "{:?} after the call began, {:?} before it returned, dated {dated}, created {created}",
                    seen.at.saturating_duration_since(*before),
                    after.saturating_duration_since(seen.at),
                );
                assert!(seen.at + SLACK >= *before && seen.at <= *after + SLACK);
                assert!(dated.abs_diff(created) <= 50);
            }
            session.stop().expect("stop own session");
        }
    }

    #[test]
    #[ignore = "requires Administrator; starts its own ETW session"]
    fn exited_process_start_retains_full_image_path() {
        let (session, _sink, receiver) = process_session();
        assert!(
            session_losses(session.name()).is_some(),
            "a running session's statistics can be queried by its name"
        );
        let (child_pid, executable) = run_child_to_exit();
        // Read only after exit: correctness must not depend on OpenProcess.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut captured = None;
        while Instant::now() < deadline {
            if let Ok(BackendEvent::ProcessStarted { process, seen, .. }) =
                receiver.recv_timeout(Duration::from_millis(100))
                && process.pid == child_pid
            {
                captured = Some((process.identity, seen));
                break;
            }
        }
        session.stop().expect("stop own session");
        let (identity, seen) =
            captured.expect("OS start event must identify the exited child, not its parent");
        assert!(identity.start_ts > 0);
        assert_ne!(identity.start_key, 0, "Kernel-Process numbers the start");
        assert!(
            seen.unix_ms.abs_diff(identity.start_ts) <= 1_000,
            "{seen:?} for a start created at {}",
            identity.start_ts
        );
        assert!(
            identity
                .executable
                .eq_ignore_ascii_case(executable.to_str().expect("UTF-8")),
            "{} is not the Win32 path {}",
            identity.executable,
            executable.display()
        );
        println!(
            "exited PID {child_pid}: {} (created {})",
            identity.executable, identity.start_ts
        );
    }

    #[test]
    #[ignore = "requires Administrator; starts its own ETW session"]
    fn exited_process_stop_names_its_creation_time() {
        use netmetrics_core::ProcessTable;

        let (session, _sink, receiver) = process_session();
        let (child_pid, executable) = run_child_to_exit();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut started, mut stopped) = (None, None);
        while Instant::now() < deadline && (started.is_none() || stopped.is_none()) {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(BackendEvent::ProcessStarted { process, seen, .. })
                    if process.pid == child_pid =>
                {
                    started = Some((process, seen));
                }
                Ok(BackendEvent::ProcessStopped {
                    pid,
                    stopped: at,
                    identity,
                }) if pid == child_pid => stopped = Some((at, identity)),
                _ => {}
            }
        }
        session.stop().expect("stop own session");
        let (started, seen) = started.expect("start event for the child");
        let (stop, identity) = stopped.expect("stop event for the child");
        let identity = identity.expect("the stop names the stopped process");
        println!(
            "PID {child_pid}: created {}, stop names creation {} and exit {}, image {}",
            started.identity.start_ts, identity.start_ts, stop.unix_ms, identity.executable
        );
        assert_eq!(
            identity.start_ts, started.identity.start_ts,
            "start and stop must name the same creation time"
        );
        assert!(stop.unix_ms >= started.identity.start_ts);
        assert!(stop.at >= seen.at);
        // The stop names the kernel's short image name, cut to 14 characters,
        // not a path.
        let file_name = executable
            .file_name()
            .expect("name")
            .to_str()
            .expect("UTF-8");
        assert_ne!(identity.executable, "");
        assert!(
            file_name.starts_with(&identity.executable),
            "{} is not a prefix of {file_name}",
            identity.executable
        );

        // The process table takes the child's own stop, and does not stop a later process
        // that reused the PID by it.
        let long_after = stop.at + Duration::from_secs(60);
        let mut current = ProcessTable::new(4);
        current.started(started.clone(), None, seen);
        current.stopped_with_identity(child_pid, stop, Some(identity.clone()));
        assert_eq!(current.at(child_pid, long_after), None);
        let mut reused = ProcessTable::new(4);
        let mut later = started;
        let next = Timestamp {
            at: stop.at + Duration::from_millis(1),
            unix_ms: stop.unix_ms + 1,
        };
        later.identity.start_ts = next.unix_ms;
        reused.started(later, None, next);
        reused.stopped_with_identity(child_pid, stop, Some(identity));
        assert!(reused.at(child_pid, long_after).is_some(), "still running");
    }
}
