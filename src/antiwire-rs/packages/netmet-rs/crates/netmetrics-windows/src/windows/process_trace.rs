//! Executable paths recorded by the OS at process creation, before a live
//! image query can lose a race with process exit, spelled as Win32 paths, and
//! process stops with the creation time that says which process with a reused
//! PID ended.
use super::flush::{FlushedTrace, PROCESS_EVENTS};
use super::orphan_sweep::start_sweeping_orphans;
use super::session::{SIDE_TRACE_BUFFER_MB, capture_state, report_decode_error_once, start_trace};
use super::session_clock::{EventTime, SessionClock};
use crate::device_path::DevicePaths;
use crate::filetime::{filetime_field, filetime_to_unix_ms};
use crate::process_image::file_name;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use netmetrics_core::{DegradeReason, ProcessIdentity, ProcessInfo, Timestamp};
use netmetrics_sys::{BackendError, BackendEvent, EventSink};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::GUID;

/// Microsoft-Windows-Kernel-Process.
pub(super) const PROCESS_GUID: GUID = GUID::from_u128(0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716);
/// `WINEVENT_KEYWORD_PROCESS`: starts, stops and the rundown.
pub(super) const PROCESS_KEYWORD: u64 = 0x10;
/// Informational, the level of each event read here.
pub(super) const PROCESS_LEVEL: u8 = 4;
const PROCESS_START: u16 = 1;
const PROCESS_STOP: u16 = 2;
/// `ProcessRundown`: a process running when the provider was asked for its state, with
/// the fields of a start (AT0's E13: every running process, protected ones included).
const PROCESS_RUNDOWN: u16 = 15;

/// Starts the process-image trace, flushed when the collector holds a flow for its
/// process's start, and asks it for the processes already running, which it names as it
/// names starts. When no more sessions can enable the provider, it stops the sessions
/// dead collectors left behind and tries once more. A rundown that cannot be asked for is
/// reported as the source `windows-process-rundown` unavailable: the processes that
/// started before the session are then named only as far as later events name them.
pub(super) fn start(name: &str, sink: &EventSink) -> Result<FlushedTrace, BackendError> {
    // Read before the session starts, so its rundown finds the volumes mounted now.
    let paths = DevicePaths::start();
    let trace = start_sweeping_orphans("process image ETW", || {
        start_trace(
            |clock| UserTrace::new().enable(provider(sink, clock, paths.clone())),
            name,
            SIDE_TRACE_BUFFER_MB,
            "netmetrics-etw-process-image",
        )
    })?;
    request_rundown(name, sink);
    Ok(FlushedTrace::new(trace, name, &PROCESS_EVENTS))
}

/// Asks the process session named `name` for its rundown of the running processes, and
/// reports a refusal as the source `windows-process-rundown` unavailable.
pub(super) fn request_rundown(name: &str, sink: &EventSink) {
    if let Err(status) = capture_state(name, &PROCESS_GUID, PROCESS_LEVEL, PROCESS_KEYWORD) {
        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
            source: "windows-process-rundown".to_owned(),
            detail: format!("the rundown of running processes was refused: Win32 error {status}"),
        }));
    }
}

/// The shortest time between two rundowns asked for after a loss. A rundown names every
/// running process, a few hundred events, so one asked for while the collector is behind can
/// lose events of its own; that asks for another, this long after.
const RESYNC_INTERVAL: Duration = Duration::from_secs(5);

/// When the process session is asked for its rundown again: after the collector's queue had
/// no room for a lifecycle event, or the session lost events of its own, as either may have
/// been a start or a stop. The rundown names each running process as a start does, so a
/// process whose start was lost is learned while it runs, and its flows renamed for it.
pub(super) struct Resync {
    /// The sink's lifecycle drops ([`EventSink::lifecycle_dropped`]) when last noted.
    lost: u64,
    /// Whether a loss was noted since the last rundown asked for.
    wanted: bool,
    asked_at: Option<Instant>,
}

impl Resync {
    /// Starts counting from the sink's lifecycle drops `lost` so far.
    pub(super) fn new(lost: u64) -> Self {
        Self {
            lost,
            wanted: false,
            asked_at: None,
        }
    }

    /// Notes the sink's lifecycle drops `lost` so far, and whether the session reported
    /// events it lost since the last note, and returns whether to ask for a rundown at `now`:
    /// a loss was noted since the last one, and that was [`RESYNC_INTERVAL`] ago or more.
    pub(super) fn due(&mut self, lost: u64, session_lost: bool, now: Instant) -> bool {
        if lost != self.lost || session_lost {
            self.lost = lost;
            self.wanted = true;
        }
        let waited = self
            .asked_at
            .is_none_or(|at| now.saturating_duration_since(at) >= RESYNC_INTERVAL);
        if !self.wanted || !waited {
            return false;
        }
        self.wanted = false;
        self.asked_at = Some(now);
        true
    }
}

/// The process provider, with a callback that decodes its events into `sink`, timed by
/// `clock`, spelling images with `paths`.
fn provider(sink: &EventSink, clock: &Arc<SessionClock>, paths: DevicePaths) -> Provider {
    let sink = sink.clone();
    let clock = Arc::clone(clock);
    let mut reported = false;
    let mut lost_since = None;
    Provider::by_guid(PROCESS_GUID)
        .any(PROCESS_KEYWORD)
        .level(PROCESS_LEVEL)
        .add_filter(EventFilter::ByEventIds(vec![
            PROCESS_START,
            PROCESS_STOP,
            PROCESS_RUNDOWN,
        ]))
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let time = clock.event_time(record.raw_timestamp());
            let decoded = decode(record, locator, time, &paths).map_err(|unseen| {
                if unseen.is_decode_error() {
                    report_decode_error_once(&sink, &mut reported, "windows-process-image", || {
                        format!("event {} version {}", record.event_id(), record.version())
                    });
                }
                may_be_a_start(record.event_id())
            });
            if record.event_id() == PROCESS_RUNDOWN {
                send_rundown(decoded, |event| sink.emit(event));
            } else {
                forward(decoded, time.at, &mut lost_since, |event| sink.emit(event));
            }
        })
        .build()
}

/// Sends a decoded event with `emit`, then says the session has delivered what it logged
/// up to `at`: when the event was logged, as flows are timed, not the creation or exit time
/// the event carries. A start `emit` had no room for, or an
/// event it could not send that may have been a start (`decoded` is then `Err(true)`), is
/// lost: `lost_since` keeps the time of the earliest one until a word of progress that
/// says so is sent, so the collector's hold does not take the progress for a start it
/// never sees. A lost stop hides no start, and counts for nothing.
fn forward(
    decoded: Result<Option<BackendEvent>, bool>,
    at: Instant,
    lost_since: &mut Option<Instant>,
    mut emit: impl FnMut(BackendEvent) -> bool,
) {
    let lost_a_start = match decoded {
        Ok(Some(event)) => {
            let start = matches!(event, BackendEvent::ProcessStarted { .. });
            !emit(event) && start
        }
        Ok(None) => false,
        Err(may_start) => may_start,
    };
    if lost_a_start {
        *lost_since = Some(lost_since.map_or(at, |since| since.min(at)));
    }
    if emit(BackendEvent::ProcessEventsReached {
        at,
        lost_since: *lost_since,
    }) {
        *lost_since = None;
    }
}

/// Sends a decoded rundown event with `emit`, and nothing after it. It says no progress:
/// it is logged when the rundown was asked for, but carries a start from long before, so
/// progress up to it would vouch for the flows of processes whose own rundown event is
/// still behind it in the burst. The next start or stop, logged after the burst, says the
/// progress for all of it. And one that could not be sent is not a lost start: it names a
/// process that started before the session, whose start no later event brings, so the
/// hold has nothing to wait for.
fn send_rundown(
    decoded: Result<Option<BackendEvent>, bool>,
    mut emit: impl FnMut(BackendEvent) -> bool,
) {
    if let Ok(Some(event)) = decoded {
        emit(event);
    }
}

/// Why an event of the session gave nothing to send that it should have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Unseen {
    /// Its schema or payload could not be read.
    Undecodable,
    /// A start of a process that names no image, which the process table cannot hold.
    NoImage,
}

impl Unseen {
    /// Whether this is reported as a decode error. A start that names no image decoded
    /// as written: reporting it would raise a fault, and, as a decode error is reported
    /// once, hide a real one after it.
    fn is_decode_error(self) -> bool {
        self == Self::Undecodable
    }
}

/// Whether an event the session could not send, with id `event_id`, may have been a start
/// the collector then never sees: anything but a stop, which hides no start. A rundown
/// event is never asked about ([`send_rundown`]).
fn may_be_a_start(event_id: u16) -> bool {
    event_id != PROCESS_STOP
}

/// Decodes a start, a rundown or a stop, logged at `time`. A start's image comes as an NT device path, and
/// is given its Win32 spelling from `paths`.
fn decode(
    record: &EventRecord,
    locator: &SchemaLocator,
    time: EventTime,
    paths: &DevicePaths,
) -> Result<Option<BackendEvent>, Unseen> {
    let started = match record.event_id() {
        PROCESS_START | PROCESS_RUNDOWN => true,
        PROCESS_STOP => false,
        _ => return Ok(None),
    };
    let schema = locator
        .event_schema(record)
        .map_err(|_| Unseen::Undecodable)?;
    let parser = Parser::create(record, &schema);
    // Manifest payload spelling is case-sensitive. A start's header PID is the
    // creator, not the child; it must never be used as an ownership fallback.
    let pid = parser
        .try_parse::<u32>("ProcessID")
        .map_err(|_| Unseen::Undecodable)?;
    let created = filetime_field(&parser, "CreateTime").and_then(filetime_to_unix_ms);
    if started {
        let start_ts = created
            .filter(|time| *time > 0)
            .ok_or(Unseen::Undecodable)?;
        let image = parser
            .try_parse::<String>("ImageName")
            .map_err(|_| Unseen::Undecodable)?;
        let executable = paths.win32(&image);
        return started_process(
            pid,
            start_ts,
            executable,
            parsed_start_key(&parser),
            time.timestamp(),
        );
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
/// System and Idle processes (PID 4 or less) are left out. A process that names no image is
/// a start the collector cannot hold, and so a start it does not see ([`Unseen::NoImage`]).
fn started_process(
    pid: u32,
    start_ts: u64,
    executable: String,
    start_key: u64,
    seen: Timestamp,
) -> Result<Option<BackendEvent>, Unseen> {
    if pid <= 4 {
        return Ok(None);
    }
    if executable.is_empty() {
        return Err(Unseen::NoImage);
    }
    let name = file_name(&executable).to_owned();
    Ok(Some(BackendEvent::ProcessStarted {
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
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_names::{SessionNames, SessionOwnerId};
    use netmetrics_core::test_support::moment;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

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
        }
    }

    /// Sends what `forward` sends for each event, refusing the ones `refused` picks.
    fn forwarded(
        events: Vec<(Result<Option<BackendEvent>, bool>, u64)>,
        refused: impl Fn(&BackendEvent) -> bool,
    ) -> Vec<BackendEvent> {
        let mut sent = Vec::new();
        let mut lost_since = None;
        for (decoded, at) in events {
            forward(decoded, moment(at).at, &mut lost_since, |event| {
                let taken = !refused(&event);
                if taken {
                    sent.push(event);
                }
                taken
            });
        }
        sent
    }

    fn reached(at: u64, lost_since: Option<u64>) -> BackendEvent {
        BackendEvent::ProcessEventsReached {
            at: moment(at).at,
            lost_since: lost_since.map(|since| moment(since).at),
        }
    }

    /// A rundown is asked for after a lifecycle event found no room, or the session lost
    /// events, and not again until the interval has passed; a loss meanwhile is kept for
    /// then.
    #[test]
    fn a_rundown_is_asked_for_after_a_loss_at_most_once_an_interval() {
        let start = Instant::now();
        let mut resync = Resync::new(7);
        assert!(!resync.due(7, false, start), "nothing was lost");
        assert!(resync.due(8, false, start), "the queue had no room");
        assert!(!resync.due(8, false, start), "the loss was answered");
        let soon = start + RESYNC_INTERVAL / 2;
        assert!(!resync.due(8, true, soon), "too soon after the last");
        assert!(
            resync.due(8, false, start + RESYNC_INTERVAL),
            "the loss was kept"
        );
        let later = start + RESYNC_INTERVAL * 3;
        assert!(resync.due(8, true, later), "the session lost events");
    }

    /// Every event the session delivers, even one that decodes to nothing, is followed by
    /// how far the session has come, which the collector's hold waits for.
    #[test]
    fn every_delivered_event_is_followed_by_the_session_progress() {
        assert_eq!(
            forwarded(
                vec![(Ok(Some(started_at(1_000))), 1_500), (Ok(None), 1_600)],
                |_| false
            ),
            [
                started_at(1_000),
                reached(1_500, None),
                reached(1_600, None),
            ]
        );
    }

    /// A start the queue had no room for, or an event that did not decode and may have been
    /// one, is lost, and the progress after it says from when, until a word of progress
    /// saying so is sent. The progress after that says nothing was lost.
    #[test]
    fn the_session_progress_says_when_it_lost_a_start_until_that_is_sent() {
        assert_eq!(
            forwarded(
                vec![
                    (Ok(Some(started_at(1_000))), 1_500),
                    (Err(true), 1_520),
                    (Ok(None), 1_530),
                    (Ok(None), 1_560),
                ],
                |event| matches!(event, BackendEvent::ProcessStarted { .. })
                    || *event == reached(1_500, Some(1_500))
            ),
            [
                reached(1_520, Some(1_500)),
                reached(1_530, None),
                reached(1_560, None),
            ]
        );
    }

    /// A stop the queue had no room for, or one that did not decode, hides no start, and
    /// the progress after it says nothing was lost.
    #[test]
    fn a_lost_stop_is_not_a_lost_start() {
        let stop = BackendEvent::ProcessStopped {
            pid: 42,
            stopped: moment(1_400),
            identity: None,
        };
        assert_eq!(
            forwarded(
                vec![(Ok(Some(stop)), 1_500), (Err(false), 1_520)],
                |event| matches!(event, BackendEvent::ProcessStopped { .. })
            ),
            [reached(1_500, None), reached(1_520, None)]
        );
    }

    /// A start, or an event of unknown kind, that the session could not send may have
    /// been a start the hold should wait for; a stop cannot have been.
    #[test]
    fn only_a_stop_is_known_not_to_hide_a_start() {
        assert!(may_be_a_start(PROCESS_START));
        assert!(may_be_a_start(3));
        assert!(!may_be_a_start(PROCESS_STOP));
    }

    /// Everything `send_rundown` offers the queue for one event, taken or `refused`.
    fn rundown_sent(
        decoded: Result<Option<BackendEvent>, bool>,
        refused: bool,
    ) -> Vec<BackendEvent> {
        let mut offered = Vec::new();
        send_rundown(decoded, |event| {
            offered.push(event);
            !refused
        });
        offered
    }

    /// A rundown event sends its start and no progress: progress up to it would vouch for
    /// flows of processes whose rundown event is still behind it. One the queue had no
    /// room for, or one that did not decode, is not a lost start, so nothing follows it
    /// either.
    #[test]
    fn a_rundown_event_says_no_progress_and_is_never_a_lost_start() {
        assert_eq!(
            rundown_sent(Ok(Some(started_at(1_000))), false),
            [started_at(1_000)]
        );
        assert_eq!(
            rundown_sent(Ok(Some(started_at(1_000))), true),
            [started_at(1_000)]
        );
        assert_eq!(rundown_sent(Ok(None), false), Vec::new());
        assert_eq!(rundown_sent(Err(true), false), Vec::new());
    }

    /// Only an event that could not be read is a decode error.
    #[test]
    fn only_an_undecodable_event_is_a_decode_error() {
        assert!(Unseen::Undecodable.is_decode_error());
        assert!(!Unseen::NoImage.is_decode_error());
    }

    /// A start of a process that names no image is one the collector cannot hold, and
    /// counts as unseen; the System and Idle processes are left out without that.
    #[test]
    fn a_start_with_no_image_is_unseen() {
        assert_eq!(
            started_process(42, 1_000, String::new(), 0, moment(1_000)),
            Err(Unseen::NoImage)
        );
        assert_eq!(
            started_process(4, 1_000, String::new(), 0, moment(1_000)),
            Ok(None)
        );
        assert_eq!(
            started_process(42, 1_000, r"C:\app.exe".to_owned(), 0, moment(1_000)),
            Ok(Some(started_at(1_000)))
        );
    }

    /// A start keeps the start key its event gives.
    #[test]
    fn a_start_keeps_its_start_key() {
        let start = started_process(42, 1_000, r"C:\app.exe".to_owned(), 0x1234, moment(1_000));
        let Ok(Some(BackendEvent::ProcessStarted { process, .. })) = start else {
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

    /// The session names the processes that were running when it started, this one among
    /// them, with their creation time and start key, from the rundown it asks for.
    #[test]
    #[ignore = "requires Administrator; starts its own process-image ETW session"]
    fn the_rundown_names_a_process_started_before_the_session() {
        let names = SessionNames::for_run(SessionOwnerId::current().expect("this process"));
        let (sink, receiver) = EventSink::channel(65_536);
        let trace = start(names.process(), &sink).expect("process trace");
        let own = std::process::id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut rundown = None;
        while rundown.is_none() && Instant::now() < deadline {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(BackendEvent::ProcessStarted { process, .. }) if process.pid == own => {
                    rundown = Some(process);
                }
                Ok(BackendEvent::Degraded(reason)) => panic!("{reason:?}"),
                _ => {}
            }
        }
        trace.trace.stop().expect("stop own trace");
        let identity = rundown.expect("the rundown names this process").identity;
        let created = crate::process_image::own_creation_time()
            .and_then(filetime_to_unix_ms)
            .expect("this process's creation time");
        assert_eq!(identity.start_ts, created);
        assert_ne!(identity.start_key, 0, "Kernel-Process numbers the process");
        assert_ne!(identity.executable, "");
    }

    /// The events of real sessions are placed where both clocks have them: a start between
    /// the instants read around the call that made it, and at the creation time it names.
    /// Each session takes a reading of its own as it starts, so several are tried.
    #[test]
    #[ignore = "requires Administrator; starts its own process-image ETW sessions"]
    fn a_real_start_is_placed_where_both_clocks_have_it() {
        const SESSIONS: usize = 4;
        const STARTS: usize = 10;
        /// A tick of the system timer, in case a reading of the system clock is that coarse.
        const SLACK: Duration = Duration::from_millis(16);

        for _ in 0..SESSIONS {
            let names = SessionNames::for_run(SessionOwnerId::current().expect("this process"));
            let (sender, starts) = std::sync::mpsc::channel();
            let read_start = |clock: &Arc<SessionClock>| {
                let clock = Arc::clone(clock);
                move |record: &EventRecord, locator: &SchemaLocator| {
                    let time = clock.event_time(record.raw_timestamp());
                    if record.event_id() != PROCESS_START {
                        return;
                    }
                    let schema = locator.event_schema(record).expect("a start's schema");
                    let parser = Parser::create(record, &schema);
                    let pid = parser.try_parse::<u32>("ProcessID").expect("its PID");
                    let created = filetime_field(&parser, "CreateTime").expect("its creation");
                    let _ = sender.send((pid, time, created));
                }
            };
            let trace = start_trace(
                |clock| {
                    UserTrace::new().enable(
                        Provider::by_guid(PROCESS_GUID)
                            .level(PROCESS_LEVEL)
                            .any(PROCESS_KEYWORD)
                            .add_callback(read_start(clock))
                            .build(),
                    )
                },
                names.process(),
                SIDE_TRACE_BUFFER_MB,
                "netmetrics-etw-clock-test",
            )
            .expect("process trace");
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
                let (pid, time, created) = starts
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the session delivers each start");
                let Some((_, before, after)) = spawned.iter().find(|(child, ..)| *child == pid)
                else {
                    continue;
                };
                unseen -= 1;
                let created = i64::try_from(created).expect("a FILETIME");
                println!(
                    "{:?} after the call began, {:?} before it returned, {} us after creation",
                    time.at.saturating_duration_since(*before),
                    after.saturating_duration_since(time.at),
                    (time.filetime - created) / 10
                );
                assert!(time.at + SLACK >= *before && time.at <= *after + SLACK);
                assert!(
                    time.timestamp().unix_ms.abs_diff(
                        filetime_to_unix_ms(created.unsigned_abs()).expect("a time after 1970")
                    ) <= 50
                );
            }
            trace.stop().expect("stop own trace");
        }
    }

    #[test]
    #[ignore = "requires Administrator; starts its own process-image ETW session"]
    fn exited_process_start_retains_full_image_path() {
        let names = SessionNames::for_run(SessionOwnerId::current().expect("this process"));
        let (sink, receiver) = EventSink::channel(1024);
        let trace = start(names.process(), &sink).expect("process trace");
        assert!(
            crate::windows::session::session_losses(names.process()).is_some(),
            "a running session's statistics can be queried by its name"
        );
        let (child_pid, executable) = run_child_to_exit();
        // Read only after exit: correctness must not depend on OpenProcess.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut captured = None;
        while Instant::now() < deadline {
            if let Ok(BackendEvent::ProcessStarted { process, seen }) =
                receiver.recv_timeout(Duration::from_millis(100))
                && process.pid == child_pid
            {
                captured = Some((process.identity, seen));
                break;
            }
        }
        let progress = receiver.recv_timeout(Duration::from_secs(1));
        trace.trace.stop().expect("stop own trace");
        let (identity, seen) =
            captured.expect("OS start event must identify the exited child, not its parent");
        assert!(identity.start_ts > 0);
        assert_ne!(identity.start_key, 0, "Kernel-Process numbers the start");
        // The session's word of its progress follows the start, for the moment it was logged,
        // which is just after the creation time it carries.
        assert_eq!(
            progress,
            Ok(BackendEvent::ProcessEventsReached {
                at: seen.at,
                lost_since: None
            })
        );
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
    #[ignore = "requires Administrator; starts its own process-image ETW session"]
    fn exited_process_stop_names_its_creation_time() {
        use netmetrics_core::{ProcessTable, StopOutcome};

        let names = SessionNames::for_run(SessionOwnerId::current().expect("this process"));
        let (sink, receiver) = EventSink::channel(1024);
        let trace = start(names.process(), &sink).expect("process trace");
        let (child_pid, executable) = run_child_to_exit();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut started, mut stopped) = (None, None);
        while Instant::now() < deadline && (started.is_none() || stopped.is_none()) {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(BackendEvent::ProcessStarted { process, seen }) if process.pid == child_pid => {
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
        trace.trace.stop().expect("stop own trace");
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

        // The process table accepts the child's own stop and would reject it
        // for a later process that reused the PID.
        let mut current = ProcessTable::new(4);
        current.started(started.clone(), seen);
        assert_eq!(
            current.stopped_with_identity(child_pid, stop, Some(identity.clone())),
            StopOutcome::Stopped
        );
        let mut reused = ProcessTable::new(4);
        let mut later = started;
        let next = Timestamp {
            at: stop.at + Duration::from_millis(1),
            unix_ms: stop.unix_ms + 1,
        };
        later.identity.start_ts = next.unix_ms;
        reused.started(later, next);
        assert_eq!(
            reused.stopped_with_identity(child_pid, stop, Some(identity)),
            StopOutcome::Stale
        );
    }
}
