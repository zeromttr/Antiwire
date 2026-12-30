//! How each process was started: by which process, and with what command line.
//!
//! Kernel-Process, which names the processes, does not log command lines. The kernel's own
//! process events do, and reading one from the process instead loses a race with its exit.

use super::session::report_decode_error_once;
use super::session_clock::SessionClock;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::schema_locator::SchemaLocator;
use netmetrics_core::{Launch, WINDOWS_SYSTEM_PID};
use netmetrics_sys::{BackendEvent, EventSink};
use std::sync::Arc;

/// The kernel's process events, of the types that say how a process was started: "Start process
/// event", and "Start data collection process event", which "enumerates processes that are
/// currently running at the time the kernel session starts"
/// (<https://learn.microsoft.com/windows/win32/etw/process>).
const START: u8 = 1;
const RUNNING: u8 = 3;

/// The callback of the kernel's process events, which decodes them into `sink`, timed by `clock`.
pub(super) fn provider(sink: &EventSink, clock: &Arc<SessionClock>) -> Provider {
    let sink = sink.clone();
    let clock = Arc::clone(clock);
    let mut reported = false;
    Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            match decode(record, locator) {
                Ok(Some((pid, launch))) => {
                    sink.emit(BackendEvent::ProcessLaunched {
                        pid,
                        launch,
                        at: clock.event_time(record.raw_timestamp()).timestamp().at,
                    });
                }
                Ok(None) => {}
                Err(()) => {
                    report_decode_error_once(
                        &sink,
                        &mut reported,
                        "windows-process-launch",
                        || format!("event {} version {}", record.opcode(), record.version()),
                    );
                }
            }
        })
        .build()
}

/// Decodes a start or the report of a running process: its PID, and how it was started. The
/// System and Idle processes, which nothing started, are left out.
///
/// The fields are those of `Process_TypeGroup1`
/// (<https://learn.microsoft.com/windows/win32/etw/process-typegroup1>).
fn decode(record: &EventRecord, locator: &SchemaLocator) -> Result<Option<(u32, Launch)>, ()> {
    if !matches!(record.opcode(), START | RUNNING) {
        return Ok(None);
    }
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    // "The ProcessId and ThreadId members of EVENT_TRACE_HEADER may not correspond to the
    // process and thread being created."
    let pid = parser.try_parse::<u32>("ProcessId").map_err(|_| ())?;
    if pid <= WINDOWS_SYSTEM_PID {
        return Ok(None);
    }
    let parent = parser.try_parse("ParentId").map_err(|_| ())?;
    let command_line = parser.try_parse("CommandLine").map_err(|_| ())?;
    Ok(Some((
        pid,
        Launch {
            parent,
            command_line: Some(command_line),
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::kernel_trace::SessionOwners;
    use crate::windows::process_trace::{PROCESS, request_rundown};
    use crate::windows::tests::live_session;
    use netmetrics_core::ProcessTable;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    /// Applies what `receiver` delivers to `table` until `done`, or for five seconds.
    fn drain_until(
        receiver: &Receiver<BackendEvent>,
        table: &mut ProcessTable,
        mut done: impl FnMut(&ProcessTable) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done(table) && Instant::now() < deadline {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(BackendEvent::ProcessStarted {
                    process,
                    seen,
                    launch,
                }) => table.started(process, launch.map(|launch| *launch), seen),
                Ok(BackendEvent::ProcessStopped {
                    pid,
                    stopped,
                    identity,
                }) => table.stopped_with_identity(pid, stopped, identity),
                Ok(BackendEvent::ProcessLaunched { pid, launch, at }) => {
                    table.launched(pid, launch, at);
                }
                Ok(BackendEvent::Degraded(reason)) => panic!("{reason:?}"),
                _ => {}
            }
        }
    }

    /// A process that has already exited is told with the arguments it was given, however they
    /// are spelled, and with this process as its creator. This process, which ran before the
    /// session did, is told of too.
    #[test]
    #[ignore = "requires Administrator; starts its own ETW session"]
    fn an_exited_process_is_told_with_its_command_line_and_its_creator() {
        const ARGUMENT: &str = "a script with spaces, \u{e9}\u{4e16}\u{1f600}.mjs";

        let (sink, receiver) = EventSink::channel(65_536);
        let session = live_session(&sink, &SessionOwners::new(), &[&PROCESS]);
        request_rundown(session.name(), &sink);
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--list", ARGUMENT])
            .stdout(Stdio::null())
            .spawn()
            .expect("child");
        let pid = child.id();
        assert!(child.wait().expect("child exit").success());

        let mut table = ProcessTable::new(65_536);
        let known = |table: &ProcessTable, pid: u32| {
            let start = table.at(pid, Instant::now())?.start_ts;
            Some((start, table.launch_of(pid, start)?))
        };
        drain_until(&receiver, &mut table, |table| {
            known(table, pid).is_some() && known(table, std::process::id()).is_some()
        });
        session.stop().expect("stop own session");

        let (start, launch) = known(&table, pid).expect("the launch of the child");
        println!("{launch:?}");
        assert_eq!(launch.parent, std::process::id());
        let command_line = launch.command_line.expect("its command line");
        assert!(command_line.contains(ARGUMENT), "{command_line}");
        assert!(table.creator_of(pid, start, launch.parent).is_some());

        let (_, own) = known(&table, std::process::id()).expect("the launch of this process");
        assert!(own.command_line.is_some());
    }
}
