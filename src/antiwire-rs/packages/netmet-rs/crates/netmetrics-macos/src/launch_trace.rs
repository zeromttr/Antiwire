//! What started each program, from Endpoint Security: macOS reports every program as it
//! starts, so the process is known with its arguments after it ended as well.
//!
//! Only behind the feature `endpoint-security`. macOS lets a program use Endpoint Security when
//! it runs as root, has Full Disk Access, and is signed with the entitlement
//! `com.apple.developer.endpoint-security.client`, which Apple grants on request:
//! <https://developer.apple.com/documentation/endpointsecurity/es_new_client(_:_:)>

use netmetrics_core::expiring_map::ExpiringMap;
use std::ffi::OsStr;
use std::time::Instant;

/// Processes whose creator is remembered. The one forked first makes room.
const MAX_PROCESSES: usize = 16_384;
/// The longest arguments that are kept, as long as a command line can be on Windows. The
/// running process can be asked for longer ones.
const MAX_ARGUMENTS: usize = 32 * 1_024;

/// Where a process came from.
#[derive(Debug)]
struct Lineage {
    /// The PID of the process whose program led to it.
    creator: u32,
    /// Whether it has run a program of its own since it was forked.
    ran_program: bool,
}

/// The process whose program led to each one: the one that forked it, or where that one ran
/// no program of its own, the one that led to that. It is the rule of `CREATORS` in the Linux
/// backend's `netmetrics.bpf.c`.
#[derive(Debug)]
struct Creators(ExpiringMap<u32, Lineage>);

impl Creators {
    fn new() -> Self {
        Self(ExpiringMap::new(MAX_PROCESSES))
    }

    fn forked(&mut self, parent: u32, child: u32, at: Instant) {
        let creator = match self.0.get(&parent) {
            Some(lineage) if !lineage.ran_program => lineage.creator,
            _ => parent,
        };
        let lineage = Lineage {
            creator,
            ran_program: false,
        };
        self.0.insert(child, lineage, at);
    }

    /// The creator of `pid`, which ran a program. It is `parent`, the process that forked it,
    /// when its fork was not reported.
    fn ran_program(&mut self, pid: u32, parent: u32, at: Instant) -> u32 {
        let creator = self.0.get(&pid).map_or(parent, |lineage| lineage.creator);
        let lineage = Lineage {
            creator,
            ran_program: true,
        };
        self.0.insert(pid, lineage, at);
        creator
    }

    fn exited(&mut self, pid: u32) {
        self.0.remove(&pid);
    }
}

/// `arguments`, each followed by a NUL character, or `None` when they are too long to keep.
fn command_line<'a>(arguments: impl Iterator<Item = &'a OsStr>) -> Option<String> {
    let mut line = String::new();
    for argument in arguments {
        line.push_str(&argument.to_string_lossy());
        line.push('\0');
        if line.len() > MAX_ARGUMENTS {
            return None;
        }
    }
    Some(line)
}

#[cfg(all(target_os = "macos", feature = "endpoint-security"))]
pub(crate) use client::watch;

#[cfg(all(target_os = "macos", feature = "endpoint-security"))]
mod client {
    use super::{Creators, command_line};
    use endpoint_sec::sys::es_event_type_t;
    use endpoint_sec::{Client, Event, Message, Process, version};
    use netmetrics_core::{Launch, ProcessIdentity, ProcessInfo, Timestamp};
    use netmetrics_sys::{BackendEvent, EventSink};
    use std::path::Path;
    use std::sync::{Mutex, PoisonError};
    use std::time::UNIX_EPOCH;

    /// Reports every program that starts, and every process that ends, until what it returns
    /// is dropped. Fails with the reason macOS gives.
    pub(crate) fn watch(sink: EventSink) -> Result<Client<'static>, String> {
        // The oldest macOS on Apple silicon. It has every call and field used here.
        version::set_runtime_version(11, 0, 0);
        let creators = Mutex::new(Creators::new());
        let mut client = Client::new(move |_, message| {
            // Messages are handled one at a time, so nothing waits here.
            let mut creators = creators.lock().unwrap_or_else(PoisonError::into_inner);
            report(&message, &mut creators, &sink);
        })
        .map_err(|error| format!("es_new_client: {error}"))?;
        client
            .subscribe(&[
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
            ])
            .map_err(|error| format!("es_subscribe: {error}"))?;
        Ok(client)
    }

    fn report(message: &Message, creators: &mut Creators, sink: &EventSink) {
        // The process the message is about: the one that forks, or that exits.
        let process = message.process();
        let now = Timestamp::now();
        match message.event() {
            Some(Event::NotifyFork(fork)) => {
                creators.forked(pid(&process), pid(&fork.child()), now.at);
            }
            Some(Event::NotifyExec(exec)) => {
                // The same process, with its new program.
                let process = exec.target();
                let parent = process.original_ppid().unsigned_abs();
                let launch = Launch {
                    parent: creators.ran_program(pid(&process), parent, now.at),
                    command_line: command_line(exec.args()),
                };
                sink.emit(BackendEvent::ProcessStarted {
                    process: ProcessInfo {
                        pid: pid(&process),
                        identity: identity(&process),
                    },
                    seen: now,
                    launch: Some(Box::new(launch)),
                });
            }
            Some(Event::NotifyExit(_)) => {
                creators.exited(pid(&process));
                sink.emit(BackendEvent::ProcessStopped {
                    pid: pid(&process),
                    stopped: now,
                    identity: Some(identity(&process)),
                });
            }
            _ => {}
        }
    }

    fn pid(process: &Process<'_>) -> u32 {
        process.audit_token().pid().unsigned_abs()
    }

    /// The process, dated as `proc_pidinfo` dates it (`pbi_start_tvsec`), which names the same
    /// one when it uses the network.
    fn identity(process: &Process<'_>) -> ProcessIdentity {
        let executable = process.executable().path().to_string_lossy().into_owned();
        let start_ts = process
            .start_time()
            .and_then(|start| start.duration_since(UNIX_EPOCH).ok())
            .and_then(|start| u64::try_from(start.as_millis()).ok());
        ProcessIdentity {
            name: Path::new(&executable)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            executable,
            start_ts: start_ts.unwrap_or(0),
            replaced: false,
            start_key: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_that_ran_no_program_is_passed_over() {
        let at = Instant::now();
        let mut creators = Creators::new();
        // A shell (10) forks one for a command in brackets (11), which starts a program (12).
        creators.forked(10, 11, at);
        creators.forked(11, 12, at);
        assert_eq!(creators.ran_program(12, 11, at), 10);
        assert_eq!(creators.ran_program(12, 11, at), 10, "and another program");
        // What that starts comes from it.
        creators.forked(12, 13, at);
        assert_eq!(creators.ran_program(13, 12, at), 12);
        // Its PID is given to one whose fork is not reported.
        creators.exited(12);
        assert_eq!(creators.ran_program(12, 1, at), 1);
    }

    #[test]
    fn arguments_are_kept_apart_and_dropped_when_they_are_too_long() {
        let line = |arguments: &[&str]| command_line(arguments.iter().map(OsStr::new));
        assert_eq!(
            line(&["bun", "two words.mjs", ""]).as_deref(),
            Some("bun\0two words.mjs\0\0")
        );
        assert_eq!(line(&["bun", &"x".repeat(MAX_ARGUMENTS)]), None);
    }
}
