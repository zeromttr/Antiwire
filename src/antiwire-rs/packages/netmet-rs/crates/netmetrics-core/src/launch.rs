//! How processes were started: by which process, and with what command line.

use crate::expiring_map::ExpiringMap;
use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// The bytes of command lines held at once, the latest reported. A line has at most 32,767
/// characters on Windows, and a process that starts others in a loop chooses theirs, so they
/// are bounded together. The usual one has a few hundred.
const LINES_BYTES: usize = 16 * 1024 * 1024;
/// What each line counts for beside its own bytes, so that short ones are bounded too.
const LINE_OVERHEAD: usize = 64;
/// How long a launch waits for the process it is of to be reported, by another source.
const WAIT: Duration = Duration::from_secs(60);

/// How a process was started.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Launch {
    /// The PID of the process that created it. That process may have ended since, and another
    /// may have the PID.
    pub parent: u32,
    /// The command line it was created with, or `None` when that is not known, or no longer.
    /// Elsewhere than on Windows it is the arguments of the program, each followed by a NUL
    /// character, as `/proc/<pid>/cmdline` has them. Whoever creates a process chooses it, so it
    /// is a claim and no evidence.
    pub command_line: Option<String>,
}

/// A [`Launch`] as the process table holds it. Its line is dropped when newer ones need the
/// room.
#[derive(Clone, Debug)]
pub(crate) struct HeldLaunch {
    parent: u32,
    /// Of a `String`, whose text goes with the last `Arc`. That of an `Arc<str>` would stay for
    /// as long as this does.
    command_line: Option<Weak<String>>,
}

impl HeldLaunch {
    pub(crate) fn get(&self) -> Launch {
        Launch {
            parent: self.parent,
            command_line: self
                .command_line
                .as_ref()
                .and_then(Weak::upgrade)
                .map(|line| String::clone(&line)),
        }
    }
}

/// The launches whose process is still to be reported, and the command lines of all.
#[derive(Debug)]
pub(crate) struct Launches {
    /// The latest launch of each PID that no process was given yet, and when it was logged.
    waiting: ExpiringMap<u32, (Instant, HeldLaunch)>,
    /// The command lines held, the oldest first.
    lines: VecDeque<Arc<String>>,
    /// What `lines` count for.
    bytes: usize,
}

impl Launches {
    /// Holds the launches of at most `capacity` processes that were not reported yet.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            waiting: ExpiringMap::new(capacity),
            lines: VecDeque::new(),
            bytes: 0,
        }
    }

    /// Records the launch of the process that had `pid` at `at`.
    pub(crate) fn record(&mut self, pid: u32, launch: Launch, at: Instant) {
        let held = self.hold(launch);
        self.waiting.insert(pid, (at, held), at + WAIT);
    }

    /// Holds `launch`, with its command line among those of all.
    pub(crate) fn hold(&mut self, launch: Launch) -> HeldLaunch {
        let command_line = launch
            .command_line
            .filter(|line| !line.is_empty())
            .map(|line| self.hold_line(line));
        HeldLaunch {
            parent: launch.parent,
            command_line,
        }
    }

    fn hold_line(&mut self, mut line: String) -> Weak<String> {
        line.shrink_to_fit();
        self.bytes += line.len() + LINE_OVERHEAD;
        let line = Arc::new(line);
        let held = Arc::downgrade(&line);
        self.lines.push_back(line);
        while self.bytes > LINES_BYTES
            && let Some(oldest) = self.lines.pop_front()
        {
            self.bytes -= oldest.len() + LINE_OVERHEAD;
        }
        held
    }

    /// When the launch waiting for the process of `pid` was logged.
    pub(crate) fn waiting(&self, pid: u32) -> Option<Instant> {
        self.waiting.get(&pid).map(|(at, _)| *at)
    }

    /// Takes the launch waiting for the process of `pid`.
    pub(crate) fn take(&mut self, pid: u32) -> Option<HeldLaunch> {
        self.waiting.remove(&pid).map(|(_, launch)| launch)
    }

    /// Drops the launches no process was reported for by `now`.
    pub(crate) fn sweep(&mut self, now: Instant) {
        self.waiting.expire(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(command_line: &str) -> Launch {
        Launch {
            parent: 7,
            command_line: Some(command_line.to_owned()),
        }
    }

    #[test]
    fn a_launch_waits_for_its_process_a_minute() {
        let at = Instant::now();
        let mut launches = Launches::new(8);
        launches.record(42, launch("bun test.mjs"), at);
        assert_eq!(launches.waiting(42), Some(at));
        launches.sweep(at + WAIT / 2);
        assert_eq!(
            launches.take(42).map(|held| held.get()),
            Some(launch("bun test.mjs"))
        );
        assert_eq!(launches.waiting(42), None);

        launches.record(42, launch("bun test.mjs"), at);
        launches.sweep(at + WAIT);
        assert_eq!(launches.waiting(42), None);
    }

    #[test]
    fn the_oldest_command_lines_give_way_and_the_parents_stay() {
        let at = Instant::now();
        let mut launches = Launches::new(8);
        let long = "x".repeat(LINES_BYTES / 2);
        launches.record(1, launch(&long), at);
        launches.record(2, launch("bun test.mjs"), at);
        launches.record(3, launch(&long), at);

        let mut held = |pid| launches.take(pid).expect("a launch").get();
        assert_eq!(
            held(1),
            Launch {
                parent: 7,
                command_line: None
            }
        );
        assert_eq!(held(2), launch("bun test.mjs"));
        assert_eq!(held(3), launch(&long));
        assert!(launches.bytes <= LINES_BYTES);
    }

    #[test]
    fn an_empty_command_line_is_none() {
        let mut launches = Launches::new(8);
        launches.record(1, launch(""), Instant::now());
        assert_eq!(
            launches.take(1).and_then(|held| held.get().command_line),
            None
        );
        assert_eq!(launches.bytes, 0);
    }
}
