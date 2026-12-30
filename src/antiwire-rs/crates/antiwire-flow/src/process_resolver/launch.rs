//! How a process was started: with what command line, and by which process.
//!
//! Whoever starts a process chooses its command line, and on Windows its parent, so this is
//! what a process says of itself and no evidence.

mod live;

use std::cell::OnceCell;
use std::path::PathBuf;

use netmetrics::{Launch, Owner, Owners, ProcessInfo};

/// A process, and how it was started: by what netmet reported as it was, or else by what the
/// system says while it runs.
pub(super) struct Started<'a> {
    owners: &'a Owners,
    process: ProcessInfo,
    reported: Option<Launch>,
    /// Read when first asked for.
    running: OnceCell<Option<live::Running>>,
}

impl<'a> Started<'a> {
    pub(super) fn new(owners: &'a Owners, process: ProcessInfo) -> Self {
        Self {
            owners,
            reported: owners.launch(&Owner::from(process.clone())),
            process,
            running: OnceCell::new(),
        }
    }

    pub(super) fn process(&self) -> &ProcessInfo {
        &self.process
    }

    fn running(&self) -> Option<&live::Running> {
        self.running
            .get_or_init(|| {
                live::read(self.process.pid)
                    .filter(|running| live::is_same(&running.process, &self.process))
            })
            .as_ref()
    }

    /// Whether how it was started is known at all. It may be reported yet when it is not.
    pub(super) fn is_known(&self) -> bool {
        self.reported.is_some() || self.running().is_some()
    }

    /// Its command line, as netmet reported it, or on Windows as the system gives it.
    pub(super) fn command_line(&self) -> Option<&str> {
        let reported = self
            .reported
            .as_ref()
            .and_then(|launch| launch.command_line.as_deref());
        #[cfg(windows)]
        let reported = reported.or_else(|| self.running()?.command_line.as_deref());
        reported
    }

    /// Its arguments, the name it was started by first. `split` is how its program splits a
    /// command line. `None` when they cannot be read, or not yet.
    pub(super) fn arguments(&self, split: fn(&str) -> Vec<String>) -> Option<Vec<String>> {
        let arguments = self
            .command_line()
            .map(|line| match line.strip_suffix('\0') {
                // Reported as arguments, each followed by a NUL character: not on Windows.
                Some(arguments) => arguments.split('\0').map(str::to_owned).collect(),
                None => split(line),
            });
        #[cfg(not(windows))]
        let arguments = arguments.or_else(|| Some(self.running()?.arguments.clone()));
        arguments.filter(|arguments| !arguments.is_empty())
    }

    /// The folder it is in now, which most programs never leave, while it runs.
    pub(super) fn directory(&self) -> Option<PathBuf> {
        live::directory(&self.process)
    }

    /// The process that started it, as far as that is known.
    pub(super) fn parent(&self) -> Option<Self> {
        let pid = match &self.reported {
            Some(launch) => launch.parent,
            None => self.running()?.parent?,
        };
        if let Some(parent) = self.owners.creator(&Owner::from(self.process.clone()), pid) {
            return Some(Self::new(self.owners, parent));
        }
        // One that is younger has the PID of a parent that has ended.
        let running = live::read(pid)
            .filter(|parent| parent.process.identity.start_ts <= self.process.identity.start_ts)?;
        let parent = Self::new(self.owners, running.process.clone());
        Some(Self {
            running: OnceCell::from(Some(running)),
            ..parent
        })
    }
}
