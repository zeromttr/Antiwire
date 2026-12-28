//! Which process had each PID, as a collector learned it, for its consumer to ask.

use netmetrics_core::{Owner, ProcessIdentity, ProcessInfo, ProcessTable, Timestamp};
use netmetrics_sys::{MAX_FLOWS, counting_sleep};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

/// The processes a collector has heard of: those that run, and those that stopped within
/// the last quarter of an hour.
///
/// The collector's events name their owners themselves. This names the owner of anything
/// else known by a PID and a time, such as a query a DNS server was sent. It is the record
/// the collector names flows from, so the two cannot disagree. Clones share one record. Make
/// one, give it to the collector ([`CollectorBuilder::owners`](crate::CollectorBuilder::owners)),
/// and ask it from any thread.
#[derive(Clone, Debug)]
pub struct Owners(Arc<RwLock<ProcessTable>>);

impl Default for Owners {
    fn default() -> Self {
        Self::new()
    }
}

impl Owners {
    /// A record that knows of no process, until a collector it is given to runs.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(RwLock::new(Self::empty())))
    }

    fn empty() -> ProcessTable {
        ProcessTable::new(MAX_FLOWS)
    }

    /// The process that had `pid` at `at`, as a flow it opened then would be told to be
    /// owned: known by its PID alone when no process is known to have had it then, as when
    /// its start has not been reported yet, and no owner for PID 0.
    #[must_use]
    pub fn at(&self, pid: u32, at: Instant) -> Owner {
        self.processes().owner_at(pid, at)
    }

    /// When the process `owner` names started, or `None` when that is not known. `seen` is a
    /// moment it ran at: a process this holds no record of any more is placed by the date
    /// `owner` gives it, on the clock that dated `seen`. Both times count the time the host
    /// slept ([`counting_sleep`]).
    #[must_use]
    pub fn start_of(&self, owner: &Owner, seen: Timestamp) -> Option<Instant> {
        let (pid, start_ts) = (owner.pid()?, owner.start_ts()?);
        let reported = self.processes().start_of(pid, start_ts);
        reported
            .map(counting_sleep)
            .or_else(|| seen.back_to(start_ts))
    }

    /// The processes, to look several things up in. While it is held none is recorded.
    pub(crate) fn processes(&self) -> RwLockReadGuard<'_, ProcessTable> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `start_key` settles which process of `pid` is meant
    /// ([`StartKeyMatch::settled`](netmetrics_core::StartKeyMatch::settled)).
    pub(crate) fn settled_by_key(&self, pid: u32, start_key: u64) -> Option<bool> {
        self.processes().with_start_key(pid, start_key).settled()
    }

    /// Records a process reported at `seen`, a moment it ran at.
    pub(crate) fn started(&self, process: ProcessInfo, seen: Timestamp) {
        self.record().started(process, seen);
    }

    /// Records that the process of `pid`, the one `identity` names if given, stopped.
    pub(crate) fn stopped(&self, pid: u32, stopped: Timestamp, identity: Option<ProcessIdentity>) {
        self.record().stopped_with_identity(pid, stopped, identity);
    }

    /// Drops the processes that stopped too long before `now` to be asked for.
    pub(crate) fn sweep(&self, now: Instant) {
        self.record().sweep(now);
    }

    /// Forgets every process.
    pub(crate) fn clear(&self) {
        *self.record() = Self::empty();
    }

    fn record(&self) -> RwLockWriteGuard<'_, ProcessTable> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a collector does when it hears of a process, for the tests of a consumer.
#[cfg(feature = "test-support")]
impl Owners {
    /// Records `process`, reported at `seen`, a moment it ran at.
    pub fn report_start(&self, process: ProcessInfo, seen: Timestamp) {
        self.started(process, seen);
    }

    /// Records that the process running as `pid` stopped at `stopped`.
    pub fn report_stop(&self, pid: u32, stopped: Timestamp) {
        self.stopped(pid, stopped, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::UnknownCause;
    use netmetrics_core::test_support::{at, moment};

    fn process(pid: u32, executable: &str, start_ts: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            identity: ProcessIdentity {
                executable: executable.to_owned(),
                name: "named".to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            },
        }
    }

    /// A process `pid` nothing else is known of.
    fn unheard_of(pid: u32) -> Owner {
        Owner::Partial {
            pid,
            name: None,
            start_ts: 0,
        }
    }

    /// A PID is named by the process that had it at the time asked of, and by none when the
    /// record knows of none, whatever is known of the PID at other times.
    #[test]
    fn a_pid_is_named_for_the_process_that_had_it_then() {
        let owners = Owners::new();
        let (first, second) = (process(42, "/bin/a", 10_000), process(42, "/bin/b", 30_000));
        owners.started(first.clone(), moment(10_000));
        owners.stopped(42, moment(20_000), None);
        owners.started(second.clone(), moment(30_000));
        assert_eq!(owners.at(42, at(15_000)), Owner::Process(first));
        assert_eq!(owners.at(42, at(35_000)), Owner::Process(second));
        for (pid, ms, why) in [
            (42, 5_000, "before either"),
            (42, 25_000, "between them"),
            (43, 15_000, "never heard of"),
        ] {
            assert_eq!(owners.at(pid, at(ms)), unheard_of(pid), "{why}");
        }
        assert_eq!(
            owners.at(0, at(15_000)),
            Owner::Unknown(UnknownCause::NoSource)
        );
        let system = netmetrics_core::WINDOWS_SYSTEM_PID;
        assert_eq!(
            owners.at(system, at(15_000)) == Owner::Kernel,
            cfg!(windows)
        );
    }

    /// A start is the one reported while the record holds the process, whatever the clock
    /// that dated it was set to since, and is told by its date after that.
    #[test]
    fn a_start_is_the_reported_one_or_else_the_dated_one() {
        let owners = Owners::new();
        let running = process(42, "/bin/a", 10_000);
        let owner = Owner::from(running.clone());
        // The clock was set forward by a second since the start.
        let seen = Timestamp {
            at: at(20_000),
            unix_ms: 21_000,
        };
        owners.started(running, moment(10_000));
        assert_eq!(owners.start_of(&owner, seen), Some(at(10_000)));
        assert_eq!(Owners::new().start_of(&owner, seen), Some(at(9_000)));
        for unknown in [
            Owner::Kernel,
            Owner::Unknown(UnknownCause::NoSource),
            unheard_of(42),
        ] {
            assert_eq!(owners.start_of(&unknown, seen), None, "{unknown:?}");
        }
    }

    /// Clones are one record, and two records are two.
    #[test]
    fn clones_share_what_they_know() {
        let owners = Owners::new();
        let clone = owners.clone();
        owners.started(process(42, "/bin/a", 10_000), moment(10_000));
        assert_ne!(clone.at(42, at(15_000)), unheard_of(42));
        assert_eq!(Owners::new().at(42, at(15_000)), unheard_of(42));
        clone.clear();
        assert_eq!(owners.at(42, at(15_000)), unheard_of(42));
    }
}
