//! Which process had each PID and which asked each DNS question, as a collector learned it,
//! for its consumer to ask.

use crate::collector::system_resolver::{asks_for_itself, asks_for_others};
use crate::dns_hints::Opener;
use netmetrics_core::{
    DnsQueries, DnsQueryObservation, Launch, Owner, Ownership, ProcessIdentity, ProcessInfo,
    ProcessTable, Timestamp,
};
use netmetrics_sys::{MAX_FLOWS, counting_sleep};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

/// The processes a collector has heard of: those that run, and those that stopped within
/// the last quarter of an hour. And the DNS queries it heard of within the last seconds.
///
/// The collector's events name their owners themselves. This names the process behind a
/// request a server was sent, from the socket it came from, and the one that asked a DNS
/// question. It is the record the collector names flows from, so the two cannot disagree.
/// Clones share one record. Make one, give it to the collector
/// ([`CollectorBuilder::owners`](crate::CollectorBuilder::owners)), and ask it from any
/// thread.
#[derive(Clone, Debug)]
pub struct Owners(Arc<Record>);

/// What the clones of one [`Owners`] share.
#[derive(Debug)]
struct Record {
    processes: RwLock<ProcessTable>,
    queries: Mutex<DnsQueries>,
}

/// Whom a DNS question is put down to ([`Owners::asker`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Asker {
    /// The process that asked the question. The one that sent it, when no query the
    /// collector heard of tells who did. When no process is known to have sent it either,
    /// why: [`SeveralAsked`](netmetrics_core::UnknownCause::SeveralAsked),
    /// [`SharedPort`](netmetrics_core::UnknownCause::SharedPort), or
    /// [`NoSource`](netmetrics_core::UnknownCause::NoSource) when nothing at all is known.
    pub owner: Owner,
    /// The resolver that sent the question for the owner, when it was another process.
    pub via: Option<Owner>,
    /// Whether nothing heard of later is to change this. A query names the owner, or the
    /// sender runs a program that is no system resolver and so asked for itself, and more
    /// than its PID is known of either. Otherwise ask again a moment later: the Windows
    /// source reports queries up to a second late, or sooner after
    /// [`request_dns_event_flush`](crate::request_dns_event_flush), and the start of a
    /// process can be reported after its first question.
    pub settled: bool,
}

impl Default for Owners {
    fn default() -> Self {
        Self::new()
    }
}

impl Owners {
    /// A record that knows of no process, until a collector it is given to runs.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(Record {
            processes: RwLock::new(Self::empty()),
            queries: Mutex::default(),
        }))
    }

    fn empty() -> ProcessTable {
        ProcessTable::new(MAX_FLOWS)
    }

    /// The process that `socket`, as [`ClientSocket`](crate::ClientSocket) found it owned,
    /// was of at `at`, as a flow it opened then would be told to be owned. It is known by its
    /// PID alone when no process is known to have had that PID then, as when its start has
    /// not been reported yet. A socket no single process owns has none, and says why.
    #[must_use]
    pub fn at(&self, socket: Ownership, at: Instant) -> Owner {
        match socket.resolved_pid() {
            Ok(pid) => self.processes().owner_at(pid, at),
            Err(why) => Owner::Unknown(why),
        }
    }

    /// Which process asked the DNS question for `name` that a server was sent at `at`, from
    /// the socket [`ClientSocket`](crate::ClientSocket) found `sender` to have.
    ///
    /// Most programs leave their questions to a system resolver, whose socket is the one the
    /// server sees. The queries the collector heard of around then tell which program asked.
    /// A sender known to be no system resolver asked for itself: its question is not put down
    /// to another process that asked for the same name.
    ///
    /// Processes are named as of `at`, as [`at`](Self::at) names them.
    #[must_use]
    pub fn asker(&self, name: &str, sender: Ownership, at: Instant) -> Asker {
        let sent_by = self.at(sender, at);
        let for_itself = asks_for_itself(&sent_by);
        let processes = self.processes();
        let relays = |pid, at| asks_for_others(&processes.owner_at(pid, at));
        let told = self
            .0
            .queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asker(name, sender, at, for_itself, relays);
        let named = |pid| processes.owner_at(pid, at);
        let owner = told.asker.map_or_else(Owner::Unknown, named);
        let more_than_a_pid = |owner: &Owner| !matches!(owner, Owner::Partial { name: None, .. });
        Asker {
            settled: (for_itself || told.by_query)
                && more_than_a_pid(&sent_by)
                && more_than_a_pid(&owner),
            owner,
            via: told.via.map(named),
        }
    }

    /// How the process `owner` names was started, when the native source reports that: that of
    /// Windows does, and eBPF for a program that ran after it was attached. It is known for as long as the process is, but for its command
    /// line, which is dropped when those of newer processes need the room.
    #[must_use]
    pub fn launch(&self, owner: &Owner) -> Option<Launch> {
        self.processes().launch_of(owner.pid()?, owner.start_ts()?)
    }

    /// The process that started the one `owner` names, given its PID, `parent`: the one that
    /// had that PID then, or `None` when that is not known.
    #[must_use]
    pub fn creator(&self, owner: &Owner, parent: u32) -> Option<ProcessInfo> {
        let processes = self.processes();
        let creator = processes.creator_of(owner.pid()?, owner.start_ts()?, parent)?;
        Some(ProcessInfo {
            pid: parent,
            identity: creator.clone(),
        })
    }

    /// The process `owner` names, as the opener of a connection that opened at `opened`, for
    /// [`DnsHints::name`](crate::DnsHints::name) to name the connection. `program` is as for
    /// [`DnsHints::record`](crate::DnsHints::record).
    #[must_use]
    pub fn opener(&self, owner: &Owner, program: Option<&str>, opened: Timestamp) -> Opener {
        let opened = Timestamp {
            at: counting_sleep(opened.at),
            ..opened
        };
        Opener::new(owner, program, opened.at, self.start_of(owner, opened))
    }

    /// When the process `owner` names started, or `None` when that is not known. `seen` is a
    /// moment it ran at: a process this holds no record of any more is placed by the date
    /// `owner` gives it, on the clock that dated `seen`. Both times count the time the host
    /// slept ([`counting_sleep`]).
    fn start_of(&self, owner: &Owner, seen: Timestamp) -> Option<Instant> {
        let (pid, start_ts) = (owner.pid()?, owner.start_ts()?);
        let reported = self.processes().start_of(pid, start_ts);
        reported
            .map(counting_sleep)
            .or_else(|| seen.back_to(start_ts))
    }

    /// The processes, to look several things up in. While it is held none is recorded.
    pub(crate) fn processes(&self) -> RwLockReadGuard<'_, ProcessTable> {
        self.0
            .processes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a process reported at `seen`, a moment it ran at, and how it was started when
    /// that is known.
    pub(crate) fn started(&self, process: ProcessInfo, launch: Option<Launch>, seen: Timestamp) {
        self.record().started(process, launch, seen);
    }

    /// Records how the process that had `pid` at `at` was started.
    pub(crate) fn launched(&self, pid: u32, launch: Launch, at: Instant) {
        self.record().launched(pid, launch, at);
    }

    /// Records that the process of `pid`, the one `identity` names if given, stopped.
    pub(crate) fn stopped(&self, pid: u32, stopped: Timestamp, identity: Option<ProcessIdentity>) {
        self.record().stopped_with_identity(pid, stopped, identity);
    }

    /// Records a DNS query reported.
    pub(crate) fn queried(&self, query: DnsQueryObservation) {
        self.0
            .queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(query);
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
        self.0
            .processes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a collector does when it hears of a process or a DNS query, for the tests of a
/// consumer.
#[cfg(feature = "test-support")]
impl Owners {
    /// Records `process`, reported at `seen`, a moment it ran at.
    pub fn report_start(&self, process: ProcessInfo, seen: Timestamp) {
        self.started(process, None, seen);
    }

    /// Records how the process running as `pid` at `at` was started.
    pub fn report_launch(&self, pid: u32, launch: Launch, at: Instant) {
        self.launched(pid, launch, at);
    }

    /// Records that the process running as `pid` stopped at `stopped`.
    pub fn report_stop(&self, pid: u32, stopped: Timestamp) {
        self.stopped(pid, stopped, None);
    }

    /// Records that `pid` asked for `name` at `at`, through the resolver `via` names if any.
    pub fn report_query(&self, name: &str, pid: u32, via: Option<u32>, at: Instant) {
        self.queried(DnsQueryObservation {
            name: name.to_owned(),
            caller: netmetrics_core::DnsCallerIdentity {
                logging_pid: None,
                requesting_pid: Some(pid),
                resolver_pid: via,
            },
            correlation: netmetrics_core::DnsCorrelationId::default(),
            at,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::system_resolver::a_system_resolver;
    use netmetrics_core::test_support::{at, moment};
    use netmetrics_core::{DnsCallerIdentity, DnsCorrelationId, UnknownCause};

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
        owners.started(first.clone(), None, moment(10_000));
        owners.stopped(42, moment(20_000), None);
        owners.started(second.clone(), None, moment(30_000));
        let owner = |pid, ms| owners.at(Ownership::Resolved(pid), at(ms));
        assert_eq!(owner(42, 15_000), Owner::Process(first));
        assert_eq!(owner(42, 35_000), Owner::Process(second));
        for (pid, ms, why) in [
            (42, 5_000, "before either"),
            (42, 25_000, "between them"),
            (43, 15_000, "never heard of"),
        ] {
            assert_eq!(owner(pid, ms), unheard_of(pid), "{why}");
        }
        let system = netmetrics_core::WINDOWS_SYSTEM_PID;
        assert_eq!(owner(system, 15_000) == Owner::Kernel, cfg!(windows));
        for (socket, why) in [
            (Ownership::NotFound, UnknownCause::NoSource),
            (Ownership::Ambiguous, UnknownCause::SharedPort),
        ] {
            assert_eq!(owners.at(socket, at(15_000)), Owner::Unknown(why));
        }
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
        owners.started(running, None, moment(10_000));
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

    /// What a source reports when `pid` asks for `example.test`, through `resolver` if any.
    fn query(pid: u32, resolver: Option<u32>) -> DnsQueryObservation {
        DnsQueryObservation {
            name: "example.test".to_owned(),
            caller: DnsCallerIdentity {
                logging_pid: None,
                requesting_pid: Some(pid),
                resolver_pid: resolver,
            },
            correlation: DnsCorrelationId::default(),
            at: at(15_000),
        }
    }

    /// A question a resolver sent is its asker's, and the resolver's while no query tells who
    /// asked. Both are named as the processes that had the PIDs then.
    #[test]
    fn a_question_is_named_for_the_process_that_asked_it() {
        let owners = Owners::new();
        let app = process(42, "/usr/bin/curl", 10_000);
        let resolver = process(53, &a_system_resolver(), 10_000);
        for running in [&app, &resolver] {
            owners.started(running.clone(), None, moment(10_000));
        }
        let asked = || owners.asker("Example.test.", Ownership::Resolved(53), at(15_000));
        let sent = Asker {
            owner: resolver.clone().into(),
            via: None,
            settled: false,
        };
        assert_eq!(asked(), sent);
        owners.queried(query(42, Some(53)));
        let through = Asker {
            owner: app.into(),
            via: Some(resolver.into()),
            settled: true,
        };
        assert_eq!(asked(), through);
        // A source that starts over reports the processes again, and not the queries.
        owners.clear();
        let unnamed = Asker {
            owner: unheard_of(42),
            via: Some(unheard_of(53)),
            settled: false,
        };
        assert_eq!(asked(), unnamed);
    }

    /// A program that is no system resolver asked what it sent, whoever else asked for the
    /// name. While its start has not been heard of, it could be a resolver.
    #[test]
    fn a_program_s_question_is_its_own_once_it_is_known() {
        let owners = Owners::new();
        let (app, other) = (
            process(42, "/usr/bin/curl", 10_000),
            process(43, "/bin/b", 1),
        );
        owners.started(other.clone(), None, moment(1));
        owners.queried(query(43, None));
        let asked = || owners.asker("example.test", Ownership::Resolved(42), at(15_000));
        let settled = |owner: ProcessInfo, settled| Asker {
            owner: owner.into(),
            via: None,
            settled,
        };
        assert_eq!(asked(), settled(other, false));
        owners.started(app.clone(), None, moment(10_000));
        assert_eq!(asked(), settled(app, true));
    }

    /// A Linux system resolver asks only for others, so a query of its own names no asker.
    /// Elsewhere a sender is taken to have asked.
    #[test]
    fn a_system_resolver_s_own_query_names_no_asker_on_linux() {
        let owners = Owners::new();
        let resolver = process(53, &a_system_resolver(), 10_000);
        owners.started(resolver.clone(), None, moment(10_000));
        owners.queried(query(53, None));
        let resolver = Owner::from(resolver);
        let expected = if cfg!(target_os = "linux") {
            Asker {
                owner: Owner::Unknown(UnknownCause::NoSource),
                via: Some(resolver),
                settled: false,
            }
        } else {
            Asker {
                owner: resolver,
                via: None,
                settled: true,
            }
        };
        let asked = owners.asker("example.test", Ownership::NotFound, at(15_000));
        assert_eq!(asked, expected);
    }

    /// Clones are one record, and two records are two.
    #[test]
    fn clones_share_what_they_know() {
        let owners = Owners::new();
        let clone = owners.clone();
        owners.started(process(42, "/bin/a", 10_000), None, moment(10_000));
        let known = |owners: &Owners| owners.at(Ownership::Resolved(42), at(15_000));
        assert_ne!(known(&clone), unheard_of(42));
        assert_eq!(known(&Owners::new()), unheard_of(42));
        clone.clear();
        assert_eq!(known(&owners), unheard_of(42));
    }
}
