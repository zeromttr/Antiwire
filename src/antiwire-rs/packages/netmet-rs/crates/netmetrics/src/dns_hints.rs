//! Names connections by the DNS answers their processes were given.
//!
//! A hint says that a process asked for a name and was given an address. A connection that
//! process then opens to the address is confirmed as going to the name. An application that
//! runs as several processes can ask in one and connect from another, so each hint is also
//! kept for the program, and names a connection from any process running it when that process
//! has no live hint of its own.
//!
//! A hint is judged at the time the connection opened, not at the time it is looked up, and
//! is kept for a while after it expires. A process goes on using an address from its own
//! cache after the answer that gave it has expired, and a long-lived connection is looked up
//! again long after it opened; neither changes what the address was to the process.

use netmetrics_core::{
    DnsHintAt, DnsHintMap, NearestHint, Owner, PROCESS_CLOCK_SKEW, WINDOWS_SYSTEM_PID,
};
use netmetrics_sys::counting_sleep;
use std::hash::{DefaultHasher, Hasher};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// How far after a connection opened a hint may be stamped and still count as covering its
/// opening. A hint carries the time its answer was given and a connection the time its open
/// event was logged; both come from different code paths, and can disagree by a little.
const OPEN_SLACK: Duration = Duration::from_millis(250);
/// Bound on process/address pairs with hints, and on program/address pairs.
const MAX_PAIRS: usize = 10_000;
/// How long a hint is kept after it expires. Browsers and connection pools reuse an address
/// for minutes after its answer's TTL, which is often under a minute; past half an hour the
/// address has more likely been handed to another site.
const RETENTION: Duration = Duration::from_secs(30 * 60);
/// When one of several names a process holds for an address is taken as the one its
/// connection went to: the process asked for it within two seconds before connecting, and at
/// least 750 ms after any other. A process asks and then connects at once, so a name that
/// recent is very likely the one; names asked for together, as a page's resources are, stay
/// untold.
const NEAREST: NearestHint = NearestHint {
    within: Duration::from_secs(2),
    lead: Duration::from_millis(750),
};

/// Who opened a connection, and when, as far as naming it needs. Made by
/// [`Owners::opener`](crate::Owners::opener).
///
/// Two that are equal are given the same name by the same hints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opener {
    process: Option<u32>,
    program: Option<u64>,
    /// When the connection opened, as hints are stamped ([`counting_sleep`]).
    opened: Instant,
    /// Hints from before this belong to an earlier process that had the PID.
    since: Option<Instant>,
}

impl Opener {
    /// `opened` and `started`, when the process started, are on the clock of
    /// [`counting_sleep`].
    pub(crate) fn new(
        owner: &Owner,
        program: Option<&str>,
        opened: Instant,
        started: Option<Instant>,
    ) -> Self {
        Self {
            process: process_of(owner),
            program: program.map(program_key),
            opened,
            // A hint recorded this much before its process's recorded start is still that
            // process's: the two times come from clocks that can differ.
            since: started.and_then(|started| started.checked_sub(PROCESS_CLOCK_SKEW)),
        }
    }
}

/// What the hints say an address is, for one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HintedName<'a> {
    /// The connection's own process asked for this name and no other, and the answer was
    /// valid when the connection opened.
    Process(&'a str),
    /// Another process running the same program did.
    Program(&'a str),
    /// The connection's own process was given this name and no other, but the answer was not
    /// valid when the connection opened.
    RetainedProcess(&'a str),
    /// Likewise for another process running the same program.
    RetainedProgram(&'a str),
    /// The connection's own process held several names for the address when it opened, and
    /// asked for this one just before. A likely guess.
    Likeliest(&'a str),
    /// A hint recorded without a process names it.
    Shared(&'a str),
    /// The connection's own process held several names for the address when it opened, and
    /// none can be chosen.
    Ambiguous,
    /// Several hints recorded without a process compete. A hint for the connection's own
    /// process, when one arrives, still decides.
    SharedAmbiguous,
    /// No live hint names the address.
    Unknown,
}

/// The DNS answers processes were given, for naming the connections they open.
///
/// Holds the answers for up to 10,000 addresses a process was given, and as many by program,
/// each for half an hour after it expires. An address keeps up to ten names.
#[derive(Debug)]
pub struct DnsHints {
    /// By process, and by none for answers given to nobody known.
    processes: DnsHintMap<Option<u32>>,
    programs: DnsHintMap<u64>,
}

impl Default for DnsHints {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsHints {
    /// Holds no answer yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            processes: DnsHintMap::with_retention(MAX_PAIRS, RETENTION),
            programs: DnsHintMap::with_retention(MAX_PAIRS, RETENTION),
        }
    }

    /// Records that `asker` was given `addresses` for `name` at `at`, valid for `ttl_ms`.
    ///
    /// `program` tells which processes the answer is shared with: those of the same program,
    /// normally the path of the executable. A consumer that tells the services inside a host
    /// process apart names the service. `None` keeps the answer to the process, as is right
    /// for one that asks on others' behalf: what it asks says nothing of its own program.
    pub fn record(
        &mut self,
        asker: &Owner,
        program: Option<&str>,
        name: &str,
        addresses: &[IpAddr],
        at: Instant,
        ttl_ms: u64,
    ) {
        let at = counting_sleep(at);
        let addresses = || addresses.iter().copied();
        self.processes
            .insert(process_of(asker), name, addresses(), at, ttl_ms);
        if let Some(program) = program.map(program_key) {
            self.programs.insert(program, name, addresses(), at, ttl_ms);
        }
    }

    /// Names `remote` for a connection of `opener`.
    ///
    /// The names valid when the connection opened decide first: the process's own, then its
    /// program's. Where the process's own compete, the one it asked for just before
    /// connecting is the likeliest, and otherwise the address is left unnamed. Failing those,
    /// a single name kept for the process or its program from another time is used, and last
    /// a hint no process is known for.
    #[must_use]
    pub fn name(&self, opener: &Opener, remote: IpAddr) -> HintedName<'_> {
        let (from, until) = (opener.opened, opener.opened + OPEN_SLACK);
        let own = match opener.process {
            None => DnsHintAt::None,
            process => self
                .processes
                .name_at(process, remote, from, until, opener.since),
        };
        match own {
            DnsHintAt::Live(name) => return HintedName::Process(name),
            DnsHintAt::Ambiguous => {
                return self
                    .processes
                    .nearest_at(opener.process, remote, from, until, opener.since, NEAREST)
                    .map_or(HintedName::Ambiguous, HintedName::Likeliest);
            }
            DnsHintAt::Retained(_) | DnsHintAt::None => {}
        }
        let program = opener.program.map_or(DnsHintAt::None, |program| {
            self.programs.name_at(program, remote, from, until, None)
        });
        if let DnsHintAt::Live(name) = program {
            return HintedName::Program(name);
        }
        if let DnsHintAt::Retained(name) = own {
            return HintedName::RetainedProcess(name);
        }
        if let DnsHintAt::Retained(name) = program {
            return HintedName::RetainedProgram(name);
        }
        match self.processes.name_at(None, remote, from, until, None) {
            DnsHintAt::Live(name) => HintedName::Shared(name),
            DnsHintAt::Ambiguous => HintedName::SharedAmbiguous,
            DnsHintAt::Retained(_) | DnsHintAt::None => HintedName::Unknown,
        }
    }
}

/// The process whose hints `owner`'s are, if one is known. The Windows kernel asks and
/// connects as the System process.
fn process_of(owner: &Owner) -> Option<u32> {
    match owner {
        Owner::Kernel => cfg!(windows).then_some(WINDOWS_SYSTEM_PID),
        owner => owner.pid(),
    }
}

/// Tells whether two processes run the same program. Windows paths are case-insensitive;
/// elsewhere case distinguishes files.
fn program_key(program: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    if cfg!(windows) {
        let mut lower = [0_u8; 64];
        for chunk in program.as_bytes().chunks(lower.len()) {
            let lower = &mut lower[..chunk.len()];
            lower.copy_from_slice(chunk);
            lower.make_ascii_lowercase();
            hasher.write(lower);
        }
    } else {
        hasher.write(program.as_bytes());
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Owners;
    use netmetrics_core::test_support::{at, moment};
    use netmetrics_core::{ProcessIdentity, ProcessInfo, UnknownCause};
    use std::net::Ipv4Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    const BROWSER: Option<&str> = Some("/apps/browser");
    const OTHER: Option<&str> = Some("/apps/other");
    const NOBODY: Owner = Owner::Unknown(UnknownCause::NoSource);

    /// The process `pid`, whose start is unknown.
    fn process(pid: u32) -> Owner {
        Owner::Partial {
            pid,
            name: None,
            start_ts: 0,
        }
    }

    /// The process `pid`, which started at `start_ts`.
    fn started(pid: u32, start_ts: u64) -> Owner {
        Owner::Process(ProcessInfo {
            pid,
            identity: ProcessIdentity {
                executable: "/apps/browser".to_owned(),
                name: "browser".to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            },
        })
    }

    /// `owner` as the opener of a connection that opened at `ms`.
    fn opener(owner: &Owner, program: Option<&str>, ms: u64) -> Opener {
        Owners::new().opener(owner, program, moment(ms))
    }

    /// Names [`IP`] for a connection of `pid`, which runs `program`, that opened at `ms`.
    fn name<'a>(hints: &'a DnsHints, pid: u32, program: Option<&str>, ms: u64) -> HintedName<'a> {
        hints.name(&opener(&process(pid), program, ms), IP)
    }

    #[test]
    fn a_program_is_told_by_its_path_whose_case_counts_except_on_windows() {
        assert_ne!(program_key("/apps/browser"), program_key("/apps/other"));
        let long = format!("/{}/Browser", "Directory".repeat(20));
        assert_eq!(
            program_key(&long) == program_key(&long.to_lowercase()),
            cfg!(windows)
        );
    }

    #[test]
    fn a_sibling_process_of_the_same_program_confirms_the_name() {
        let mut hints = DnsHints::new();
        hints.record(&process(10), BROWSER, "site.example", &[IP], at(0), 100);
        assert_eq!(
            name(&hints, 10, BROWSER, 1),
            HintedName::Process("site.example")
        );
        assert_eq!(
            name(&hints, 11, BROWSER, 1),
            HintedName::Program("site.example")
        );
        assert_eq!(name(&hints, 12, OTHER, 1), HintedName::Unknown);
        assert_eq!(
            name(&hints, 11, None, 1),
            HintedName::Unknown,
            "a connection whose program is unknown has no siblings"
        );
        assert_eq!(
            name(&hints, 11, BROWSER, 101),
            HintedName::RetainedProgram("site.example"),
            "the program may still be using the address from its cache"
        );
        let retained_ms = u64::try_from(RETENTION.as_millis()).expect("half an hour");
        assert_eq!(
            name(&hints, 11, BROWSER, 101 + retained_ms),
            HintedName::Unknown
        );
    }

    #[test]
    fn a_name_valid_at_the_opening_outranks_a_retained_one() {
        let mut hints = DnsHints::new();
        hints.record(&process(11), None, "earlier.example", &[IP], at(0), 100);
        assert_eq!(
            name(&hints, 11, BROWSER, 5_000),
            HintedName::RetainedProcess("earlier.example")
        );
        // A sibling asked just before the connection opened.
        hints.record(
            &process(10),
            BROWSER,
            "current.example",
            &[IP],
            at(4_990),
            100,
        );
        assert_eq!(
            name(&hints, 11, BROWSER, 5_000),
            HintedName::Program("current.example")
        );
        // With no program, the process's own kept name is all there is.
        assert_eq!(
            name(&hints, 11, None, 5_000),
            HintedName::RetainedProcess("earlier.example")
        );
    }

    #[test]
    fn a_long_lived_connection_keeps_the_name_it_opened_with() {
        let mut hints = DnsHints::new();
        let own = process(11);
        hints.record(&own, None, "opened-with.example", &[IP], at(0), 100);
        // Looked up again much later, after the process asked for another name at the same
        // address: what was valid at the opening decides.
        hints.record(&own, None, "asked-later.example", &[IP], at(60_000), 100);
        assert_eq!(
            name(&hints, 11, None, 50),
            HintedName::Process("opened-with.example")
        );
        assert_eq!(
            name(&hints, 11, None, 60_050),
            HintedName::Process("asked-later.example")
        );
        assert_eq!(
            name(&hints, 11, None, 30_000),
            HintedName::Unknown,
            "between the two, neither name can be told from the other"
        );
    }

    #[test]
    fn a_hint_an_earlier_process_with_the_pid_left_is_not_this_process_own() {
        let mut hints = DnsHints::new();
        hints.record(
            &process(11),
            None,
            "earlier-process.example",
            &[IP],
            at(1_000),
            100,
        );
        assert_eq!(
            hints.name(&opener(&started(11, 9_000), None, 10_000), IP),
            HintedName::Unknown
        );
        assert_eq!(
            name(&hints, 11, None, 10_000),
            HintedName::RetainedProcess("earlier-process.example"),
            "with no start time there is nothing to rule it out by"
        );
    }

    #[test]
    fn a_process_takes_the_hints_its_pid_had_before_only_from_its_program() {
        let mut hints = DnsHints::new();
        hints.record(&process(10), BROWSER, "old.example", &[IP], at(100), 10_000);
        let named = |program| hints.name(&opener(&started(10, 2_000), program, 3_000), IP);
        assert_eq!(named(BROWSER), HintedName::Program("old.example"));
        assert_eq!(named(OTHER), HintedName::Unknown);
    }

    #[test]
    fn a_shared_hint_names_only_while_it_is_valid() {
        let mut hints = DnsHints::new();
        hints.record(&NOBODY, None, "shared.example", &[IP], at(0), 100);
        assert_eq!(
            name(&hints, 11, BROWSER, 50),
            HintedName::Shared("shared.example")
        );
        assert_eq!(name(&hints, 11, BROWSER, 500), HintedName::Unknown);
        assert_eq!(
            hints.name(&opener(&NOBODY, None, 50), IP),
            HintedName::Shared("shared.example"),
            "a connection of nobody known has no hint of its own"
        );
    }

    #[test]
    fn a_hint_kept_to_its_process_names_no_sibling() {
        let mut hints = DnsHints::new();
        hints.record(&process(10), None, "private.example", &[IP], at(0), 100);
        assert_eq!(name(&hints, 11, BROWSER, 1), HintedName::Unknown);
    }

    #[test]
    fn the_process_own_hints_outrank_its_program() {
        let mut hints = DnsHints::new();
        hints.record(&process(10), BROWSER, "sibling.example", &[IP], at(0), 100);
        hints.record(&process(11), BROWSER, "own.example", &[IP], at(0), 100);
        assert_eq!(
            name(&hints, 11, BROWSER, 1),
            HintedName::Process("own.example")
        );
        // Two names of its own compete, and the program's are not asked.
        hints.record(&process(11), BROWSER, "own-too.example", &[IP], at(0), 100);
        assert_eq!(name(&hints, 11, BROWSER, 1), HintedName::Ambiguous);
    }

    #[test]
    fn of_competing_own_names_the_one_just_asked_for_is_the_likeliest() {
        let mut hints = DnsHints::new();
        let own = process(11);
        hints.record(&own, None, "earlier.example", &[IP], at(1_000), 60_000);
        hints.record(&own, None, "just-asked.example", &[IP], at(9_950), 60_000);
        assert_eq!(
            name(&hints, 11, None, 10_000),
            HintedName::Likeliest("just-asked.example")
        );
        assert_eq!(
            name(&hints, 11, None, 30_000),
            HintedName::Ambiguous,
            "long after either was asked for, there is no telling"
        );
    }

    #[test]
    fn competing_program_names_fall_back_to_the_shared_hint() {
        let mut hints = DnsHints::new();
        hints.record(&process(10), BROWSER, "first.example", &[IP], at(0), 100);
        hints.record(&process(12), BROWSER, "second.example", &[IP], at(0), 100);
        assert_eq!(name(&hints, 11, BROWSER, 1), HintedName::Unknown);
        hints.record(&NOBODY, None, "shared.example", &[IP], at(0), 100);
        assert_eq!(
            name(&hints, 11, BROWSER, 1),
            HintedName::Shared("shared.example")
        );
        hints.record(&NOBODY, None, "shared-too.example", &[IP], at(0), 100);
        assert_eq!(name(&hints, 11, BROWSER, 1), HintedName::SharedAmbiguous);
        // The process's own hint, arriving late, still decides.
        hints.record(&process(11), None, "own.example", &[IP], at(1), 100);
        assert_eq!(
            name(&hints, 11, BROWSER, 1),
            HintedName::Process("own.example")
        );
    }
}
