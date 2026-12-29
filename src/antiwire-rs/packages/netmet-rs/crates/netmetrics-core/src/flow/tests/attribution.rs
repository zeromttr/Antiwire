use super::*;
use crate::{AttributionCounters, ProcessTable};

/// Makes `table` count what it does from now on in counters of its own, which it returns,
/// so no other test's counts mix in. Unlike `FlowTable::counting_into`, for the crates built
/// on this one, it can start counting partway through a test.
fn counted(table: &mut FlowTable) -> &'static AttributionCounters {
    let counters = Box::leak(Box::default());
    table.counters = counters;
    counters
}

/// A process that ran `executable`, which is a path or a bare name.
fn program(executable: &str, name: &str, start_ts: u64) -> ProcessIdentity {
    ProcessIdentity {
        executable: executable.to_owned(),
        name: name.to_owned(),
        start_ts,
        replaced: false,
        start_key: 0,
    }
}

/// `pid`'s process, named by its path.
fn running(pid: u32, identity: &ProcessIdentity) -> Owner {
    Owner::Process(ProcessInfo {
        pid,
        identity: identity.clone(),
    })
}

/// `pid`, with nothing else known of its process.
fn pid_only(pid: u32) -> Owner {
    Owner::Partial {
        pid,
        name: None,
        start_ts: 0,
    }
}

/// Names `pid`'s flows in `table` again, for a process table that holds `process` as
/// `pid`'s process, or nothing.
fn update(table: &mut FlowTable, pid: u32, process: Option<&ProcessIdentity>) -> Vec<FlowRecord> {
    let mut processes = ProcessTable::new(4);
    if let Some(identity) = process {
        processes.start(ProcessInfo {
            pid,
            identity: identity.clone(),
        });
    }
    table.update_process(pid, &processes)
}

fn owner(table: &FlowTable, key: FlowKey) -> Owner {
    table.get(&key).expect("flow").meta.owner
}

/// Clocks disagree by up to a second, so only a process created over a second after a flow
/// opened is a later holder of the PID.
#[test]
fn a_new_flow_does_not_take_a_process_created_over_a_second_after_it_opened() {
    let mut table = FlowTable::new(4);
    let later = program("/bin/later", "later", 1_101);
    let processes = table_of(&[&later]);
    let process_at = |opened| processes.at(42, opened);
    let unknown = UnknownCause::NoSource;
    table.open(key(1), 42, process_at, unknown, None, moment(100));
    assert_eq!(owner(&table, key(1)), pid_only(42));
    // Inferred opens from bytes take the same path.
    table.add_attributed_bytes_ref(key(2), 42, process_at, unknown, moment(100), None);
    assert_eq!(owner(&table, key(2)), pid_only(42));

    table.open(key(3), 42, process_at, unknown, None, moment(101));
    assert_eq!(owner(&table, key(3)), running(42, &later));
}

/// A flow with no PID is owned by no one, for the reason the caller gives, and the first
/// event that names a PID gives it one.
#[test]
fn a_flow_with_no_pid_is_unknown_for_the_reason_given() {
    let mut table = FlowTable::new(2);
    let fallback = UnknownCause::FallbackMode;
    table.open(key(1), 0, |_| None, fallback, None, moment(10));
    assert_eq!(owner(&table, key(1)), Owner::Unknown(fallback));
    let unchanged = table.open(
        key(1),
        0,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(11),
    );
    assert!(!unchanged.attribution_changed);
    assert_eq!(owner(&table, key(1)), Owner::Unknown(fallback));
    let named = table.add_attributed_bytes_ref(key(1), 42, |_| None, fallback, moment(12), None);
    assert!(named.attribution_changed);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

#[test]
fn process_identity_can_arrive_after_flow_open() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let identity = program("/bin/example", "example", 5);
    let updated = update(&mut table, 42, Some(&identity));
    assert_eq!(
        updated,
        [FlowRecord {
            key: key(1),
            meta: table.get(&key(1)).expect("flow").meta,
        }]
    );
    assert_eq!(owner(&table, key(1)), running(42, &identity));
}

/// A process known only in part is named better by its name, then its start time, then its
/// path, and never worse.
#[test]
fn a_partly_known_owner_takes_a_name_a_start_and_a_path_in_turn() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let steps = [
        (program("example", "", 0), Some("example"), 0),
        (program("example", "example", 5), Some("example"), 5),
        (program("", "", 0), Some("example"), 5),
    ];
    for (process, name, start_ts) in steps {
        update(&mut table, 42, Some(&process));
        let expected = Owner::Partial {
            pid: 42,
            name: name.map(str::to_owned),
            start_ts,
        };
        assert_eq!(owner(&table, key(1)), expected, "{process:?}");
    }
    let full = program("/bin/example", "example", 5);
    let counters = counted(&mut table);
    assert_eq!(update(&mut table, 42, Some(&full)).len(), 1);
    assert_eq!(counters.snapshot().partial_filled, 1);
    for worse in [Some(program("example", "example", 5)), None] {
        assert_eq!(update(&mut table, 42, worse.as_ref()), []);
    }
    assert_eq!(owner(&table, key(1)), running(42, &full));
}

#[test]
fn manifest_identity_enriches_a_basename_with_unknown_creation_time() {
    let mut table = FlowTable::new(2);
    let unknown = UnknownCause::NoSource;
    let bare = program("example", "example", 0);
    table.open(key(1), 42, |_| Some(&bare), unknown, None, moment(10));
    let full = program("/bin/example", "example", 5);
    assert_eq!(update(&mut table, 42, Some(&full)).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &full));
    assert!(
        update(&mut table, 42, Some(&bare)).is_empty(),
        "late incomplete evidence must not downgrade it"
    );
    let later = ProcessIdentity {
        start_ts: 1_005,
        ..full.clone()
    };
    table.open(key(2), 43, |_| Some(&bare), unknown, None, moment(4));
    assert!(
        update(&mut table, 43, Some(&later)).is_empty(),
        "a process born over a second after the flow cannot own it"
    );
    assert!(
        update(&mut table, 42, Some(&full)).is_empty(),
        "another PID's process does not name the flow"
    );
}

/// The process table gives the process that had the PID when the flow opened. One with a
/// start time other than the flow's is that process, which the flow was not named for
/// because the table did not know of it yet: the flow is renamed. A process created over a
/// second after the flow opened never names it.
#[test]
fn a_flow_is_renamed_for_another_process_with_its_pid_that_ran_when_it_opened() {
    let old = program("/bin/old", "old", 5);
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| Some(&old),
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let reused = program("/bin/new", "new", 1_011);
    assert_eq!(update(&mut table, 42, Some(&reused)), []);
    assert_eq!(owner(&table, key(1)), running(42, &old));

    let current = program("/bin/new", "new", 8);
    let counters = counted(&mut table);
    assert_eq!(update(&mut table, 42, Some(&current)).len(), 1);
    assert_eq!(counters.snapshot().generation_corrected, 1);
    assert_eq!(owner(&table, key(1)), running(42, &current));
}

/// A flow keeps the path it was named with: another path for its process is an exec after
/// it opened. The same path still fills in an unknown creation time.
#[test]
fn a_named_flow_keeps_its_path_through_an_exec() {
    let mut table = FlowTable::new(2);
    let unknown = program("/bin/shell", "shell", 0);
    table.open(
        key(1),
        42,
        |_| Some(&unknown),
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let exec = ProcessIdentity {
        executable: "/bin/tool".to_owned(),
        start_ts: 5,
        ..unknown.clone()
    };
    assert_eq!(update(&mut table, 42, Some(&exec)), []);
    let known = ProcessIdentity {
        start_ts: 5,
        ..unknown
    };
    assert_eq!(update(&mut table, 42, Some(&known)).len(), 1);
    assert_eq!(update(&mut table, 42, Some(&exec)), []);
    assert_eq!(owner(&table, key(1)), running(42, &known));
}

#[test]
fn unknown_process_start_attaches_only_to_compatible_pid() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let identity = program("/bin/process", "process", 0);
    assert_eq!(update(&mut table, 43, Some(&identity)), []);
    assert_eq!(update(&mut table, 0, Some(&identity)), []);
    assert_eq!(update(&mut table, 42, Some(&identity)).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &identity));
}

#[test]
fn process_enrichment_requires_compatible_lifetime_evidence() {
    let mut table = FlowTable::new(3);
    let unknown = UnknownCause::NoSource;
    table.open(key(1), 42, |_| None, unknown, None, moment(10));
    table.open(key(2), 42, |_| None, unknown, None, moment(10));
    let compatible = program("/bin/process", "process", 5);
    assert_eq!(update(&mut table, 42, Some(&compatible)).len(), 2);

    table.open(key(3), 43, |_| None, unknown, None, moment(10));
    let too_new = program("/bin/reused", "reused", 1_011);
    assert_eq!(update(&mut table, 43, Some(&too_new)), []);
    assert_eq!(owner(&table, key(3)), pid_only(43));
}

#[test]
fn attributed_bytes_create_flow_with_pid() {
    let mut table = FlowTable::new(2);
    let outcome = table.add_attributed_bytes_ref(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        moment(10),
        None,
    );

    assert!(outcome.inserted);
    assert_eq!(outcome.key, key(1));
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

#[test]
fn attributed_bytes_upgrade_inferred_flow() {
    let mut table = FlowTable::new(2);
    table.add_bytes(key(1), moment(10));
    let outcome = table.add_attributed_bytes_ref(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        moment(11),
        None,
    );

    assert!(!outcome.inserted);
    assert!(outcome.attribution_changed);
    assert_eq!(outcome.key, key(1));
    let flow = table.get(&key(1)).expect("flow");
    assert_eq!(flow.meta.owner, pid_only(42));
    assert_eq!(flow.meta.opened, moment(10));
    assert_eq!(table.entries.len(), 1);
}

#[test]
fn repeated_borrowed_attribution_reuses_identity_storage() {
    let identity = program("/bin/high-rate-process", "high-rate-process", 1);
    let stored = |table: &FlowTable| match &table.entries[&key(1)].meta.owner {
        Owner::Process(process) => process.identity.executable.as_ptr(),
        other => panic!("{other:?}"),
    };
    let unknown = UnknownCause::NoSource;
    // Without a cookie, and with one that matches the stored cookie.
    for socket in [None, Some(cookie(7))] {
        let mut table = FlowTable::new(2);
        table.open(key(1), 42, |_| Some(&identity), unknown, socket, moment(1));
        let original = stored(&table);
        for timestamp in 2..10_000 {
            table.add_attributed_bytes_ref(
                key(1),
                42,
                |_| Some(&identity),
                unknown,
                moment(timestamp),
                socket,
            );
        }
        assert_eq!(original, stored(&table));
    }
}

#[test]
fn zero_pid_never_downgrades_existing_attribution() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let outcome = table.open(
        key(1),
        0,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(11),
    );

    assert!(!outcome.attribution_changed);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// On Windows the System process, PID 4, is the kernel, which sends for others: a flow
/// first owned by it takes the first user owner that follows, and keeps that one, which a
/// process start can still name by its path (#27). Elsewhere PID 4 is a process like any
/// other.
#[test]
fn a_flow_first_owned_by_the_kernel_takes_a_later_user_owner_once() {
    let process = |name: &str| program(&format!(r"C:\apps\{name}.exe"), &format!("{name}.exe"), 5);
    let (system, user, later) = (process("System"), process("browser"), process("other"));
    let unknown = UnknownCause::NoSource;
    let mut table = FlowTable::new(2);
    table.open(key(1), 4, |_| Some(&system), unknown, None, moment(10));
    table.add_attributed_bytes_ref(key(1), 0, |_| None, unknown, moment(11), None);
    let first = if cfg!(windows) {
        Owner::Kernel
    } else {
        running(4, &system)
    };
    assert_eq!(
        owner(&table, key(1)),
        first,
        "bytes with no owner change nothing"
    );
    let upgrade =
        table.add_attributed_bytes_ref(key(1), 42, |_| Some(&user), unknown, moment(11), None);
    assert_eq!(upgrade.attribution_changed, cfg!(windows));
    table.add_attributed_bytes_ref(key(1), 4, |_| Some(&system), unknown, moment(12), None);
    table.add_attributed_bytes_ref(key(1), 43, |_| Some(&later), unknown, moment(13), None);
    let expected = if cfg!(windows) {
        running(42, &user)
    } else {
        running(4, &system)
    };
    assert_eq!(owner(&table, key(1)), expected);

    table.open(key(2), 4, |_| Some(&system), unknown, None, moment(20));
    assert_eq!(table.adopt_pid_if_present(key(2), 42, None), cfg!(windows));
    let expected = if cfg!(windows) {
        pid_only(42)
    } else {
        running(4, &system)
    };
    assert_eq!(owner(&table, key(2)), expected);
    let named = update(&mut table, 42, Some(&user));
    assert_eq!(named.len(), usize::from(cfg!(windows)));
    if cfg!(windows) {
        assert_eq!(owner(&table, key(2)), running(42, &user));
    }
}

/// A flow named for an earlier process with its PID takes the process that had the PID when
/// it opened, even when that one is known only in part.
#[test]
fn a_flow_named_for_another_generation_takes_the_right_one_known_in_part() {
    let mut table = FlowTable::new(2);
    let unknown = UnknownCause::NoSource;
    let old = program("/bin/old", "old", 100);
    table.open(key(1), 42, |_| Some(&old), unknown, None, moment(900));
    let short = program("short", "short", 850);
    assert_eq!(update(&mut table, 42, Some(&short)).len(), 1);
    let expected = Owner::Partial {
        pid: 42,
        name: Some("short".to_owned()),
        start_ts: 850,
    };
    assert_eq!(owner(&table, key(1)), expected);

    let bare_old = program("old", "old", 100);
    table.open(key(2), 43, |_| Some(&bare_old), unknown, None, moment(900));
    let nameless = program("", "", 850);
    assert_eq!(update(&mut table, 43, Some(&nameless)).len(), 1);
    let expected = Owner::Partial {
        pid: 43,
        name: None,
        start_ts: 850,
    };
    assert_eq!(owner(&table, key(2)), expected);
}

/// What is known of a flow's process stays known: a name is not blanked, a start time not
/// forgotten, `replaced` not cleared, and another spelling of the name does not replace it.
#[test]
fn what_is_known_of_a_flows_process_stays_known() {
    let mut table = FlowTable::new(4);
    let unknown = UnknownCause::NoSource;
    let started = program("", "", 5);
    table.open(key(1), 42, |_| Some(&started), unknown, None, moment(10));
    let named = program("example", "", 0);
    assert_eq!(update(&mut table, 42, Some(&named)).len(), 1);
    let expected = Owner::Partial {
        pid: 42,
        name: Some("example".to_owned()),
        start_ts: 5,
    };
    assert_eq!(owner(&table, key(1)), expected);
    let respelled = program("other", "", 5);
    assert_eq!(update(&mut table, 42, Some(&respelled)), []);

    let replaced = ProcessIdentity {
        replaced: true,
        ..program("/bin/example", "", 0)
    };
    table.open(key(2), 43, |_| Some(&replaced), unknown, None, moment(10));
    let full = program("/bin/example", "example", 5);
    assert_eq!(update(&mut table, 43, Some(&full)).len(), 1);
    let known = ProcessIdentity {
        replaced: true,
        ..full.clone()
    };
    assert_eq!(owner(&table, key(2)), running(43, &known));
    for worse in [
        full,
        program("/bin/example", "", 5),
        program("/bin/example", "exampl", 5),
    ] {
        assert_eq!(update(&mut table, 43, Some(&worse)), [], "{worse:?}");
    }
    assert_eq!(owner(&table, key(2)), running(43, &known));
    // A path with no start time or name, as Linux and Windows' classic events can give,
    // keeps what the flow knew of its process.
    let bare = program("example", "example", 5);
    table.open(key(3), 44, |_| Some(&bare), unknown, None, moment(10));
    let pathed = program("/bin/example", "", 0);
    assert_eq!(update(&mut table, 44, Some(&pathed)).len(), 1);
    let whole = program("/bin/example", "example", 5);
    assert_eq!(owner(&table, key(3)), running(44, &whole));

    // A process named by its path learns its start time and name from the same process
    // known only by name.
    table.open(key(4), 45, |_| Some(&pathed), unknown, None, moment(10));
    assert_eq!(update(&mut table, 45, Some(&bare)).len(), 1);
    assert_eq!(owner(&table, key(4)), running(45, &whole));
}

/// A process's short name is its name, or else the file name of its program.
#[test]
fn a_process_is_known_by_its_name_or_its_programs_file_name() {
    assert_eq!(program("/usr/bin/curl", "", 0).short_name(), Some("curl"));
    assert_eq!(program(r"C:\t\h.exe", "", 0).short_name(), Some("h.exe"));
    assert_eq!(program("/usr/bin/curl", "c", 0).short_name(), Some("c"));
    assert_eq!(program("/usr/bin/", "", 0).short_name(), None);
    assert_eq!(program("", "", 0).short_name(), None);
}

/// A process converts to the owner a flow would take for it.
#[test]
fn a_process_converts_to_the_owner_a_flow_takes_for_it() {
    let info = |pid, identity: ProcessIdentity| ProcessInfo { pid, identity };
    let full = program("/bin/example", "example", 5);
    assert_eq!(Owner::from(info(42, full.clone())), running(42, &full));
    let bare = Owner::Partial {
        pid: 42,
        name: Some("example".to_owned()),
        start_ts: 5,
    };
    assert_eq!(Owner::from(info(42, program("example", "", 5))), bare);
    assert_eq!(
        Owner::from(info(0, full.clone())),
        Owner::Unknown(UnknownCause::NoSource)
    );
    let system = Owner::from(info(
        crate::WINDOWS_SYSTEM_PID,
        program("System", "System", 1),
    ));
    if cfg!(windows) {
        assert_eq!(system, Owner::Kernel);
    } else {
        assert_eq!(system.pid(), Some(crate::WINDOWS_SYSTEM_PID));
    }
}

/// A flow whose owner no source named learns why when a later event says, and keeps the
/// first reason it was given.
#[test]
fn an_unnamed_flow_learns_why_it_has_no_owner() {
    let mut table = FlowTable::new(2);
    let outside = UnknownCause::OutsideNamespace;
    table.open(
        key(1),
        0,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    let learnt = table.add_attributed_bytes_ref(key(1), 0, |_| None, outside, moment(11), None);
    assert!(learnt.attribution_changed);
    assert_eq!(owner(&table, key(1)), Owner::Unknown(outside));
    for later in [UnknownCause::NoSource, UnknownCause::FallbackMode] {
        let kept = table.add_attributed_bytes_ref(key(1), 0, |_| None, later, moment(12), None);
        assert!(!kept.attribution_changed, "{later:?}");
    }
    assert_eq!(owner(&table, key(1)), Owner::Unknown(outside));
    table.add_attributed_bytes_ref(key(1), 42, |_| None, outside, moment(13), None);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// A flow given the start key of the process that opened it is named afresh for that
/// process, keeps the first key it is given, and from then on is named for its key alone:
/// not for the time by the events of its connection, and not for another process by a
/// later key. A key of another PID's process names nothing.
#[test]
fn a_flow_with_a_start_key_is_named_for_it_alone() {
    let mut table = FlowTable::new(2);
    let unknown = UnknownCause::NoSource;
    let earlier = ProcessIdentity {
        start_key: 7,
        ..program("/bin/earlier", "earlier", 1_000)
    };
    let later = ProcessIdentity {
        start_key: 8,
        ..program("/bin/later", "later", 1_501)
    };
    let mut processes = ProcessTable::new(4);
    for identity in [&earlier, &later] {
        processes.start(ProcessInfo {
            pid: 42,
            identity: identity.clone(),
        });
    }
    table.open(key(1), 42, |_| Some(&earlier), unknown, None, moment(1_500));
    assert_eq!(owner(&table, key(1)), running(42, &earlier));
    assert!(!table.name_by_start_key(key(1), 43, 8, &processes));
    assert!(table.name_by_start_key(key(1), 42, 8, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &later));
    assert_eq!(table.start_key(&key(1)), 8);
    assert!(!table.name_by_start_key(key(1), 42, 7, &processes));
    assert!(!table.name_by_start_key(key(2), 42, 8, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &later));

    let reopened = table.open(key(1), 42, |_| Some(&earlier), unknown, None, moment(1_500));
    assert!(!reopened.attribution_changed);
    let bytes = table.add_attributed_bytes_ref(
        key(1),
        42,
        |_| Some(&earlier),
        unknown,
        moment(1_600),
        None,
    );
    assert!(!bytes.attribution_changed);
    assert!(!table.adopt_pid_if_present(key(1), 42, Some(&earlier)));
    assert_eq!(table.update_process(42, &processes), []);
    assert_eq!(owner(&table, key(1)), running(42, &later));
}

/// A flow named for a process by the time, while the table knew no key of its PID, is named
/// for no process once the table holds the PID's processes with other keys only.
#[test]
fn a_keyed_flow_named_by_the_time_is_unnamed_when_its_key_is_proved_another() {
    let mut table = FlowTable::new(2);
    let earlier = program("/bin/earlier", "earlier", 1_000);
    let mut processes = ProcessTable::new(4);
    processes.start(ProcessInfo {
        pid: 42,
        identity: earlier.clone(),
    });
    table.open(
        key(1),
        42,
        |_| Some(&earlier),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 8, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &earlier));
    processes.start(ProcessInfo {
        pid: 42,
        identity: ProcessIdentity {
            start_key: 7,
            ..earlier
        },
    });
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// A keyed flow named for a process by the time is not unnamed while a process of its PID
/// known without a key may be the one with its key (a start lost, the image announced): the
/// time names it among those.
#[test]
fn a_keyed_flow_named_by_the_time_keeps_a_keyless_process_that_may_be_its_own() {
    let mut table = FlowTable::new(2);
    let earlier = program("/bin/earlier", "earlier", 1_000);
    let later = program("/bin/later", "later", 1_400);
    let mut processes = ProcessTable::new(4);
    for identity in [&earlier, &later] {
        processes.start(ProcessInfo {
            pid: 42,
            identity: identity.clone(),
        });
    }
    table.open(
        key(1),
        42,
        |_| Some(&later),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 8, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &later));
    // The earlier process's late stop gives it its key.
    let stop = ProcessIdentity {
        start_key: 7,
        ..earlier
    };
    processes.stopped_with_identity(42, moment(1_300), Some(stop));
    assert_eq!(table.update_process(42, &processes).len(), 0);
    assert_eq!(owner(&table, key(1)), running(42, &later));
}

/// A keyed flow named for one process by the time is named for the process with its key
/// when that start arrives, even when its creation time, by another clock, is too far
/// after the flow's open to name it: then for its PID alone, never for the other.
#[test]
fn a_keyed_flow_named_for_another_process_is_renamed_by_its_key() {
    let mut table = FlowTable::new(2);
    let earlier = program("/bin/earlier", "earlier", 1_000);
    let mut processes = ProcessTable::new(4);
    processes.start(ProcessInfo {
        pid: 42,
        identity: earlier.clone(),
    });
    table.open(
        key(1),
        42,
        |_| Some(&earlier),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    table.name_by_start_key(key(1), 42, 8, &processes);
    processes.start(ProcessInfo {
        pid: 42,
        identity: ProcessIdentity {
            start_key: 8,
            ..program("/bin/later", "later", 2_600)
        },
    });
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// A process table that holds, for PID 42, each of `starts` in turn.
fn table_of(starts: &[&ProcessIdentity]) -> ProcessTable {
    let mut processes = ProcessTable::new(4);
    for identity in starts {
        processes.start(ProcessInfo {
            pid: 42,
            identity: (*identity).clone(),
        });
    }
    processes
}

/// `identity` with the start key `start_key`.
fn with_key(identity: &ProcessIdentity, start_key: u64) -> ProcessIdentity {
    ProcessIdentity {
        start_key,
        ..identity.clone()
    }
}

/// A keyed flow takes what the table holds of the process with its key, even another path
/// for the creation time it was named for: keys exist only on Windows, where no exec
/// replaces a program, so the path is the table's to correct.
#[test]
fn a_keyed_flow_takes_the_tables_account_of_its_process() {
    let mut table = FlowTable::new(2);
    let first = program("/bin/first", "first", 1_000);
    let mut processes = table_of(&[&first]);
    table.open(
        key(1),
        42,
        |_| Some(&first),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 7, &processes));
    let keyed = with_key(&program("/bin/second", "second", 1_000), 7);
    processes.start(ProcessInfo {
        pid: 42,
        identity: keyed.clone(),
    });
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &keyed));
}

/// A keyed flow of a PID whose processes the table holds with other keys only is named for
/// none of them, however the time named it.
#[test]
fn a_keyed_flow_is_named_for_no_process_of_another_key() {
    let mut table = FlowTable::new(2);
    let other = with_key(&program("/bin/other", "other", 1_000), 7);
    let processes = table_of(&[&other]);
    table.open(
        key(1),
        42,
        |_| Some(&other),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(table.name_by_start_key(key(1), 42, 9, &processes));
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// A keyed flow whose key the table cannot match is named for the process the time gives,
/// whatever it was named before: among all of the PID's processes when none has a key, and
/// among those without one when some have.
#[test]
fn a_keyed_flow_the_key_cannot_place_is_named_for_the_time_s_process() {
    let mut table = FlowTable::new(2);
    let first = program("/bin/first", "first", 1_000);
    let announced = program("/bin/announced", "announced", 1_000);
    table.open(
        key(1),
        42,
        |_| Some(&announced),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    table.name_by_start_key(key(1), 42, 9, &ProcessTable::new(4));
    let unkeyed = table_of(&[&first]);
    assert_eq!(table.update_process(42, &unkeyed).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &first));

    let later = with_key(&program("/bin/later", "later", 2_000), 7);
    let keyless = table_of(&[&first, &later]);
    table.open(
        key(2),
        42,
        |_| Some(&announced),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(table.name_by_start_key(key(2), 42, 9, &keyless));
    assert_eq!(owner(&table, key(2)), running(42, &first));
}

/// A keyed flow the time named for a process the table later shows has another key is named
/// for its PID alone, even while a process of the PID without a key remains: the time's
/// process is excluded by its key. (Before the merged rule, a start or stop kept it.)
#[test]
fn a_keyed_flow_named_for_a_process_its_key_excludes_is_unnamed() {
    let mut table = FlowTable::new(2);
    let first = program("/bin/first", "first", 1_000);
    let later = program("/bin/later", "later", 1_400);
    let mut processes = table_of(&[&first, &later]);
    table.open(
        key(1),
        42,
        |_| Some(&later),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 9, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &later));
    processes.start(ProcessInfo {
        pid: 42,
        identity: with_key(&later, 7),
    });
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

/// A keyed flow keeps its name when the table knows no process of its PID at its time at
/// all, whichever event names it again: nothing says the name is wrong.
#[test]
fn a_keyed_flow_keeps_its_name_when_the_table_knows_nothing_of_its_time() {
    let mut table = FlowTable::new(2);
    let announced = program("/bin/announced", "announced", 1_000);
    let empty = ProcessTable::new(4);
    table.open(
        key(1),
        42,
        |_| Some(&announced),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 9, &empty));
    assert_eq!(owner(&table, key(1)), running(42, &announced));
    let later = program("/bin/later", "later", 9_000);
    assert_eq!(table.update_process(42, &table_of(&[&later])), []);
    assert_eq!(owner(&table, key(1)), running(42, &announced));
}

/// A keyed flow keeps its name after the table drops its process and the PID goes to a
/// process with another key: the later process says nothing of the one that opened it.
#[test]
fn a_keyed_flow_keeps_its_name_when_its_pid_is_reused_after_its_process_is_dropped() {
    let mut table = FlowTable::new(2);
    let opener = with_key(&program("/bin/opener", "opener", 1_000), 7);
    let mut processes = table_of(&[&opener]);
    table.open(
        key(1),
        42,
        |_| Some(&opener),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(!table.name_by_start_key(key(1), 42, 7, &processes));
    processes.stopped_with_identity(42, moment(2_000), None);
    assert_eq!(processes.sweep(moment(2_000_000).at), 1);
    processes.start(ProcessInfo {
        pid: 42,
        identity: with_key(&program("/bin/reuser", "reuser", 2_000_000), 9),
    });
    assert_eq!(table.update_process(42, &processes), []);
    assert_eq!(owner(&table, key(1)), running(42, &opener));
}

/// A key of a process the table shows stopped more than the clocks can disagree before a
/// flow opened is an earlier socket's: it names no process. Within that, it names its own.
#[test]
fn a_key_of_a_process_stopped_before_the_flow_opened_names_nothing() {
    let mut table = FlowTable::new(2);
    let gone = with_key(&program("/bin/gone", "gone", 1_000), 5);
    let mut processes = table_of(&[&gone]);
    processes.stopped_with_identity(42, moment(2_000), None);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(3_001),
    );
    table.open(
        key(2),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(3_000),
    );
    assert!(!table.name_by_start_key(key(1), 42, 5, &processes));
    assert_eq!(owner(&table, key(1)), pid_only(42));
    assert!(table.name_by_start_key(key(2), 42, 5, &processes));
    assert_eq!(owner(&table, key(2)), running(42, &gone));
}

/// A keyed flow named by the time for a process the table then shows stopped long before
/// the flow opened (its successor's start lost) is named for its PID alone, on every path:
/// the table contradicts the name, though it knows no process at the flow's time. So too
/// when that process's late stop gives it another key while a keyless process remains.
#[test]
fn a_keyed_flow_loses_a_name_the_table_shows_ended_before_it_opened() {
    let previous = program("/bin/previous", "previous", 100);
    let open = |table: &mut FlowTable, at| {
        table.open(
            at,
            42,
            |_| Some(&previous),
            UnknownCause::NoSource,
            None,
            moment(1_500),
        );
    };

    let mut table = FlowTable::new(4);
    let mut processes = table_of(&[&previous]);
    open(&mut table, key(1));
    assert!(!table.name_by_start_key(key(1), 42, 9, &processes));
    assert_eq!(owner(&table, key(1)), running(42, &previous));
    processes.stopped_with_identity(42, moment(300), None);
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), pid_only(42));
    open(&mut table, key(2));
    assert!(table.name_by_start_key(key(2), 42, 9, &processes));
    assert_eq!(owner(&table, key(2)), pid_only(42));

    let mut table = FlowTable::new(4);
    let older = program("/bin/older", "older", 50);
    let mut processes = table_of(&[&older, &previous]);
    open(&mut table, key(3));
    table.name_by_start_key(key(3), 42, 9, &processes);
    processes.stopped_with_identity(42, moment(300), Some(with_key(&previous, 7)));
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(3)), pid_only(42));
}

/// A keyed flow is named for no process when the table holds the PID's processes with other
/// keys only, even one the table knows nothing of at the flow's time; and a key whose
/// process the table shows stopped before the flow opened strips the name the time gave.
/// Only the first half needs `name_for_key` to keep a name for an unmatched key alone: the
/// second's key is matched, and its process held.
#[test]
fn a_matched_key_names_the_flow_though_the_table_knows_nothing_of_its_time() {
    let mut table = FlowTable::new(4);
    let announced = program("/bin/announced", "announced", 1_000);
    let next = with_key(&program("/bin/next", "next", 9_000), 7);
    let processes = table_of(&[&next]);
    table.open(
        key(1),
        42,
        |_| Some(&announced),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(table.name_by_start_key(key(1), 42, 9, &processes));
    assert_eq!(owner(&table, key(1)), pid_only(42));

    let gone = with_key(&program("/bin/gone", "gone", 1_000), 5);
    let mut processes = table_of(&[&gone]);
    table.open(
        key(2),
        42,
        |_| Some(&gone),
        UnknownCause::NoSource,
        None,
        moment(3_001),
    );
    processes.stopped_with_identity(42, moment(2_000), None);
    assert!(table.name_by_start_key(key(2), 42, 5, &processes));
    assert_eq!(owner(&table, key(2)), pid_only(42));
}

/// A key whose process started more than a second after the flow opened names the flow
/// with its PID alone, and that is not counted as corrected: no other process was named.
#[test]
fn a_key_of_a_process_started_after_the_flow_strips_its_name_uncounted() {
    let mut table = FlowTable::new(4);
    let counters = counted(&mut table);
    let earlier = program("/bin/earlier", "earlier", 1_000);
    let later = with_key(&program("/bin/later", "later", 3_000), 8);
    let processes = table_of(&[&earlier, &later]);
    table.open(
        key(1),
        42,
        |_| Some(&earlier),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(table.name_by_start_key(key(1), 42, 8, &processes));
    assert_eq!(owner(&table, key(1)), pid_only(42));
    assert_eq!(counters.snapshot().generation_corrected, 0);
}

/// A keyed flow renamed by its key for another process than the time named, by creation
/// time, is counted as corrected, whichever path renames it.
#[test]
fn a_keyed_rename_to_another_process_is_counted_as_corrected() {
    let earlier = program("/bin/earlier", "earlier", 1_000);
    let later = with_key(&program("/bin/later", "later", 1_499), 8);
    let mut table = FlowTable::new(4);
    let counters = counted(&mut table);
    let corrected = || counters.snapshot().generation_corrected;
    let mut processes = table_of(&[&earlier]);
    table.open(
        key(1),
        42,
        |_| Some(&earlier),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    table.name_by_start_key(key(1), 42, 8, &processes);
    processes.start(ProcessInfo {
        pid: 42,
        identity: later.clone(),
    });
    assert_eq!(corrected(), 0);
    assert_eq!(table.update_process(42, &processes).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &later));
    assert_eq!(corrected(), 1, "on a start");

    table.open(
        key(2),
        42,
        |_| Some(&earlier),
        UnknownCause::NoSource,
        None,
        moment(1_500),
    );
    assert!(table.name_by_start_key(key(2), 42, 8, &processes));
    assert_eq!(corrected(), 2, "on a key");
}
