use super::*;

/// A process that ran `executable`, which is a path or a bare name.
fn program(executable: &str, name: &str, start_ts: u64) -> ProcessIdentity {
    ProcessIdentity {
        executable: executable.to_owned(),
        name: name.to_owned(),
        start_ts,
        replaced: false,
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

fn owner(table: &FlowTable, key: FlowKey) -> Owner {
    table.get(&key).expect("flow").meta.owner
}

/// Clocks disagree by up to a second, so only a process created over a second after a flow
/// opened is a later holder of the PID.
#[test]
fn a_new_flow_does_not_take_a_process_created_over_a_second_after_it_opened() {
    let mut table = FlowTable::new(4);
    let later = program("/bin/later", "later", 1_101);
    let unknown = UnknownCause::NoSource;
    table.open(key(1), 42, |_| Some(&later), unknown, None, 100);
    assert_eq!(owner(&table, key(1)), pid_only(42));
    // Inferred opens from bytes take the same path.
    table.add_attributed_bytes_ref(key(2), 42, |_| Some(&later), unknown, 100, None);
    assert_eq!(owner(&table, key(2)), pid_only(42));

    let earlier = ProcessIdentity {
        start_ts: 1_100,
        ..later
    };
    table.open(key(3), 42, |_| Some(&earlier), unknown, None, 100);
    assert_eq!(owner(&table, key(3)), running(42, &earlier));
}

/// A flow with no PID is owned by no one, for the reason the caller gives, and the first
/// event that names a PID gives it one.
#[test]
fn a_flow_with_no_pid_is_unknown_for_the_reason_given() {
    let mut table = FlowTable::new(2);
    let fallback = UnknownCause::FallbackMode;
    table.open(key(1), 0, |_| None, fallback, None, 10);
    assert_eq!(owner(&table, key(1)), Owner::Unknown(fallback));
    let unchanged = table.open(key(1), 0, |_| None, UnknownCause::NoSource, None, 11);
    assert!(!unchanged.attribution_changed);
    assert_eq!(owner(&table, key(1)), Owner::Unknown(fallback));
    let named = table.add_attributed_bytes_ref(key(1), 42, |_| None, fallback, 12, None);
    assert!(named.attribution_changed);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

#[test]
fn process_identity_can_arrive_after_flow_open() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    let identity = program("/bin/example", "example", 5);
    let updated = table.update_process(42, |_| Some(&identity));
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
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    let steps = [
        (program("example", "", 0), Some("example"), 0),
        (program("example", "example", 5), Some("example"), 5),
        (program("", "", 0), Some("example"), 5),
    ];
    for (process, name, start_ts) in steps {
        table.update_process(42, |_| Some(&process));
        let expected = Owner::Partial {
            pid: 42,
            name: name.map(str::to_owned),
            start_ts,
        };
        assert_eq!(owner(&table, key(1)), expected, "{process:?}");
    }
    let full = program("/bin/example", "example", 5);
    let filled = crate::ATTRIBUTION.snapshot().partial_filled;
    assert_eq!(table.update_process(42, |_| Some(&full)).len(), 1);
    assert!(crate::ATTRIBUTION.snapshot().partial_filled > filled);
    for worse in [Some(program("example", "example", 5)), None] {
        assert_eq!(table.update_process(42, |_| worse.as_ref()), []);
    }
    assert_eq!(owner(&table, key(1)), running(42, &full));
}

#[test]
fn manifest_identity_enriches_a_basename_with_unknown_creation_time() {
    let mut table = FlowTable::new(2);
    let unknown = UnknownCause::NoSource;
    let bare = program("example", "example", 0);
    table.open(key(1), 42, |_| Some(&bare), unknown, None, 10);
    let full = program("/bin/example", "example", 5);
    assert_eq!(table.update_process(42, |_| Some(&full)).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &full));
    assert!(
        table.update_process(42, |_| Some(&bare)).is_empty(),
        "late incomplete evidence must not downgrade it"
    );
    let later = ProcessIdentity {
        start_ts: 1_005,
        ..full.clone()
    };
    table.open(key(2), 43, |_| Some(&bare), unknown, None, 4);
    assert!(
        table.update_process(43, |_| Some(&later)).is_empty(),
        "a process born over a second after the flow cannot own it"
    );
    assert!(
        table.update_process(42, |_| Some(&full)).is_empty(),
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
    table.open(key(1), 42, |_| Some(&old), UnknownCause::NoSource, None, 10);
    let reused = program("/bin/new", "new", 1_011);
    assert_eq!(table.update_process(42, |_| Some(&reused)), []);
    assert_eq!(owner(&table, key(1)), running(42, &old));

    let current = program("/bin/new", "new", 8);
    let corrected = crate::ATTRIBUTION.snapshot().generation_corrected;
    assert_eq!(table.update_process(42, |_| Some(&current)).len(), 1);
    assert!(crate::ATTRIBUTION.snapshot().generation_corrected > corrected);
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
        10,
    );
    let exec = ProcessIdentity {
        executable: "/bin/tool".to_owned(),
        start_ts: 5,
        ..unknown.clone()
    };
    assert_eq!(table.update_process(42, |_| Some(&exec)), []);
    let known = ProcessIdentity {
        start_ts: 5,
        ..unknown
    };
    assert_eq!(table.update_process(42, |_| Some(&known)).len(), 1);
    assert_eq!(table.update_process(42, |_| Some(&exec)), []);
    assert_eq!(owner(&table, key(1)), running(42, &known));
}

#[test]
fn unknown_process_start_attaches_only_to_compatible_pid() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    let identity = program("/bin/process", "process", 0);
    assert_eq!(table.update_process(43, |_| Some(&identity)), []);
    assert_eq!(table.update_process(0, |_| Some(&identity)), []);
    assert_eq!(table.update_process(42, |_| Some(&identity)).len(), 1);
    assert_eq!(owner(&table, key(1)), running(42, &identity));
}

#[test]
fn process_enrichment_requires_compatible_lifetime_evidence() {
    let mut table = FlowTable::new(3);
    let unknown = UnknownCause::NoSource;
    table.open(key(1), 42, |_| None, unknown, None, 10);
    table.open(key(2), 42, |_| None, unknown, None, 10);
    let compatible = program("/bin/process", "process", 5);
    assert_eq!(table.update_process(42, |_| Some(&compatible)).len(), 2);

    table.open(key(3), 43, |_| None, unknown, None, 10);
    let too_new = program("/bin/reused", "reused", 1_011);
    assert_eq!(table.update_process(43, |_| Some(&too_new)), []);
    assert_eq!(owner(&table, key(3)), pid_only(43));
}

#[test]
fn attributed_bytes_create_flow_with_pid() {
    let mut table = FlowTable::new(2);
    let outcome =
        table.add_attributed_bytes_ref(key(1), 42, |_| None, UnknownCause::NoSource, 10, None);

    assert!(outcome.inserted);
    assert_eq!(outcome.key, key(1));
    assert_eq!(owner(&table, key(1)), pid_only(42));
}

#[test]
fn attributed_bytes_upgrade_inferred_flow() {
    let mut table = FlowTable::new(2);
    table.add_bytes(key(1), 10);
    let reversed = key(1).reverse();
    let outcome =
        table.add_attributed_bytes_ref(reversed, 42, |_| None, UnknownCause::NoSource, 11, None);

    assert!(!outcome.inserted);
    assert!(outcome.attribution_changed);
    assert_eq!(outcome.key, key(1));
    let flow = table.get(&key(1)).expect("flow");
    assert_eq!(flow.meta.owner, pid_only(42));
    assert_eq!(flow.meta.open_ts, 10);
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
        table.open(key(1), 42, |_| Some(&identity), unknown, socket, 1);
        let original = stored(&table);
        for timestamp in 2..10_000 {
            table.add_attributed_bytes_ref(
                key(1),
                42,
                |_| Some(&identity),
                unknown,
                timestamp,
                socket,
            );
        }
        assert_eq!(original, stored(&table));
    }
}

#[test]
fn zero_pid_never_downgrades_existing_attribution() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    let outcome = table.open(key(1), 0, |_| None, UnknownCause::NoSource, None, 11);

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
    table.open(key(1), 4, |_| Some(&system), unknown, None, 10);
    table.add_attributed_bytes_ref(key(1), 0, |_| None, unknown, 11, None);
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
    let upgrade = table.add_attributed_bytes_ref(key(1), 42, |_| Some(&user), unknown, 11, None);
    assert_eq!(upgrade.attribution_changed, cfg!(windows));
    table.add_attributed_bytes_ref(key(1), 4, |_| Some(&system), unknown, 12, None);
    table.add_attributed_bytes_ref(key(1), 43, |_| Some(&later), unknown, 13, None);
    let expected = if cfg!(windows) {
        running(42, &user)
    } else {
        running(4, &system)
    };
    assert_eq!(owner(&table, key(1)), expected);

    table.open(key(2), 4, |_| Some(&system), unknown, None, 20);
    assert_eq!(table.adopt_pid_if_present(key(2), 42, None), cfg!(windows));
    let expected = if cfg!(windows) {
        pid_only(42)
    } else {
        running(4, &system)
    };
    assert_eq!(owner(&table, key(2)), expected);
    let named = table.update_process(42, |_| Some(&user));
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
    table.open(key(1), 42, |_| Some(&old), unknown, None, 900);
    let short = program("short", "short", 850);
    assert_eq!(table.update_process(42, |_| Some(&short)).len(), 1);
    let expected = Owner::Partial {
        pid: 42,
        name: Some("short".to_owned()),
        start_ts: 850,
    };
    assert_eq!(owner(&table, key(1)), expected);

    let bare_old = program("old", "old", 100);
    table.open(key(2), 43, |_| Some(&bare_old), unknown, None, 900);
    let nameless = program("", "", 850);
    assert_eq!(table.update_process(43, |_| Some(&nameless)).len(), 1);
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
    table.open(key(1), 42, |_| Some(&started), unknown, None, 10);
    let named = program("example", "", 0);
    assert_eq!(table.update_process(42, |_| Some(&named)).len(), 1);
    let expected = Owner::Partial {
        pid: 42,
        name: Some("example".to_owned()),
        start_ts: 5,
    };
    assert_eq!(owner(&table, key(1)), expected);
    let respelled = program("other", "", 5);
    assert_eq!(table.update_process(42, |_| Some(&respelled)), []);

    let replaced = ProcessIdentity {
        replaced: true,
        ..program("/bin/example", "", 0)
    };
    table.open(key(2), 43, |_| Some(&replaced), unknown, None, 10);
    let full = program("/bin/example", "example", 5);
    assert_eq!(table.update_process(43, |_| Some(&full)).len(), 1);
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
        assert_eq!(table.update_process(43, |_| Some(&worse)), [], "{worse:?}");
    }
    assert_eq!(owner(&table, key(2)), running(43, &known));
    // A path with no start time or name, as Linux and Windows' classic events can give,
    // keeps what the flow knew of its process.
    let bare = program("example", "example", 5);
    table.open(key(3), 44, |_| Some(&bare), unknown, None, 10);
    let pathed = program("/bin/example", "", 0);
    assert_eq!(table.update_process(44, |_| Some(&pathed)).len(), 1);
    let whole = program("/bin/example", "example", 5);
    assert_eq!(owner(&table, key(3)), running(44, &whole));

    // A process named by its path learns its start time and name from the same process
    // known only by name.
    table.open(key(4), 45, |_| Some(&pathed), unknown, None, 10);
    assert_eq!(table.update_process(45, |_| Some(&bare)).len(), 1);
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
    table.open(key(1), 0, |_| None, UnknownCause::NoSource, None, 10);
    let learnt = table.add_attributed_bytes_ref(key(1), 0, |_| None, outside, 11, None);
    assert!(learnt.attribution_changed);
    assert_eq!(owner(&table, key(1)), Owner::Unknown(outside));
    for later in [UnknownCause::NoSource, UnknownCause::FallbackMode] {
        let kept = table.add_attributed_bytes_ref(key(1), 0, |_| None, later, 12, None);
        assert!(!kept.attribution_changed, "{later:?}");
    }
    assert_eq!(owner(&table, key(1)), Owner::Unknown(outside));
    table.add_attributed_bytes_ref(key(1), 42, |_| None, outside, 13, None);
    assert_eq!(owner(&table, key(1)), pid_only(42));
}
