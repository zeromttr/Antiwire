//! What a system clock that is set while the collector runs changes: the dates, and nothing
//! else.

use super::*;

/// When the clock is set, in milliseconds into each script.
const SET_AT: u64 = 4_000_000;

/// What the clock is set by, in milliseconds: not at all, forward, and back by what a time
/// service corrects and by an hour.
const STEPS: [i64; 6] = [0, 1_613, 3_600_000, -1_146, -2_349, -3_600_000];

/// The date a clock set by `step` gives the moment `ms`.
fn date(step: i64, ms: u64) -> u64 {
    if ms < SET_AT {
        ms
    } else {
        ms.checked_add_signed(step).expect("a date after 1970")
    }
}

fn set_identity(step: i64, identity: &mut ProcessIdentity) {
    identity.start_ts = date(step, identity.start_ts);
}

fn set_meta(step: i64, meta: &mut FlowMeta) {
    meta.opened.unix_ms = date(step, meta.opened.unix_ms);
    set_owner(step, &mut meta.owner);
}

fn set_owner(step: i64, owner: &mut Owner) {
    if let Owner::Process(process) = owner {
        set_identity(step, &mut process.identity);
    }
}

/// `event`, as a source dates it when the clock is set by `step` at [`SET_AT`].
fn sourced(step: i64, mut event: BackendEvent) -> BackendEvent {
    let set = |time: &mut Timestamp| time.unix_ms = date(step, time.unix_ms);
    match &mut event {
        BackendEvent::Opened { timestamp, .. } | BackendEvent::Bytes { timestamp, .. } => {
            set(timestamp);
        }
        BackendEvent::DnsQuery(query) => set(&mut query.timestamp),
        BackendEvent::ProcessStarted { process, seen } => {
            set(seen);
            set_identity(step, &mut process.identity);
        }
        BackendEvent::ProcessStopped {
            stopped, identity, ..
        } => {
            set(stopped);
            if let Some(identity) = identity {
                set_identity(step, identity);
            }
        }
        BackendEvent::OwnerKeyed { .. }
        | BackendEvent::UdpBound { .. }
        | BackendEvent::UdpClosed(_)
        | BackendEvent::Closed { .. }
        | BackendEvent::StartKeys { .. }
        | BackendEvent::ProcessEventsReached { .. } => {}
        other => panic!("no script has {other:?}"),
    }
    event
}

/// What the collector publishes with the clock set by `step` where it published `event`
/// with a clock nothing set.
fn published(step: i64, mut event: FlowEvent) -> FlowEvent {
    let set = |time: &mut Timestamp| time.unix_ms = date(step, time.unix_ms);
    match &mut event {
        FlowEvent::Opened(_, meta) | FlowEvent::Closed(_, meta) => set_meta(step, meta),
        FlowEvent::DnsQuery(query) => {
            set(&mut query.timestamp);
            set_owner(step, &mut query.requester);
        }
        FlowEvent::ProcessStarted { process, seen } => {
            set(seen);
            set_identity(step, &mut process.identity);
        }
        FlowEvent::ProcessStopped { stopped, .. } => set(stopped),
        FlowEvent::Bytes(..) => {}
        other => panic!("no script publishes {other:?}"),
    }
    event
}

/// `pid`'s process, created at `created`, found running at `seen`.
fn found(pid: u32, identity: ProcessIdentity, seen: u64) -> BackendEvent {
    BackendEvent::ProcessStarted {
        process: ProcessInfo { pid, identity },
        seen: moment(seen),
    }
}

fn owner_keyed(key: FlowKey, start_key: u64, ms: u64) -> BackendEvent {
    BackendEvent::OwnerKeyed {
        key,
        pid: 42,
        start_key,
        at: moment(ms).at,
    }
}

/// Whether the source gives start keys, said before all else.
fn keys_expected(start_key: u64) -> Step {
    Event(
        0,
        BackendEvent::StartKeys {
            expected: start_key != 0,
        },
    )
}

/// Every script, each with what it is of, the processes known by the start key `start_key`
/// or, for zero, by none. In all of them every flow and question is named, and every flow
/// closes, while nothing sets the clock.
fn scripts(start_key: u64) -> Vec<(String, Vec<Step>)> {
    let mut scripts = opened_after(start_key);
    scripts.extend(open_across(start_key));
    scripts
}

/// Those of a connection opened after the clock is set.
fn opened_after(start_key: u64) -> Vec<(String, Vec<Step>)> {
    let tcp = test_key(false, 52_000);
    let of = |created| keyed(created, start_key);
    let mut scripts = Vec::new();
    for after in [500, 1_500, 3_000] {
        let created = SET_AT + after;
        let open = opened_keyed(tcp, created + 10, start_key);
        let start = started(42, of(created));
        scripts.push((
            format!(
                "a program started {after} ms after, whose connection closes before its start comes"
            ),
            vec![
                keys_expected(start_key),
                Event(SET_AT, reached(SET_AT - 1)),
                Event(created + 10, open.clone()),
                Event(created + 40, closed(tcp, 42, created + 40)),
                Event(created + 150, start.clone()),
                Event(created + 151, reached(created + 1)),
                Timer(created + 400),
            ],
        ));
        scripts.push((
            format!("a program started {after} ms after, whose connection stays open"),
            vec![
                keys_expected(start_key),
                Event(SET_AT, reached(SET_AT - 1)),
                Event(created + 10, open),
                Event(created + 150, start),
                Event(created + 5_000, closed(tcp, 42, created + 5_000)),
            ],
        ));
        scripts.push((
            format!("a program started just before, that connects {after} ms after"),
            vec![
                Event(SET_AT - 90, started(42, of(SET_AT - 100))),
                Event(created, question(42, created - 1)),
                Event(created, opened_keyed(tcp, created, start_key)),
                Event(created + 1, reached(created)),
                Event(
                    created + 9_000,
                    stopped(42, created + 9_000, Some(of(SET_AT - 100))),
                ),
                Event(created + 9_001, closed(tcp, 42, created + 9_000)),
            ],
        ));
        scripts.push((
            format!("a program started long before, found running {after} ms after"),
            vec![
                Event(created, found(42, of(SET_AT - 60_000), created)),
                Event(created + 100, opened_keyed(tcp, created + 90, start_key)),
                Event(created + 101, reached(created + 100)),
                Event(created + 200, closed(tcp, 42, created + 200)),
            ],
        ));
    }
    if start_key != 0 {
        scripts.push((
            "a key learnt after the connection opened".to_owned(),
            vec![
                keys_expected(start_key),
                Event(SET_AT, reached(SET_AT - 1)),
                Event(SET_AT + 510, opened(tcp, SET_AT + 510)),
                Event(SET_AT + 530, owner_keyed(tcp, start_key, SET_AT + 510)),
                Event(SET_AT + 540, closed(tcp, 42, SET_AT + 540)),
                Event(SET_AT + 650, started(42, of(SET_AT + 500))),
                Event(SET_AT + 651, reached(SET_AT + 501)),
                Timer(SET_AT + 900),
            ],
        ));
    }
    scripts
}

/// Those of a connection, a socket or a PID in use before the clock is set and after.
fn open_across(start_key: u64) -> Vec<(String, Vec<Step>)> {
    let tcp = test_key(false, 52_000);
    let udp = FlowKey {
        protocol: Protocol::Udp,
        remote_port: 53,
        ..test_key(false, 52_001)
    };
    let of = |created| keyed(created, start_key);
    vec![
        (
            "a connection open across it, whose addresses are used again".to_owned(),
            vec![
                Event(1_000, started(42, of(1_000))),
                Event(SET_AT - 90, opened_keyed(tcp, SET_AT - 100, start_key)),
                Event(SET_AT + 300, closed(tcp, 42, SET_AT + 300)),
                Event(SET_AT + 8_000, started(77, identity(SET_AT + 8_000))),
                Event(SET_AT + 8_100, opened_by(tcp, 77, SET_AT + 8_100)),
                Event(SET_AT + 8_200, closed(tcp, 77, SET_AT + 8_200)),
            ],
        ),
        (
            "a UDP socket open across it".to_owned(),
            vec![
                Event(1_000, started(42, of(1_000))),
                Event(SET_AT - 100, traffic(udp, 42, 10, 0, SET_AT - 100)),
                Event(
                    SET_AT + 300,
                    socket_closed(udp.local_port, 42, SET_AT + 300),
                ),
                Timer(SET_AT + 3_000),
            ],
        ),
        (
            "a PID another program had until just before".to_owned(),
            vec![
                Event(SET_AT - 1_000, started(42, of(SET_AT - 1_000))),
                Event(SET_AT - 100, stopped(42, SET_AT - 100, None)),
                Event(
                    SET_AT + 300,
                    started(42, keyed(SET_AT + 300, start_key + 1)),
                ),
                Event(SET_AT + 350, opened_keyed(tcp, SET_AT + 350, start_key + 1)),
                Event(SET_AT + 400, closed(tcp, 42, SET_AT + 400)),
            ],
        ),
        (
            "a stop that names the program whose start was lost".to_owned(),
            vec![
                Event(SET_AT - 40, opened_keyed(tcp, SET_AT - 50, start_key)),
                Event(
                    SET_AT + 100,
                    stopped(42, SET_AT + 100, Some(of(SET_AT - 100))),
                ),
                Event(SET_AT + 101, closed(tcp, 42, SET_AT + 100)),
                Event(SET_AT + 102, reached(SET_AT + 101)),
            ],
        ),
    ]
}

/// The dates given before and after the clock is set do not compare, so a program is matched
/// to what it did, a new one waited for, and a close taken for its own flow's, by when each
/// happened.
#[test]
fn a_set_clock_changes_the_dates_and_nothing_else() {
    for start_key in [0, 9] {
        let unset: Vec<_> = scripts(start_key)
            .into_iter()
            .map(|(name, script)| (name, trace_held(script)))
            .collect();
        for (name, events) in &unset {
            let last = events.iter().rev().find_map(|event| match event {
                FlowEvent::Closed(_, meta) => Some(&meta.owner),
                _ => None,
            });
            assert!(
                matches!(last, Some(Owner::Process(_))),
                "{name}: {events:#?}"
            );
        }
        for step in STEPS {
            for ((name, script), (_, unset)) in scripts(start_key).into_iter().zip(&unset) {
                let script = script.into_iter().map(|taken| match taken {
                    Event(ms, event) => Event(ms, sourced(step, event)),
                    other => other,
                });
                let expected: Vec<_> = unset
                    .iter()
                    .map(|event| published(step, event.clone()))
                    .collect();
                assert_eq!(
                    trace_held(script.collect()),
                    expected,
                    "{name}, by key {start_key}, the clock set by {step} ms"
                );
            }
        }
    }
}
