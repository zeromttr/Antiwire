//! Attribution harness: how often the collector names the process that really made a flow
//! or asked a DNS question.
//!
//! [`attribution`] runs one collector and re-runs this test binary as helpers, from hard
//! links to one copy of it. A helper reports that it is ready, waits for its input to close,
//! acts, and prints a truth line for each flow or DNS question: its PID, when it started, the
//! times it used the flow or name, the bytes it moved, the endpoints or name, and its path.
//! The lines are joined with the collector's events and scored Correct, Partial, Unknown or
//! Wrong, and the bytes are compared with those the collector counted for the helper. The
//! table is printed; nothing is asserted yet. A DNS question is scored by whom the
//! collector's [`Owners`] put it down to a moment after it was asked. Under each case are the holds it released
//! (Windows), and under each Wrong, Unknown or Partial line how its flow's holds were
//! released, from the collector's hold journal.
//!
//! - `NETMETRICS_ATTRIBUTION_QUOTA`: the events per case, 200 by default.
//! - `NETMETRICS_ATTRIBUTION_PEER`: the `address:port` of a TCP server on another host for
//!   the outbound cases. Unset, they use a loopback server in this process. The inbound cases
//!   always connect over loopback from this process.
//! - `NETMETRICS_ATTRIBUTION_LOAD`: the datagrams per second four more helpers send themselves
//!   over loopback, between them, while the cases run. Each is sent and received, so there are
//!   twice as many native events. Their flows are a case of their own.
//! - `NETMETRICS_ATTRIBUTION_SERVE=address:port` runs this test as that peer until stopped.

use netmetrics::DegradeReason::{BufferOverflow, SnapshotOnly};
use netmetrics::{
    Collector, FlowEvent, FlowKey, FlowMeta, HoldCounts, HoldJournal, HoldReason, HoldRelease,
    Owner, Owners, Ownership, ProcessInfo, Protocol, UnknownCause, attribution_stats, hold_counts,
    start_hold_journal, take_hold_journal,
};
use netmetrics_core::test_support::moment;
use netmetrics_core::{Timestamp, unix_now_ms};
use socket2::{Domain, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::env::consts::EXE_SUFFIX;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Lines, Read, Write};
use std::mem::MaybeUninit;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{fmt, fs, thread};

mod common;

/// Set in a helper to what it does: `tcp:<hold ms>`, `deleted` (TCP from a binary it deletes
/// first, on Linux), `udp`, `group` (UDP received from a group, on a port helpers share),
/// `accept`, `accept6` (on `[::]`), `dns` or `load`.
const ACTION_ENV: &str = "NETMETRICS_ATTRIBUTION_ACTION";
/// How many flows or names it makes, or for `load` the datagrams it sends each second.
const COUNT_ENV: &str = "NETMETRICS_ATTRIBUTION_COUNT";
/// The peer's or the group's address, or the start of each DNS name.
const TARGET_ENV: &str = "NETMETRICS_ATTRIBUTION_TARGET";
const READY: &str = "netmetrics-attribution-ready ";
const TRUTH: &str = "netmetrics-attribution-truth ";
const PAYLOAD: [u8; 1024] = [7; 1024];
/// Groups of helpers that run at once, and the flows or names one helper makes.
const PARALLEL: usize = 8;
const PER_HELPER: usize = 20;
/// The helpers that ask DNS questions before the collector is asked about them: `Owners` keeps
/// the last 4,096 reports of queries, and each name asked gives about 15 on Windows.
const ASKING: usize = 8;
/// How long reports of a DNS query can take to arrive: the DNS-Client session delivers what
/// it has once a second.
const QUERIES_ARRIVE_WITHIN: Duration = Duration::from_millis(1_500);
/// The group H12's helpers join, on the loopback interface: one of the addresses for use
/// within an organisation (RFC 2365).
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 12);
/// How many helpers share a port in H12.
const SHARERS: usize = 3;
/// The helpers that make the load, so that several processors log events at once.
const LOADERS: usize = 4;
/// The datagrams the load sends from one socket before it opens the next.
const PER_LOAD_SOCKET: u64 = 1_000;
/// How far a reported process start may be before and after the helper's first clock reading.
const START_BEFORE_MS: u64 = 5_000;
const START_AFTER_MS: u64 = 1_000;
/// How far a reported flow open may be before and after the helper's use of the flow, unless
/// another use of the same endpoints is nearer: then the midpoint between them is the limit.
/// Linux stamps an open when it drains the record, which can lag under load.
const OPEN_BEFORE_MS: u64 = 1_000;
const OPEN_AFTER_MS: u64 = 3_000;

#[derive(Clone, Debug, PartialEq)]
enum Observed {
    Flow(FlowKey),
    Dns(String),
}

/// What a helper made, when it first and last used it, and the bytes it moved.
type Use = (Observed, u64, u64, u64);

/// The holds released while a case ran, flows and DNS answers apart, by why; the flows
/// renamed late, and the flows held to wait for their start key, with those settled,
/// those released at the limit, those that stopped waiting otherwise, and those asked for
/// again halfway; the UDP flows opened with a start key, opened without one, and keyed
/// later, the TCPIP flushes asked for UDP binds not yet recorded, and TCPIP's closes of UDP
/// sockets with no address, unbound and bound. A release up to 300 ms after a case's last
/// helper is counted under the next case.
type Holds = (HoldCounts, [u64; 6], [u64; 6]);

/// A case's name, its truth lines, and the holds released while it ran.
type Case = (&'static str, Vec<Truth>, Holds);

/// The holds released so far: the hold journal's counts, the flows renamed late and those
/// that waited for their key, and the UDP flows by when they were keyed, with the flushes
/// asked for their binds and the closes of sockets with no address.
fn holds() -> Holds {
    let stats = attribution_stats();
    let tcp = [
        stats.holds_corrected_late,
        stats.holds_awaited_key,
        stats.holds_awaited_key_settled,
        stats.holds_awaited_key_expired,
        stats.holds_awaited_key_other,
        stats.holds_awaited_key_asked_again,
    ];
    let udp = [
        stats.udp_opened_keyed,
        stats.udp_opened_keyless,
        stats.udp_keyed_late,
        stats.udp_bind_flushes,
        stats.udp_closes_unbound,
        stats.udp_bound_closes_unbound,
    ];
    (hold_counts(), tcp, udp)
}

/// The holds released between `before` and `after`.
fn released_between(before: Holds, after: Holds) -> Holds {
    let ((before, tcp_before, udp_before), (after, tcp_after, udp_after)) = (before, after);
    let between =
        |after: [u64; 6], before: [u64; 6]| std::array::from_fn(|at| after[at] - before[at]);
    let counts = HoldCounts {
        flows: between(after.flows, before.flows),
        dns: between(after.dns, before.dns),
    };
    let tcp = std::array::from_fn(|at| tcp_after[at] - tcp_before[at]);
    let udp = std::array::from_fn(|at| udp_after[at] - udp_before[at]);
    (counts, tcp, udp)
}

/// The nonzero counts of `released`, each named by its reason, or `None` when all are zero.
fn by_reason(released: [u64; 6]) -> Option<String> {
    let named: Vec<_> = HoldReason::ALL
        .iter()
        .zip(released)
        .filter(|&(_, count)| count > 0)
        .map(|(why, count)| format!("{count} {why:?}"))
        .collect();
    (!named.is_empty()).then(|| named.join(", "))
}

/// One flow or DNS question as its helper saw it. Times are Unix epoch milliseconds:
/// `started` is the helper's first clock reading, `first` and `last` bound its use. `bytes`
/// is the payload it sent and received on a flow. `asker` is whom the collector put a DNS
/// question down to, once it has been asked; it is no part of the line.
#[derive(Clone, Debug, PartialEq)]
struct Truth {
    pid: u32,
    started: u64,
    first: u64,
    last: u64,
    bytes: u64,
    observed: Observed,
    path: String,
    asker: Option<Owner>,
}

fn flow_key(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> FlowKey {
    let (local_addr, local_port, remote_addr, remote_port) =
        (local.ip(), local.port(), remote.ip(), remote.port());
    FlowKey {
        protocol,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        sharer: 0,
    }
    .canonical()
}

impl fmt::Display for Truth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (pid, started, first, last) = (self.pid, self.started, self.first, self.last);
        write!(f, "{pid} {started} {first} {last} {} ", self.bytes)?;
        match &self.observed {
            Observed::Flow(key) => {
                let local = SocketAddr::new(key.local_addr, key.local_port);
                let remote = SocketAddr::new(key.remote_addr, key.remote_port);
                write!(f, "{:?} {local} {remote}", key.protocol)?;
            }
            Observed::Dns(name) => write!(f, "dns {name} -")?,
        }
        write!(f, " {}", self.path)
    }
}

impl Truth {
    fn parse(line: &str) -> Self {
        let mut fields = line.splitn(9, ' ');
        let mut next = || fields.next().expect("a whole truth line");
        let pid = next().parse().expect("a PID");
        let mut number = || next().parse().expect("a number");
        let (started, first, last, bytes) = (number(), number(), number(), number());
        let flow = |protocol, local: &str, remote: &str| {
            let address = |text: &str| text.parse().expect("an address");
            Observed::Flow(flow_key(protocol, address(local), address(remote)))
        };
        let observed = match (next(), next(), next()) {
            ("dns", name, _) => Observed::Dns(name.to_owned()),
            ("Tcp", local, remote) => flow(Protocol::Tcp, local, remote),
            (_, local, remote) => flow(Protocol::Udp, local, remote),
        };
        let path = next().to_owned();
        Self {
            pid,
            started,
            first,
            last,
            bytes,
            observed,
            path,
            asker: None,
        }
    }
}

/// How well one truth line was attributed. Ordered so that the worst event for a line wins:
/// one that names the wrong process outranks all.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Score {
    /// Not reported, or reported with no owner.
    Unknown,
    /// The right PID, with only a bare name or no start time.
    Partial,
    /// The right PID, path and start time.
    Correct,
    /// Another process, or another generation of this PID.
    Wrong,
}

/// What the join matches a flow on. The local address is left out: a helper that never
/// bound its UDP socket knows only its port.
type Join = (Protocol, u16, IpAddr, u16);

fn join(key: FlowKey) -> Join {
    let k = key.canonical();
    (k.protocol, k.local_port, k.remote_addr, k.remote_port)
}

/// Whether `reported` is the truth's path; on Windows, ignoring case.
fn same_path(reported: &str, truth: &str) -> bool {
    if cfg!(windows) {
        reported.eq_ignore_ascii_case(truth)
    } else {
        reported == truth
    }
}

/// Scores one event's owner: the PID, then the start time, then the path, or for a bare name
/// (Windows' rundown and process stops, Linux's exit records) the file name it is cut from.
/// A helper is a user process, so the kernel owning its flow or question is wrong (#27).
fn owner_score(truth: &Truth, owner: &Owner) -> Score {
    let start = truth.started.saturating_sub(START_BEFORE_MS)..=truth.started + START_AFTER_MS;
    let started = |at: u64| at == 0 || start.contains(&at);
    let bare = match owner {
        Owner::Kernel => return Score::Wrong,
        owner if owner.pid().is_none() => return Score::Unknown,
        owner if owner.pid() != Some(truth.pid) => return Score::Wrong,
        Owner::Process(ProcessInfo { identity, .. }) => {
            return match identity.start_ts {
                at if !started(at) => Score::Wrong,
                _ if !same_path(&identity.executable, &truth.path) => Score::Wrong,
                0 => Score::Partial,
                _ => Score::Correct,
            };
        }
        Owner::Partial { start_ts, .. } if !started(*start_ts) => return Score::Wrong,
        Owner::Partial { name, .. } => name.as_deref(),
        _ => None,
    };
    let Some(bare) = bare else {
        return Score::Partial;
    };
    let file = truth.path.rsplit(['\\', '/']).next().unwrap_or_default();
    let same = |a: &str, b: &str| a == b || (cfg!(windows) && a.eq_ignore_ascii_case(b));
    // Windows keeps 14 bytes of an image name, Linux 15 of a command name.
    let start = file.get(..bare.len()).filter(|_| bare.len() >= 14);
    let named = same(bare, file) || start.is_some_and(|start| same(bare, start));
    if named { Score::Partial } else { Score::Wrong }
}

/// Scores a DNS question by the process it was put down to, as [`owner_score`] scores a flow's
/// owner. Helpers that asked the same name at once cannot be told apart by it and the time, so
/// that several asked is then the right answer, and another of them scores Unknown.
fn dns_score(truth: &Truth, askers: &[u32]) -> Score {
    let Some(owner) = &truth.asker else {
        return Score::Unknown;
    };
    let others_asked = askers.iter().any(|pid| *pid != truth.pid);
    match owner {
        Owner::Unknown(UnknownCause::SeveralAsked) if others_asked => Score::Correct,
        _ if owner
            .pid()
            .is_some_and(|pid| pid != truth.pid && askers.contains(&pid)) =>
        {
            Score::Unknown
        }
        _ => owner_score(truth, owner),
    }
}

fn slice<T>(list: Option<&Vec<T>>) -> &[T] {
    list.map_or(&[], Vec::as_slice)
}

/// The collector's events and the truth lines, indexed for the join.
#[derive(Default)]
struct Index<'a> {
    /// Each owner named for a flow, and whether the flow had opened with another.
    owners: HashMap<Join, Vec<(bool, FlowMeta)>>,
    /// Each helper's use of the endpoints: its PID, and when the use began and ended.
    uses: HashMap<Join, Vec<(u32, u64, u64)>>,
    /// The helpers that asked each name.
    askers: HashMap<String, Vec<u32>>,
    /// How each held flow on the endpoints was released.
    releases: HashMap<Join, Vec<&'a HoldRelease>>,
    /// The bytes counted on the endpoints for each process, by its PID.
    counted: HashMap<(Join, Option<u32>), u64>,
}

impl<'a> Index<'a> {
    fn new<'t>(events: &'a [FlowEvent], truths: impl IntoIterator<Item = &'t Truth>) -> Self {
        let mut index = Self::default();
        // The bytes of each open flow, and its last owner.
        let mut open: HashMap<FlowKey, (u64, FlowMeta)> = HashMap::new();
        let mut count = |key: FlowKey, (bytes, meta): (u64, FlowMeta)| {
            *index
                .counted
                .entry((join(key), meta.owner.pid()))
                .or_default() += bytes;
        };
        for event in events {
            let (key, renamed) = match event {
                FlowEvent::Opened(key, meta) => {
                    open.insert(*key, (0, meta.clone()));
                    (key, false)
                }
                FlowEvent::OwnerChanged(key, owner) => {
                    open.get_mut(key).expect("an open flow").1.owner = owner.clone();
                    (key, true)
                }
                FlowEvent::Bytes(key, delta) => {
                    open.get_mut(key).expect("an open flow").0 += delta.sent + delta.received;
                    continue;
                }
                FlowEvent::Closed(key) => {
                    count(*key, open.remove(key).expect("an open flow"));
                    continue;
                }
                _ => continue,
            };
            let owners = index.owners.entry(join(*key)).or_default();
            owners.push((renamed, open[key].1.clone()));
        }
        for (key, flow) in open {
            count(key, flow);
        }
        for truth in truths {
            match &truth.observed {
                Observed::Flow(key) => {
                    let uses = index.uses.entry(join(*key)).or_default();
                    uses.push((truth.pid, truth.first, truth.last));
                }
                Observed::Dns(name) => {
                    let askers = index.askers.entry(name.clone()).or_default();
                    askers.push(truth.pid);
                }
            }
        }
        index
    }

    /// Scores a flow by the worst owner named for those that opened during its use, or
    /// Unknown. Scores a DNS question with [`dns_score`].
    fn score(&self, truth: &Truth) -> Score {
        let key = match &truth.observed {
            Observed::Flow(key) => join(*key),
            Observed::Dns(name) => {
                return dns_score(truth, slice(self.askers.get(name)));
            }
        };
        let owners = slice(self.owners.get(&key)).iter();
        let owners = owners.filter(|(_, meta)| self.counts(key, truth, meta));
        let score = |(_, meta): &(bool, FlowMeta)| owner_score(truth, &meta.owner);
        owners.map(score).max().unwrap_or(Score::Unknown)
    }

    /// The bytes `truths` moved on their endpoints, how many of those were counted for the
    /// process that moved them, and how many more than it moved were counted for one.
    fn bytes(&self, truths: &[Truth]) -> [u64; 3] {
        let mut moved: HashMap<(Join, Option<u32>), u64> = HashMap::new();
        for truth in truths {
            if let Observed::Flow(key) = truth.observed {
                *moved.entry((join(key), Some(truth.pid))).or_default() += truth.bytes;
            }
        }
        let mut sums = [0; 3];
        for (flow, moved) in moved {
            let counted = self.counted.get(&flow).copied().unwrap_or_default();
            sums[0] += moved;
            sums[1] += counted.min(moved);
            sums[2] += counted.saturating_sub(moved);
        }
        sums
    }

    /// One line for a line that scored badly: the truth, then each owner reported for its
    /// flow, `*` marking those that count for it, or the process its question was put down to.
    fn explain(&self, truth: &Truth) -> String {
        let key = match &truth.observed {
            Observed::Flow(key) => join(*key),
            Observed::Dns(_) => return format!("{truth} <- {:?}", truth.asker),
        };
        let owner = |(renamed, meta): &(bool, FlowMeta)| {
            let mark = if self.counts(key, truth, meta) {
                "*"
            } else {
                ""
            };
            let event = if *renamed { "renamed" } else { "opened" };
            let owner = match &meta.owner {
                Owner::Process(ProcessInfo { pid, identity }) => format!(
                    "pid {pid} {} started {} key {}",
                    identity.executable,
                    identity.start_ts,
                    if identity.start_key == 0 { "0" } else { "set" }
                ),
                Owner::Partial {
                    pid,
                    name,
                    start_ts,
                } => format!(
                    "pid {pid} {} started {start_ts}",
                    name.as_deref().unwrap_or("none")
                ),
                other => format!("{other:?}"),
            };
            format!("{mark}{event} {owner} open {}", meta.opened.unix_ms)
        };
        let owners: Vec<_> = slice(self.owners.get(&key)).iter().map(owner).collect();
        let (low, high) = (
            truth.first.saturating_sub(OPEN_BEFORE_MS),
            truth.last.saturating_add(OPEN_AFTER_MS),
        );
        let releases = slice(self.releases.get(&key)).iter();
        let releases = releases.filter(|release| (low..=high).contains(&release.open_ts));
        let releases: Vec<_> = releases.map(|release| describe(release)).collect();
        let held = if releases.is_empty() {
            "not held (named at its open)".to_owned()
        } else {
            releases.join("; ")
        };
        format!("{truth} <- {} | {held}", owners.join("; "))
    }

    /// Whether an owner reported for `key` counts for `truth`'s use of it. One that names
    /// another helper and counts for that helper's own use is that helper's: two helpers
    /// can be given one port at once.
    fn counts(&self, key: Join, truth: &Truth, meta: &FlowMeta) -> bool {
        let uses = slice(self.uses.get(&key));
        let owner = meta.owner.pid();
        if owner != Some(truth.pid)
            && uses.iter().any(|&(pid, first, last)| {
                owner == Some(pid) && claims(uses, pid, first, last, meta)
            })
        {
            return false;
        }
        claims(uses, truth.pid, truth.first, truth.last, meta)
    }
}

/// A held flow's release: its PID and open time, whether it had a start key, what the
/// process table said of that key, why it was released, and after how long.
fn describe(release: &HoldRelease) -> String {
    let key = if release.start_key == 0 { "0" } else { "set" };
    let table = match release.key_settled {
        Some(true) => "held",
        Some(false) => "other",
        None => "time",
    };
    let after = release
        .held_ms
        .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
    let HoldRelease {
        pid, open_ts, why, ..
    } = release;
    format!("held pid {pid} open {open_ts} key {key} table {table} {why:?} after {after}")
}

/// Whether `meta` opened during `pid`'s use of the endpoints from `first` to `last` (see
/// [`OPEN_BEFORE_MS`]). Of the time between two uses, the earlier owns the midpoint, and
/// only the helper's own other uses bound its own owners.
fn claims(uses: &[(u32, u64, u64)], pid: u32, first: u64, last: u64, meta: &FlowMeta) -> bool {
    let own = meta.owner.pid() == Some(pid);
    let mut low = first.saturating_sub(OPEN_BEFORE_MS);
    let mut high = last.saturating_add(OPEN_AFTER_MS);
    for &(_, other_first, other_last) in uses.iter().filter(|&&(other, ..)| !own || other == pid) {
        if other_last < first {
            low = low.max(other_last.midpoint(first) + 1);
        } else if other_first > last {
            high = high.min(last.midpoint(other_first));
        }
    }
    (low..=high).contains(&meta.opened.unix_ms)
}

/// A helper: reports ready, waits for its input to close, acts, prints its truth lines, and
/// exits 10 ms later.
fn run_helper(action: &str) -> ! {
    let started = unix_now_ms();
    let exe = std::env::current_exe().expect("this binary's path");
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is unset"));
    let count = var(COUNT_ENV).parse().expect("a count");
    let listener = match action {
        "accept" => {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
            Some(Socket::from(listener))
        }
        "accept6" => {
            let socket = Socket::new(Domain::IPV6, Type::STREAM, None).expect("socket");
            socket.set_only_v6(false).expect("allow IPv4");
            let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
            socket.bind(&any.into()).expect("bind [::]");
            socket.listen(128).expect("listen");
            Some(socket)
        }
        "group" => Some(join_group(var(TARGET_ENV).parse().expect("the group"))),
        "deleted" => {
            fs::remove_file(&exe).expect("delete this binary");
            None
        }
        _ => None,
    };
    let tcp = listener.as_ref().filter(|_| action != "group");
    println!("{READY}{}", tcp.map_or(0, |socket| local(socket).port()));
    let wait = || io::copy(&mut io::stdin(), &mut io::sink()).expect("wait for the input to close");
    let uses = if action == "load" {
        load(count, wait)
    } else {
        wait();
        act(action, count, &var(TARGET_ENV), listener.as_ref())
    };
    let (pid, path) = (std::process::id(), exe.display());
    let mut truth = Truth::parse(&format!("{pid} {started} 0 0 0 dns - - {path}"));
    for (observed, first, last, bytes) in uses {
        (truth.observed, truth.first, truth.last) = (observed, first, last);
        truth.bytes = bytes;
        println!("{TRUTH}{truth}");
    }
    io::stdout().flush().expect("flush");
    thread::sleep(Duration::from_millis(10));
    std::process::exit(0)
}

/// The address `socket` is bound to.
fn local(socket: &Socket) -> SocketAddr {
    let local = socket.local_addr().expect("local address").as_socket();
    local.expect("an IP address")
}

/// A TCP flow as `socket` sees it, used from `first` until now, that moved `bytes`.
fn tcp_flow(socket: &Socket, first: u64, bytes: u64) -> Use {
    let peer = socket.peer_addr().expect("peer").as_socket();
    let key = flow_key(Protocol::Tcp, local(socket), peer.expect("an IP address"));
    (Observed::Flow(key), first, unix_now_ms(), bytes)
}

/// A UDP socket on `group`'s port, which others can bind too, that is given a copy of what
/// this host sends to `group` over loopback. It is bound to the loopback address, so
/// Windows asks nobody whether this binary may receive; only Windows gives a socket bound
/// to an interface's address the datagrams of its groups.
fn join_group(group: SocketAddrV4) -> Socket {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("socket");
    socket.set_reuse_address(true).expect("share the port");
    let address = if cfg!(windows) {
        Ipv4Addr::LOCALHOST
    } else {
        *group.ip()
    };
    let address = SockAddr::from(SocketAddrV4::new(address, group.port()));
    socket.bind(&address).expect("bind the shared port");
    let joined = socket.join_multicast_v4(group.ip(), &Ipv4Addr::LOCALHOST);
    joined.expect("join the group");
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).expect("set a timeout");
    socket
}

/// Sends `group` one datagram from each of `count` sockets, over loopback, and returns the
/// sockets, whose ports are taken until they are dropped.
fn send_to_group(group: SocketAddrV4, count: usize) -> Vec<Socket> {
    let send = |_| {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("socket");
        let interface = socket.set_multicast_if_v4(&Ipv4Addr::LOCALHOST);
        interface.expect("send over loopback");
        socket.send_to(&PAYLOAD, &group.into()).expect("send");
        socket
    };
    (0..count).map(send).collect()
}

/// When a flow was first and last used, and the bytes it moved.
type Moved = (u64, u64, u64);

/// Sends itself `rate` datagrams a second over loopback until `wait` returns, from a new
/// socket every [`PER_LOAD_SOCKET`], and returns both ends of each socket's flow with the
/// bytes sent and received there.
fn load(rate: usize, wait: impl FnOnce() -> u64 + Send) -> Vec<Use> {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let to = sink.local_addr().expect("address");
    let stopped = &AtomicBool::new(false);
    let (from, into) = thread::scope(|scope| {
        scope.spawn(|| {
            wait();
            stopped.store(true, Ordering::Relaxed);
        });
        let into = scope.spawn(|| receive_load(&Socket::from(sink), stopped));
        let from = send_load(to, rate, stopped);
        (from, into.join().expect("receive"))
    });
    let flow = |local, remote, (first, last, bytes)| {
        let key = flow_key(Protocol::Udp, local, remote);
        (Observed::Flow(key), first, last, bytes)
    };
    let from = from.into_iter().map(|(peer, moved)| flow(peer, to, moved));
    let into = into.into_iter().map(|(peer, moved)| flow(to, peer, moved));
    from.chain(into).collect()
}

/// Sends `to` the load of `rate` datagrams a second until `stopped`, and returns what each
/// socket sent, by its address. They stay open until then, so no port is used twice.
fn send_load(to: SocketAddr, rate: usize, stopped: &AtomicBool) -> Vec<(SocketAddr, Moved)> {
    let (mut sockets, mut sent) = (Vec::new(), Vec::new());
    let (mut count, began) = (0, Instant::now());
    while !stopped.load(Ordering::Relaxed) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let (first, mut bytes) = (unix_now_ms(), 0);
        for _ in 0..PER_LOAD_SOCKET {
            while count >= began.elapsed().as_millis() * rate as u128 / 1_000 {
                thread::sleep(Duration::from_millis(1));
            }
            if stopped.load(Ordering::Relaxed) {
                break;
            }
            bytes += socket.send_to(&PAYLOAD, to).expect("send") as u64;
            count += 1;
        }
        // The load may stop before a new socket sends anything: then it made no flow.
        if bytes > 0 {
            let address = socket.local_addr().expect("address");
            sent.push((address, (first, unix_now_ms(), bytes)));
        }
        sockets.push(socket);
    }
    let ms = began.elapsed().as_millis();
    // Written at once, so the lines of helpers that end together do not mix.
    let line = format!("load: {count} datagrams, {} a second\n", count * 1_000 / ms);
    eprint!("{line}");
    sent
}

/// Receives the load until `stopped` and nothing more comes, and returns what came from
/// each address.
fn receive_load(socket: &Socket, stopped: &AtomicBool) -> HashMap<SocketAddr, Moved> {
    // Room for bursts: a datagram that does not fit is not received.
    socket.set_recv_buffer_size(16 << 20).expect("a buffer");
    let idle = Some(Duration::from_millis(500));
    socket.set_read_timeout(idle).expect("set a timeout");
    let mut received = HashMap::new();
    let mut buffer = [MaybeUninit::uninit(); PAYLOAD.len()];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((bytes, from)) => {
                let now = unix_now_ms();
                let from = from.as_socket().expect("an IP address");
                let moved = received.entry(from).or_insert((now, now, 0));
                (moved.1, moved.2) = (now, moved.2 + bytes as u64);
            }
            Err(_) if stopped.load(Ordering::Relaxed) => return received,
            Err(_) => {}
        }
    }
}

/// Does `action` `count` times; returns each observation with when it began and ended.
/// UDP sockets stay open until it returns, so a helper never uses one port twice.
fn act(action: &str, count: usize, target: &str, listener: Option<&Socket>) -> Vec<Use> {
    const BYTES: u64 = PAYLOAD.len() as u64;
    let peer = || target.parse::<SocketAddr>().expect("the peer's address");
    let hold = action.strip_prefix("tcp:").unwrap_or("0");
    let hold = hold.parse().expect("a hold time");
    let (mut observed, mut open, mut sockets) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..count {
        let first = unix_now_ms();
        match action {
            "udp" => {
                let peer = peer();
                let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, None);
                let socket = socket.expect("socket");
                socket.send_to(&PAYLOAD, &peer.into()).expect("send");
                let key = flow_key(Protocol::Udp, local(&socket), peer);
                observed.push((Observed::Flow(key), first, unix_now_ms(), BYTES));
                sockets.push(socket);
            }
            "group" => {
                let socket = listener.expect("a socket in the group");
                let mut buffer = [MaybeUninit::uninit(); PAYLOAD.len()];
                let (bytes, from) = socket.recv_from(&mut buffer).expect("receive");
                let from = from.as_socket().expect("an IP address");
                let key = flow_key(Protocol::Udp, peer(), from);
                observed.push((Observed::Flow(key), first, unix_now_ms(), bytes as u64));
            }
            "accept" | "accept6" => {
                let (mut socket, _) = listener.expect("a listener").accept().expect("accept");
                let bytes = socket.read_to_end(&mut Vec::new()).expect("receive");
                observed.push(tcp_flow(&socket, first, bytes as u64));
            }
            "dns" => {
                let name = format!("{target}-{index}.gt.invalid");
                // The name does not exist; only the question matters.
                let _ = (name.as_str(), 443).to_socket_addrs();
                observed.push((Observed::Dns(name), first, unix_now_ms(), 0));
            }
            _ => {
                let stream = TcpStream::connect(peer()).expect("connect to the peer");
                let mut socket = Socket::from(stream);
                socket.write_all(&PAYLOAD).expect("send");
                // Held connections stay open until the end; the others close at once.
                if hold == 0 {
                    observed.push(tcp_flow(&socket, first, BYTES));
                } else {
                    open.push((socket, first));
                }
            }
        }
    }
    thread::sleep(Duration::from_millis(hold));
    for (mut socket, first) in open {
        socket.write_all(&PAYLOAD).expect("send again");
        observed.push(tcp_flow(&socket, first, 2 * BYTES));
    }
    observed
}

/// A helper to run: its command line up to this test's arguments, and its settings.
struct Spec {
    command: Vec<OsString>,
    action: &'static str,
    count: usize,
    target: String,
}

/// A helper that has reported ready, with its listener's port.
struct Running<'a> {
    spec: &'a Spec,
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    port: u16,
}

impl Spec {
    fn start(&self) -> Running<'_> {
        let mut child = Command::new(&self.command[0])
            .args(&self.command[1..])
            .args(["attribution", "--exact", "--ignored", "--nocapture"])
            .env(ACTION_ENV, self.action)
            .env(COUNT_ENV, self.count.to_string())
            .env(TARGET_ENV, &self.target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start a helper");
        let mut lines = BufReader::new(child.stdout.take().expect("output")).lines();
        // The test harness may write the test's name on the same line first.
        let port = lines.by_ref().find_map(|line| {
            let line = line.expect("read a helper's output");
            Some(line.split_once(READY)?.1.trim().parse().expect("a port"))
        });
        let port = port.expect("a helper exited before it was ready");
        Running {
            spec: self,
            child,
            lines,
            port,
        }
    }
}

/// Closes every helper's input, so they all act at once, connects to those that listen,
/// sends to the group that they share, and returns their truth lines once they have exited.
fn release(mut running: Vec<Running>) -> Vec<Truth> {
    for helper in &mut running {
        drop(helper.child.stdin.take());
    }
    let mut truths = Vec::new();
    let spec = running.first().map(|helper| helper.spec);
    let group = spec.filter(|spec| spec.action == "group");
    let _sockets = group.map(|spec| {
        let group = spec.target.parse().expect("the group's address");
        send_to_group(group, spec.count)
    });
    for mut helper in running {
        let address = (Ipv4Addr::LOCALHOST, helper.port);
        for _ in (0..helper.spec.count).take_while(|_| helper.port != 0) {
            let mut stream = TcpStream::connect(address).expect("connect to a helper");
            stream.write_all(&PAYLOAD).expect("send to a helper");
        }
        for line in helper.lines {
            let line = line.expect("read a helper's output");
            truths.extend(line.split_once(TRUTH).map(|(_, truth)| Truth::parse(truth)));
        }
        let status = helper.child.wait().expect("wait for a helper");
        if !status.success() {
            eprintln!("a helper failed ({status}): {}", helper.spec.action);
        }
    }
    truths
}

/// Runs `specs` in groups of `group` that act at once, [`PARALLEL`] groups at a time.
fn run_all(specs: &[Spec], group: usize) -> Vec<Truth> {
    let groups: Vec<&[Spec]> = specs.chunks(group).collect();
    let (next, truths) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let work = || {
        while let Some(group) = groups.get(next.fetch_add(1, Ordering::Relaxed)) {
            let released = release(group.iter().map(Spec::start).collect());
            truths.lock().expect("truths").extend(released);
        }
    };
    thread::scope(|scope| (0..PARALLEL).for_each(|_| drop(scope.spawn(work))));
    truths.into_inner().expect("truths")
}

/// The temporary directory as a collector reports it: resolved (macOS `/private/var`, no
/// Windows 8.3 names) and without the `\\?\` prefix that `current_exe` never has.
fn temp_root() -> PathBuf {
    let temp = fs::canonicalize(std::env::temp_dir()).expect("the temporary directory");
    let temp = temp.to_str().expect("a UTF-8 path");
    PathBuf::from(temp.strip_prefix(r"\\?\").unwrap_or(temp))
}

/// One run. Its directory holds a copy of this binary and hard links to it, one for each case
/// and one for each H7 and H11 helper, and goes when the run is dropped.
struct Run {
    dir: PathBuf,
    nonce: String,
    peer: SocketAddr,
    quota: usize,
    owners: Owners,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Run {
    fn from_env() -> Self {
        let quota = std::env::var("NETMETRICS_ATTRIBUTION_QUOTA");
        let quota = quota.map_or(200, |quota| quota.parse().expect("a number of events"));
        let peer = if let Ok(peer) = std::env::var("NETMETRICS_ATTRIBUTION_PEER") {
            peer.parse().expect("an address:port peer")
        } else {
            println!("NETMETRICS_ATTRIBUTION_PEER is unset: outbound flows stay on loopback");
            discard_server(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        };
        let nonce = format!("{:x}", unix_now_ms() ^ u64::from(std::process::id()));
        let dir = temp_root().join(format!("netmetrics-attribution-{nonce}"));
        fs::create_dir(&dir).expect("create the run directory");
        let exe = std::env::current_exe().expect("this binary's path");
        fs::copy(exe, dir.join("base")).expect("copy this binary");
        Self {
            dir,
            nonce,
            peer,
            quota,
            owners: Owners::new(),
        }
    }

    /// A hard link to this binary's copy, or where links are refused another copy.
    fn link(&self, name: &str) -> PathBuf {
        let path = self.dir.join(format!("{name}{EXE_SUFFIX}"));
        if fs::hard_link(self.dir.join("base"), &path).is_err() {
            fs::copy(self.dir.join("base"), &path).expect("copy this binary");
        }
        path
    }

    /// Up to `helpers` helpers of `case` sharing the quota, from one binary for the case or,
    /// `own`, one each.
    fn plan(&self, case: &str, action: &'static str, helpers: usize, own: bool) -> Vec<Spec> {
        let helpers = helpers.clamp(1, self.quota.max(1));
        let count = self.quota.div_ceil(helpers);
        let shared = (!own).then(|| self.link(case));
        let spec = |index| {
            let own = || self.link(&format!("{case}-{index}"));
            let exe = shared.clone().unwrap_or_else(own);
            let target = match action {
                "dns" => format!("{case}-{}-{index}", self.nonce),
                _ => self.peer.to_string(),
            };
            Spec {
                command: vec![exe.into()],
                action,
                count,
                target,
            }
        };
        (0..helpers).map(spec).collect()
    }

    /// [`run_all`] of helpers that ask DNS questions, and whom the collector puts each
    /// question down to by its name and time alone.
    fn ask_all(&self, specs: &[Spec], group: usize) -> Vec<Truth> {
        let mut asked = Vec::new();
        for specs in specs.chunks(ASKING) {
            let mut truths = run_all(specs, group);
            thread::sleep(QUERIES_ARRIVE_WITHIN);
            let now = Timestamp::now();
            for truth in &mut truths {
                let Observed::Dns(name) = &truth.observed else {
                    continue;
                };
                let at = now.back_to(truth.first).expect("a moment since the start");
                let found = self.owners.asker(name, Ownership::NotFound, at);
                truth.asker = Some(found.owner);
            }
            asked.extend(truths);
        }
        asked
    }

    /// Runs every case but H10, whose `prestarted` helpers it releases.
    fn cases(&self, prestarted: Vec<Running>) -> Vec<Case> {
        let (each, quota) = (self.quota.div_ceil(PER_HELPER), self.quota);
        let run = |case, action, helpers| run_all(&self.plan(case, action, helpers, false), 1);
        let asking = self.plan("h5", "dns", each, false);
        let mut pairs = self.plan("h6", "dns", 2 * quota.div_ceil(2 * PER_HELPER), false);
        for (index, spec) in pairs.iter_mut().enumerate() {
            spec.target = format!("h6-{}-{}", self.nonce, index / 2);
        }
        let sharers = SHARERS * quota.div_ceil(SHARERS * PER_HELPER);
        let mut sharing = self.plan("h12", "group", sharers, false);
        // Ports nobody has now, which the helpers bind later: below the range each system gives
        // ports out of, so that the load is given none of them meanwhile.
        let mut free = (20_000..).filter(|&p| UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).is_ok());
        for group in sharing.chunks_mut(SHARERS) {
            let shared = SocketAddrV4::new(GROUP, free.next().expect("a free port"));
            for spec in group {
                spec.target = shared.to_string();
            }
        }
        let (mut cases, mut before) = (Vec::new(), holds());
        let mut measured = |name, truths| {
            let after = holds();
            cases.push((name, truths, released_between(before, after)));
            before = after;
        };
        measured("H1 long-lived TCP", run("h1", "tcp:2000", each));
        measured("H2 short TCP, exit 10 ms after", run("h2", "tcp:0", quota));
        measured("H3 unconnected UDP sendto", run("h3", "udp", each));
        measured("H4 inbound accept", run("h4", "accept", each));
        measured("H5 DNS query", self.ask_all(&asking, 1));
        measured("H6 two helpers, one name", self.ask_all(&pairs, 2));
        measured("H7 PID reuse", self.pid_reuse());
        measured("H9 IPv4 to dual-stack [::]", run("h9", "accept6", each));
        measured("H10 started before the collector", release(prestarted));
        measured("H12 one group, a shared port", run_all(&sharing, SHARERS));
        #[cfg(target_os = "linux")]
        {
            let mut shell = self.plan("h8", "tcp:0", quota, false);
            for spec in &mut shell {
                let prefix = ["/bin/sh", "-c", r#"exec "$0" "$@""#].map(OsString::from);
                spec.command.splice(0..0, prefix);
            }
            measured("H8 exec through sh -c", run_all(&shell, 1));
            let deleted = self.plan("h11", "deleted", each, true);
            measured("H11 deleted binary", run_all(&deleted, 1));
        }
        cases
    }

    /// H7: helpers that connect once each, from links removed as they exit, until the quota
    /// of them reused a PID or 20 times it started; returns those. Linux reuses through
    /// `ns_last_pid`, which needs root; Windows and macOS reuse PIDs on their own.
    fn pid_reuse(&self) -> Vec<Truth> {
        let (mut seen, mut reused, mut started) = (HashSet::new(), Vec::new(), 0);
        while reused.len() < self.quota && started < self.quota * 20 {
            let exe = self.link(&format!("h7-{started}"));
            let (command, target) = (vec![exe.clone().into()], self.peer.to_string());
            let spec = Spec {
                command,
                action: "tcp:0",
                count: 1,
                target,
            };
            let truths = release(vec![spec.start()]);
            // A file still open elsewhere goes with the run's directory.
            let _ = fs::remove_file(exe);
            started += 1;
            let Some(pid) = truths.first().map(|truth| truth.pid) else {
                continue;
            };
            if !seen.insert(pid) {
                reused.extend(truths);
            }
            #[cfg(target_os = "linux")]
            if let Err(error) = fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()) {
                println!("H7: cannot set ns_last_pid ({error}); run as root to reuse PIDs");
                break;
            }
        }
        println!("H7: {} reused PIDs in {started} helpers", reused.len());
        reused
    }
}

/// A TCP server at `address` that reads every connection to the end: the peer.
fn discard_server(address: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind(address).expect("listen");
    let address = listener.local_addr().expect("listener address");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            thread::spawn(move || io::copy(&mut stream, &mut io::sink()));
        }
    });
    address
}

/// Waits, 8 s at most, until the collector reports one of the loopback connections this makes
/// every 250 ms, or a fallback to snapshots. Windows starts its process and DNS sessions later,
/// so there it then waits for one name's question too, or a report that a session failed.
fn wait_until_collecting(events: &Mutex<Vec<FlowEvent>>, owners: &Owners) {
    let any = |found: &dyn Fn(&FlowEvent) -> bool| events.lock().expect("events").iter().any(found);
    // Without ports, whether it fell back to snapshots.
    let opened = |ports: &[u16]| {
        any(&|event| match event {
            FlowEvent::Opened(key, _) => ports.contains(&key.local_port),
            FlowEvent::Degraded { reason } => matches!(reason, SnapshotOnly { .. }),
            _ => false,
        })
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let address = listener.local_addr().expect("address");
    let (deadline, mut probes) = (Instant::now() + Duration::from_secs(8), vec![]);
    let mut ports = vec![];
    while !opened(&ports) && Instant::now() < deadline {
        let probe = TcpStream::connect(address).expect("connect a probe");
        ports.push(probe.local_addr().expect("address").port());
        probes.push(probe);
        common::wait_until(Duration::from_millis(250), || opened(&ports));
    }
    let failed = |event: &FlowEvent| match event {
        FlowEvent::Degraded { reason } => !matches!(reason, BufferOverflow { .. }),
        _ => false,
    };
    let warmup = "warmup.gt.invalid";
    let heard = || {
        let asked = owners.asker(warmup, Ownership::NotFound, Instant::now());
        asked.owner.pid().is_some()
    };
    let ready = || heard() || any(&failed);
    // Asks again each second: a question asked before the DNS session started is never seen.
    while cfg!(windows) && !opened(&[]) && !ready() && Instant::now() < deadline {
        let _ = (warmup, 443).to_socket_addrs();
        let left = deadline.saturating_duration_since(Instant::now());
        common::wait_until(left.min(Duration::from_secs(1)), ready);
    }
}

/// Waits, 90 s at most, until the collector reports a loopback connection made now, and with
/// it every event of the cases, and returns how long that took. One that keeps up takes about
/// a second; one that fell behind first works through what it has not read yet.
fn wait_until_caught_up(events: &Mutex<Vec<FlowEvent>>) -> Option<Duration> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let address = listener.local_addr().expect("address");
    let probe = TcpStream::connect(address).expect("connect a probe");
    // Both ports: the cases may have used either one before.
    let ports = (probe.local_addr().expect("address").port(), address.port());
    let (began, mut seen) = (Instant::now(), 0);
    let mut caught_up = || {
        // Only what is new: the consumer waits for this lock.
        let events = events.lock().expect("events");
        let new = &events[seen..];
        seen = events.len();
        new.iter()
            .any(|event| matches!(event, FlowEvent::Opened(key, _) if (key.local_port, key.remote_port) == ports))
    };
    while began.elapsed() < Duration::from_secs(90) {
        if caught_up() {
            return Some(began.elapsed());
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}

/// `part` of `whole` in percent, rounded down to a tenth, or `-` of nothing.
fn percent(part: u64, whole: u64) -> String {
    let tenths = (u128::from(part) * 1_000).checked_div(u128::from(whole));
    tenths.map_or_else(|| "-".to_owned(), |t| format!("{}.{}%", t / 10, t % 10))
}

/// Prints each `Degraded` event, those of lost events as one, then each case's counts, each
/// under its first Wrong and Unknown lines explained.
fn print_table(cases: &[Case], events: &[FlowEvent], journal: &HoldJournal) {
    let mut lost = 0;
    for event in events {
        match event {
            FlowEvent::Degraded {
                reason: BufferOverflow { dropped },
            } => lost += dropped,
            FlowEvent::Degraded { reason } => println!("degraded: {reason:?}"),
            _ => {}
        }
    }
    println!(
        "native events lost: {lost}, of them openings, closes and the like by the queue: {}",
        attribution_stats().lifecycle_events_lost
    );
    let mut index = Index::new(events, cases.iter().flat_map(|(_, truths, _)| truths));
    if journal.dropped > 0 {
        println!(
            "hold journal: {} flow releases past its bound",
            journal.dropped
        );
    }
    for release in &journal.releases {
        let held = index.releases.entry(join(release.key)).or_default();
        held.push(release);
    }
    let header = ["events", "correct", "partial", "unknown", "wrong", "bytes"];
    let header = header.map(|c| format!("{c:>9}"));
    println!("{:<34}{}", "case", header.concat());
    for (name, truths, released) in cases {
        let mut counts = [0_usize; 4];
        let mut explained = Vec::new();
        for truth in truths {
            let score = index.score(truth);
            counts[score as usize] += 1;
            let shown = match score {
                Score::Wrong => 10,
                Score::Unknown | Score::Partial => 3,
                Score::Correct => 0,
            };
            if counts[score as usize] <= shown {
                explained.push(format!("  {score:?}: {}", index.explain(truth)));
            }
        }
        let [unknown, partial, correct, wrong] = counts;
        let row = [truths.len(), correct, partial, unknown, wrong];
        let row = row.map(|n| format!("{n:>9}")).concat();
        let [moved, right, beyond] = index.bytes(truths);
        println!("{name:<34}{row}{:>9}", percent(right, moved));
        if beyond > 0 {
            println!("  bytes counted for a process that did not move them: {beyond}");
        }
        let (
            counts,
            [
                late,
                awaited,
                awaited_settled,
                awaited_expired,
                awaited_other,
                asked_again,
            ],
            [
                keyed,
                keyless,
                keyed_late,
                flushes,
                unbound_closes,
                bound_unbound_closes,
            ],
        ) = released;
        for (kind, released) in [("flow", counts.flows), ("DNS", counts.dns)] {
            if let Some(reasons) = by_reason(released) {
                println!("  {kind} holds: {reasons}");
            }
        }
        if *late > 0 {
            println!("  flows renamed late: {late}");
        }
        if *awaited > 0 {
            println!(
                "  TCP flows held for their key: {awaited}, settled {awaited_settled}, released at the limit {awaited_expired}, otherwise {awaited_other}; asked for again halfway {asked_again}"
            );
        }
        if keyed + keyless > 0 {
            let never = keyless.saturating_sub(*keyed_late);
            println!(
                "  UDP flows: keyed at open {keyed}, keyed late {keyed_late}, never keyed {never}; TCPIP flushes for their binds {flushes}"
            );
        }
        if unbound_closes + bound_unbound_closes > 0 {
            println!(
                "  TCPIP closes with no address: unbound {unbound_closes}, bound {bound_unbound_closes}"
            );
        }
        for line in explained {
            println!("{line}");
        }
    }
}

/// Measures attribution in each case and prints the counts; see the module documentation.
#[test]
#[ignore = "requires an elevated Windows shell or root on Linux; prints a table and asserts nothing"]
fn attribution() {
    if let Ok(action) = std::env::var(ACTION_ENV) {
        run_helper(&action);
    }
    if let Ok(address) = std::env::var("NETMETRICS_ATTRIBUTION_SERVE") {
        let address = discard_server(address.parse().expect("an address:port to serve on"));
        println!("serving as the peer on {address}");
        loop {
            thread::park();
        }
    }
    let run = Run::from_env();
    // H10's helpers start, and report ready, before the collector does.
    let prestarted = run.plan("h10", "tcp:0", 10, false);
    let prestarted = prestarted.iter().map(Spec::start).collect();
    start_hold_journal();
    let (mut collector, events) = common::start(
        Collector::builder()
            .owners(&run.owners)
            .ignore_loopback(false)
            .dns_hints(true),
    );
    wait_until_collecting(&events, &run.owners);
    let mut loaders = Vec::new();
    if let Ok(rate) = std::env::var("NETMETRICS_ATTRIBUTION_LOAD") {
        let rate: usize = rate.parse().expect("a number of datagrams");
        let exe = run.link("load");
        loaders.extend((0..LOADERS).map(|_| Spec {
            command: vec![exe.clone().into()],
            action: "load",
            count: rate.div_ceil(LOADERS),
            target: String::new(),
        }));
    }
    let loading: Vec<_> = loaders.iter().map(Spec::start).collect();
    let mut cases = run.cases(prestarted);
    if !loading.is_empty() {
        let none = released_between(holds(), holds());
        cases.push(("background load", release(loading), none));
    }
    match wait_until_caught_up(&events) {
        Some(after) => println!("caught up {} ms after the cases", after.as_millis()),
        None => println!("had not caught up 90 s after the cases"),
    }
    // Let closes and the last ETW buffers arrive.
    thread::sleep(Duration::from_secs(3));
    collector.stop().expect("stop");
    let journal = take_hold_journal();
    let events = events.lock().expect("events");
    print_table(&cases, &events, &journal);
}

/// PID 40, started at 1 000 000 from `C:\t\h1.exe` (or `/t/h1`), with a TCP flow from
/// 10.0.0.2:50000 to 10.0.0.9:8080 used from 1 000 100 to 1 000 200; and the line for it.
fn recorded_flow() -> (FlowKey, Truth, String) {
    let path = if cfg!(windows) { r"C:\t\h1" } else { "/t/h1" };
    let line = format!("40 1000000 1000100 1000200 1024 Tcp 10.0.0.2:50000 10.0.0.9:8080 {path}");
    let line = line + EXE_SUFFIX;
    let truth = Truth::parse(&line);
    let Observed::Flow(key) = truth.observed else {
        unreachable!("a flow");
    };
    (key, truth, line)
}

/// An owner that opened the flow at 1 000 150: `pid` by `executable` when it is a path, and
/// otherwise by the bare name it or `name` gives, as the collector names it.
fn owner(pid: u32, executable: &str, name: &str, start_ts: u64) -> FlowMeta {
    let owner = Owner::from(ProcessInfo {
        pid,
        identity: netmetrics::ProcessIdentity {
            executable: executable.to_owned(),
            name: name.to_owned(),
            start_ts,
            replaced: false,
            start_key: 0,
        },
    });
    FlowMeta {
        owner,
        opened: moment(1_000_150),
    }
}

/// The flow scorer through the index: each score, Wrong outranking the rest, paths, bare
/// names, neighbouring uses, a dual-stack flow, and a truth line read back from its text.
#[test]
fn scorer_scores_flow_owners() {
    let (key, truth, line) = recorded_flow();
    assert_eq!(truth.to_string(), line);
    let truths = [truth.clone()];
    let score = |owners: &[FlowMeta]| {
        let opened = |meta: &FlowMeta| FlowEvent::Opened(key, meta.clone());
        let events: Vec<_> = owners.iter().map(opened).collect();
        Index::new(&events, &truths).score(&truth)
    };
    let at = |meta: &FlowMeta, opened| FlowMeta {
        opened: moment(opened),
        ..meta.clone()
    };
    let path = truth.path.as_str();
    let file = path.rsplit(['\\', '/']).next().unwrap();
    let right = owner(40, path, "", 999_900);
    let [unknown, kernel] =
        [Owner::Unknown(UnknownCause::NoSource), Owner::Kernel].map(|owner| FlowMeta {
            owner,
            ..right.clone()
        });
    assert_eq!(score(&[]), Score::Unknown);
    assert_eq!(score(&[unknown]), Score::Unknown);
    assert_eq!(score(&[at(&right, 0)]), Score::Unknown);
    assert_eq!(score(std::slice::from_ref(&right)), Score::Correct);
    assert_eq!(score(&[owner(40, "", "", 0)]), Score::Partial);
    assert_eq!(score(&[owner(40, path, "", 0)]), Score::Partial);
    assert_eq!(score(&[owner(40, file, "", 999_900)]), Score::Partial);
    assert_eq!(score(&[owner(40, "", file, 0)]), Score::Partial);
    for wrong in [
        owner(40, "h", "", 0),
        owner(40, "", "h7", 999_900),
        owner(40, file, "", 1),
        owner(40, path, "", 1),
        owner(40, "/t/h7", "", 999_900),
        owner(41, "", "", 0),
        kernel,
    ] {
        let pair = [right.clone(), wrong];
        assert_eq!(score(&pair), Score::Wrong, "{pair:?}");
    }
    // A path is compared without its case on Windows, and a device path is no Win32 path.
    if cfg!(windows) {
        let upper = truth.path.to_uppercase();
        assert_eq!(score(&[owner(40, &upper, "", 999_900)]), Score::Correct);
        let device = r"\Device\HarddiskVolume3\t\h1";
        assert_eq!(score(&[owner(40, device, "", 999_900)]), Score::Wrong);
    }
    // A bare name of 14 bytes or more may be the start of the file name; a shorter one may not.
    let mut long = truth.clone();
    long.path = long.path.replace("h1", "attribution-helper-1");
    for (bare, expected) in [
        ("attribution-he", Score::Partial),
        ("attribution-hx", Score::Wrong),
        ("attribution-h", Score::Wrong),
    ] {
        let meta = owner(40, bare, "", 0);
        assert_eq!(owner_score(&long, &meta.owner), expected, "{bare}");
    }
    // Another helper used the same endpoints from 1 000 500. An owner no helper is, opened
    // at 1 000 400, is past the midpoint, so it is that use's, though within a second of
    // this one; at 1 000 300 it is this use's.
    let mut next = truth.clone();
    (next.pid, next.first, next.last) = (41, 1_000_500, 1_000_500);
    let stranger = owner(99, "", "", 0);
    for (open, this, that) in [
        (1_000_400, Score::Correct, Score::Wrong),
        (1_000_300, Score::Wrong, Score::Unknown),
    ] {
        let events = [right.clone(), at(&stranger, open)];
        let events = events.map(|meta| FlowEvent::Opened(key, meta));
        let index = Index::new(&events, [&truth, &next]);
        assert_eq!(
            (index.score(&truth), index.score(&next)),
            (this, that),
            "{open}"
        );
    }
    // The same helper used them again 1 ms later: the last millisecond of this use is still
    // this use's.
    (next.pid, next.first, next.last) = (40, 1_000_201, 1_000_201);
    let events = [FlowEvent::Opened(key, at(&right, 1_000_200))];
    let index = Index::new(&events, [&truth, &next]);
    assert_eq!(index.score(&truth), Score::Correct);
    assert_eq!(index.score(&next), Score::Unknown);
    // An owner naming another helper is that helper's only when it opened during that
    // helper's use: one that used the endpoints ten seconds before is a stale owner here.
    (next.pid, next.first, next.last) = (41, 990_000, 990_000);
    let events = [right.clone(), at(&owner(41, path, "", 999_900), 1_000_150)];
    let events = events.map(|meta| FlowEvent::Opened(key, meta));
    let index = Index::new(&events, [&truth, &next]);
    assert_eq!(index.score(&truth), Score::Wrong);
    // Two helpers given one port within the same millisecond: each owner is its own helper's.
    (next.first, next.last) = (truth.last, truth.last);
    let events = [
        at(&right, 1_000_200),
        at(&owner(41, path, "", 999_900), 1_000_201),
    ];
    let events = events.map(|meta| FlowEvent::Opened(key, meta));
    let index = Index::new(&events, [&truth, &next]);
    assert_eq!(index.score(&truth), Score::Correct);
    assert_eq!(index.score(&next), Score::Correct);

    let address = |text: &str| text.parse::<SocketAddr>().unwrap();
    let (helper, peer) = (address("10.0.0.2:50000"), address("[::ffff:10.0.0.9]:8080"));
    assert_eq!(flow_key(Protocol::Tcp, helper, peer), key);
    let unbound = flow_key(Protocol::Tcp, address("0.0.0.0:50000"), peer);
    assert_eq!(join(unbound), join(key));
}

/// The bytes of a case are those counted for its helpers: not those of another process on
/// the endpoints, and those of a flow whose process was named late, or that never closed.
#[test]
fn bytes_are_compared_by_process() {
    let (key, truth, _) = recorded_flow();
    let mut other = truth.clone();
    other.pid = 41;
    let apart = FlowKey { sharer: 41, ..key };
    let delta = |sent, received| netmetrics::ByteDelta { sent, received };
    let right = owner(40, &truth.path, "", 999_900);
    let unknown = FlowMeta {
        owner: Owner::Unknown(UnknownCause::NoSource),
        ..right.clone()
    };
    let events = [
        FlowEvent::Opened(key, unknown),
        FlowEvent::Bytes(key, delta(512, 0)),
        FlowEvent::Opened(apart, owner(41, &truth.path, "", 999_900)),
        FlowEvent::Bytes(apart, delta(0, 256)),
        FlowEvent::OwnerChanged(key, right.owner.clone()),
        FlowEvent::Closed(key),
        FlowEvent::Opened(key, right),
        FlowEvent::Bytes(key, delta(100, 28)),
    ];
    let index = Index::new(&events, [&truth, &other]);
    let one = std::slice::from_ref(&truth);
    assert_eq!(index.bytes(one), [1_024, 640, 0]);
    assert_eq!(
        index.bytes(&[truth.clone(), other.clone()]),
        [2_048, 896, 0]
    );
    let question = Truth::parse("40 1 2 3 0 dns a - /t/h1");
    assert_eq!(index.bytes(&[question]), [0; 3]);
    // The bytes of both counted for one are not those of the other.
    let all = FlowEvent::Bytes(key, delta(2_048, 0));
    let events = [events[6].clone(), all];
    let index = Index::new(&events, [&truth, &other]);
    assert_eq!(index.bytes(&[truth, other]), [2_048, 1_024, 1_024]);
    assert_eq!(percent(1_024, 2_047), "50.0%");
    assert_eq!(percent(0, 0), "-");
}

/// A badly scored flow is explained with each owner reported for it, and how each of its
/// holds during its use was released, or that it was not held. Hold counts are shown by
/// reason, the zero ones left out.
#[test]
fn a_flow_is_explained_with_its_holds() {
    let (key, truth, _) = recorded_flow();
    let events = [FlowEvent::Opened(key, owner(41, "/t/other", "", 999_900))];
    let mut index = Index::new(&events, [&truth]);
    assert!(
        index
            .explain(&truth)
            .ends_with("| not held (named at its open)")
    );
    let release = HoldRelease {
        key,
        pid: 41,
        open_ts: 1_000_150,
        start_key: 7,
        why: HoldReason::Expired,
        key_settled: Some(false),
        held_ms: Some(300),
    };
    // A release of another use of the endpoints, long before, is not this flow's.
    let earlier = HoldRelease {
        open_ts: 990_000,
        ..release.clone()
    };
    index.releases.insert(join(key), vec![&earlier, &release]);
    let explained = index.explain(&truth);
    let held = " | held pid 41 open 1000150 key set table other Expired after 300 ms";
    assert!(explained.ends_with(held), "{explained}");
    assert_eq!(by_reason([0; 6]), None);
    let counts = by_reason([2, 0, 0, 1, 0, 0]);
    assert_eq!(counts.as_deref(), Some("2 Settled, 1 DnsFull"));
}

/// The DNS scorer through the index: a name PIDs 40 and 41 asked, scored for 40.
#[test]
fn scorer_scores_dns_questions_through_the_index() {
    let name = "h6-n-0-0.gt.invalid";
    let truths = [40, 41].map(|pid| Truth::parse(&format!("{pid} 1 2 3 0 dns {name} - /t/h6")));
    assert_eq!(Truth::parse(&truths[0].to_string()), truths[0]);
    let score_among = |truths: &[Truth], asker: Option<Owner>| {
        let asked = Truth {
            asker,
            ..truths[0].clone()
        };
        Index::new(&[], truths).score(&asked)
    };
    let score = |asker| score_among(&truths, asker);
    let known = |pid, executable, name, start_ts| owner(pid, executable, name, start_ts).owner;
    assert_eq!(score(None), Score::Unknown);
    let nobody = Owner::Unknown(UnknownCause::NoSource);
    assert_eq!(score(Some(nobody)), Score::Unknown);
    let several = Some(Owner::Unknown(UnknownCause::SeveralAsked));
    assert_eq!(score(several.clone()), Score::Correct);
    assert_eq!(score_among(&truths[..1], several), Score::Unknown);
    assert_eq!(score(Some(Owner::Kernel)), Score::Wrong);
    assert_eq!(score(Some(known(41, "/t/h6", "h6", 1))), Score::Unknown);
    assert_eq!(score(Some(known(40, "/t/h6", "h6", 1))), Score::Correct);
    assert_eq!(score(Some(known(99, "/t/h6", "h6", 1))), Score::Wrong);
    // The asker's identity counts as a flow owner's does.
    let partial = Owner::Partial {
        pid: 40,
        name: None,
        start_ts: 0,
    };
    assert_eq!(score(Some(partial)), Score::Partial);
    assert_eq!(score(Some(known(40, "/t/other", "other", 1))), Score::Wrong);
    assert_eq!(
        score(Some(known(40, "/t/h6", "h6", 1_000_000))),
        Score::Wrong
    );
    let another_asker = Owner::Partial {
        pid: 41,
        name: Some("other".to_owned()),
        start_ts: 0,
    };
    assert_eq!(score(Some(another_asker)), Score::Unknown);
}
