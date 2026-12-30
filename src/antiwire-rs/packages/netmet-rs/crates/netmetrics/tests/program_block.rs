//! Blocking programs on the real host, as root through the public API.
//!
//! Copies of this test binary, each at a path of its own, stand in for programs. Two run on
//! the host, and a third in a network namespace joined to it by a pair of virtual Ethernet
//! devices, because traffic between two programs of one host is loopback and never blocked.
//! No packet of these tests leaves the host.

#![cfg(target_os = "linux")]

use netmetrics::program_block::{self, BlockedTraffic, ProgramBlocker};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Lines, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::Duration;

/// Set for a child of this test binary. Unset, the child helper does nothing.
const CHILD: &str = "NETMETRICS_TEST_BLOCKED_CHILD";
/// Starts each answer of a child, to tell it from what the test harness prints.
const ANSWER: &str = "answer: ";
/// How long traffic that must arrive may take, and traffic that must not is waited for.
const WAIT: Duration = Duration::from_millis(700);
/// The end of the pair on the host, and in the namespace. RFC 2544 and RFC 4193 addresses,
/// which are for tests and private networks.
const HOST: [&str; 2] = ["198.18.93.1", "fd93:6e6d::1"];
const PEER: [&str; 2] = ["198.18.93.2", "fd93:6e6d::2"];
/// `IPPROTO_MPTCP` in `include/uapi/linux/in.h`.
const MPTCP: i32 = 262;

const OUTBOUND: BlockedTraffic = BlockedTraffic {
    outbound: true,
    inbound: false,
};
const INBOUND: BlockedTraffic = BlockedTraffic {
    outbound: false,
    inbound: true,
};
const BOTH: BlockedTraffic = BlockedTraffic {
    outbound: true,
    inbound: true,
};

/// What a child does for the test that started it: one command a line, each answered by a
/// line that says `ok`, or what failed.
#[test]
#[ignore = "a helper the tests here run as another program"]
fn child_program() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let mut connections: BTreeMap<String, TcpStream> = BTreeMap::new();
    for line in std::io::stdin().lines() {
        let line = line.expect("a command");
        let words: Vec<&str> = line.split(' ').collect();
        let done = match words[..] {
            ["serve", address] => serve(address, None),
            ["serve-mptcp", address] => serve(address, Some(Protocol::from(MPTCP))),
            ["connect", name, address] => connect(address).map(|stream| {
                connections.insert(name.to_owned(), stream);
            }),
            ["use", name] => echo(connections.get_mut(name).expect("a connection")),
            ["ask-udp", address] => ask_over_udp(address),
            _ => panic!("no such command: {line}"),
        };
        let answer = done.map_or_else(|error| format!("{:?}", error.kind()), |()| "ok".into());
        println!("{ANSWER}{answer}");
    }
}

/// Sends back what arrives at `address` over TCP and UDP, or over the stream protocol
/// `protocol` alone.
fn serve(address: &str, protocol: Option<Protocol>) -> std::io::Result<()> {
    let address: SocketAddr = address.parse().expect("address");
    let listener = Socket::new(Domain::for_address(address), Type::STREAM, protocol)?;
    listener.set_reuse_address(true)?;
    listener.bind(&address.into())?;
    listener.listen(16)?;
    let listener = TcpListener::from(listener);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            thread::spawn(move || {
                let mut byte = [0];
                while stream.read_exact(&mut byte).is_ok() && stream.write_all(&byte).is_ok() {}
            });
        }
    });
    if protocol.is_none() {
        let socket = UdpSocket::bind(address)?;
        thread::spawn(move || {
            let mut byte = [0];
            loop {
                if let Ok((_, sender)) = socket.recv_from(&mut byte) {
                    let _ = socket.send_to(&byte, sender);
                }
            }
        });
    }
    Ok(())
}

fn connect(address: &str) -> std::io::Result<TcpStream> {
    let address: SocketAddr = address.parse().expect("address");
    let mut stream = TcpStream::connect_timeout(&address, WAIT)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_nodelay(true)?;
    echo(&mut stream)?;
    Ok(stream)
}

/// Sends a byte and waits for a byte to come back, whichever was sent.
fn echo(stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(&[7])?;
    stream.read_exact(&mut [0])
}

/// Asks from a socket that never connects, so each datagram names its receiver.
fn ask_over_udp(address: &str) -> std::io::Result<()> {
    let address: SocketAddr = address.parse().expect("address");
    let unspecified = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(unspecified)?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.send_to(&[7], address)?;
    socket.recv_from(&mut [0]).map(drop)
}

/// A copy of this test binary at a path of its own, running.
struct Program {
    path: PathBuf,
    child: Child,
    commands: ChildStdin,
    answers: Lines<BufReader<ChildStdout>>,
}

impl Program {
    /// Does `command` and returns whether it worked, or how it failed.
    fn run(&mut self, command: &str) -> Result<(), String> {
        writeln!(self.commands, "{command}").expect("send a command");
        loop {
            let line = self.answers.next().expect("an answer").expect("an answer");
            // The harness may leave its own words at the start of the first line.
            if let Some((_, answer)) = line.split_once(ANSWER) {
                return if answer == "ok" {
                    Ok(())
                } else {
                    Err(answer.to_owned())
                };
            }
        }
    }

    fn path(&self) -> &str {
        self.path.to_str().expect("a UTF-8 path")
    }

    #[track_caller]
    fn can(&mut self, command: &str) {
        assert_eq!(self.run(command), Ok(()), "{command}");
    }

    /// Checks that `command` fails because its traffic is dropped.
    #[track_caller]
    fn waits_in_vain(&mut self, command: &str) {
        let answer = self.run(command).expect_err(command);
        let timeouts = [ErrorKind::TimedOut, ErrorKind::WouldBlock].map(|kind| format!("{kind:?}"));
        assert!(timeouts.contains(&answer), "{command}: {answer}");
    }

    /// Checks that the system refuses `command`.
    #[track_caller]
    fn is_refused(&mut self, command: &str) {
        let refused = format!("{:?}", ErrorKind::PermissionDenied);
        assert_eq!(self.run(command), Err(refused), "{command}");
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs `line`, a command of plain words, and fails unless it succeeds.
fn run(line: &str) {
    let mut words = line.split(' ');
    let status = Command::new(words.next().expect("a program"))
        .args(words)
        .status();
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "{line}: {status:?}"
    );
}

/// A network namespace joined to the host, and a file system for the programs, so that the
/// path of each crosses a mount. Dropping it removes both.
struct Stage {
    directory: PathBuf,
    namespace: String,
}

impl Stage {
    fn build() -> Self {
        let id = std::process::id();
        let stage = Self {
            directory: std::env::temp_dir().join(format!("netmetrics-blocked-{id}")),
            namespace: format!("nmblock{id}"),
        };
        let namespace = &stage.namespace;
        fs::create_dir(&stage.directory).expect("create the directory");
        run(&format!(
            "mount -t tmpfs tmpfs {}",
            stage.directory.display()
        ));
        run(&format!("ip netns add {namespace}"));
        run(&format!(
            "ip link add nmblock0 type veth peer name nmblock1 netns {namespace}"
        ));
        run(&format!("ip addr add {}/30 dev nmblock0", HOST[0]));
        run(&format!("ip addr add {}/64 dev nmblock0 nodad", HOST[1]));
        run("ip link set nmblock0 up");
        run(&format!(
            "ip -n {namespace} addr add {}/30 dev nmblock1",
            PEER[0]
        ));
        run(&format!(
            "ip -n {namespace} addr add {}/64 dev nmblock1 nodad",
            PEER[1]
        ));
        run(&format!("ip -n {namespace} link set nmblock1 up"));
        stage
    }

    /// Starts the program called `name` on the host.
    fn program(&self, name: &str) -> Program {
        self.start(name, None)
    }

    /// Starts the program at the other end, answering at port 7 of both its addresses.
    fn peer(&self) -> Program {
        let mut peer = self.start("peer", Some(&self.namespace));
        for address in PEER {
            peer.can(&format!("serve {}", at(address, 7)));
        }
        peer
    }

    fn start(&self, name: &str, namespace: Option<&str>) -> Program {
        let path = self.directory.join(name);
        fs::copy(std::env::current_exe().expect("this binary"), &path).expect("copy this binary");
        let mut command = match namespace {
            Some(namespace) => {
                let mut command = Command::new("ip");
                command.args(["netns", "exec", namespace]).arg(&path);
                command
            }
            None => Command::new(&path),
        };
        let mut child = command
            .args(["--ignored", "--exact", "child_program", "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the program");
        Program {
            path,
            commands: child.stdin.take().expect("its input"),
            answers: BufReader::new(child.stdout.take().expect("its output")).lines(),
            child,
        }
    }

    /// Where this test's blocker pins its links.
    fn pins(&self) -> PathBuf {
        Path::new("/sys/fs/bpf").join(&self.namespace)
    }

    fn filter(&self) -> ProgramBlocker {
        ProgramBlocker::start(&self.pins(), false).expect("start blocking")
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // No panic here: this runs while a failed test unwinds. The pair would go with its
        // namespace, but only some time later, when another test may want the name.
        for (program, arguments) in [
            ("ip", vec!["link", "del", "nmblock0"]),
            ("ip", vec!["netns", "del", &self.namespace]),
            ("umount", vec!["-l", self.directory.to_str().unwrap_or("")]),
        ] {
            let _ = Command::new(program).args(arguments).status();
        }
        let _ = fs::remove_dir(&self.directory);
        let _ = program_block::clear_leftover(&self.pins());
    }
}

fn at(address: &str, port: u16) -> SocketAddr {
    SocketAddr::new(address.parse().expect("address"), port)
}

fn block(filter: &mut ProgramBlocker, program: &Program, traffic: BlockedTraffic) {
    let programs = BTreeMap::from([(program.path().to_owned(), traffic)]);
    filter.block_only(&programs).expect("block the program");
}

fn unblock(filter: &mut ProgramBlocker) {
    filter.block_only(&BTreeMap::new()).expect("block nothing");
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn what_a_blocked_program_opens_is_refused_and_what_it_has_open_goes_silent() {
    let stage = Stage::build();
    let _peer = stage.peer();
    let mut filter = stage.filter();
    let mut blocked = stage.program("blocked");
    let mut other = stage.program("other");
    for address in PEER.map(|address| at(address, 7)) {
        blocked.can(&format!("connect old {address}"));
        other.can(&format!("connect old {address}"));

        block(&mut filter, &blocked, OUTBOUND);
        blocked.waits_in_vain("use old");
        blocked.is_refused(&format!("connect new {address}"));
        blocked.is_refused(&format!("ask-udp {address}"));
        // The same program under another path is another program.
        other.can("use old");
        other.can(&format!("connect new {address}"));
        other.can(&format!("ask-udp {address}"));

        unblock(&mut filter);
        blocked.can(&format!("connect new {address}"));
        blocked.can("use new");
        blocked.can(&format!("ask-udp {address}"));
    }

    // A program that starts once it is blocked has no socket from before.
    block(&mut filter, &blocked, OUTBOUND);
    let mut again = stage.program("again");
    let programs = BTreeMap::from([(again.path().to_owned(), BOTH)]);
    filter.block_only(&programs).expect("block another");
    again.is_refused(&format!("connect new {}", at(PEER[0], 7)));
    blocked.can(&format!("connect new {}", at(PEER[0], 7)));
    drop(filter);
    again.can(&format!("connect new {}", at(PEER[0], 7)));
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn each_direction_is_blocked_apart_from_the_other() {
    let stage = Stage::build();
    let mut peer = stage.peer();
    let mut filter = stage.filter();
    let mut server = stage.program("server");
    for (index, address) in HOST.into_iter().enumerate() {
        let local = at(address, 7);
        let outside = at(PEER[index], 7);
        server.can(&format!("serve {local}"));
        peer.can(&format!("connect old {local}"));
        peer.can(&format!("ask-udp {local}"));

        block(&mut filter, &server, INBOUND);
        peer.waits_in_vain("use old");
        peer.waits_in_vain(&format!("connect new {local}"));
        peer.waits_in_vain(&format!("ask-udp {local}"));
        server.can(&format!("connect out {outside}"));
        server.can(&format!("ask-udp {outside}"));

        block(&mut filter, &server, OUTBOUND);
        peer.can(&format!("connect new {local}"));
        peer.can(&format!("ask-udp {local}"));
        server.waits_in_vain("use out");
        server.is_refused(&format!("connect out {outside}"));

        unblock(&mut filter);
    }
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn sockets_older_than_the_blocker_are_blocked_too() {
    let stage = Stage::build();
    let mut peer = stage.peer();
    let mut old = stage.program("old");
    let local = at(HOST[0], 7);
    let outside = at(PEER[0], 7);
    old.can(&format!("serve {local}"));
    old.can(&format!("connect out {outside}"));
    peer.can(&format!("connect in {local}"));

    let mut filter = stage.filter();
    old.can("use out");
    peer.can("use in");
    // Nothing says which end opened a connection this old, so one direction leaves it alone.
    block(&mut filter, &old, INBOUND);
    old.can("use out");
    peer.can("use in");
    peer.waits_in_vain(&format!("connect new {local}"));
    peer.waits_in_vain(&format!("ask-udp {local}"));

    block(&mut filter, &old, BOTH);
    old.waits_in_vain("use out");
    peer.waits_in_vain("use in");
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn a_blocked_program_can_use_loopback() {
    let stage = Stage::build();
    let mut filter = stage.filter();
    let mut blocked = stage.program("blocked");
    block(&mut filter, &blocked, BOTH);
    for address in ["127.0.0.1", "::1"].map(|address| at(address, 47_393)) {
        blocked.can(&format!("serve {address}"));
        blocked.can(&format!("connect local {address}"));
        blocked.can(&format!("ask-udp {address}"));
    }
}

/// The kernel makes the TCP sockets under a Multipath TCP one, and no process does.
#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn a_multipath_tcp_server_is_blocked_like_any_other() {
    if let Err(error) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::from(MPTCP))) {
        eprintln!("this kernel has no Multipath TCP: {error}");
        return;
    }
    let stage = Stage::build();
    let mut peer = stage.peer();
    let mut filter = stage.filter();
    let mut server = stage.program("server");
    let local = at(HOST[0], 8);
    server.can(&format!("serve-mptcp {local}"));
    peer.can(&format!("connect old {local}"));
    block(&mut filter, &server, INBOUND);
    peer.waits_in_vain("use old");
    peer.waits_in_vain(&format!("connect new {local}"));
}

/// An update replaces the file, and the program that still runs from the old one keeps its
/// path, as `/proc/<pid>/exe` shows.
#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn a_program_stays_blocked_when_its_file_is_replaced() {
    let stage = Stage::build();
    let _peer = stage.peer();
    let mut filter = stage.filter();
    let mut old = stage.program("updated");
    let outside = at(PEER[0], 7);
    block(&mut filter, &old, OUTBOUND);

    let staged = stage.directory.join("staged");
    fs::copy(&old.path, &staged).expect("stage the update");
    fs::rename(&staged, &old.path).expect("update the program");
    old.is_refused(&format!("connect new {outside}"));
    fs::remove_file(&old.path).expect("make way for the copy");
    let mut updated = stage.program("updated");
    updated.is_refused(&format!("connect new {outside}"));
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn blocks_outlive_the_blocker_only_when_asked_to() {
    let stage = Stage::build();
    let _peer = stage.peer();
    let mut blocked = stage.program("blocked");
    let connect = format!("connect new {}", at(PEER[0], 7));

    for outlive_process in [false, true] {
        let start = || ProgramBlocker::start(&stage.pins(), outlive_process).expect("start");
        let mut filter = start();
        block(&mut filter, &blocked, OUTBOUND);
        assert_eq!(stage.pins().exists(), outlive_process);
        blocked.is_refused(&connect);
        drop(filter);
        blocked.can(&connect);

        let mut filter = start();
        block(&mut filter, &blocked, OUTBOUND);
        filter.leave_installed().expect("leave the block");
        blocked.is_refused(&connect);
        program_block::clear_leftover(&stage.pins()).expect("clear the block");
        blocked.can(&connect);

        let mut filter = start();
        block(&mut filter, &blocked, OUTBOUND);
        filter.leave_installed().expect("leave the block");
        // The next blocker takes over, with nothing blocked.
        let filter = start();
        blocked.can(&connect);
        drop(filter);
        assert!(!stage.pins().join("allow_egress").exists());
    }
    program_block::clear_leftover(&stage.pins()).expect("nothing left to clear");
}

#[test]
#[ignore = "requires root, Linux 5.11 with BTF, cgroup v2 and iproute2"]
fn a_path_no_program_has_changes_nothing() {
    let stage = Stage::build();
    let _peer = stage.peer();
    let mut filter = stage.filter();
    let mut blocked = stage.program("blocked");
    block(&mut filter, &blocked, OUTBOUND);
    let programs = BTreeMap::from([("not/absolute".to_owned(), BOTH)]);
    filter
        .block_only(&programs)
        .expect_err("not a program's path");
    blocked.is_refused(&format!("connect new {}", at(PEER[0], 7)));
}
