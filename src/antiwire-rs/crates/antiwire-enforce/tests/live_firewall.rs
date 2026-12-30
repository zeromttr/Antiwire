//! Live firewall integration tests (elevated privileges required).
//!
//! Each names its rules by a prefix of its own, so an installed daemon keeps its rules.

use antiwire_enforce::test_support::HostFirewall;
use antiwire_enforce::{DohBlock, EnforcementClient};
#[cfg(any(windows, target_os = "linux"))]
use antiwire_policy::ProgramBlock;
use antiwire_policy::{
    CountrySnapshot, RuleDirection, RuleSnapshot, TargetType, UserRule, Verdict,
};

/// Shrinks the address-set ceiling the enforcement client reads at start, so a
/// few networks exercise the multi-part path.
#[expect(
    unsafe_code,
    reason = "edition 2024 makes std::env::set_var unsafe; there is no safe way to set it"
)]
fn cap_address_sets_at_three() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: `set_var` is unsound only while another thread reads the environment
        // outside std. In this binary only std reads it (`EnforcementClient::start`
        // through `std::env::var`), and std serializes its reads and writes on one lock.
        // `Once` keeps the write to a single call with a single value.
        unsafe { std::env::set_var("FIREW_MAX_ADDRESS_SET_ENTRIES", "3") };
    });
}

fn start(firewall: &HostFirewall, data_dir: &tempfile::TempDir) -> EnforcementClient {
    let client = firewall.client(data_dir.path()).expect("firewall worker");
    client.start().expect("start");
    client
}

/// A started client whose data directory lasts until the test ends.
fn started_client() -> (tempfile::TempDir, EnforcementClient) {
    let data_dir = tempfile::tempdir().expect("data directory");
    let client = start(&HostFirewall::isolated(), &data_dir);
    (data_dir, client)
}

fn doh_block(address: &str) -> DohBlock {
    DohBlock {
        addresses: vec![address.to_owned()],
        port: 443,
    }
}

/// A block on `count` addresses, saved as rule `id`.
fn country(id: i32, code: &str, count: u32) -> UserRule {
    let networks = (0..count)
        .map(|index| {
            let octets = index.to_be_bytes();
            ipnet::IpNet::new(
                std::net::Ipv4Addr::new(240, octets[1], octets[2], octets[3]).into(),
                32,
            )
            .expect("net")
        })
        .collect();
    CountrySnapshot::new(id, code, networks, Verdict::Block, RuleDirection::Both).into()
}

#[cfg(target_os = "macos")]
fn pf_is_enabled() -> bool {
    let info = std::process::Command::new("/sbin/pfctl")
        .args(["-s", "info"])
        .output()
        .expect("run pfctl");
    assert!(info.status.success(), "pfctl -s info failed: {info:?}");
    String::from_utf8_lossy(&info.stdout).contains("Status: Enabled")
}

/// pf is disabled on a Mac until something enables it, and enforces no rule until then. The
/// daemon enables it for its own rules, and leaves it as it was once they are gone, however
/// the daemon ended.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires root; enables pf while it runs"]
fn live_pf_runs_for_as_long_as_rules_may_be_installed() {
    let before = pf_is_enabled();
    println!("pf enabled before the test: {before}");

    let firewall = HostFirewall::isolated();
    let data_dir = tempfile::tempdir().expect("data directory");
    let next = || start(&firewall, &data_dir);
    let client = next();
    assert!(pf_is_enabled(), "started");
    client.close(true).expect("persistent stop");
    drop(client);
    assert!(pf_is_enabled(), "rules that stay installed need pf");

    let client = next();
    client.close(false).expect("stop");
    drop(client);
    assert_eq!(pf_is_enabled(), before, "after a daemon that took over");

    // A daemon that is killed releases nothing. What it leaves is the reaper's to clean up.
    std::mem::forget(next());
    assert!(pf_is_enabled(), "killed");
    firewall
        .purge_ephemeral_rules(data_dir.path())
        .expect("purge");
    assert_eq!(pf_is_enabled(), before, "after a daemon that was killed");
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_doh_block_rules() {
    let (_data_dir, client) = started_client();
    client
        .set_doh_block(Some(doh_block("1.1.1.1")))
        .expect("doh block");
    client.set_doh_block(None).expect("remove");
    client.stop().expect("stop");
}

/// These tests run beside an installed daemon, and must not remove its rules.
#[test]
#[ignore = "requires administrator or root and native firewall access"]
fn live_a_test_leaves_the_rules_of_others() {
    let (_other_dir, other) = started_client();
    other.remove_all_managed().expect("claim the prefix");
    other.set_rule(country(1, "ZZ", 1)).expect("rule");

    let (_data_dir, client) = started_client();
    client.remove_all_managed().expect("remove all");
    client.stop().expect("stop");

    assert_eq!(other.check_rules().expect("check"), 0, "rules put back");
    other.stop().expect("stop");
}

/// A documentation address, which nothing answers at.
#[cfg(any(windows, target_os = "linux"))]
const NOBODY: &str = "203.0.113.97";

#[cfg(windows)]
fn test_host() -> String {
    NOBODY.to_owned()
}

/// This machine's own address, where a test can listen. It is not loopback, which an IP
/// rule never covers.
#[cfg(unix)]
fn test_host() -> String {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    // Connecting a UDP socket sends nothing. It picks the address to send from.
    socket.connect("203.0.113.97:443").expect("route");
    socket.local_addr().expect("address").ip().to_string()
}

/// Whether the firewall keeps the daemon's own connection from `host`. Windows fails a TCP
/// connection it blocks, but drops a blocked datagram and reports it sent.
#[cfg(windows)]
fn daemon_is_kept_from(host: &str) -> bool {
    let address = std::net::SocketAddr::new(host.parse().expect("address"), 443);
    let error = std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(1))
        .expect_err("nothing listens on a documentation address");
    error.kind() == std::io::ErrorKind::PermissionDenied
}

/// Whether the firewall keeps the daemon's own datagram from arriving at `host`. macOS
/// drops a blocked one and reports it sent, so only its arrival tells.
#[cfg(unix)]
fn daemon_is_kept_from(host: &str) -> bool {
    let server = std::net::UdpSocket::bind((host, 443)).expect("listen");
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .expect("timeout");
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    #[cfg(target_os = "linux")]
    netmetrics::dns_divert::exempt_socket(&socket).expect("mark");
    let sent = socket.send_to(b"x", (host, 443));
    let received = server.recv(&mut [0]);
    println!("sent {sent:?}, received {received:?}");
    received.is_err()
}

/// The resolver has to reach the servers the block keeps other programs from.
/// A rule of the user's own exempts nobody.
#[test]
#[ignore = "requires administrator or root and native firewall access"]
fn live_doh_block_leaves_the_daemon_alone() {
    let host = test_host();
    let (_data_dir, client) = started_client();
    client
        .set_doh_block(Some(doh_block(&host)))
        .expect("doh block");
    assert!(
        !daemon_is_kept_from(&host),
        "the DoH block stops the daemon"
    );

    client
        .set_rule(UserRule::Simple(RuleSnapshot {
            id: 1,
            target_type: TargetType::Ip,
            target: host.clone(),
            verdict: Verdict::Block,
            direction: RuleDirection::Outbound,
        }))
        .expect("ip rule");
    assert!(
        daemon_is_kept_from(&host),
        "the user's rule spares the daemon"
    );
    client.stop().expect("stop");
}

#[cfg(windows)]
use daemon_is_kept_from as program_is_kept_from;

/// Whether the system refuses to send a datagram of this program to `host`.
#[cfg(target_os = "linux")]
fn program_is_kept_from(host: &str) -> bool {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    let sent = socket.send_to(b"x", (host, 443));
    println!("sent {sent:?}");
    sent.is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
}

/// A block on this very program, saved as rule `id`.
#[cfg(target_os = "linux")]
fn block_on_this_program(id: i32) -> UserRule {
    let program = std::env::current_exe().expect("this program");
    let path = program.to_str().expect("a readable path").to_owned();
    ProgramBlock { id, path }.into()
}

/// The blocks are no firewall rules on Linux, and stay and go with them all the same.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, native firewall access and Linux 5.11 with BTF"]
fn live_a_blocked_program_stays_blocked_without_the_daemon_when_rules_do() {
    let firewall = HostFirewall::isolated();
    let data_dir = tempfile::tempdir().expect("data directory");
    let next = |keep| {
        let client = firewall.client(data_dir.path()).expect("firewall worker");
        client.start_with_persistence(keep).expect("start");
        client.remove_all_managed().expect("clear what was left");
        assert!(!program_is_kept_from(NOBODY), "a block of the last daemon");
        client.set_rule(block_on_this_program(1)).expect("block");
        assert!(program_is_kept_from(NOBODY));
        client
    };

    next(false).close(false).expect("stop");
    assert!(!program_is_kept_from(NOBODY), "the block was to go");

    next(false).close(true).expect("persistent stop");
    assert!(program_is_kept_from(NOBODY), "the block was to stay");
    next(true).close(true).expect("persistent stop");
    assert!(program_is_kept_from(NOBODY), "the block was to stay");
    firewall
        .purge_ephemeral_rules(data_dir.path())
        .expect("purge");
    assert!(!program_is_kept_from(NOBODY), "the block was purged");
}

/// The test is the blocked program, and everything it is allowed allows this connection.
#[cfg(any(windows, target_os = "linux"))]
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_a_blocked_program_is_blocked_whatever_is_allowed() {
    let host = NOBODY;
    let program = std::env::current_exe().expect("this program");
    let program = program.to_str().expect("a readable path");
    let (_data_dir, client) = started_client();
    let allow = |id, target_type, target: &str| {
        let rule = UserRule::Simple(RuleSnapshot {
            id,
            target_type,
            target: target.to_owned(),
            verdict: Verdict::Allow,
            direction: RuleDirection::Outbound,
        });
        client.set_rule(rule).expect("allow rule");
    };
    allow(1, TargetType::App, program);
    allow(2, TargetType::Ip, host);
    assert!(client.supports_application_rules().expect("support"));
    assert!(!program_is_kept_from(host), "nothing blocks it yet");

    let block = ProgramBlock {
        id: 3,
        path: program.to_owned(),
    };
    client.set_rule(block.into()).expect("block");
    assert!(program_is_kept_from(host), "an allow rule won");
    assert_eq!(client.check_rules().expect("check"), 0, "rules put back");

    client.clear_rule(3).expect("lift");
    assert!(!program_is_kept_from(host), "the block is gone");
    client.stop().expect("stop");
}

/// Installs a country block that must split, so the resulting native rules can
/// be inspected in the Windows firewall UI.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_country_block_names_are_readable() {
    // Shrink the ceiling to exercise the multi-part path without generating
    // tens of thousands of networks.
    cap_address_sets_at_three();
    let (_data_dir, client) = started_client();
    let installed = client.set_rule(country(1, "US", 7));
    println!("install result: {installed:?}");

    // Optionally hold the rules so the OS view can be inspected before cleanup.
    if std::env::var("FIREW_KEEP_RULES").is_ok() {
        println!("holding rules for 20s for inspection...");
        std::thread::sleep(std::time::Duration::from_secs(20));
    }

    let _ = client.clear_rule(1);
    let _ = client.stop();
}

/// Replaces a multi-part country block in place, then removes it. The re-add at
/// the end fails on a duplicate key if the removal left any native rule behind.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_country_block_replace_then_remove_leaves_nothing() {
    cap_address_sets_at_three();
    let (_data_dir, client) = started_client();
    let zz = |count| country(7, "ZZ", count);

    // Three parts, then two: one part is updated in place, one is retired.
    client.set_rule(zz(7)).expect("install three parts");
    client.set_rule(zz(5)).expect("replace with two parts");
    // And back up to three: an existing part is updated, a new one created.
    client.set_rule(zz(8)).expect("replace with three parts");

    client.clear_rule(7).expect("remove");
    client
        .set_rule(zz(7))
        .expect("re-add after a clean removal");
    client.clear_rule(7).expect("final remove");
    client.stop().expect("stop");
}
