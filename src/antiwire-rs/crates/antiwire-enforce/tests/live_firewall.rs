//! Live firewall integration tests (elevated privileges required).

use antiwire_enforce::EnforcementClient;
use antiwire_policy::{EnforcementOp, RuleDirection, Verdict};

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

/// A started client whose data directory lasts until the test ends.
fn started_client() -> (tempfile::TempDir, EnforcementClient) {
    let data_dir = tempfile::tempdir().expect("data directory");
    let client = EnforcementClient::try_new(data_dir.path()).expect("firewall worker");
    client.start().expect("start");
    (data_dir, client)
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

    let (data_dir, client) = started_client();
    assert!(pf_is_enabled(), "started");
    client.close(true).expect("persistent stop");
    drop(client);
    assert!(pf_is_enabled(), "rules that stay installed need pf");

    let next = || {
        let client = EnforcementClient::try_new(data_dir.path()).expect("firewall worker");
        client.start().expect("start");
        client
    };
    let client = next();
    client.close(false).expect("stop");
    drop(client);
    assert_eq!(pf_is_enabled(), before, "after a daemon that took over");

    // A daemon that is killed releases nothing. What it leaves is the reaper's to clean up.
    std::mem::forget(next());
    assert!(pf_is_enabled(), "killed");
    antiwire_enforce::purge_ephemeral_rules(data_dir.path()).expect("purge");
    assert_eq!(pf_is_enabled(), before, "after a daemon that was killed");
}

#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_doh_block_rules() {
    let (_data_dir, client) = started_client();
    client
        .apply(EnforcementOp::AddDohBlock {
            doh_ips: vec!["1.1.1.1".to_owned()],
            port: 443,
        })
        .expect("doh block");
    client
        .apply(EnforcementOp::RemoveDohBlocks)
        .expect("remove");
    client.stop().expect("stop");
}

/// A documentation address, which nothing answers at.
#[cfg(windows)]
fn test_host() -> String {
    "203.0.113.97".to_owned()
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
        .apply(EnforcementOp::AddDohBlock {
            doh_ips: vec![host.clone()],
            port: 443,
        })
        .expect("doh block");
    assert!(
        !daemon_is_kept_from(&host),
        "the DoH block stops the daemon"
    );

    client
        .apply(EnforcementOp::AddIpRule {
            rule_id: 1,
            ip: host.clone(),
            verdict: Verdict::Block,
            direction: RuleDirection::Outbound,
        })
        .expect("ip rule");
    assert!(
        daemon_is_kept_from(&host),
        "the user's rule spares the daemon"
    );
    client.stop().expect("stop");
}

/// Installs a country block that must split, so the resulting native rules can
/// be inspected in the Windows firewall UI.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_country_block_names_are_readable() {
    use std::sync::Arc;

    // Shrink the ceiling to exercise the multi-part path without generating
    // tens of thousands of networks.
    let networks: Arc<[ipnet::IpNet]> = (0..7u32)
        .map(|index| {
            let octets = index.to_be_bytes();
            ipnet::IpNet::new(
                std::net::Ipv4Addr::new(240, octets[1], octets[2], octets[3]).into(),
                32,
            )
            .expect("net")
        })
        .collect();

    cap_address_sets_at_three();
    let (_data_dir, client) = started_client();
    let installed = client.apply(EnforcementOp::AddCountryBlock {
        rule_id: 1,
        code: "US".to_owned(),
        networks: Arc::clone(&networks),
        verdict: Verdict::Block,
        direction: RuleDirection::Both,
    });
    println!("install result: {installed:?}");

    // Optionally hold the rules so the OS view can be inspected before cleanup.
    if std::env::var("FIREW_KEEP_RULES").is_ok() {
        println!("holding rules for 20s for inspection...");
        std::thread::sleep(std::time::Duration::from_secs(20));
    }

    let _ = client.apply(EnforcementOp::RemoveCountryBlock {
        rule_id: 1,
        code: "US".to_owned(),
    });
    let _ = client.stop();
}

/// Replaces a multi-part country block in place, then removes it. The re-add at
/// the end fails on a duplicate key if the removal left any native rule behind.
#[test]
#[ignore = "requires administrator and native firewall access"]
fn live_country_block_replace_then_remove_leaves_nothing() {
    use std::sync::Arc;

    let networks = |count: u32| -> Arc<[ipnet::IpNet]> {
        (0..count)
            .map(|index| {
                let octets = index.to_be_bytes();
                ipnet::IpNet::new(
                    std::net::Ipv4Addr::new(240, octets[1], octets[2], octets[3]).into(),
                    32,
                )
                .expect("net")
            })
            .collect()
    };
    let add = |count: u32| EnforcementOp::AddCountryBlock {
        rule_id: 7,
        code: "ZZ".to_owned(),
        networks: networks(count),
        verdict: Verdict::Block,
        direction: RuleDirection::Both,
    };
    let remove = EnforcementOp::RemoveCountryBlock {
        rule_id: 7,
        code: "ZZ".to_owned(),
    };

    cap_address_sets_at_three();
    let (_data_dir, client) = started_client();

    // Three parts, then two: one part is updated in place, one is retired.
    client.apply(add(7)).expect("install three parts");
    client.apply(add(5)).expect("replace with two parts");
    // And back up to three: an existing part is updated, a new one created.
    client.apply(add(8)).expect("replace with three parts");

    client.apply(remove.clone()).expect("remove");
    client.apply(add(7)).expect("re-add after a clean removal");
    client.apply(remove).expect("final remove");
    client.stop().expect("stop");
}
