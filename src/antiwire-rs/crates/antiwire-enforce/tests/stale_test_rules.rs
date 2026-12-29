//! Removes the firewall rules Windows leaves behind for cargo test binaries
//! (elevated privileges required).
//!
//! When a test binary listens on a socket, Windows Defender Firewall asks
//! whether to allow it and records the answer as an inbound "Query User" rule
//! for that exact executable. Every rebuild gets a new hash in its file name,
//! so every rebuild leaves another rule. These are not Antiwire rules; the
//! enforcement tests clean up their own.

#![cfg(windows)]

use std::process::Command;

/// Rule IDs Windows gives prompt answers, restricted to cargo's hashed test
/// and bench executables: `build\<package>\<hash>\out\<name>-<hash>.exe`, or
/// `deps\<name>-<hash>.exe` from an older cargo. Anything else, including a
/// `target\debug\antiwire-daemon.exe` rule or another program's, is kept.
const STALE_RULE_ID: &str = r"^(TCP|UDP) Query User\{[0-9A-Fa-f-]+\}.*\\(deps|build\\[^\\]+\\[0-9a-f]{16}\\out)\\[^\\]+-[0-9a-f]{16}\.exe$";

fn powershell(script: &str) -> String {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "powershell failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn stale_rules_script(action: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         Get-NetFirewallRule | Where-Object {{ $_.Name -match '{STALE_RULE_ID}' }} | {action}"
    )
}

#[test]
fn only_hashed_test_binaries_match() {
    const RULE: &str = r"TCP Query User{6CDB9535-A6D6-4E03-803B-6FADC6086086}C:\repo\target\debug";
    for (path, stale) in [
        (r"\deps\antiwire_dns-1d9673e605b8ebb6.exe", true),
        (
            r"\build\antiwire-dns\1d9673e605b8ebb6\out\antiwire_dns-1d9673e605b8ebb6.exe",
            true,
        ),
        (r"\antiwire-daemon.exe", false),
        (r"\build\antiwire-dns\out\antiwire_dns.exe", false),
        (r"\out\antiwire_dns-1d9673e605b8ebb6.exe", false),
    ] {
        let matched = powershell(&format!("'{RULE}{path}' -match '{STALE_RULE_ID}'"));
        assert_eq!(
            matched.trim(),
            if stale { "True" } else { "False" },
            "{path}"
        );
    }
}

#[test]
#[ignore = "requires administrator; deletes firewall rules"]
fn remove_stale_test_binary_rules() {
    let removed = powershell(&stale_rules_script(
        "ForEach-Object { $_.Name; $_ | Remove-NetFirewallRule }",
    ));
    let removed: Vec<&str> = removed.lines().filter(|line| !line.is_empty()).collect();
    println!("removed {} rules", removed.len());
    for id in &removed {
        println!("  {id}");
    }

    let left = powershell(&stale_rules_script("Measure-Object | ForEach-Object Count"));
    assert_eq!(left.trim(), "0", "stale rules remain after cleanup");
}
