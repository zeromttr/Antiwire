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
/// and bench executables. Older versions of cargo put them in `deps`, newer ones in
/// `build\<package>\<hash>\out`. Anything else, including a
/// `target\debug\antiwire-daemon.exe` rule or another program's, is kept.
const STALE_RULE_ID: &str = concat!(
    r"^(TCP|UDP) Query User\{[0-9A-Fa-f-]+\}.*",
    r"\\(deps|build\\[^\\]+\\[0-9a-f]{16}\\out)\\[^\\]+-[0-9a-f]{16}\.exe$"
);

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

/// The rule ID of an answer for the program at `path`, which Windows writes in lower case.
fn rule_id(path: &str) -> String {
    format!(
        "TCP Query User{{DB3AC0B6-3A5B-4C50-9410-3FE9266BAC42}}{}",
        path.to_lowercase()
    )
}

/// Which of the rule IDs of `paths` the cleanup would remove. It reads no rules.
fn stale(paths: &[&str]) -> Vec<bool> {
    let ids: Vec<_> = paths
        .iter()
        .map(|path| format!("'{}'", rule_id(path).replace('\'', "''")))
        .collect();
    powershell(&format!(
        "@({}) | ForEach-Object {{ $_ -match '{STALE_RULE_ID}' }}",
        ids.join(",")
    ))
    .lines()
    .map(|line| line.trim() == "True")
    .collect()
}

#[test]
fn only_cargo_test_binaries_are_stale() {
    // This test is such a binary, wherever the cargo that built it puts them.
    let this = std::env::current_exe().expect("this binary");
    let this = this.to_str().expect("a path in Unicode");
    assert_eq!(
        stale(&[
            this,
            r"C:\antiwire\target\debug\deps\antiwire_dns-c8a7120835040087.exe",
            r"C:\antiwire\target\debug\build\antiwire-dns\c8a7120835040087\out\antiwire_dns-c8a7120835040087.exe",
        ]),
        [true; 3]
    );
    assert_eq!(
        stale(&[
            r"C:\antiwire\target\debug\antiwire-daemon.exe",
            r"C:\Program Files\Antiwire\antiwire-daemon.exe",
            r"C:\tools\out\server-c8a7120835040087.exe",
            r"C:\antiwire\target\debug\build\antiwire-dns\c8a7120835040087\out\server.exe",
        ]),
        [false; 4]
    );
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
