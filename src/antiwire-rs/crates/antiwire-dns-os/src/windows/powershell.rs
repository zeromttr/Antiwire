//! PowerShell / netsh fallback for DNS capture, redirect, and restore.

use std::io;
use std::process::ExitStatus;

use tracing::warn;

use super::state::{AF_IPV6, fallback_servers, parse_restore_snapshot};
use crate::RedirectCoverage;

/// The redirect script's exit code when some adapters changed and others
/// failed. `exit 1` is kept for a redirect that changed nothing, which is
/// also what PowerShell itself returns for a script that fails.
const PARTIAL_REDIRECT_EXIT: i32 = 3;

/// The interface `Get-DnsClientServerAddress` lists for loopback itself, which
/// is never redirected or reset.
const LOOPBACK_INTERFACE: &str = "Loopback Pseudo-Interface 1";

const CAPTURE_SCRIPT: &str = r"
$ifs = Get-NetIPInterface | Where-Object { $_.ConnectionState -eq 'Connected' -and $_.InterfaceAlias -ne 'Loopback Pseudo-Interface 1' };
$ifs | ForEach-Object {
  $dns = Get-DnsClientServerAddress -InterfaceAlias $_.InterfaceAlias -AddressFamily $_.AddressFamily -ErrorAction SilentlyContinue;
  if ($dns) {
    $guid = (Get-NetAdapter -InterfaceAlias $dns.InterfaceAlias -ErrorAction SilentlyContinue).InterfaceGuid;
    $hive = if ($dns.AddressFamily -eq 23) { 'Tcpip6' } else { 'Tcpip' };
    $ns = '';
    if ($guid) { $ns = (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $hive + '\Parameters\Interfaces\' + $guid) -Name NameServer -ErrorAction SilentlyContinue).NameServer };
    [PSCustomObject]@{ InterfaceAlias = $dns.InterfaceAlias; InterfaceGuid = [string]$guid; AddressFamily = [int]$dns.AddressFamily; Dhcp = [string]::IsNullOrEmpty($ns); Servers = @($dns.ServerAddresses) }
  }
} | ConvertTo-Json -Compress -Depth 3
";

/// Current adapter DNS as a JSON snapshot, or `None` when it cannot be captured.
///
/// `None` refuses the redirect. Persisting `"[]"` for a failed capture would make
/// a later restore take the empty-snapshot path, which overwrites every
/// adapter's DNS instead of putting back what was there.
pub fn capture_state() -> Option<String> {
    normalize_capture(&execute_with_output(CAPTURE_SCRIPT)?)
}

/// Accepts a capture only if it is a non-empty snapshot that restore can apply.
///
/// `ConvertTo-Json` prints a lone object without the array brackets.
fn normalize_capture(output: &str) -> Option<String> {
    let trimmed = output.trim();
    let normalized = if trimmed.starts_with('[') {
        trimmed.to_owned()
    } else {
        format!("[{trimmed}]")
    };
    match parse_restore_snapshot(&normalized) {
        Some(entries) if !entries.is_empty() => Some(normalized),
        Some(_) => {
            warn!("powershell capture found no connected adapters; DNS left unchanged");
            None
        }
        None => {
            warn!("powershell capture returned an unrestorable snapshot; DNS left unchanged");
            None
        }
    }
}

/// Points each connected adapter family `plan` records, and no other, at
/// loopback. Returns whether every one it tried changed, or `None` when none
/// did.
pub fn redirect(redirect_v6: bool, plan: &str) -> Option<RedirectCoverage> {
    interpret_redirect_result(apply_snapshot(plan, Some(redirect_v6)))
}

pub fn restore(saved_state_json: &str) -> bool {
    interpret_powershell_result(apply_snapshot(saved_state_json, None))
}

const APPLY_SCRIPT: &str = include_str!("apply_dns.ps1");

fn apply_snapshot(snapshot: &str, redirect: Option<bool>) -> io::Result<ExitStatus> {
    let payload = plan_input(snapshot, redirect)?;
    super::command::powershell_with_input(APPLY_SCRIPT, payload, super::command::COMMAND_TIMEOUT)
        .map(|output| output.status)
}

fn plan_input(snapshot: &str, redirect: Option<bool>) -> io::Result<Vec<u8>> {
    let mut entries = parse_restore_snapshot(snapshot)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS snapshot"))?;
    for entry in &mut entries {
        if !entry.dhcp && entry.servers.is_empty() {
            entry.servers = fallback_servers(entry.address_family)
                .split(',')
                .map(str::to_owned)
                .collect();
        }
    }
    let netsh = antiwire_system_program::require_system_program("netsh")?;
    Ok(serde_json::to_vec(&serde_json::json!({
        "entries":entries, "netsh":netsh, "af6":AF_IPV6, "loopback":LOOPBACK_INTERFACE,
        "redirect":redirect.is_some(), "ipv6":redirect.unwrap_or(false), "partial":PARTIAL_REDIRECT_EXIT
    }))?)
}

fn execute_with_output(command: &str) -> Option<String> {
    match super::command::powershell(command) {
        Ok(output) if output.status.success() => {
            Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        }
        Ok(output) => {
            warn!(
                status = %output.status,
                "powershell capture exited unsuccessfully"
            );
            None
        }
        Err(error) => {
            warn!(error = %error, "powershell capture failed");
            None
        }
    }
}

pub fn flush_cache() {
    let _ = execute_script("Clear-DnsClientCache -ErrorAction SilentlyContinue");
}

fn execute_script(command: &str) -> bool {
    interpret_powershell_result(super::command::powershell(command).map(|output| output.status))
}

/// Reads the redirect script's outcome: success is complete, its partial exit
/// code is partial, and anything else redirected nothing.
fn interpret_redirect_result(result: io::Result<ExitStatus>) -> Option<RedirectCoverage> {
    match result {
        Ok(status) if status.code() == Some(PARTIAL_REDIRECT_EXIT) => {
            warn!("some adapters' DNS could not be redirected; they are retried");
            Some(RedirectCoverage::Partial)
        }
        other => interpret_powershell_result(other).then_some(RedirectCoverage::Complete),
    }
}

fn interpret_powershell_result(result: io::Result<ExitStatus>) -> bool {
    match result {
        Ok(status) if status.success() => true,
        Ok(status) => {
            warn!(%status, "powershell DNS script exited unsuccessfully");
            false
        }
        Err(error) => {
            warn!(error = %error, "powershell DNS script failed to start");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::state::{AdapterDnsEntry, serialize_entries};
    use std::io;
    use std::os::windows::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn dhcp_wifi_json() -> String {
        serialize_entries(&[AdapterDnsEntry {
            interface_alias: "Wi-Fi".to_owned(),
            interface_guid: "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".to_owned(),
            address_family: 2,
            dhcp: true,
            servers: vec!["192.168.1.1".to_owned()],
        }])
    }

    fn static_ethernet_json() -> String {
        serialize_entries(&[AdapterDnsEntry {
            interface_alias: "Ethernet".to_owned(),
            interface_guid: String::new(),
            address_family: 2,
            dhcp: false,
            servers: vec!["8.8.8.8".to_owned(), "8.8.4.4".to_owned()],
        }])
    }

    /// The regression this guards: an empty or failed capture used to be saved as
    /// `"[]"`, and restoring that pointed every adapter at Cloudflare.
    #[test]
    fn capture_without_adapters_refuses_the_redirect() {
        assert_eq!(normalize_capture(""), None);
        assert_eq!(normalize_capture("[]"), None);
        assert_eq!(normalize_capture("not json"), None);
    }

    #[test]
    fn capture_rejects_a_snapshot_restore_could_not_apply() {
        let unrestorable = r#"[{"InterfaceAlias":"Wi-Fi","AddressFamily":2,"Dhcp":false,"Servers":["not-an-ip"]}]"#;
        assert_eq!(normalize_capture(unrestorable), None);
    }

    #[test]
    fn capture_wraps_a_single_adapter_object_in_an_array() {
        let single = r#"{"InterfaceAlias":"Wi-Fi","InterfaceGuid":"","AddressFamily":2,"Dhcp":true,"Servers":[]}"#;
        let snapshot = normalize_capture(single).expect("one adapter captured");
        assert!(snapshot.starts_with('['));
        assert_eq!(
            parse_restore_snapshot(&snapshot).map(|entries| entries.len()),
            Some(1)
        );
        assert!(normalize_capture(&dhcp_wifi_json()).is_some());
    }

    #[test]
    fn data_is_canonicalized_before_serializing() {
        let snapshot = static_ethernet_json().replace("8.8.8.8", " 8.8.8.8 ");
        let value: serde_json::Value =
            serde_json::from_slice(&plan_input(&snapshot, None).unwrap()).unwrap();
        assert_eq!(value["entries"][0]["Servers"][0], "8.8.8.8");
        assert!(std::path::Path::new(value["netsh"].as_str().unwrap()).is_absolute());
    }

    #[test]
    fn restore_script_rejects_malformed_json_instead_of_cache_flush_only() {
        assert!(plan_input("{not json}", None).is_err());
        assert!(plan_input("null", None).is_err());
        assert!(
            !restore("{not json}"),
            "malformed JSON must not claim success"
        );
        assert!(!restore("null"), "malformed JSON must not claim success");
    }

    #[test]
    fn restore_script_rejects_injected_servers_and_keeps_recovery_contract() {
        let json = serialize_entries(&[AdapterDnsEntry {
            interface_alias: "Ethernet".to_owned(),
            interface_guid: String::new(),
            address_family: 2,
            dhcp: false,
            servers: vec!["8.8.8.8'; Stop-Computer; '".to_owned()],
        }]);
        assert!(plan_input(&json, None).is_err());
        assert!(
            !restore(&json),
            "invalid snapshot must fail restore so interceptor keeps recovery state"
        );
    }

    #[test]
    fn restore_script_rejects_mixed_valid_and_invalid_entries() {
        let json = serialize_entries(&[
            AdapterDnsEntry {
                interface_alias: "Wi-Fi".to_owned(),
                interface_guid: String::new(),
                address_family: 2,
                dhcp: false,
                servers: vec!["8.8.8.8".to_owned()],
            },
            AdapterDnsEntry {
                interface_alias: String::new(),
                interface_guid: String::new(),
                address_family: 2,
                dhcp: false,
                servers: vec!["1.1.1.1".to_owned()],
            },
        ]);
        assert!(plan_input(&json, None).is_err());
        assert!(!restore(&json));
    }

    fn dual_stack_plan() -> String {
        serialize_entries(&[
            AdapterDnsEntry {
                interface_alias: "Wi-Fi".to_owned(),
                interface_guid: "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".to_owned(),
                address_family: 2,
                dhcp: true,
                servers: vec!["192.168.1.1".to_owned()],
            },
            AdapterDnsEntry {
                interface_alias: "Wi-Fi".to_owned(),
                interface_guid: "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".to_owned(),
                address_family: 23,
                dhcp: true,
                servers: Vec::new(),
            },
            AdapterDnsEntry {
                interface_alias: "Ethernet".to_owned(),
                interface_guid: String::new(),
                address_family: 2,
                dhcp: false,
                servers: vec!["8.8.8.8".to_owned()],
            },
        ])
    }

    // Replace the utility path with a mock before running the same constant
    // script. No command in these tests may access real adapter settings.
    fn simulate(snapshot: &str, redirect: Option<bool>, setup: &str) -> std::process::Output {
        let payload = plan_input(snapshot, redirect).unwrap();
        let mocks = r"
            function Get-NetAdapter {
                if ($adapterError) { throw 'adapter lookup failed' }
                if ($present) { [pscustomobject]@{Name='Wi-Fi'; InterfaceGuid=$plan.entries[0].InterfaceGuid} }
            }
            function Get-NetIPInterface { [pscustomobject]@{ConnectionState='Connected'} }
            function Get-DnsClientServerAddress {
                if ($readError) { throw 'read failed' }
                $rows
            }
            function Set-DnsClientServerAddress {
                param($InterfaceAlias,$ServerAddresses)
                Write-Output ($InterfaceAlias + '=' + ($ServerAddresses -join ','))
            }
            function Clear-DnsClientCache {}
            function mockNetsh {
                Write-Output $args
                $global:LASTEXITCODE = $netshExit
                [Console]::WriteLine(($args -join ' '))
            }
        ";
        let script = APPLY_SCRIPT.replace("& $plan.netsh ", "mockNetsh ");
        assert!(!script.contains("$plan.netsh"));
        let command = format!("{mocks} $netshExit=0; {setup}; {script}");
        super::super::command::powershell_with_input(
            &command,
            payload,
            super::super::command::COMMAND_TIMEOUT,
        )
        .unwrap()
    }

    #[test]
    fn redirect_uses_only_recorded_families_and_reports_partial_failures() {
        let plan = dual_stack_plan();
        let output = simulate(&plan, Some(true), "$present=$true");
        assert_eq!(output.status.code(), Some(0));
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            ["Wi-Fi=127.0.0.1", "Wi-Fi=::1", "Ethernet=127.0.0.1"]
        );
        assert_eq!(simulate("[]", Some(true), "").status.code(), Some(1));
        for (case, expected) in [
            ("$present = $false; $family = 23", 0),
            ("$present = $true; $family = 2", 0),
            ("$present = $true; $family = 23", PARTIAL_REDIRECT_EXIT),
            ("$readError = $true", PARTIAL_REDIRECT_EXIT),
            ("$adapterError = $true", PARTIAL_REDIRECT_EXIT),
        ] {
            let setup = format!(
                "{case}; $netshExit=1; $rows=[pscustomobject]@{{InterfaceAlias='Wi-Fi'; AddressFamily=$family; ServerAddresses=@('::1')}}"
            );
            let output = simulate(&plan, Some(false), &setup);
            assert_eq!(output.status.code(), Some(expected), "{case}: {output:?}");
        }
        assert_eq!(redirect(true, "not json"), None);
    }

    #[test]
    fn restore_uses_literal_unicode_names_static_servers_and_dhcp() {
        let name = "Bob's LAN ‘ ’ ‚ ‛ $x";
        let snapshot = static_ethernet_json().replace("Ethernet", name);
        let setup = "$rows=[pscustomobject]@{InterfaceAlias='Other'; AddressFamily=2; ServerAddresses=@('127.0.0.1')}";
        let output = simulate(&snapshot, None, setup);
        assert_eq!(output.status.code(), Some(0));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!("{name}=8.8.8.8,8.8.4.4")), "{text}");
        assert!(text.contains("name=Other source=dhcp"));
        let output = simulate("[]", None, &format!("{setup}; $netshExit=1"));
        assert_eq!(output.status.code(), Some(1));
        let output = simulate(
            &dhcp_wifi_json(),
            None,
            &format!("{setup}; $present=$true; $rows.InterfaceAlias='Wi-Fi'"),
        );
        assert_eq!(output.status.code(), Some(0));
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            text.lines().count(),
            1,
            "the recorded family must be skipped by the sweep"
        );
        assert!(text.contains("name=Wi-Fi source=dhcp"));
    }

    #[test]
    fn redirect_result_distinguishes_partial_from_complete() {
        assert_eq!(
            interpret_redirect_result(Ok(ExitStatus::from_raw(0))),
            Some(RedirectCoverage::Complete)
        );
        assert_eq!(
            interpret_redirect_result(Ok(ExitStatus::from_raw(3))),
            Some(RedirectCoverage::Partial)
        );
        assert_eq!(interpret_redirect_result(Ok(ExitStatus::from_raw(1))), None);
        let err = io::Error::new(io::ErrorKind::TimedOut, "powershell");
        assert_eq!(interpret_redirect_result(Err(err)), None);
    }

    #[test]
    fn powershell_start_failure_is_not_success() {
        let err = io::Error::new(io::ErrorKind::NotFound, "powershell");
        assert!(!interpret_powershell_result(Err(err)));
    }

    #[test]
    fn powershell_unsuccessful_exit_is_not_success() {
        assert!(!interpret_powershell_result(Ok(ExitStatus::from_raw(1))));
        assert!(!interpret_powershell_result(Ok(ExitStatus::from_raw(
            0xFFFF
        ))));
    }

    #[test]
    fn powershell_zero_exit_is_success() {
        assert!(interpret_powershell_result(Ok(ExitStatus::from_raw(0))));
    }
}
