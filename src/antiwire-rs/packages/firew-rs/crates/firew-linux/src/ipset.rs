//! `ipset` helpers for the iptables backend.
//!
//! The `iptables` crate has no ipset support, and libipset has no maintained
//! Rust binding, so set management shells out to the `ipset` binary. That is
//! the documented, stable interface, and `ipset restore` lets a whole set be
//! populated in one process rather than one exec per address.
//!
//! Only IPv4 is handled here: the iptables backend rejects IPv6 matchers
//! outright, so an IPv6 set could never be referenced by a rule it creates.
//!
//! This module is compiled on every host — not just Linux — because the script
//! rendering and save-output parsing are pure and worth unit-testing anywhere.
//! Only the callers are Linux-gated, hence the allowance below.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use firew_sys::parse_native_net;
use firew_sys::run_tool;
use std::fmt::Write as _;

use firew_core::{Error, ErrorKind, RuleKey};
use firew_sys::ManagedNamespace;
use ipnet::IpNet;

/// `IPSET_MAXNAMELEN` is 32 including the NUL terminator.
const MAX_SET_NAME_LEN: usize = 31;

/// Upper bound on entries in one ipset.
///
/// `hash:net` sets default to a 65,536-element maxelem, which is also the
/// largest country list we expect to install.
pub const MAX_SET_ENTRIES: usize = 65_536;

/// Returns whether the `ipset` binary is usable on this host.
///
/// Probed once when the backend opens: without it the backend cannot offer
/// native address sets and reports no set capability, so callers chunk instead.
pub fn is_available() -> bool {
    run_tool(program(), &["--version"], None).is_ok_and(|out| out.status.success())
}

fn program() -> &'static str {
    crate::system_tool([
        "/usr/sbin/ipset",
        "/sbin/ipset",
        "/usr/bin/ipset",
        "/bin/ipset",
    ])
}

/// Derives an ipset name from a rule key.
pub fn set_name_for(namespace: &ManagedNamespace, key: &RuleKey) -> String {
    let name = format!("fw_{}", namespace.native_object_token(key));
    debug_assert!(name.len() <= MAX_SET_NAME_LEN);
    name
}

/// Keep the original base and _b first. An interrupted stage or retirement
/// can leave either occupied without a row proving who owns it.
pub(crate) fn candidates(base: String) -> impl Iterator<Item = String> {
    debug_assert!(base.len() + 2 <= MAX_SET_NAME_LEN);
    std::iter::once(base.clone()).chain(('b'..='z').map(move |suffix| format!("{base}_{suffix}")))
}

/// ipset(8) list -n returns names only. Creation remains exclusive in case
/// another writer takes the chosen name between listing and staging.
pub(crate) fn list_names() -> Result<String, Error> {
    let output = run_tool(program(), &["list", "-n"], None)?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(Error::new(
            classify_cli_stderr(&detail),
            format!("ipset list -n: {}", detail.trim()),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Create exclusively before filling. ipset(8) restore can fail after
/// applying earlier commands, so clean up only a set we just created.
pub(crate) fn stage(key: &RuleKey, name: &str, nets: &[IpNet]) -> Result<(), Error> {
    if nets.len() > MAX_SET_ENTRIES {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!(
                "ipset {name} would hold {} entries; maximum is {MAX_SET_ENTRIES}",
                nets.len()
            ),
        ));
    }

    let mut script = String::with_capacity(nets.len() * 32);
    for net in nets {
        writeln!(script, "add {name} {}", net.trunc()).expect("writing to a String cannot fail");
    }
    run_restore(&format!("create {name} hash:net family inet\n"))?;
    run_restore(&script).map_err(|error| firew_sys::rollback_error(key, error, [destroy(name)]))
}

/// ipset(8) swap changes membership without moving a rule in its chain.
pub(crate) fn swap(active: &str, staged: &str) -> Result<(), Error> {
    run_restore(&format!("swap {active} {staged}\n"))
}

/// Removes `name`, ignoring a set that is already gone.
///
/// # Errors
///
/// Returns an error when `ipset` cannot be spawned, or when it fails for any
/// reason other than the set not existing, such as a rule still using it.
pub fn destroy(name: &str) -> Result<(), Error> {
    let output = run_tool(program(), &["destroy", name], None)?;
    destroy_outcome(
        name,
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// Maps an `ipset destroy` exit to a result: success, or a set that was
/// already gone, is `Ok`; anything else is an error carrying `stderr`.
fn destroy_outcome(name: &str, succeeded: bool, stderr: &str) -> Result<(), Error> {
    if succeeded || firew_sys::reports_missing_object(stderr) {
        return Ok(());
    }
    let detail = stderr.trim();
    Err(Error::new(
        classify_cli_stderr(detail),
        format!("ipset destroy {name}: {detail}"),
    ))
}

/// Reads the entries currently stored in `name`, returning `Ok(None)` when the
/// set does not exist in the kernel.
///
/// # Errors
///
/// Returns an error when `ipset` cannot be spawned, or when it fails for any
/// reason other than the set not existing, such as missing privileges. Those
/// are not "missing": the set may still be in use by an enforcing rule.
pub fn list_entries_opt(name: &str) -> Result<Option<Vec<IpNet>>, Error> {
    let output = run_tool(program(), &["list", name, "-o", "save"], None)?;
    list_outcome(
        name,
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// Maps an `ipset list` exit to its entries, `None` for a set that does not
/// exist, or an error carrying `stderr`.
fn list_outcome(
    name: &str,
    succeeded: bool,
    stdout: &str,
    stderr: &str,
) -> Result<Option<Vec<IpNet>>, Error> {
    if succeeded {
        return parse_save_output(stdout, name).map(Some);
    }
    if firew_sys::reports_missing_object(stderr) {
        return Ok(None);
    }
    let detail = stderr.trim();
    Err(Error::new(
        classify_cli_stderr(detail),
        format!("ipset list {name}: {detail}"),
    ))
}

/// ipset(8) save format. Reject exclusions, timeouts and foreign members
/// instead of treating them as ordinary permanent networks.
fn parse_save_output(text: &str, name: &str) -> Result<Vec<IpNet>, Error> {
    let invalid = || {
        Error::new(
            ErrorKind::CorruptNativeState,
            format!("invalid ipset listing for {name}"),
        )
    };
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let mut header = lines.next().ok_or_else(invalid)?.split_whitespace();
    if !header.by_ref().take(3).eq(["create", name, "hash:net"])
        || header.any(|word| word == "inet6")
    {
        return Err(invalid());
    }
    lines
        .map(|line| {
            let mut words = line.split_whitespace();
            if words.next() != Some("add") || words.next() != Some(name) {
                return Err(invalid());
            }
            let net = words
                .next()
                .and_then(parse_native_net)
                .ok_or_else(invalid)?;
            if !net.addr().is_ipv4() || net.prefix_len() == 0 || words.next().is_some() {
                return Err(invalid());
            }
            Ok(net)
        })
        .collect()
}

pub(crate) fn classify_cli_stderr(stderr: &str) -> ErrorKind {
    firew_sys::classify_cli_failure(
        stderr,
        &["syntax error", "invalid argument", "cannot be parsed"],
    )
}

fn run_restore(script: &str) -> Result<(), Error> {
    let output = run_tool(program(), &["restore"], Some(script))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        return Err(Error::new(
            classify_cli_stderr(trimmed),
            format!("ipset restore failed: {trimmed}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_reports_failures_other_than_a_missing_set() {
        assert_eq!(
            list_outcome(
                "s",
                true,
                "create s hash:net family inet\nadd s 192.0.2.0/24\n",
                ""
            )
            .expect("listed"),
            Some(vec!["192.0.2.0/24".parse::<IpNet>().expect("net")])
        );
        assert_eq!(
            list_outcome(
                "s",
                false,
                "",
                "ipset v7.17: The set with the given name does not exist"
            )
            .expect("missing set"),
            None
        );
        let error = list_outcome(
            "s",
            false,
            "",
            "ipset v7.17: Kernel error received: Operation not permitted",
        )
        .expect_err("a permission failure is not a missing set");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn destroy_accepts_only_success_or_a_missing_set() {
        assert!(destroy_outcome("s", true, "").is_ok());
        assert!(destroy_outcome(
            "s",
            false,
            "ipset v7.17: The set with the given name does not exist\n"
        )
        .is_ok());
        let in_use = destroy_outcome(
            "s",
            false,
            "ipset v7.17: Set cannot be destroyed: it is in use by a kernel component\n",
        )
        .expect_err("a set still in use was not destroyed");
        assert_eq!(in_use.kind(), ErrorKind::Internal);
        let denied = destroy_outcome("s", false, "ipset v7.17: Operation not permitted")
            .expect_err("permission failure");
        assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn set_names_are_sanitized_and_bounded() {
        let namespace = ManagedNamespace::derive("manager", "application");
        let key = RuleKey::try_from("cb0000100002").expect("key");
        let hyphenated = RuleKey::try_from("live-inetfw-block").expect("key");
        let name = set_name_for(&namespace, &key);
        let hyphenated_name = set_name_for(&namespace, &hyphenated);

        assert!(name.len() <= MAX_SET_NAME_LEN);
        assert!(hyphenated_name.len() <= MAX_SET_NAME_LEN);
        assert_ne!(name, hyphenated_name);
    }

    #[test]
    fn set_names_do_not_alias_keys_or_manager_namespaces() {
        let first = ManagedNamespace::derive("first", "");
        let second = ManagedNamespace::derive("second", "");
        let hyphen = RuleKey::try_from("a-b").expect("key");
        let underscore = RuleKey::try_from("a_b").expect("key");

        assert_ne!(
            set_name_for(&first, &hyphen),
            set_name_for(&first, &underscore)
        );
        assert_ne!(
            set_name_for(&first, &hyphen),
            set_name_for(&second, &hyphen)
        );
    }

    #[test]
    fn save_output_rejects_partial_or_unsupported_sets() {
        let listing = "create fw_x hash:net family inet hashsize 1024 maxelem 65536\nadd fw_x 203.0.113.0/24\nadd fw_x 198.51.100.7\n";
        assert_eq!(
            parse_save_output(listing, "fw_x").unwrap(),
            [
                "203.0.113.0/24".parse::<IpNet>().unwrap(),
                "198.51.100.7/32".parse().unwrap()
            ]
        );
        for row in [
            "add fw_other 10.0.0.0/8",
            "add fw_x garbage",
            "add fw_x 192.0.2.1 nomatch",
        ] {
            assert!(parse_save_output(&format!("{listing}{row}"), "fw_x").is_err());
        }
        assert!(parse_save_output("", "fw_x").is_err());
    }

    #[test]
    fn classifies_cli_errors_accurately() {
        assert_eq!(
            classify_cli_stderr("ipset v7.19: Kernel error received: Operation not permitted"),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            classify_cli_stderr("ipset v7.19: Syntax error: cannot parse 999.999.999.999"),
            ErrorKind::InvalidRule
        );
        assert_eq!(
            classify_cli_stderr("ipset v7.19: Set cannot be destroyed: it is in use"),
            ErrorKind::Internal
        );
    }
}
