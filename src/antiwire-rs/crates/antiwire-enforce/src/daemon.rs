//! How a native firewall tells this daemon's own connections from the rest.
//!
//! The rules that keep other programs on Antiwire's resolver must not cut off
//! the resolver. They leave the daemon alone by something the firewall sees of
//! a connection, so they need not know which addresses the resolver dials.
//!
//! What it sees is an account on Windows and macOS, so other programs of that
//! account get past those rules too: the services that run as `LocalSystem`, and
//! the programs of root. The port 53 divert makes the same exception for root.

use firew_rs::Exemption;

use crate::Result;

/// Exempts the sockets the resolver reaches its upstreams through, which it
/// marks for the port 53 divert. Nothing else the daemon sends is marked.
#[cfg(target_os = "linux")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "looking the account up can fail on Windows"
)]
pub(crate) fn exemption() -> Result<Exemption> {
    Ok(Exemption::SocketMark(
        netmetrics::dns_divert::EXEMPT_SOCKET_MARK,
    ))
}

/// Exempts root, which the daemon has to be to load a pf rule at all.
#[cfg(target_os = "macos")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "looking the account up can fail on Windows"
)]
pub(crate) fn exemption() -> Result<Exemption> {
    Ok(Exemption::UnixUser(0))
}

/// Exempts the account this process runs as: `LocalSystem` for the installed
/// service.
///
/// # Errors
///
/// When Windows does not say which account that is. Rules without the exemption
/// would cut the resolver off.
#[cfg(windows)]
pub(crate) fn exemption() -> Result<Exemption> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    /// `LocalSystem`, from the well-known SIDs of Windows.
    /// <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers>
    const LOCAL_SYSTEM: &str = "S-1-5-18";

    let pid = Pid::from_u32(std::process::id());
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        false,
        ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
    );
    let sid = system
        .process(pid)
        .and_then(sysinfo::Process::user_id)
        .ok_or_else(|| {
            crate::EnforceError::InvalidOp(
                "Windows did not say which account the daemon runs as".to_owned(),
            )
        })?
        .to_string();
    if sid != LOCAL_SYSTEM {
        tracing::warn!(
            "the daemon does not run as LocalSystem, so programs of the account it runs as \
             can still reach public DNS-over-HTTPS resolvers"
        );
    }
    Ok(Exemption::WindowsAccount(sid))
}
