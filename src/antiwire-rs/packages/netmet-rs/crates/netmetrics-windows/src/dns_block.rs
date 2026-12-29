//! Refuses outbound DNS that bypasses the resolver, with the Windows Filtering Platform.
//!
//! The other platforms send such DNS back to the stub. Windows can only do that from the
//! kernel: WFP changes where a connection goes in a callout at its redirect layers, and a
//! callout is part of a driver
//! (<https://learn.microsoft.com/windows-hardware/drivers/network/using-bind-or-connect-redirection>).
//! `WinDivert` is such a driver, and [`crate::dns_divert`] uses it when the application has
//! turned it on. Without a driver, WFP's management API can still refuse a connection, on
//! every architecture, and that is what this does:
//!
//! - Outbound TCP and UDP to ports 53 and 853 is blocked, loopback excepted, which is where
//!   the stub listens. A program that brings its own resolver address fails to resolve, and
//!   falls back to the system resolver if it can.
//! - This process is let through: it is the stub, and that is its way upstream.
//! - `svchost.exe` is let through: it hosts the DNS Client service, the system resolver,
//!   which asks whatever the adapters' DNS settings name. Those name the stub once they are
//!   redirected. Until then, or where that failed, the host keeps resolving.
//!
//! [`DohBlock`] runs independently of that policy. It covers just the configured
//! addresses, and only this executable has a permit in its sublayer.
//!
//! The filters authorize connections at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6`, which
//! see a TCP `connect` and the first UDP packet to each remote address and port
//! (<https://learn.microsoft.com/windows/win32/fwp/ale-layers>). Adding them makes Windows
//! authorize established flows again, so a connection opened earlier is refused too
//! (<https://learn.microsoft.com/windows/win32/fwp/ale-stateful-filtering>).
//!
//! They live in a dynamic session: Windows deletes them when the block drops, and when
//! this process ends without dropping it. A block left behind would leave the host without
//! DNS, and this one cannot be.

use std::ffi::OsString;
use std::net::IpAddr;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use netmetrics_core::{DivertReport, Protocol};
use netmetrics_sys::{DivertRules, DivertWatch};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::dns_bypass::{DNS_PORT, ENCRYPTED_DNS_PORT};

#[cfg(test)]
mod tests;
mod wfp;

/// The program that hosts the DNS Client service, in the system directory.
const SERVICE_HOST: &str = "svchost.exe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// One filter of the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FilterSpec<'a> {
    family: Family,
    remote: Option<IpAddr>,
    protocol: Protocol,
    port: u16,
    /// The WFP id of the program this filter lets through. `None` is the block itself.
    permitted_app: Option<&'a [u8]>,
}

/// Every filter of the block: for each address family, protocol and port, one that refuses
/// the traffic and one for each of `exempt` that lets that program's through.
fn filter_plan(exempt: &[Vec<u8>]) -> Vec<FilterSpec<'_>> {
    let mut plan = Vec::new();
    for family in [Family::V4, Family::V6] {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for port in [DNS_PORT, ENCRYPTED_DNS_PORT] {
                let spec = |permitted_app| FilterSpec {
                    family,
                    remote: None,
                    protocol,
                    port,
                    permitted_app,
                };
                plan.push(spec(None));
                plan.extend(exempt.iter().map(|app| spec(Some(app.as_slice()))));
            }
        }
    }
    plan
}

/// The system directory, as Windows reports it. The environment is not asked: whoever
/// starts this process chooses its variables.
/// <https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemdirectoryw>
#[expect(unsafe_code, reason = "calls GetSystemDirectoryW")]
fn system_directory() -> Result<PathBuf, String> {
    let mut buffer = [0_u16; 260];
    // SAFETY: the buffer is a live, writable slice, and the binding passes its length.
    let written = unsafe { GetSystemDirectoryW(Some(&mut buffer)) };
    // The call returns 0 on failure, and the size it needs when the buffer is too small.
    match usize::try_from(written) {
        Ok(length) if length > 0 && length < buffer.len() => {
            Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
        }
        _ => Err(format!(
            "GetSystemDirectoryW returned {written}: {}",
            std::io::Error::last_os_error()
        )),
    }
}

/// The WFP ids of the programs the block lets through: this one, and the service host.
fn current_app() -> Result<Vec<u8>, String> {
    let this = std::env::current_exe()
        .map_err(|error| format!("this program's path is not known: {error}"))?;
    wfp::app_id(&this)
}

fn exempt_programs() -> Result<Vec<Vec<u8>>, String> {
    let service_host = system_directory()?.join(SERVICE_HOST);
    Ok(vec![current_app()?, wfp::app_id(&service_host)?])
}

/// The block's filters, and the session that holds them.
struct BlockRules {
    exempt: Vec<Vec<u8>>,
    installed: Option<Installed>,
}

struct Installed {
    /// Closing it, by dropping it, deletes the filters.
    engine: wfp::Engine,
    filters: Vec<u64>,
}

impl Installed {
    fn new(plan: &[FilterSpec<'_>]) -> Result<Self, String> {
        let engine = wfp::Engine::open()?;
        let filters = engine.add(plan)?;
        Ok(Self { engine, filters })
    }

    fn check(&self) -> Result<(), String> {
        self.filters
            .iter()
            .try_for_each(|id| self.engine.filter_is_there(*id))
    }
}

/// A separate dynamic WFP sublayer for known DNS-over-HTTPS endpoints.
/// Only this executable receives a permit, scoped to the same endpoints.
/// Other sublayers can still block it. Dropping the session removes both rules.
pub struct DohBlock {
    addresses: Vec<IpAddr>,
    port: u16,
    installed: Installed,
}

fn doh_plan<'a>(addresses: &[IpAddr], port: u16, app: &'a [u8]) -> Vec<FilterSpec<'a>> {
    let mut plan = Vec::new();
    for &remote in addresses {
        let family = if remote.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        };
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for permitted_app in [None, Some(app)] {
                plan.push(FilterSpec {
                    family,
                    remote: Some(remote),
                    port,
                    protocol,
                    permitted_app,
                });
            }
        }
    }
    plan
}

impl DohBlock {
    /// Commits the new filters together before releasing the old session.
    ///
    /// # Errors
    /// Returns an error if Windows cannot identify this executable or install the filters.
    pub fn replace(
        active: &mut Option<Self>,
        addresses: Vec<IpAddr>,
        port: u16,
    ) -> Result<(), String> {
        if addresses.is_empty() {
            *active = None;
            return Ok(());
        }
        if let Some(block) = active
            && block.addresses == addresses
            && block.port == port
        {
            return block.repair().map(|_| ());
        }
        let installed = Installed::new(&doh_plan(&addresses, port, &current_app()?))?;
        *active = Some(Self {
            addresses,
            port,
            installed,
        });
        Ok(())
    }

    /// Checks the session and returns whether filters needed reinstalling.
    ///
    /// # Errors
    /// Returns an error if the damaged session could not be replaced.
    pub fn repair(&mut self) -> Result<bool, String> {
        if self.installed.check().is_ok() {
            return Ok(false);
        }
        self.installed = Installed::new(&doh_plan(&self.addresses, self.port, &current_app()?))?;
        Ok(true)
    }
}

impl DivertRules for BlockRules {
    fn check(&mut self) -> Result<(), String> {
        self.installed
            .as_ref()
            .ok_or("the DNS block is not installed")?
            .check()
    }

    fn install(&mut self) -> Result<(), String> {
        // Ends the old session first, which deletes whatever is left of its filters.
        self.installed = None;
        self.installed = Some(Installed::new(&filter_plan(&self.exempt))?);
        Ok(())
    }
}

/// The live block. Dropping it removes its filters.
pub(crate) struct ActiveBlock {
    /// Held for its `Drop`, which stops watching and removes the filters.
    _watch: DivertWatch<BlockRules>,
}

/// Installs the block, and keeps it in place until it drops.
///
/// `report` hears when the filters are gone, as after another tool deleted them or the
/// Base Filtering Engine restarted, when they are back, and when they could not be put
/// back. They are checked every [`netmetrics_sys::DIVERT_CHECK_INTERVAL`].
///
/// # Errors
///
/// When the caller is not an Administrator, the filter engine cannot be reached, or an
/// exempt program cannot be named. Nothing is installed then.
pub(crate) fn install(report: DivertReport) -> Result<ActiveBlock, String> {
    let mut rules = BlockRules {
        exempt: exempt_programs()?,
        installed: None,
    };
    rules.install()?;
    Ok(ActiveBlock {
        _watch: DivertWatch::start(rules, report)?,
    })
}
