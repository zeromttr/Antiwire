//! Windows kernel ETW backend.
//!
//! `WinDivert` (connect-time flow owners, and sending DNS that bypasses the resolver back
//! to it) is off until the application turns it on with [`enable_windivert`]: until then
//! nothing downloads, installs, or loads it. The collector then runs on ETW and the
//! socket tables alone, and bypassing DNS is refused with the Windows Filtering Platform,
//! which needs no driver. Turning it on names the directory its package is kept under;
//! this crate chooses none.
//!
//! `WinDivert` is compiled only for `x86_64`. The official 2.2.2 package ships no ARM64
//! driver, so other architectures never use it, whatever the switch says.
//!
//! The crate is empty on any other target.
#![cfg(windows)]

mod divert_error;
mod dns_block;
mod dns_bypass;
#[cfg(target_arch = "x86_64")]
mod dns_divert;
#[cfg(target_arch = "x86_64")]
mod endpoint_owner;
mod filetime;
mod flow_owner;
mod owner_module;
mod process_image;
mod retry;
mod session_names;
#[cfg(target_arch = "x86_64")]
mod windivert;
#[cfg(not(target_arch = "x86_64"))]
#[path = "windivert_unavailable.rs"]
mod windivert;
#[cfg(target_arch = "x86_64")]
mod windivert_handle;
mod windivert_opt_in;
#[cfg(target_arch = "x86_64")]
mod windivert_package;
mod windows;

pub use dns_bypass::{
    DnsDivert, install as install_dns_divert, original_endpoint as dns_divert_original_endpoint,
};
pub use windivert_opt_in::{
    disable_windivert, enable_windivert, windivert_enabled, windivert_supported,
};
pub use windows::{
    WindowsBackend, active_socket_count, dns_event_flush_stats, etw_clock_lag,
    owner_evidence_stats, request_dns_event_flush, socket_owner_scan, socket_owner_snapshot,
    socket_owner_snapshot_for, take_owner_disagreements,
};
