//! Linux eBPF backend with a clearly marked procfs snapshot fallback.
//!
//! The crate is empty on any other target. A test build there still compiles the modules
//! that make no Linux system call, so their unit tests run on every host.
#![cfg(any(target_os = "linux", test))]

mod load_retry;
mod program_path;

mod dns_divert;
#[cfg(target_os = "linux")]
pub use dns_divert::exempt_socket as exempt_socket_from_dns_divert;
pub use dns_divert::{
    ActiveDivert as DnsDivert, disable as clear_dns_divert, install as install_dns_divert,
};

mod tcp_state;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{
    BlockedTraffic, LinuxBackend, ProgramBlocker, active_socket_count, clear_program_blocks,
    socket_owner_scan,
};
