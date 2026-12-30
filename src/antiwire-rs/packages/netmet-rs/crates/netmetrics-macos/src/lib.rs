//! macOS PKTAP backend and allocation-free packet metadata decoder.
//!
//! The crate is empty on any other target. A test build there still compiles the modules
//! that make no macOS system call, so their unit tests run on every host.
#![cfg(any(target_os = "macos", test))]

mod bpf_records;

mod capture;

mod flows;

#[cfg(any(feature = "endpoint-security", test))]
mod launch_trace;

mod pktap;

#[cfg(target_os = "macos")]
mod process_watch;
mod processes;

#[cfg(target_os = "macos")]
mod socket_list;
mod socket_rows;

mod dns_divert;
pub use dns_divert::{
    ActiveDivert as DnsDivert, clear as clear_dns_divert, install as install_dns_divert,
};

mod pf;
pub use pf::PfReference;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{MacosBackend, active_socket_count, socket_owner_scan};

/// Returns true when `name` is safe to pass as an `ifconfig` operand.
///
/// Rejects empty names, flag-like leading dashes, non-ASCII, and names that
/// cannot fit in `ifr_name` (15 bytes plus NUL).
pub(crate) fn is_safe_interface_name(name: &str) -> bool {
    let Some((first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    (1..16).contains(&name.len())
        && first.is_ascii_alphabetic()
        && rest.iter().all(u8::is_ascii_alphanumeric)
}

#[cfg(test)]
mod interface_name_tests {
    use super::is_safe_interface_name;

    #[test]
    fn accepts_pktap_style_names() {
        assert!(is_safe_interface_name("pktap"));
        assert!(is_safe_interface_name("pktap0"));
        assert!(is_safe_interface_name("en0"));
    }

    #[test]
    fn rejects_flags_and_oversized_or_empty_names() {
        assert!(!is_safe_interface_name(""));
        assert!(!is_safe_interface_name("-a"));
        assert!(!is_safe_interface_name("pktap0;id"));
        assert!(!is_safe_interface_name("pktap_0"));
        assert!(!is_safe_interface_name("thisnameistoolong"));
        assert!(!is_safe_interface_name("0pktap"));
    }
}
