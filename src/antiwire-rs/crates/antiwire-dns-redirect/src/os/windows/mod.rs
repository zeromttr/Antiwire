//! Windows per-adapter DNS capture, redirect, and restore.
#![allow(unsafe_code)]

mod boot_heal;
mod native;
mod state;

use std::mem::size_of;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// Live adapter restores belong to the interceptor's coordinated lifecycle.
// A hard-killed process is recovered from the durable snapshot by the reaper
// or this boot task, rather than an independent process-local restore path.
/// How long a DNS tool (`netsh`, `schtasks`) may run before it is stopped.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

pub use boot_heal::{
    HEAL_HOST_STATE_FLAG, register as register_boot_heal, unregister as unregister_boot_heal,
};

/// Returns whether this process token is elevated (Administrator).
///
/// Uses `TokenElevation` rather than Shell32 `IsUserAnAdmin` so a pure console
/// daemon does not load `shell32`/`user32` solely for the elevation check.
/// Loading those DLLs causes Windows to skip `CTRL_LOGOFF` / `CTRL_SHUTDOWN`
/// console handlers for the process.
///
/// Each Win32 call sits in its own `unsafe` block (same style as the daemon's
/// `enable_debug_privilege`): the only memory we hand the OS is stack locals
/// sized for the requested information class.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` is a process pseudo-handle; `token` is a
    // valid out-pointer that receives an open handle on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) }.is_err() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let elevation_len = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(u32::MAX);
    // SAFETY: buffer is a `TOKEN_ELEVATION` for `TokenElevation`; length matches
    // the type; `returned` is a valid out-pointer. `token` was opened above.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            elevation_len,
            &raw mut returned,
        )
    };
    // SAFETY: closes the handle from the successful `OpenProcessToken` above.
    let _ = unsafe { CloseHandle(token) };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

pub use native::{apply_redirect, flush_dns_cache as flush_cache, plan_redirect, restore};

/// Current adapter DNS as a JSON snapshot. Always captured on Windows; the
/// `Option` matches the other platforms, where a capture can fail.
#[cfg(feature = "live-tests")]
pub fn capture_state() -> Option<String> {
    Some(native::capture_state())
}

pub fn valid_snapshot(snapshot: &str) -> bool {
    state::parse_restore_snapshot(snapshot).is_some()
}
