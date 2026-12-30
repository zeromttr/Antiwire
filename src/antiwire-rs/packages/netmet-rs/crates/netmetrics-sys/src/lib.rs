//! Internal contract between the public collector and native backends.
//!
//! This crate is private to the netmet workspace. It is not published, and nothing in it
//! has a compatibility promise: use `netmetrics`.

mod backend;
mod background;
mod command;
mod directory;
mod divert_watch;
mod dns_capture;
/// Shared lifetime and clock adapters for native ownership readers.
#[doc(hidden)]
pub mod endpoint_owner;
mod fallback;
#[cfg(unix)]
mod poll;
mod sink;
mod sleep;
mod socket_scan;
mod stop;
mod total;
mod wire;

pub use backend::{
    Backend, BackendConfig, BackendError, BackendErrorKind, BackendEvent, MAX_FLOWS,
};
pub use background::BackgroundRead;
pub use command::{CommandOutput, run_command};
pub use directory::{remove_divert_state, require_absolute, save_divert_state};
pub use divert_watch::{DIVERT_CHECK_INTERVAL, DivertRules, DivertWatch};
pub use dns_capture::DnsCapture;
pub use fallback::{
    FallbackExit, FlowSources, NATIVE_RETRY_INTERVAL, SnapshotFallback, run_with_fallback,
};
#[cfg(unix)]
pub use poll::wait_readable;
pub use sink::{EventGate, EventSink, OrderedIngress};
pub use sleep::counting_sleep;
pub use socket_scan::{SocketScan, requested_protocols};
pub use stop::StopFlag;
pub use total::{RunningTotal, TotalDelta};
pub use wire::{
    ExecutableFile, ProcessStart, WireExec, WireFlowKind, WireFlowRecord, WireProcessKind,
    WireProcessRecord, WireRecord, WireRecordError,
};

use std::borrow::Cow;

/// The text of a NUL-terminated field: the bytes before the first NUL, or all of them when
/// there is none, borrowed unless they are not UTF-8.
pub fn c_str_lossy(bytes: &[u8]) -> Cow<'_, str> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
}

#[cfg(test)]
mod tests {
    use super::c_str_lossy;

    #[test]
    fn a_c_string_ends_at_its_first_nul_or_the_field() {
        assert_eq!(c_str_lossy(b"curl\0\0junk"), "curl");
        assert_eq!(c_str_lossy(b"sixteen-bytes-ok"), "sixteen-bytes-ok");
        assert_eq!(c_str_lossy(b"\0name"), "");
        assert_eq!(c_str_lossy(b"bad\xffname\0"), "bad\u{fffd}name");
    }
}
