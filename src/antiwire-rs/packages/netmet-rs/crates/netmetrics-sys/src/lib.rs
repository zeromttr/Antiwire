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
mod stop;
mod total;
mod wire;

pub use backend::{
    Backend, BackendConfig, BackendError, BackendErrorKind, BackendEvent, MAX_FLOWS,
};
pub use background::BackgroundRead;
pub use command::{CommandOutput, run_command};
pub use directory::require_absolute;
pub use divert_watch::{DIVERT_CHECK_INTERVAL, DivertRules, DivertWatch};
pub use dns_capture::DnsCapture;
pub use fallback::{
    FallbackExit, FlowSources, NATIVE_RETRY_INTERVAL, SnapshotFallback, run_with_fallback,
};
#[cfg(unix)]
pub use poll::wait_readable;
pub use sink::{EventGate, EventSink, OrderedIngress, WakeState};
pub use stop::StopFlag;
pub use total::{RunningTotal, TotalDelta};
pub use wire::{
    WireFlowKind, WireFlowRecord, WireProcessKind, WireProcessRecord, WireRecord, WireRecordError,
};
