//! Cross-platform, synchronous network flow telemetry.
//!
//! Native callbacks enqueue into a bounded channel and never call user code.
//! A single collector worker owns accounting state, coalesces byte deltas, and
//! publishes batches of at most 256 events.
#![forbid(unsafe_code)]

mod active;
mod attribution;
mod collector;
mod config;
pub mod dns_divert;
pub mod endpoint_owner;
pub mod owner_cache;
mod sockets;
pub mod windivert;

/// The backend crate for the OS this is built for, with its backend as `NativeBackend`.
mod platform {
    #[cfg(target_os = "linux")]
    pub(crate) use netmetrics_linux::{LinuxBackend as NativeBackend, *};
    #[cfg(target_os = "macos")]
    pub(crate) use netmetrics_macos::{MacosBackend as NativeBackend, *};
    #[cfg(windows)]
    pub(crate) use netmetrics_windows::{WindowsBackend as NativeBackend, *};
}

pub use active::{SocketCount, active_connection_count};
pub use attribution::{
    dns_event_flush_stats, event_clock_lag, owner_evidence_stats, request_dns_event_flush,
    take_owner_disagreements,
};
pub use collector::{Collector, FlowConsumer};
pub use config::CollectorBuilder;
pub use netmetrics_core::{
    ByteDelta, ClockLag, CookieSource, DegradeReason, DnsCallerIdentity, DnsCorrelationId,
    DnsFlushStats, DnsQueryEvent, DnsResolutionAttribution, FlowEvent, FlowKey, FlowMeta,
    LocalEndpoint, MetricsError, OwnerDisagreement, OwnerEvidenceStats, Ownership, ProcessIdentity,
    ProcessInfo, Protocol, SocketCookie, SocketOwnerSnapshot,
};
#[cfg(target_os = "linux")]
pub use netmetrics_linux::process_executable;
pub use owner_cache::SocketOwnerCache;
pub use sockets::socket_owner_snapshot_for;
