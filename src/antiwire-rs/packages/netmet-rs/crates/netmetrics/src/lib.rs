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
mod owners;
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
    attribution_stats, dns_event_flush_stats, event_clock_lag, request_dns_event_flush,
};
#[cfg(feature = "test-support")]
pub use collector::journal::{
    HoldCounts, HoldJournal, HoldRelease, Release as HoldReason, hold_counts, start_hold_journal,
    take_hold_journal,
};
#[cfg(target_os = "linux")]
pub use collector::system_resolver::is_system_resolver;
pub use collector::{Collector, FlowConsumer};
pub use config::CollectorBuilder;
pub use netmetrics_core::{
    AttributionStats, ByteDelta, DegradeReason, DnsCallerIdentity, DnsCorrelationId, DnsFlushStats,
    DnsQueryEvent, FlowEvent, FlowKey, FlowMeta, LocalEndpoint, MetricsError, Owner, Ownership,
    ProcessIdentity, ProcessInfo, Protocol, SocketOwnerSnapshot, UnknownCause,
};
#[cfg(target_os = "linux")]
pub use netmetrics_linux::process_executable;
#[cfg(target_os = "macos")]
pub use netmetrics_macos::PfReference;
pub use netmetrics_sys::counting_sleep;
pub use owner_cache::SocketOwnerCache;
pub use owners::Owners;
pub use sockets::socket_owner_snapshot_for;
