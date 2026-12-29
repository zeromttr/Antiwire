//! Cross-platform, synchronous network flow telemetry.
//!
//! Native callbacks enqueue into a bounded channel and never call user code.
//! A single collector worker owns accounting state, coalesces byte deltas, and
//! publishes batches of at most 256 events.
#![forbid(unsafe_code)]

mod active;
mod attribution;
mod client_socket;
mod collector;
mod config;
pub mod dns_divert;
mod dns_hints;
mod owner_cache;
mod owners;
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
pub use client_socket::{ClientSocket, OwnerLookup, TableRead, TableUse};
#[cfg(feature = "test-support")]
pub use collector::journal::{
    HoldCounts, HoldJournal, HoldRelease, Release as HoldReason, hold_counts, start_hold_journal,
    take_hold_journal,
};
#[cfg(target_os = "linux")]
pub use collector::system_resolver::is_system_resolver;
pub use collector::{Collector, FlowConsumer};
pub use config::CollectorBuilder;
pub use dns_hints::{DnsHints, HintedName, Opener};
/// One accepted TCP connection, whose owner is remembered once found. Make one for each
/// connection a server accepts, from the addresses of its client and of the server.
pub use netmetrics_core::endpoint_owner::TcpConnection;
pub use netmetrics_core::{
    AttributionStats, ByteDelta, DegradeReason, DnsFlushStats, FlowEvent, FlowKey, FlowMeta,
    MetricsError, Owner, Ownership, ProcessIdentity, ProcessInfo, Protocol, Timestamp,
    UnknownCause, time_between,
};
#[cfg(target_os = "linux")]
pub use netmetrics_linux::process_executable;
#[cfg(target_os = "macos")]
pub use netmetrics_macos::PfReference;
pub use owners::{Asker, Owners};
