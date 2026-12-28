//! Platform-independent state and event types for `netmetrics`.
//!
//! The core contains no OS APIs, async runtime, or packet-capture dependency.
#![forbid(unsafe_code)]

mod attribution_stats;
mod clock_lag;
mod coalescer;
mod dns;
mod dns_caller;
mod dns_divert;
mod dns_parse;
mod dns_queries;
mod dns_stream;
mod dns_transaction;
/// Native endpoint ownership history shared by all backends.
#[doc(hidden)]
pub mod endpoint_owner;
mod error;
#[doc(hidden)]
#[allow(missing_docs)]
pub mod expiring_map;
mod flow;
mod ip_packet;
mod process;
mod socket;
mod tcp_state;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;
mod time;
mod types;

pub use attribution_stats::AttributionStats;
#[doc(hidden)]
pub use attribution_stats::{ATTRIBUTION, AttributionCounters};
#[doc(hidden)]
pub use clock_lag::ClockLagGauge;
#[doc(hidden)]
pub use coalescer::IngressCoalescer;
#[doc(hidden)]
pub use dns::normalize_dns_name;
pub use dns::{DnsHintAt, DnsHintMap, NearestHint};
#[doc(hidden)]
pub use dns_caller::{DnsAnswer, DnsCallerObservation, DnsCallerRecovery, DnsEventKind};
pub use dns_divert::DivertEvent;
#[doc(hidden)]
pub use dns_divert::{
    DivertReport, LINUX_DNS_DIVERT_EXEMPT_MARK, LINUX_IPTABLES_DIRS, LINUX_IPTABLES_DIVERT_TABLES,
    LINUX_NFT_PATHS, LinuxIptablesFamily, MACOS_DNS_DIVERT_ANCHOR, MacosPfctlCommand,
    linux_dns_divert_disable_args, linux_dns_divert_install_args, linux_dns_divert_list_args,
    linux_dns_divert_ruleset, linux_dns_divert_table_listed, linux_dns_divert_tables_args,
    linux_iptables_divert_install_args, linux_iptables_divert_listed,
    linux_iptables_divert_remove_args, linux_iptables_divert_rules,
    linux_iptables_divert_save_args, linux_iptables_divert_script, macos_dns_divert_rules,
};
pub use dns_parse::canonicalize_ip;
#[doc(hidden)]
pub use dns_parse::parse_dns_result_addresses_with_ttl;
#[doc(hidden)]
pub use dns_queries::{AskerPids, DnsQueries};
#[doc(hidden)]
pub use dns_stream::DnsStreamReassembler;
#[doc(hidden)]
pub use dns_transaction::{DNS_PORT, DnsMessageObservation, DnsPacket, DnsTransactionTracker};
pub use error::MetricsError;
#[doc(hidden)]
pub use flow::{ClosedUdpSocket, FlowTable, UpsertOutcome};
#[doc(hidden)]
pub use ip_packet::{IpTransport, locate_transport};
#[doc(hidden)]
pub use process::{
    PROCESS_CLOCK_SKEW, ProcessTable, StartKeyMatch, WINDOWS_SYSTEM_PID, start_keys_agree,
};
pub use socket::{EndpointOwner, LocalEndpoint, Ownership, SocketCount, SocketOwnerSnapshot};
#[doc(hidden)]
pub use socket::{unspecified_address, wildcards_covering};
#[doc(hidden)]
pub use tcp_state::TcpState;
#[doc(hidden)]
pub use time::time_between;
pub use time::{Timestamp, unix_now_ms};
pub use types::{
    ByteDelta, CookieSource, DegradeReason, DnsCallerIdentity, DnsCorrelationId, DnsFlushStats,
    FlowEvent, FlowKey, FlowMeta, Owner, ProcessIdentity, ProcessInfo, Protocol, SocketCookie,
    UnknownCause,
};
#[doc(hidden)]
pub use types::{DnsQueryObservation, FlowRecord};
