//! Historical local endpoint ownership from the running native backend.
//!
//! Linux uses eBPF socket I/O, macOS uses PKTAP process metadata and Windows uses
//! TCPIP client connects and UDP binds and closes after the session passes its
//! self-test (Windows build 26100 or later). Snapshot-only modes report
//! [`EndpointOwner::Unavailable`]. [`owner_at`] waits for the reader to catch up.
//! [`recorded_owner_at`] reads the provisional record without waiting.

pub use netmetrics_core::EndpointOwner;
pub use netmetrics_core::endpoint_owner::{
    TcpConnection, endpoint_owner_at as owner_at, endpoint_owners_available as available,
    recorded_endpoint_owner_at as recorded_owner_at,
};
