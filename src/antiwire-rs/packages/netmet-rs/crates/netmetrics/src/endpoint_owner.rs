//! Historical local endpoint ownership from the running native backend.
//!
//! Linux uses eBPF socket I/O, and macOS uses PKTAP process metadata. History
//! survives socket closure while the reader runs. Snapshot-only modes report
//! [`EndpointOwner::Unavailable`], as does Windows, which has no such reader.

pub use netmetrics_core::EndpointOwner;
pub use netmetrics_core::endpoint_owner::{
    endpoint_owner_at as owner_at, endpoint_owners_available as available,
};
