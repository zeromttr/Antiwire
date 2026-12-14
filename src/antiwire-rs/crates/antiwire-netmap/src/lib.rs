//! Cross-platform LAN device discovery using active neighbor-cache probing.

mod scan;
mod state;

pub use scan::{
    NetworkDeviceSnapshot, NetworkInterfaceRange, ScanError, SystemNetworkScanner, canonical_mac,
    discover_from_neighbor_table, discover_local_ipv4_interfaces, validate_scan_ranges,
};
pub use state::NetworkMappingState;
