//! Devices on the local network.

use time::OffsetDateTime;

/// LAN device discovered by network mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDevice {
    pub mac_address: String,
    pub ip_address: String,
    pub manufacturer: String,
    pub mdns_name: String,
    pub adapter_id: String,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub present: bool,
}

/// CIDR range to scan on a given network adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkScanRange {
    pub id: i32,
    pub adapter_id: String,
    pub cidr: String,
}

/// Scheduled presence watch for a specific device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDeviceWatch {
    pub id: i32,
    pub ip_address: String,
    pub mac_address: String,
    pub adapter_id: String,
    pub cidr: String,
    pub interval_minutes: i32,
    pub enabled: bool,
    pub present: bool,
    pub baseline_established: bool,
    pub last_checked: OffsetDateTime,
}
