//! How the local network is scanned.

use antiwire_netmap::{
    NetworkDeviceSnapshot, NetworkInterfaceRange, ScanError, SystemNetworkScanner,
    discover_local_ipv4_interfaces,
};
use tokio_util::sync::CancellationToken;

/// Finds devices on the local network.
pub(super) enum NetworkScanner {
    /// Probes with UDP and reads the operating system's neighbor table.
    System,
    #[cfg(test)]
    Fake(super::tests::FakeScanner),
}

impl NetworkScanner {
    /// Devices answering in `ranges`, until `cancellation` fires.
    pub(super) async fn scan(
        &self,
        ranges: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Vec<NetworkDeviceSnapshot>, ScanError> {
        match self {
            Self::System => SystemNetworkScanner.scan(ranges, cancellation).await,
            #[cfg(test)]
            Self::Fake(scanner) => scanner.scan(cancellation).await,
        }
    }

    /// Private IPv4 ranges of this host's active interfaces.
    pub(super) async fn local_ranges(&self) -> Result<Vec<NetworkInterfaceRange>, ScanError> {
        match self {
            Self::System => discover_local_ipv4_interfaces().await,
            #[cfg(test)]
            Self::Fake(_) => Ok(super::tests::FakeScanner::local_ranges()),
        }
    }
}
