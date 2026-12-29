//! Who sent a query, and over which transport.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

/// The transport a listener serves, and so the one a query arrived over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    pub(crate) fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Optional per-query client metadata for block attribution.
#[derive(Debug, Clone)]
pub(crate) struct DnsQueryContext {
    pub(crate) tcp: Option<Arc<netmetrics::endpoint_owner::TcpConnection>>,
    pub(crate) client_addr: IpAddr,
    pub(crate) client_port: u16,
    pub(crate) transport: Transport,
    pub(crate) received_at: Instant,
}
