//! One read of the host's socket tables, which can fail for one protocol and not the other.

use netmetrics_core::{Protocol, SocketOwnerSnapshot};

/// What one read of the host's socket tables found.
#[derive(Debug, Default)]
pub struct SocketScan {
    /// The owners in the tables of every protocol that was read.
    pub owners: SocketOwnerSnapshot,
    /// The protocols whose tables could not be read. `owners` holds none of their sockets.
    pub failed: Vec<Protocol>,
}

impl SocketScan {
    /// A read that failed for every protocol `only` names: one, or both for `None`.
    #[must_use]
    pub fn failed(only: Option<Protocol>) -> Self {
        Self {
            owners: SocketOwnerSnapshot::default(),
            failed: requested_protocols(only).collect(),
        }
    }
}

/// The protocols a read of `only`'s tables covers: that one, or both for `None`.
pub fn requested_protocols(only: Option<Protocol>) -> impl Iterator<Item = Protocol> {
    [Protocol::Tcp, Protocol::Udp]
        .into_iter()
        .filter(move |protocol| only.is_none_or(|only| only == *protocol))
}
