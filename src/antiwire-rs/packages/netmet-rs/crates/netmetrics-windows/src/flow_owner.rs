//! The process that made each TCP connection, as Microsoft-Windows-TCPIP names it.
//!
//! Kernel ETW often omits the payload PID. A connect-time owner, keyed by the
//! 5-tuple, fills that gap before the socket disappears from the owner tables, and
//! carries the process's start key.

use std::time::Duration;
use std::time::Instant;

use netmetrics_core::{FlowKey, expiring_map::ExpiringMap};

/// How long an established flow's owner stays usable after its last observation.
const RETENTION: Duration = Duration::from_secs(30);
/// Bound on retained flow owners.
const CAPACITY: usize = 8_192;

/// Owner recorded for one established flow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FlowOwner {
    /// Process that created the flow.
    pub(crate) pid: u32,
    /// The process's start key (`ProcessIdentity::start_key`). Zero when unknown.
    pub(crate) start_key: u64,
    /// When TCPIP logged the action it was recorded from.
    pub(crate) logged_at: Instant,
}

/// Bounded `5-tuple -> owner` memory that TCPIP's callback writes and kernel ETW's decode
/// reads.
#[derive(Debug)]
pub(crate) struct FlowOwnerCache {
    entries: ExpiringMap<FlowKey, FlowOwner>,
}

impl Default for FlowOwnerCache {
    fn default() -> Self {
        Self {
            entries: ExpiringMap::new(CAPACITY),
        }
    }
}

impl FlowOwnerCache {
    /// Records the owner of `key` until it expires, in place of any other: that one's socket was
    /// an earlier one on the same addresses.
    pub(crate) fn insert(&mut self, key: FlowKey, owner: FlowOwner, now: Instant) {
        self.entries.expire(now);
        let expires_at = now.checked_add(RETENTION).unwrap_or(now);
        self.entries.insert(key, owner, expires_at);
    }

    /// The owner of `key`.
    pub(crate) fn find(&mut self, key: &FlowKey, now: Instant) -> Option<FlowOwner> {
        self.entries.expire(now);
        self.entries.get(key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::test_support::moment;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(port: u16) -> FlowKey {
        FlowKey {
            protocol: netmetrics_core::Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            local_port: port,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            remote_port: 443,
            sharer: 0,
        }
    }

    /// The record of the process with start key `start_key`, logged at `ms`.
    fn keyed(pid: u32, start_key: u64, ms: u64) -> FlowOwner {
        FlowOwner {
            pid,
            start_key,
            logged_at: moment(ms).at,
        }
    }

    #[test]
    fn a_new_socket_on_the_same_addresses_replaces_the_owner() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        cache.insert(key(40_004), keyed(42, 7, 100), now);
        cache.insert(key(40_004), keyed(42, 8, 200), now);
        assert_eq!(cache.find(&key(40_004), now), Some(keyed(42, 8, 200)));
    }

    #[test]
    fn an_expired_owner_is_not_returned() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        cache.insert(key(40_001), keyed(7, 0, 0), now);
        let expired = now + RETENTION + Duration::from_millis(1);
        assert!(cache.find(&key(40_001), expired).is_none());
    }
}
