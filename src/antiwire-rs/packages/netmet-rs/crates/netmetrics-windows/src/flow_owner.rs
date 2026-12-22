//! The process that made each TCP connection, as Microsoft-Windows-TCPIP names it.
//!
//! Kernel ETW often omits the payload PID. A connect-time owner, keyed by the
//! 5-tuple, fills that gap before the socket disappears from the owner tables, and
//! carries the process's start key.

use std::time::Duration;
use std::time::Instant;

use netmetrics_core::{FlowKey, expiring_map::ExpiringMap, start_keys_agree};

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
    /// When TCPIP logged the action it was recorded from, Unix epoch milliseconds. Zero
    /// when unknown.
    pub(crate) logged_at: u64,
}

impl FlowOwner {
    /// Whether this record and `held` can be of one process: the same PID and no two
    /// different start keys.
    fn same_process(&self, held: &Self) -> bool {
        self.pid == held.pid && start_keys_agree(self.start_key, held.start_key)
    }

    /// This owner, recorded again for a flow `held` was recorded for by the same process
    /// ([`Self::same_process`]): the key either record had, and the later log time.
    fn merged_with(self, held: &Self) -> Self {
        Self {
            pid: self.pid,
            start_key: if self.start_key == 0 {
                held.start_key
            } else {
                self.start_key
            },
            logged_at: self.logged_at.max(held.logged_at),
        }
    }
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

/// An owner found for a flow, and how the record relates to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FoundOwner {
    pub(crate) owner: FlowOwner,
    /// The record is under the flow's addresses swapped. Between two local
    /// endpoints that is the other end's owner.
    pub(crate) reversed: bool,
}

impl FlowOwnerCache {
    /// Records the owner of `key` until it expires, and returns whether it did. A record
    /// of the same process there is merged with it. A record of another process, or of
    /// another process with the same PID, logged before the one held is dropped: TCPIP's
    /// session delivers the events of two CPUs in either order, so the later arrival is
    /// not always the later action. Any other record there is a new socket on the same
    /// addresses.
    pub(crate) fn insert(&mut self, key: FlowKey, owner: FlowOwner, now: Instant) -> bool {
        if owner.pid == 0 {
            return false;
        }
        self.entries.expire(now);
        let owner = match self.entries.get(&key) {
            Some(held) if owner.same_process(held) => owner.merged_with(held),
            Some(held) if owner.logged_at != 0 && owner.logged_at < held.logged_at => {
                return false;
            }
            _ => owner,
        };
        let expires_at = now.checked_add(RETENTION).unwrap_or(now);
        self.entries.insert(key, owner, expires_at);
        true
    }

    /// The owner of `key`, trying the reversed tuple when the first misses, with which
    /// way round the record matched.
    pub(crate) fn find(&mut self, key: &FlowKey, now: Instant) -> Option<FoundOwner> {
        self.entries.expire(now);
        let found = |owner, reversed| FoundOwner { owner, reversed };
        self.lookup_live(key)
            .map(|record| found(record, false))
            .or_else(|| {
                self.lookup_live(&key.reverse())
                    .map(|record| found(record, true))
            })
    }

    fn lookup_live(&self, key: &FlowKey) -> Option<FlowOwner> {
        self.entries.get(key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// The record held for `flow`.
    fn held(cache: &mut FlowOwnerCache, flow: FlowKey, now: Instant) -> Option<FlowOwner> {
        cache.find(&flow, now).map(|found| found.owner)
    }

    /// The record of the process with start key `start_key`, logged at `logged_at`.
    fn keyed(pid: u32, start_key: u64, logged_at: u64) -> FlowOwner {
        FlowOwner {
            pid,
            start_key,
            logged_at,
        }
    }

    /// A record with a start key and one without, for the same PID, are kept together, in
    /// whichever order they come; another PID's record replaces both.
    #[test]
    fn records_of_one_process_are_merged() {
        let now = Instant::now();
        for records in [
            [keyed(42, 7, 60), keyed(42, 0, 50)],
            [keyed(42, 0, 50), keyed(42, 7, 60)],
        ] {
            let mut cache = FlowOwnerCache::default();
            for record in records {
                assert!(cache.insert(key(40_004), record, now));
            }
            assert_eq!(held(&mut cache, key(40_004), now), Some(keyed(42, 7, 60)));
        }
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_005), keyed(42, 7, 0), now);
        cache.insert(key(40_005), keyed(43, 0, 0), now);
        assert_eq!(held(&mut cache, key(40_005), now), Some(keyed(43, 0, 0)));
    }

    /// Two processes that had one PID, one after the other, are not merged, and the record
    /// logged later is kept, in whichever order they arrive.
    #[test]
    fn records_of_two_processes_with_one_pid_are_not_merged() {
        let now = Instant::now();
        for (records, kept) in [
            ([keyed(42, 8, 200), keyed(42, 7, 100)], [true, false]),
            ([keyed(42, 7, 100), keyed(42, 8, 200)], [true, true]),
        ] {
            let mut cache = FlowOwnerCache::default();
            let inserted = records.map(|record| cache.insert(key(40_008), record, now));
            assert_eq!(inserted, kept);
            assert_eq!(held(&mut cache, key(40_008), now), Some(keyed(42, 8, 200)));
        }
    }

    /// Of two PIDs' records for one connection, the one logged later is kept, in whichever
    /// order they arrive; a record with no time replaces any.
    #[test]
    fn the_later_logged_of_two_processes_is_kept() {
        let now = Instant::now();
        for records in [
            [keyed(42, 0, 100), keyed(43, 0, 200)],
            [keyed(43, 0, 200), keyed(42, 0, 100)],
        ] {
            let mut cache = FlowOwnerCache::default();
            for record in records {
                cache.insert(key(40_006), record, now);
            }
            assert_eq!(held(&mut cache, key(40_006), now), Some(keyed(43, 0, 200)));
        }
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_007), keyed(43, 0, 200), now);
        cache.insert(key(40_007), keyed(42, 0, 0), now);
        assert_eq!(held(&mut cache, key(40_007), now), Some(keyed(42, 0, 0)));
    }

    #[test]
    fn lookup_matches_either_orientation() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        let forward = key(40_000);
        cache.insert(forward, keyed(42, 0, 0), now);
        let found = cache.find(&forward.reverse(), now).expect("reverse tuple");
        assert_eq!(found.owner.pid, 42);
        assert!(found.reversed);
    }

    #[test]
    fn expired_and_zero_pid_owners_are_not_returned() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        cache.insert(key(40_001), keyed(7, 0, 0), now);
        let expired = now + RETENTION + Duration::from_millis(1);
        assert!(held(&mut cache, key(40_001), expired).is_none());
        assert!(!cache.insert(key(40_002), keyed(0, 0, 0), now));
        assert!(held(&mut cache, key(40_002), now).is_none());
    }
}
