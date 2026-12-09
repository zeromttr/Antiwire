//! Process identity captured when a flow is established.
//!
//! Kernel ETW often omits the payload PID. A connect-time owner, keyed by the
//! 5-tuple, fills that gap before the socket disappears from the owner tables. Two
//! sources record one: the flow listener (`WinDivert`'s FLOW layer, with the process's
//! image) and Microsoft-Windows-TCPIP (with the process's start key).

use std::time::Duration;
use std::time::Instant;

use netmetrics_core::{
    FlowKey, PROCESS_CLOCK_SKEW_MS, ProcessIdentity, ProcessInfo, expiring_map::ExpiringMap,
    start_keys_agree,
};

/// How long an established flow's owner stays usable after its last observation.
const RETENTION: Duration = Duration::from_secs(30);
/// How long a deleted flow's owner remains visible to a late event.
///
/// This is a hard cap: a second delete must not push the deadline out again.
#[cfg(target_arch = "x86_64")]
const DELETE_GRACE: Duration = Duration::from_secs(5);
/// Bound on retained flow owners.
const CAPACITY: usize = 8_192;

/// Owner recorded for one established flow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FlowOwner {
    /// Process that created the flow.
    pub(crate) pid: u32,
    /// Executable path captured while the process was alive.
    pub(crate) executable: String,
    /// File name from `executable`.
    pub(crate) name: String,
    /// Process creation time, Unix epoch milliseconds. Zero when unknown.
    pub(crate) start_ts: u64,
    /// The process's start key ([`ProcessIdentity::start_key`]). Zero when unknown.
    pub(crate) start_key: u64,
    /// When the source logged the action it was recorded from, Unix epoch milliseconds.
    /// Zero when the source gives no time.
    pub(crate) logged_at: u64,
}

impl FlowOwner {
    /// Process identity for the collector, when a path was captured, without the record's
    /// start key: two records joined across the sources' clocks may be of two processes, so
    /// only Kernel-Process keys the process table's generations.
    pub(crate) fn process_info(&self) -> Option<ProcessInfo> {
        if self.executable.is_empty() || self.pid == 0 {
            return None;
        }
        Some(ProcessInfo {
            pid: self.pid,
            identity: ProcessIdentity {
                executable: self.executable.clone(),
                name: self.name.clone(),
                start_ts: self.start_ts,
                replaced: false,
                start_key: 0,
            },
        })
    }

    /// Whether this record and `held` can be of one process: the same PID, no two different
    /// start keys or creation times, and no creation time after the other was logged. The
    /// flow listener gives a creation time and no key, and TCPIP a key and no creation time,
    /// so only the order of the creation and the log tells a process from the PID's next
    /// one there. Clocks that disagree can keep two records of one process apart, which
    /// only loses the key; they never join two processes.
    fn same_process(&self, held: &Self) -> bool {
        let created_by =
            |created: u64, logged: u64| created == 0 || logged == 0 || created <= logged;
        self.pid == held.pid
            && start_keys_agree(self.start_key, held.start_key)
            && (self.start_ts == 0 || held.start_ts == 0 || self.start_ts == held.start_ts)
            && created_by(self.start_ts, held.logged_at)
            && created_by(held.start_ts, self.logged_at)
    }

    /// This owner, recorded again for a flow `held` was recorded for by the same process
    /// ([`Self::same_process`]): what either source knew, the image of the one that
    /// captured one.
    fn merged_with(self, held: &Self) -> Self {
        let start_key = if self.start_key == 0 {
            held.start_key
        } else {
            self.start_key
        };
        let logged_at = self.logged_at.max(held.logged_at);
        let image = if self.executable.is_empty() {
            held.clone()
        } else {
            self
        };
        Self {
            start_key,
            logged_at,
            ..image
        }
    }
}

/// Bounded `5-tuple -> owner` memory shared by the flow listener and ETW decode.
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
    /// Records the owner of `key` until it is removed or expires, and returns whether it
    /// did. What another source recorded for the same process there is kept beside it. A
    /// record of another process, or of another process with the same PID, logged before
    /// the one held is dropped: TCPIP's session delivers the events of two CPUs in either
    /// order, so the later arrival is not always the later action. So is a record of the
    /// same PID's process created after the one held was logged, by more than the clocks can
    /// disagree: that process did not exist when the connection was made, and took the PID
    /// after it. Another PID's record there is a new socket on the same addresses.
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
            Some(held)
                if owner.pid == held.pid
                    && held.logged_at != 0
                    && owner.start_ts > held.logged_at.saturating_add(PROCESS_CLOCK_SKEW_MS) =>
            {
                return false;
            }
            _ => owner,
        };
        let expires_at = now.checked_add(RETENTION).unwrap_or(now);
        self.entries.insert(key, owner, expires_at);
        true
    }

    /// Keeps a deleted flow's owner for [`DELETE_GRACE`] and no longer.
    ///
    /// A deadline that is already inside that window is left alone, so a
    /// repeated delete cannot stretch the grace.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn retain_after_delete(&mut self, key: &FlowKey, now: Instant) {
        let grace_end = now.checked_add(DELETE_GRACE).unwrap_or(now);
        if self.cap_expiry(key, grace_end) {
            return;
        }
        let reversed = key.reverse();
        self.cap_expiry(&reversed, grace_end);
    }

    /// Returns the owner of `key`, trying the reversed tuple when the first misses.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn lookup(&mut self, key: &FlowKey, now: Instant) -> Option<FlowOwner> {
        self.find(key, now).map(|found| found.owner)
    }

    /// [`Self::lookup`], with which way round the record matched.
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

    #[cfg(all(test, target_arch = "x86_64"))]
    pub(crate) fn contains_pid(&mut self, pid: u32, now: Instant) -> bool {
        self.entries.expire(now);
        self.entries.values().any(|owner| owner.pid == pid)
    }

    fn lookup_live(&self, key: &FlowKey) -> Option<FlowOwner> {
        self.entries.get(key).cloned()
    }

    /// Pulls `key`'s deadline back to `deadline` when it is later than that.
    #[cfg(target_arch = "x86_64")]
    fn cap_expiry(&mut self, key: &FlowKey, deadline: Instant) -> bool {
        let Some(expires_at) = self.entries.deadline(key) else {
            return false;
        };
        if expires_at > deadline {
            self.entries.set_deadline(key, deadline);
        }
        true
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
        }
    }

    fn owner(pid: u32) -> FlowOwner {
        FlowOwner {
            pid,
            executable: r"C:\apps\browser.exe".to_owned(),
            name: "browser.exe".to_owned(),
            start_ts: 50,
            start_key: 0,
            logged_at: 0,
        }
    }

    /// The record held for `flow`.
    fn held(cache: &mut FlowOwnerCache, flow: FlowKey, now: Instant) -> Option<FlowOwner> {
        cache.find(&flow, now).map(|found| found.owner)
    }

    /// TCPIP's record of the process with start key `start_key`, logged at `logged_at`.
    fn keyed(pid: u32, start_key: u64, logged_at: u64) -> FlowOwner {
        FlowOwner {
            pid,
            executable: String::new(),
            name: String::new(),
            start_ts: 0,
            start_key,
            logged_at,
        }
    }

    /// TCPIP's start key and the flow listener's image, for the same process, are kept
    /// together, in whichever order they come, and the process is announced without the
    /// key; another process's record replaces both.
    #[test]
    fn records_of_one_process_are_merged() {
        let now = Instant::now();
        for records in [[keyed(42, 7, 60), owner(42)], [owner(42), keyed(42, 7, 60)]] {
            let mut cache = FlowOwnerCache::default();
            for record in records {
                assert!(cache.insert(key(40_004), record, now));
            }
            let merged = FlowOwner {
                start_key: 7,
                logged_at: 60,
                ..owner(42)
            };
            let announced = merged.process_info().map(|info| info.identity.start_key);
            assert_eq!(held(&mut cache, key(40_004), now), Some(merged));
            assert_eq!(announced, Some(0));
        }
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_005), keyed(42, 7, 0), now);
        cache.insert(key(40_005), owner(43), now);
        assert_eq!(held(&mut cache, key(40_005), now), Some(owner(43)));
    }

    /// Two processes that had one PID, one after the other, are not merged: not by two
    /// keys, and not by an image whose process was created after the key's was logged. Of
    /// those, as of two PIDs, the record logged later is kept, and the image only when its
    /// process may have been created before the key was logged, within the clocks' skew.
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
        // The flow listener resolved the PID after its reuse: the image is of a process
        // created after the key's process connected.
        let later = FlowOwner {
            start_ts: 150,
            ..owner(42)
        };
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_009), keyed(42, 7, 100), now);
        assert!(cache.insert(key(40_009), later.clone(), now));
        assert_eq!(held(&mut cache, key(40_009), now), Some(later));
        let after_skew = FlowOwner {
            start_ts: 100 + PROCESS_CLOCK_SKEW_MS + 1,
            ..owner(42)
        };
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_010), keyed(42, 7, 100), now);
        assert!(!cache.insert(key(40_010), after_skew.clone(), now));
        assert_eq!(held(&mut cache, key(40_010), now), Some(keyed(42, 7, 100)));
        // Another PID's process created as late opened a new socket on the addresses.
        let other_pid = FlowOwner {
            pid: 43,
            ..after_skew
        };
        assert!(cache.insert(key(40_010), other_pid.clone(), now));
        assert_eq!(held(&mut cache, key(40_010), now), Some(other_pid));
    }

    /// Of two processes' records for one connection, the one logged later is kept, in
    /// whichever order they arrive; a record with no time replaces any.
    #[test]
    fn the_later_logged_of_two_processes_is_kept() {
        let at = |pid, logged_at| FlowOwner {
            logged_at,
            ..owner(pid)
        };
        let now = Instant::now();
        for records in [[at(42, 100), at(43, 200)], [at(43, 200), at(42, 100)]] {
            let mut cache = FlowOwnerCache::default();
            for record in records {
                cache.insert(key(40_006), record, now);
            }
            assert_eq!(held(&mut cache, key(40_006), now), Some(at(43, 200)));
        }
        let mut cache = FlowOwnerCache::default();
        cache.insert(key(40_007), at(43, 200), now);
        cache.insert(key(40_007), owner(42), now);
        assert_eq!(held(&mut cache, key(40_007), now), Some(owner(42)));
    }

    #[test]
    fn lookup_matches_either_orientation() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        let forward = key(40_000);
        cache.insert(forward, owner(42), now);
        let found = held(&mut cache, forward.reverse(), now).expect("reverse tuple");
        assert_eq!(found.pid, 42);
        assert!(found.process_info().is_some());
    }

    #[test]
    fn expired_and_zero_pid_owners_are_not_returned() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        cache.insert(key(40_001), owner(7), now);
        let expired = now + RETENTION + Duration::from_millis(1);
        assert!(held(&mut cache, key(40_001), expired).is_none());
        assert!(!cache.insert(key(40_002), owner(0), now));
        assert!(held(&mut cache, key(40_002), now).is_none());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn deleted_owner_lasts_a_few_seconds_and_no_longer() {
        let mut cache = FlowOwnerCache::default();
        let now = Instant::now();
        let flow = key(40_003);
        cache.insert(flow, owner(42), now);

        cache.retain_after_delete(&flow.reverse(), now);
        let still_kept = (now + DELETE_GRACE)
            .checked_sub(Duration::from_millis(1))
            .expect("inside the grace");
        assert_eq!(cache.lookup(&flow, still_kept).unwrap().pid, 42);

        let later = now + Duration::from_secs(2);
        cache.retain_after_delete(&flow, later);
        assert!(
            cache.lookup(&flow, now + DELETE_GRACE).is_none(),
            "the grace ends at five seconds and a second delete does not extend it"
        );
    }
}
