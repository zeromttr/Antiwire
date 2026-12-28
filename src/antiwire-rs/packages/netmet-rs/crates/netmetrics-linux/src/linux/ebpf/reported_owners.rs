//! The owner last reported for each flow, so the owner records the programs repeat reach
//! the collector only when they say something new.

use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{FlowKey, SocketCookie, UnknownCause};
use netmetrics_sys::{BackendEvent, EventSink, MAX_FLOWS};

/// How long an owner is remembered after it was reported, in milliseconds. One forgotten is
/// reported again by its socket's next owner record, which does no harm.
const KEPT_MS: u64 = 600_000;

/// An owner as the collector was told it: the process, why there is none, and the socket.
type Owner = (u32, Option<UnknownCause>, Option<SocketCookie>);

/// The owner the collector was last told for each flow.
///
/// The programs record a socket's owner again every 10 seconds while it is used, so the
/// endpoint owner history stays current (`OWNER_REFRESH_NS` in `netmetrics.bpf.c`). Each
/// would reach the collector as a lifecycle event that changes nothing, taking room in the
/// queue that opens, closes and process reports need.
#[derive(Debug)]
pub(super) struct ReportedOwners {
    owners: ExpiringMap<FlowKey, Owner, u64>,
}

impl Default for ReportedOwners {
    fn default() -> Self {
        Self {
            owners: ExpiringMap::new(MAX_FLOWS),
        }
    }
}

impl ReportedOwners {
    /// Emits `event`, unless it names the owner the collector was last told for its flow.
    /// An owner the queue had no room for is not remembered, so the next record of it is
    /// emitted. An open or close forgets the flow's owner: one told before the flow opened
    /// found no flow to name.
    pub(super) fn emit(&mut self, event: BackendEvent, sink: &EventSink) {
        match event {
            BackendEvent::CookieResolved {
                key,
                pid,
                unknown,
                cookie,
                timestamp,
            } => {
                let owner = (pid, unknown, cookie);
                if self.owners.get(&key) == Some(&owner) {
                    return;
                }
                if sink.emit(event) {
                    self.owners
                        .insert(key, owner, timestamp.unix_ms.saturating_add(KEPT_MS));
                }
            }
            BackendEvent::Opened { key, .. } | BackendEvent::Closed { key, .. } => {
                self.owners.remove(&key);
                sink.emit(event);
            }
            other => {
                sink.emit(other);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::Protocol;
    use netmetrics_core::test_support::moment;
    use std::net::Ipv4Addr;
    use std::sync::mpsc::Receiver;

    const PID: u32 = 42;

    fn key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: Ipv4Addr::new(192, 0, 2, 10).into(),
            local_port: 40_000,
            remote_addr: Ipv4Addr::new(198, 51, 100, 20).into(),
            remote_port: 443,
            sharer: 0,
        }
    }

    fn owner(pid: u32) -> BackendEvent {
        BackendEvent::CookieResolved {
            key: key(),
            pid,
            unknown: None,
            cookie: None,
            timestamp: moment(5),
        }
    }

    fn opened() -> BackendEvent {
        BackendEvent::Opened {
            key: key(),
            pid: PID,
            unknown: None,
            cookie: None,
            timestamp: moment(5),
            start_key: 0,
        }
    }

    /// The PIDs of the owners `events` told the collector, in order.
    fn owners_told(events: &Receiver<BackendEvent>) -> Vec<u32> {
        events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::CookieResolved { pid, .. } => Some(pid),
                _ => None,
            })
            .collect()
    }

    /// The programs repeat a socket's owner every 10 seconds; the collector is told it once,
    /// and again when it changes.
    #[test]
    fn an_owner_repeated_reaches_the_collector_once() {
        let (sink, events) = EventSink::channel(16);
        let mut reported = ReportedOwners::default();
        for pid in [PID, PID, PID, PID + 1, PID + 1] {
            reported.emit(owner(pid), &sink);
        }
        assert_eq!(owners_told(&events), [PID, PID + 1]);
    }

    /// An owner told before its connection opened found no flow, so the first after the open
    /// is told again.
    #[test]
    fn an_open_forgets_the_owner_told_before_it() {
        let (sink, events) = EventSink::channel(16);
        let mut reported = ReportedOwners::default();
        reported.emit(owner(PID), &sink);
        reported.emit(opened(), &sink);
        reported.emit(owner(PID), &sink);
        reported.emit(owner(PID), &sink);
        assert_eq!(owners_told(&events), [PID, PID]);
    }

    /// An owner the queue had no room for reaches the collector with its next record.
    #[test]
    fn an_owner_the_queue_refused_is_told_again() {
        let (sink, events) = EventSink::channel(1);
        let mut reported = ReportedOwners::default();
        reported.emit(opened(), &sink);
        reported.emit(owner(PID), &sink);
        let _ = events.try_iter().count();
        reported.emit(owner(PID), &sink);
        assert_eq!(owners_told(&events), [PID]);
    }
}
