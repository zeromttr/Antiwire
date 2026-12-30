//! What the backend last listed from `/proc`, which the procfs fallback polls against and
//! the eBPF source takes over.

use super::{inode_pid_map, read_proc_flows, snapshot_row_is_news};
use crate::linux::io_error;
use crate::linux::process::{BootTime, ProcessReading, read_process};
use netmetrics_core::{CookieSource, FlowKey, ProcessInfo, SocketCookie, Timestamp};
use netmetrics_sys::{BackendError, BackendEvent, EventSink};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// The connections the backend last listed from `/proc/net` and the processes it last
/// reported holding a socket.
///
/// The procfs fallback announces a connection when it first lists it and closes it when it
/// stops listing it, and reports processes the same way. When the eBPF source starts it
/// reconciles against the same listing, so a connection the fallback announced is neither
/// announced again nor left open, and it keeps the processes current from then on.
#[derive(Debug, Default)]
pub(in crate::linux) struct ProcfsListing {
    /// Each listed connection's owner, zero when unknown, and socket inode.
    flows: HashMap<FlowKey, (u32, u64)>,
    /// The processes reported holding a socket, as `/proc` described them then.
    processes: HashMap<u32, ProcessReading>,
}

impl ProcfsListing {
    /// One poll of the fallback: reports the connections that appeared or went and the
    /// processes that started or stopped holding a socket since the last poll.
    ///
    /// # Errors
    ///
    /// Returns why `/proc/net` could not be read.
    pub(in crate::linux) fn poll(&mut self, sink: &EventSink) -> Result<(), BackendError> {
        let timestamp = Timestamp::now();
        let inode_pids = inode_pid_map(Path::new("/proc")).unwrap_or_default();
        let flows = read_proc_flows(Path::new("/proc/net"), &inode_pids)
            .map_err(|error| io_error("procfs sockets", &error))?;
        self.list_flows(flows, timestamp, sink);
        let pids = inode_pids.values().copied().collect();
        self.list_processes(Path::new("/proc"), pids, timestamp, sink);
        Ok(())
    }

    /// Reports the connections that appeared or went since the last listing, for the eBPF
    /// source: when it starts, and on a kernel without the lifecycle tracepoint at every
    /// poll interval.
    ///
    /// # Errors
    ///
    /// Returns why `/proc/net` could not be read.
    pub(in crate::linux) fn reconcile(&mut self, sink: &EventSink) -> Result<(), BackendError> {
        let timestamp = Timestamp::now();
        let inode_pids = inode_pid_map(Path::new("/proc")).unwrap_or_default();
        let flows = read_proc_flows(Path::new("/proc/net"), &inode_pids)
            .map_err(|error| io_error("procfs eBPF reconciliation", &error))?;
        self.list_flows(flows, timestamp, sink);
        Ok(())
    }

    /// Hands over the processes the fallback reported, for the eBPF source to keep current.
    pub(in crate::linux) fn take_processes(&mut self) -> HashMap<u32, ProcessReading> {
        std::mem::take(&mut self.processes)
    }

    /// Lists `current`: announces each connection in it that is news
    /// ([`snapshot_row_is_news`]), and closes each one listed before that it no longer has.
    /// An announcement or close the queue has no room for is not listed as made, so the next
    /// listing makes it again.
    fn list_flows(
        &mut self,
        current: HashMap<FlowKey, (u32, u64)>,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        let mut listed = HashMap::with_capacity(current.len());
        for (key, (pid, inode)) in current {
            let previous = self.flows.remove(&key);
            let news = snapshot_row_is_news(previous.as_ref(), pid, inode);
            let announced = !news
                || sink.emit(BackendEvent::Opened {
                    key,
                    pid,
                    unknown: None,
                    cookie: Some(SocketCookie {
                        value: inode,
                        source: CookieSource::LinuxInode,
                    }),
                    timestamp,
                    start_key: 0,
                });
            if announced {
                listed.insert(key, (pid, inode));
            } else if let Some(previous) = previous {
                listed.insert(key, previous);
            }
        }
        for (key, row) in std::mem::take(&mut self.flows) {
            let closed = sink.emit(BackendEvent::Closed {
                pid: 0,
                key,
                at: timestamp.at,
            });
            if !closed {
                listed.insert(key, row);
            }
        }
        self.flows = listed;
    }

    /// Reports each of `pids` that `proc_root` describes as started when it is new or now another
    /// process, and each process reported before that no longer holds a socket as stopped.
    /// A process is the same one while its start in clock ticks is, whatever start time the
    /// wall clock gives it now. A report the queue has no room for is made again at the next
    /// poll.
    fn list_processes(
        &mut self,
        proc_root: &Path,
        pids: HashSet<u32>,
        timestamp: Timestamp,
        sink: &EventSink,
    ) {
        let mut current = HashMap::new();
        let boot = BootTime::new(proc_root);
        for pid in pids {
            let Some(mut reading) = read_process(proc_root, pid, &boot) else {
                continue;
            };
            let known = self.processes.remove(&pid);
            let news = known.as_ref().is_none_or(|known| {
                reading.keep_known_start(known);
                known.identity != reading.identity
            });
            let reported = !news
                || sink.emit(BackendEvent::ProcessStarted {
                    process: ProcessInfo {
                        pid,
                        identity: reading.identity.clone(),
                    },
                    seen: timestamp,
                    launch: None,
                });
            if reported {
                current.insert(pid, reading);
            } else if let Some(known) = known {
                current.insert(pid, known);
            }
        }
        for (pid, known) in std::mem::take(&mut self.processes) {
            let stopped = sink.emit(BackendEvent::ProcessStopped {
                pid,
                stopped: timestamp,
                identity: Some(known.identity.clone()),
            });
            if !stopped {
                current.insert(pid, known);
            }
        }
        self.processes = current;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::process::fake_proc::{
        add_process, add_process_started, proc_root, set_boot_time,
    };
    use netmetrics_core::Protocol;
    use netmetrics_core::test_support::moment;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::sync::mpsc::Receiver;

    const PID: u32 = 7;
    const TIMESTAMP: u64 = 1_000_000;

    /// A connection from one fixed local address, told apart by `local_port`.
    fn key(local_port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: Ipv4Addr::new(192, 0, 2, 10).into(),
            local_port,
            remote_addr: Ipv4Addr::new(198, 51, 100, 20).into(),
            remote_port: 443,
            sharer: 0,
        }
    }

    /// `ports`' connections as `/proc/net` lists them, each with its port as its inode.
    fn listed(ports: &[u16]) -> HashMap<FlowKey, (u32, u64)> {
        ports
            .iter()
            .map(|port| (key(*port), (PID, u64::from(*port))))
            .collect()
    }

    /// The ports of the connections `events` announce and close, in that order.
    fn announced_and_closed(events: &Receiver<BackendEvent>) -> (Vec<u16>, Vec<u16>) {
        let (mut opened, mut closed) = (Vec::new(), Vec::new());
        for event in events.try_iter() {
            match event {
                BackendEvent::Opened { key, .. } => opened.push(key.local_port),
                BackendEvent::Closed { key, .. } => closed.push(key.local_port),
                other => panic!("unexpected event {other:?}"),
            }
        }
        opened.sort_unstable();
        closed.sort_unstable();
        (opened, closed)
    }

    /// The fallback's polls and the eBPF source's reconciliation list into the same table. So
    /// when the eBPF source takes over, a connection the fallback announced and that is still
    /// there is not announced again, and one that went while the sources switched is closed.
    #[test]
    fn a_listing_announces_each_connection_once_and_closes_it_when_it_goes() {
        let (sink, events) = EventSink::channel(64);
        let mut listing = ProcfsListing::default();
        listing.list_flows(listed(&[1, 2]), moment(TIMESTAMP), &sink);
        assert_eq!(announced_and_closed(&events), (vec![1, 2], vec![]));

        listing.list_flows(listed(&[1, 3]), moment(TIMESTAMP + 1), &sink);
        assert_eq!(announced_and_closed(&events), (vec![3], vec![2]));
    }

    /// A socket the kernel recycled onto the same tuple is a new connection, and the cookie
    /// lets the collector tell it from the one before.
    #[test]
    fn a_tuple_on_a_new_socket_is_announced_again() {
        let (sink, events) = EventSink::channel(64);
        let mut listing = ProcfsListing::default();
        listing.list_flows(listed(&[1]), moment(TIMESTAMP), &sink);
        let _ = events.try_iter().count();

        listing.list_flows(
            HashMap::from([(key(1), (PID, 99))]),
            moment(TIMESTAMP + 1),
            &sink,
        );
        assert_eq!(announced_and_closed(&events), (vec![1], vec![]));
    }

    /// The queue had room for one event: what it refused is reported at the next listing,
    /// and nothing is reported twice.
    #[test]
    fn what_the_queue_had_no_room_for_is_listed_again() {
        let (sink, events) = EventSink::channel(1);
        let mut listing = ProcfsListing::default();
        listing.list_flows(listed(&[1, 2]), moment(TIMESTAMP), &sink);
        let (first, _) = announced_and_closed(&events);
        assert_eq!(first.len(), 1);

        listing.list_flows(listed(&[1, 2]), moment(TIMESTAMP + 1), &sink);
        let (second, _) = announced_and_closed(&events);
        assert_eq!([first, second].concat().len(), 2);
        assert_eq!(listing.flows.len(), 2);

        listing.list_flows(listed(&[]), moment(TIMESTAMP + 2), &sink);
        let (_, closed) = announced_and_closed(&events);
        assert_eq!(closed.len(), 1);
        listing.list_flows(listed(&[]), moment(TIMESTAMP + 3), &sink);
        let (_, closed) = announced_and_closed(&events);
        assert_eq!(closed.len(), 1, "the other close, at the next listing");
        listing.list_flows(listed(&[]), moment(TIMESTAMP + 4), &sink);
        assert_eq!(announced_and_closed(&events), (vec![], vec![]));
    }

    /// The PIDs `events` report started and stopped, in that order.
    fn started_and_stopped(events: &Receiver<BackendEvent>) -> (Vec<u32>, Vec<u32>) {
        let (mut started, mut stopped) = (Vec::new(), Vec::new());
        for event in events.try_iter() {
            match event {
                BackendEvent::ProcessStarted { process: info, .. } => started.push(info.pid),
                BackendEvent::ProcessStopped { pid, .. } => stopped.push(pid),
                other => panic!("unexpected event {other:?}"),
            }
        }
        (started, stopped)
    }

    /// A start or stop the queue had no room for is reported at the next poll.
    #[test]
    fn a_process_report_the_queue_refused_is_made_at_the_next_poll() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        add_process(&root, 8, "wget");
        let (sink, events) = EventSink::channel(1);
        let mut listing = ProcfsListing::default();
        let both = HashSet::from([7, 8]);
        listing.list_processes(&root, both.clone(), moment(TIMESTAMP), &sink);
        let (first, _) = started_and_stopped(&events);
        listing.list_processes(&root, both, moment(TIMESTAMP + 1), &sink);
        let (second, _) = started_and_stopped(&events);
        listing.list_processes(&root, HashSet::new(), moment(TIMESTAMP + 2), &sink);
        let (_, stopped) = started_and_stopped(&events);
        listing.list_processes(&root, HashSet::new(), moment(TIMESTAMP + 3), &sink);
        let (_, stopped_later) = started_and_stopped(&events);
        fs::remove_dir_all(&root).expect("remove proc root");

        let mut started = [first, second].concat();
        started.sort_unstable();
        assert_eq!(started, [7, 8]);
        let mut stopped = [stopped, stopped_later].concat();
        stopped.sort_unstable();
        assert_eq!(stopped, [7, 8]);
    }

    /// `/proc` gives a process's start time from a boot time that follows the wall clock.
    /// Set the clock, and the same process is still the same process; a new one on its PID
    /// is not.
    #[test]
    fn a_process_listed_after_the_wall_clock_was_set_is_not_reported_again() {
        let root = proc_root();
        add_process(&root, 7, "curl");
        let (sink, events) = EventSink::channel(16);
        let mut listing = ProcfsListing::default();
        listing.list_processes(&root, HashSet::from([7]), moment(TIMESTAMP), &sink);
        set_boot_time(&root, 5_000);
        listing.list_processes(&root, HashSet::from([7]), moment(TIMESTAMP + 1), &sink);
        let after_the_step = started_and_stopped(&events);
        add_process_started(&root, 7, "curl", 20_000_000_000);
        listing.list_processes(&root, HashSet::from([7]), moment(TIMESTAMP + 2), &sink);
        let reused = started_and_stopped(&events);
        fs::remove_dir_all(&root).expect("remove proc root");

        assert_eq!(
            after_the_step,
            (vec![7], vec![]),
            "only the first listing is news"
        );
        assert_eq!(reused, (vec![7], vec![]), "a later process on the PID is");
    }

    #[test]
    fn handing_over_the_processes_leaves_none_to_report_stopped() {
        let (sink, events) = EventSink::channel(64);
        let mut listing = ProcfsListing::default();
        listing.processes.insert(
            PID,
            ProcessReading {
                identity: netmetrics_core::ProcessIdentity {
                    executable: "/usr/bin/curl".to_owned(),
                    name: "curl".to_owned(),
                    start_ts: TIMESTAMP,
                    replaced: false,
                    start_key: 0,
                },
                start_ticks: Some(1),
            },
        );
        let handed = listing.take_processes();
        assert_eq!(handed.keys().copied().collect::<Vec<_>>(), [PID]);
        listing.list_processes(Path::new("/proc"), HashSet::new(), moment(TIMESTAMP), &sink);
        assert!(
            events.try_iter().next().is_none(),
            "the eBPF source reports their exits now"
        );
    }
}
