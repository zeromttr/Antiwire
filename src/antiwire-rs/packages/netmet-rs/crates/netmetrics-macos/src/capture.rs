//! What one read from the capture device reports.
//!
//! A read holds BPF records ([`crate::bpf_records`]), each a PKTAP header and the packet
//! after it ([`crate::pktap`]). Nothing here makes a system call: the caller reads the
//! device and the clocks, so all of it is tested on every host.

use crate::flows::{KnownFlows, SeenPacket};
use crate::pktap;
use crate::processes::{ProcessSource, Processes};
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, CookieSource, DnsCallerIdentity, FlowKey,
    SocketCookie, Timestamp,
};
use netmetrics_sys::endpoint_owner::EndpointOwnerSource;
use netmetrics_sys::{BackendEvent, DnsCapture, EventSink};
use std::time::{Duration, Instant};

/// The clocks, read once for a read from the device.
pub(crate) struct ReadClock<E> {
    /// When the read was made: the time of every event it reports but a DNS lookup, which
    /// has the time its packet was captured when the record says.
    pub(crate) read_at: Timestamp,
    /// Puts a capture time, a time since the Unix epoch, on the clock endpoint owners are
    /// recorded by.
    pub(crate) event_time: E,
}

/// Counts the packets in one read from the device, timed by `clock`. Returns whether the
/// read held bytes that are not a whole record: the packets from there on were not
/// counted.
pub(crate) fn parse_bpf_buffer<S: ProcessSource>(
    buffer: &[u8],
    clock: &ReadClock<impl Fn(Duration) -> Option<Instant>>,
    owners: &EndpointOwnerSource,
    sink: &EventSink,
    flows: &mut KnownFlows,
    processes: &mut Processes<S>,
    mut dns_capture: Option<&mut DnsCapture>,
) -> bool {
    let timestamp = clock.read_at;
    let mut run = ByteRun::default();
    let mut records = crate::bpf_records::records(buffer);
    for record in records.by_ref() {
        if let Some(packet) = pktap::decode(record.packet) {
            let event_at = record.timestamp.and_then(&clock.event_time);
            if let Some(event_at) = event_at {
                owners.record(packet.key, packet.pid, None, event_at);
            } else {
                // An owner whose time cannot be placed on the lookup clock is dropped.
                AttributionCounters::count(&ATTRIBUTION.clock_drops);
            }
            let seen = SeenPacket {
                key: packet.key,
                pid: packet.pid,
                cookie: packet.flow_id.map(|flow_id| SocketCookie {
                    value: u64::from(flow_id),
                    source: CookieSource::MacosFlowId,
                }),
                delta: packet.delta,
                outbound: packet.outbound,
                tcp_flags: packet.tcp_flags,
            };
            // Every event about a process or a flow comes after the bytes before it.
            if !run.continues_with(&seen) {
                run.report(timestamp, sink);
            }
            if !processes.knows(packet.pid, &packet.command, timestamp) {
                run.report(timestamp, sink);
                processes.saw(packet.pid, &packet.command, timestamp, sink);
            }
            let delta = flows.saw_packet(&seen, timestamp, sink);
            // Nothing is reported for a TCP connection until it is established: bytes
            // would open a flow for it.
            if !delta.is_zero() {
                run.add(&seen, delta);
            }
            if let (Some(dns), Some(capture)) = (packet.dns, dns_capture.as_deref_mut()) {
                run.report(timestamp, sink);
                // Only a packet this host sent names who asked. The same query arriving,
                // on loopback or from another host, carries the process it was sent to.
                let caller = if packet.outbound {
                    DnsCallerIdentity {
                        logging_pid: None,
                        requesting_pid: Some(packet.pid).filter(|pid| *pid != 0),
                        resolver_pid: packet.acting_pid,
                    }
                } else {
                    DnsCallerIdentity::default()
                };
                // A lookup is timed when it was captured: a read that lags would time it
                // after the block of the name it caused. One stamped later than the read
                // that found it, which the clock set back in between leaves, is timed by
                // the read.
                let captured_at = event_at
                    .zip(record.timestamp)
                    .and_then(|(at, stamped)| {
                        let unix_ms = u64::try_from(stamped.as_millis()).ok()?;
                        Some(Timestamp { at, unix_ms })
                    })
                    .unwrap_or(timestamp);
                capture.observe(dns, captured_at, sink, |_| caller);
            }
        }
    }
    run.report(timestamp, sink);
    records.malformed()
}

/// The bytes of consecutive packets of one flow, reported as one event.
///
/// Packets a socket sends in a burst arrive together, so a read holds runs of them. A run
/// is one flow of one process, of one socket, in the middle of its connection: the
/// segment that begins, finishes or resets one ends the run before it, since it can open,
/// finish or close a flow.
#[derive(Default)]
struct ByteRun(Option<RunBytes>);

struct RunBytes {
    key: FlowKey,
    pid: u32,
    /// The run's socket: the first flow ID a packet of it carried. A packet this host
    /// received carries none, and belongs to the socket of any run on its addresses.
    cookie: Option<SocketCookie>,
    delta: ByteDelta,
}

impl ByteRun {
    /// Whether `packet` belongs to the run, which reports nothing it could not report
    /// alone.
    fn continues_with(&self, packet: &SeenPacket) -> bool {
        let Some(run) = &self.0 else {
            return true;
        };
        run.key == packet.key
            && run.pid == packet.pid
            && match (run.cookie, packet.cookie) {
                (Some(run), Some(packet)) => run == packet,
                _ => true,
            }
            && packet
                .tcp_flags
                .is_none_or(|flags| flags.past_handshake() && !flags.fin())
    }

    /// Adds `delta`, what `packet` carried, to the run, which `packet` continues.
    fn add(&mut self, packet: &SeenPacket, delta: ByteDelta) {
        match &mut self.0 {
            Some(run) => {
                run.delta.saturating_add_assign(delta);
                run.cookie = run.cookie.or(packet.cookie);
            }
            None => {
                self.0 = Some(RunBytes {
                    key: packet.key,
                    pid: packet.pid,
                    cookie: packet.cookie,
                    delta,
                });
            }
        }
    }

    /// Reports the run's bytes and starts a new run.
    fn report(&mut self, timestamp: Timestamp, sink: &EventSink) {
        if let Some(run) = self.0.take() {
            sink.emit(BackendEvent::Bytes {
                key: run.key,
                pid: run.pid,
                unknown: None,
                delta: run.delta,
                timestamp,
                // A different flow ID on the same addresses is a new socket that reused
                // them, and the collector starts a new flow for it.
                cookie: run.cookie,
                start_key: 0,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf_records::record;
    use crate::pktap::frames::{PID, received, sent, with_flow_id};
    use crate::processes::fake::FakeSource;
    use netmetrics_core::test_support::{dns_message, ipv4_tcp, ipv4_udp, moment};
    use netmetrics_core::{ByteDelta, FlowKey, Protocol};
    use std::net::{Ipv4Addr, SocketAddrV4};

    const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 50_000);
    const REMOTE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443);
    const ACK: u8 = 0x10;
    const SYN: u8 = 0x02;
    const FIN: u8 = 0x01;
    /// The payload of every data segment and datagram.
    const PAYLOAD: &[u8] = &[7; 100];
    /// When every read is made, in Unix milliseconds.
    const READ_AT: u64 = 1_700_000_000_000;

    /// What a read reports: its events, and whether it held a malformed record.
    struct Read {
        events: Vec<BackendEvent>,
        malformed: bool,
    }

    /// Counts one read of `frames`, each a PKTAP record, with flows kept in a table of
    /// `capacity`, PID 42 running, and no clock to record owners by.
    fn read(frames: &[Vec<u8>], capacity: usize) -> Read {
        let buffer: Vec<u8> = frames
            .iter()
            .flat_map(|frame| {
                let len = u32::try_from(frame.len()).expect("a short frame");
                record(len, len, 18, frame)
            })
            .collect();
        read_bytes(&buffer, capacity)
    }

    fn read_bytes(buffer: &[u8], capacity: usize) -> Read {
        let (sink, events) = EventSink::channel(1_024);
        let owners = EndpointOwnerSource::default();
        let mut flows = KnownFlows::new(capacity);
        let mut source = FakeSource::default();
        source.run(PID, 500, "/usr/bin/curl");
        let mut processes = Processes::new(source, 8);
        let malformed = parse_bpf_buffer(
            buffer,
            &ReadClock {
                read_at: moment(READ_AT),
                event_time: |_| None,
            },
            &owners,
            &sink,
            &mut flows,
            &mut processes,
            None,
        );
        Read {
            events: events.try_iter().collect(),
            malformed,
        }
    }

    /// The key of the TCP connection from [`LOCAL`] to `remote`.
    fn tcp(remote: SocketAddrV4) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: (*LOCAL.ip()).into(),
            local_port: LOCAL.port(),
            remote_addr: (*remote.ip()).into(),
            remote_port: remote.port(),
            sharer: 0,
        }
    }

    /// A segment this host sent to `remote` with the control bits `flags`, carrying
    /// [`PAYLOAD`], from the socket whose flow ID is `flow_id`.
    fn send(remote: SocketAddrV4, flags: u8, flow_id: u32) -> Vec<u8> {
        with_flow_id(sent(&ipv4_tcp(LOCAL, remote, 1, flags, PAYLOAD)), flow_id)
    }

    /// A segment this host received from `remote`, carrying [`PAYLOAD`]. It names no flow.
    fn receive(remote: SocketAddrV4, flags: u8) -> Vec<u8> {
        received(&ipv4_tcp(remote, LOCAL, 1, flags, PAYLOAD))
    }

    /// The bytes the events before `end` report for `key`.
    fn bytes_of(events: &[BackendEvent], key: FlowKey) -> ByteDelta {
        let mut total = ByteDelta::default();
        for event in events {
            if let BackendEvent::Bytes {
                key: counted,
                delta,
                ..
            } = event
                && *counted == key
            {
                total.saturating_add_assign(*delta);
            }
        }
        total
    }

    /// Where the first event `matches` picks is, or the end when there is none.
    fn position(events: &[BackendEvent], matches: impl Fn(&BackendEvent) -> bool) -> usize {
        events.iter().position(matches).unwrap_or(events.len())
    }

    /// The length of a segment or datagram carrying [`PAYLOAD`], which is what it counts.
    fn length(packet: &[u8]) -> u64 {
        u64::try_from(packet.len()).expect("a short packet")
    }

    /// Every packet of a read is counted on its flow, in the direction it went, and a
    /// flow's process and its announcement come before its bytes.
    #[test]
    fn every_packet_of_a_read_is_counted_once_on_its_flow_after_it_opens() {
        let other = SocketAddrV4::new(*REMOTE.ip(), 444);
        let datagram = ipv4_udp(LOCAL, REMOTE, PAYLOAD);
        let segment = ipv4_tcp(LOCAL, REMOTE, 1, ACK, PAYLOAD);
        let frames = [
            send(REMOTE, ACK, 9),
            send(REMOTE, ACK, 9),
            receive(REMOTE, ACK),
            sent(&datagram),
            send(REMOTE, ACK, 9),
            receive(REMOTE, ACK),
            send(other, ACK, 10),
            sent(&datagram),
        ];
        let read = read(&frames, 8);
        assert!(!read.malformed);
        let udp = FlowKey {
            protocol: Protocol::Udp,
            ..tcp(REMOTE)
        };
        let per_segment = length(&segment);
        for (key, expected) in [
            (
                tcp(REMOTE),
                ByteDelta {
                    sent: 3 * per_segment,
                    received: 2 * per_segment,
                },
            ),
            (
                tcp(other),
                ByteDelta {
                    sent: per_segment,
                    received: 0,
                },
            ),
            (
                udp,
                ByteDelta {
                    sent: 2 * length(&datagram),
                    received: 0,
                },
            ),
        ] {
            assert_eq!(bytes_of(&read.events, key), expected, "{key:?}");
            let opened = position(
                &read.events,
                |event| matches!(event, BackendEvent::Opened { key: opened, .. } if *opened == key),
            );
            let counted = position(
                &read.events,
                |event| matches!(event, BackendEvent::Bytes { key: counted, .. } if *counted == key),
            );
            assert!(
                opened < counted,
                "{key:?} opened at {opened}, counted at {counted}"
            );
        }
        let started = position(&read.events, |event| {
            matches!(event, BackendEvent::ProcessStarted { .. })
        });
        assert_eq!(started, 0, "{:?}", read.events);
    }

    /// The bytes a connection carried before this host's FIN are reported before it is
    /// finishing, and before a new connection on its addresses closes it.
    #[test]
    fn a_flows_bytes_come_before_it_finishes_or_is_closed() {
        let segment = length(&ipv4_tcp(LOCAL, REMOTE, 1, ACK, PAYLOAD));
        let finishing = read(
            &[
                send(REMOTE, ACK, 9),
                receive(REMOTE, ACK),
                send(REMOTE, FIN | ACK, 9),
            ],
            8,
        );
        let at = position(&finishing.events, |event| {
            matches!(event, BackendEvent::Finishing { .. })
        });
        assert_eq!(
            bytes_of(&finishing.events[..at], tcp(REMOTE)),
            ByteDelta {
                sent: segment,
                received: segment
            }
        );
        assert_eq!(bytes_of(&finishing.events, tcp(REMOTE)).sent, 2 * segment);

        let replaced = read(&[send(REMOTE, ACK, 9), send(REMOTE, SYN, 11)], 8);
        let at = position(&replaced.events, |event| {
            matches!(event, BackendEvent::Closed { .. })
        });
        assert_eq!(bytes_of(&replaced.events[..at], tcp(REMOTE)).sent, segment);
        assert!(at < replaced.events.len(), "{:?}", replaced.events);
    }

    /// A flow evicted to make room for another has its bytes reported before it closes.
    #[test]
    fn an_evicted_flows_bytes_come_before_it_closes() {
        let other = SocketAddrV4::new(*REMOTE.ip(), 444);
        let read = read(&[send(REMOTE, ACK, 9), send(other, ACK, 10)], 1);
        let at = position(
            &read.events,
            |event| matches!(event, BackendEvent::Closed { key, .. } if *key == tcp(REMOTE)),
        );
        assert!(at < read.events.len(), "{:?}", read.events);
        assert_eq!(
            bytes_of(&read.events[..at], tcp(REMOTE)).sent,
            length(&ipv4_tcp(LOCAL, REMOTE, 1, ACK, PAYLOAD))
        );
    }

    /// Every event of a read carries the time it was read, whichever of its records it
    /// comes from.
    #[test]
    fn every_event_of_a_read_has_the_time_of_the_read() {
        let read = read(
            &[
                send(REMOTE, ACK, 9),
                receive(REMOTE, ACK),
                send(REMOTE, FIN | ACK, 9),
                send(REMOTE, SYN, 11),
            ],
            8,
        );
        let times: Vec<_> = read
            .events
            .iter()
            .filter_map(|event| match event {
                BackendEvent::Finishing { .. } => None,
                BackendEvent::Opened { timestamp, .. }
                | BackendEvent::Bytes { timestamp, .. }
                | BackendEvent::ProcessStarted {
                    seen: timestamp, ..
                } => Some(timestamp.at),
                BackendEvent::Closed { at, .. } => Some(*at),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert!(times.len() >= 5, "{:?}", read.events);
        let read_at = moment(READ_AT).at;
        assert!(times.iter().all(|time| *time == read_at), "{times:?}");
    }

    /// The `Bytes` events of a read: the flow, the process, the bytes and the socket.
    fn bytes(events: &[BackendEvent]) -> Vec<(FlowKey, u32, ByteDelta, Option<u64>)> {
        events
            .iter()
            .filter_map(|event| match event {
                BackendEvent::Bytes {
                    key,
                    pid,
                    delta,
                    cookie,
                    ..
                } => Some((*key, *pid, *delta, cookie.map(|cookie| cookie.value))),
                _ => None,
            })
            .collect()
    }

    /// Consecutive packets of one connection are reported together, in both directions,
    /// under the flow ID the connection's socket sends with. A packet of another flow ends
    /// the run.
    #[test]
    fn consecutive_packets_of_a_flow_are_reported_as_one() {
        let other = SocketAddrV4::new(*REMOTE.ip(), 444);
        let read = read(
            &[
                receive(REMOTE, ACK),
                send(REMOTE, ACK, 9),
                send(REMOTE, ACK, 9),
                receive(REMOTE, ACK),
                send(other, ACK, 10),
                send(REMOTE, ACK, 9),
            ],
            8,
        );
        let segment = length(&ipv4_tcp(LOCAL, REMOTE, 1, ACK, PAYLOAD));
        let once = |sent, received| ByteDelta {
            sent: sent * segment,
            received: received * segment,
        };
        assert_eq!(
            bytes(&read.events),
            [
                (tcp(REMOTE), PID, once(2, 2), Some(9)),
                (tcp(other), PID, once(1, 0), Some(10)),
                (tcp(REMOTE), PID, once(1, 0), Some(9)),
            ]
        );
    }

    /// A packet with another flow ID on the same addresses is a socket that reused them.
    /// The collector starts a new flow for it, so its bytes are reported apart.
    #[test]
    fn a_packet_of_another_socket_ends_the_run() {
        let read = read(&[send(REMOTE, ACK, 9), send(REMOTE, ACK, 12)], 8);
        let segment = length(&ipv4_tcp(LOCAL, REMOTE, 1, ACK, PAYLOAD));
        let sent = ByteDelta {
            sent: segment,
            received: 0,
        };
        assert_eq!(
            bytes(&read.events),
            [
                (tcp(REMOTE), PID, sent, Some(9)),
                (tcp(REMOTE), PID, sent, Some(12)),
            ]
        );
    }

    /// The time a read of one DNS query, sent in a record stamped `seconds` and `micros`,
    /// gives the query, when `event_time` places the record.
    fn dns_query_time(
        seconds: i32,
        micros: i32,
        event_time: impl Fn(Duration) -> Option<Instant>,
    ) -> Timestamp {
        let resolver = SocketAddrV4::new(*REMOTE.ip(), 53);
        let frame = sent(&ipv4_udp(
            LOCAL,
            resolver,
            &dns_message(7, "example.test", None, 0),
        ));
        let len = u32::try_from(frame.len()).expect("a short frame");
        let mut buffer = record(len, len, 18, &frame);
        buffer[..4].copy_from_slice(&seconds.to_ne_bytes());
        buffer[4..8].copy_from_slice(&micros.to_ne_bytes());
        let (sink, events) = EventSink::channel(64);
        let mut source = FakeSource::default();
        source.run(PID, 500, "/usr/bin/curl");
        let mut dns = DnsCapture::new(8);

        parse_bpf_buffer(
            &buffer,
            &ReadClock {
                read_at: moment(READ_AT),
                event_time,
            },
            &EndpointOwnerSource::default(),
            &sink,
            &mut KnownFlows::new(8),
            &mut Processes::new(source, 8),
            Some(&mut dns),
        );

        let queries: Vec<_> = events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::DnsQuery(query) => Some((query.name, query.timestamp)),
                _ => None,
            })
            .collect();
        let [(name, timestamp)] = queries.as_slice() else {
            panic!("one query: {queries:?}");
        };
        assert_eq!(name, "example.test");
        *timestamp
    }

    /// A DNS query is timed when it was captured, not when a lagging read found it, so it
    /// still comes before a block of the name it caused. One whose capture time cannot be
    /// placed, as when a clock set back since leaves it after the read, and one with no
    /// capture time, are timed by the read.
    #[test]
    fn a_dns_query_has_the_time_it_was_captured_and_never_a_later_one() {
        let seconds = |at: u64| i32::try_from(at / 1_000).expect("seconds fit");
        let micros = |at: u64| i32::try_from(at % 1_000 * 1_000).expect("micros fit");
        let captured_at = READ_AT - 800;
        let captured = moment(captured_at);
        let placed = |_| Some(captured.at);
        assert_eq!(
            dns_query_time(seconds(captured_at), micros(captured_at), placed),
            captured
        );
        let later = READ_AT + 5_000;
        assert_eq!(
            dns_query_time(seconds(later), micros(later), |_| None),
            moment(READ_AT)
        );
        assert_eq!(
            dns_query_time(seconds(captured_at), 1_000_000, placed),
            moment(READ_AT),
            "no capture time"
        );
    }

    /// The capture loop reports a read whose bytes stop being records, so it has to be told
    /// from a read that ends at the end of a record.
    #[test]
    fn a_read_that_holds_a_malformed_record_says_so() {
        // A header of the shortest length there is, before a packet of no bytes.
        let mut whole = [0_u8; 18];
        whole[16..].copy_from_slice(&18_u16.to_ne_bytes());
        assert!(!read_bytes(&whole, 8).malformed);
        assert!(!read_bytes(&[], 8).malformed);
        // The same header saying it is shorter than a header can be.
        assert!(read_bytes(&[0_u8; 18], 8).malformed);
    }
}
