//! DNS messages read from captured port-53 packets.
//!
//! A UDP datagram carries one message. DNS over TCP prefixes every message with its length in two bytes, and one connection
//! can carry many messages (RFC 1035 section 4.2.2, RFC 7766 section 8). A message can
//! span segments and a segment can hold several messages, so each direction of a
//! connection keeps the bytes of the message it is in the middle of.
//!
//! Everything here is sized by what an unprivileged local process could send: the number
//! of connections followed and the bytes kept for each are both bounded, and a stream
//! that stops making sense is dropped rather than repaired.

#![allow(missing_docs)]

use crate::dns_transaction::{DNS_PORT, DnsEndpoints, DnsPacket, parse_dns_message};
use crate::expiring_map::ExpiringMap;
use crate::{Protocol, locate_transport};
use std::time::{Duration, Instant};

const UDP_HEADER: usize = 8;
const TCP_MIN_HEADER: usize = 20;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;

/// Longest message kept. The protocol allows 65,535 bytes, but an address lookup is far
/// smaller: what exceeds this is a zone transfer or the like, which names no address a
/// flow goes to, and is skipped without being buffered.
const MAX_MESSAGE_LEN: usize = 16 * 1024;
/// Directions of connections followed at once.
const MAX_STREAMS: usize = 256;
/// A stream silent for this long is forgotten.
const STREAM_IDLE: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Stream {
    /// Sequence number of the next byte not yet seen.
    next_sequence: u32,
    /// The start of a message whose rest has not arrived.
    buffered: Vec<u8>,
    /// Bytes still to pass over, the rest of a message too long to keep.
    to_skip: usize,
    /// Whether message boundaries are known: the stream was followed from its SYN, or a
    /// message has decoded since. Until then a boundary is a guess, and a message that
    /// does not decode means the guess was wrong.
    aligned: bool,
}

/// Decodes port-53 packets: a UDP datagram as the message it carries, and TCP connections
/// by following them and returning each message as it completes.
#[derive(Debug)]
pub struct DnsStreamReassembler {
    /// Each stream until it has been silent for [`STREAM_IDLE`]. When full, the stream
    /// heard from longest ago makes room, and of several heard from at one moment the one
    /// whose endpoints order first.
    streams: ExpiringMap<DnsEndpoints, Stream>,
}

impl Default for DnsStreamReassembler {
    fn default() -> Self {
        Self {
            streams: ExpiringMap::new(MAX_STREAMS),
        }
    }
}

impl DnsStreamReassembler {
    /// Takes one captured packet, starting at its IP header, and returns the DNS messages
    /// it completes. Anything but a UDP datagram or a TCP segment to or from port 53
    /// returns none.
    ///
    /// A capture can show a segment twice, leaving and arriving on loopback, and TCP can
    /// retransmit one. Bytes already seen are passed over, so neither repeats a message.
    pub fn observe(&mut self, packet: &[u8], now: Instant) -> Vec<DnsPacket> {
        self.observe_packet(packet, now).unwrap_or_default()
    }

    fn observe_packet(&mut self, packet: &[u8], now: Instant) -> Option<Vec<DnsPacket>> {
        let transport = locate_transport(packet)?;
        let segment = packet.get(transport.offset..transport.total_len)?;
        // Both transports start with the two ports.
        let ports = segment.first_chunk::<4>()?;
        let endpoints = DnsEndpoints {
            protocol: transport.protocol,
            source_addr: transport.source,
            source_port: u16::from_be_bytes([ports[0], ports[1]]),
            destination_addr: transport.destination,
            destination_port: u16::from_be_bytes([ports[2], ports[3]]),
        };
        if endpoints.source_port != DNS_PORT && endpoints.destination_port != DNS_PORT {
            return None;
        }
        if transport.protocol == Protocol::Udp {
            let message = parse_dns_message(segment.get(UDP_HEADER..)?, endpoints)?;
            return Some(vec![message]);
        }
        let header = segment.first_chunk::<TCP_MIN_HEADER>()?;
        let header_len = usize::from(header[12] >> 4) * 4;
        if header_len < TCP_MIN_HEADER {
            return None;
        }
        let payload = segment.get(header_len..)?;
        let flags = header[13];
        let mut sequence = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if flags & TCP_RST != 0 {
            self.streams.remove(&endpoints);
            self.streams.remove(&endpoints.reversed());
            return None;
        }
        if flags & TCP_SYN != 0 {
            // A new connection on these endpoints. The SYN takes one sequence number, so
            // the first message starts right after it.
            sequence = sequence.wrapping_add(1);
            self.streams.remove(&endpoints);
            self.start(endpoints, sequence, true, now);
        }
        let messages = if payload.is_empty() {
            Vec::new()
        } else {
            self.accept(endpoints, sequence, payload, now)
        };
        if flags & TCP_FIN != 0 {
            // Only this direction ends: the answer to a query sent with FIN is still to come.
            self.streams.remove(&endpoints);
        }
        Some(messages)
    }

    /// Starts following a direction whose next byte is `sequence`.
    fn start(&mut self, endpoints: DnsEndpoints, sequence: u32, aligned: bool, now: Instant) {
        // Streams gone silent are looked for only when room is needed.
        if self.streams.len() >= MAX_STREAMS {
            self.streams.expire(now);
        }
        self.streams.insert(
            endpoints,
            Stream {
                next_sequence: sequence,
                buffered: Vec::new(),
                to_skip: 0,
                aligned,
            },
            now + STREAM_IDLE,
        );
    }

    /// Adds the bytes at `sequence` to their stream and returns the messages now complete.
    fn accept(
        &mut self,
        endpoints: DnsEndpoints,
        sequence: u32,
        payload: &[u8],
        now: Instant,
    ) -> Vec<DnsPacket> {
        if !self.streams.contains_key(&endpoints) {
            // Joined after the connection opened. The first segment seen most often starts
            // a message; when it does not, the message fails to decode and the stream is
            // dropped to try again.
            self.start(endpoints, sequence, false, now);
        }
        self.streams.set_deadline(&endpoints, now + STREAM_IDLE);
        let Some(stream) = self.streams.get_mut(&endpoints) else {
            return Vec::new();
        };
        // How many of this segment's bytes were seen before. Sequence numbers wrap, so the
        // difference is read as signed: more than half the space "behind" is ahead.
        let seen = stream.next_sequence.wrapping_sub(sequence);
        let fresh = if seen > u32::MAX / 2 {
            // Bytes are missing, and with them the position of the next message.
            stream.buffered.clear();
            stream.to_skip = 0;
            stream.aligned = false;
            payload
        } else {
            match payload.get(usize::try_from(seen).unwrap_or(usize::MAX)..) {
                Some(fresh) => fresh,
                // A retransmission that ends before anything new.
                None => return Vec::new(),
            }
        };
        let Ok(advance) = u32::try_from(payload.len()) else {
            self.streams.remove(&endpoints);
            return Vec::new();
        };
        stream.next_sequence = sequence.wrapping_add(advance);
        let skipped = stream.to_skip.min(fresh.len());
        stream.to_skip -= skipped;
        stream.buffered.extend_from_slice(&fresh[skipped..]);

        let mut messages = Vec::new();
        // What follows the messages read so far.
        let mut rest = stream.buffered.as_slice();
        let mut lost = false;
        while let Some((prefix, body)) = rest.split_first_chunk::<2>() {
            let length = usize::from(u16::from_be_bytes(*prefix));
            if length == 0 {
                lost = true;
                break;
            }
            if length > MAX_MESSAGE_LEN {
                if !stream.aligned {
                    lost = true;
                    break;
                }
                // Pass over the whole message, the part already here and the part to come.
                stream.to_skip = length.saturating_sub(body.len());
                rest = body.get(length..).unwrap_or_default();
                continue;
            }
            let Some((message, after)) = body.split_at_checked(length) else {
                break;
            };
            match parse_dns_message(message, endpoints) {
                Some(message) => {
                    stream.aligned = true;
                    messages.push(message);
                }
                None if stream.aligned => {}
                None => {
                    lost = true;
                    break;
                }
            }
            rest = after;
        }
        let unread = rest.len();
        if lost {
            self.streams.remove(&endpoints);
        } else {
            stream.buffered.drain(..stream.buffered.len() - unread);
        }
        messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{at, dns_message, dns_over_tcp, ipv4_tcp, ipv4_udp, mutate};
    use proptest::prelude::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

    const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50_000);
    const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), DNS_PORT);

    /// A DNS query for `name`, as it travels over TCP.
    fn framed_query(id: u16, name: &str) -> Vec<u8> {
        dns_over_tcp(&dns_message(id, name, None, 0))
    }

    /// A TCP segment from the client to the server's port 53.
    fn segment(sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        ipv4_tcp(CLIENT, SERVER, sequence, flags, payload)
    }

    /// A TCP segment to the server's port 53 from `port` on the client.
    fn segment_from(port: u16, sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let client = SocketAddrV4::new(*CLIENT.ip(), port);
        ipv4_tcp(client, SERVER, sequence, flags, payload)
    }

    /// Whether the stream from `port` on the client to the server is followed.
    fn follows(streams: &DnsStreamReassembler, port: u16) -> bool {
        streams.streams.contains_key(&DnsEndpoints {
            protocol: Protocol::Tcp,
            source_addr: IpAddr::V4(*CLIENT.ip()),
            source_port: port,
            destination_addr: IpAddr::V4(*SERVER.ip()),
            destination_port: DNS_PORT,
        })
    }

    /// As many streams as are followed at once, from ports counting up from 10,000, the
    /// stream from each port opened one millisecond after the one before.
    fn full_reassembler() -> DnsStreamReassembler {
        let mut streams = DnsStreamReassembler::default();
        for port in 0..u16::try_from(MAX_STREAMS).expect("port") {
            streams.observe(
                &segment_from(10_000 + port, 99, TCP_SYN, &[]),
                at(u64::from(port)),
            );
        }
        streams
    }

    fn names(messages: &[DnsPacket]) -> Vec<&str> {
        messages
            .iter()
            .map(|message| message.question.as_str())
            .collect()
    }

    #[test]
    fn a_query_in_one_segment_is_decoded_with_its_endpoints() {
        let mut streams = DnsStreamReassembler::default();
        assert!(
            streams
                .observe(&segment(99, TCP_SYN, &[]), at(0))
                .is_empty()
        );
        let messages = streams.observe(&segment(100, 0, &framed_query(7, "example.test")), at(1));
        assert_eq!(names(&messages), ["example.test"]);
        let query = &messages[0];
        assert_eq!(query.protocol, Protocol::Tcp);
        assert_eq!(query.id, 7);
        assert_eq!(query.source_addr, IpAddr::V4(*CLIENT.ip()));
        assert_eq!(query.source_port, CLIENT.port());
        assert_eq!(query.destination_port, DNS_PORT);
        assert!(!query.is_response);
    }

    #[test]
    fn a_message_split_across_segments_completes_with_its_last_byte() {
        let mut streams = DnsStreamReassembler::default();
        let framed = framed_query(7, "example.test");
        let (first, second) = framed.split_at(1);
        let (second, third) = second.split_at(9);
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        assert!(streams.observe(&segment(100, 0, first), at(1)).is_empty());
        assert!(streams.observe(&segment(101, 0, second), at(2)).is_empty());
        let messages = streams.observe(&segment(110, 0, third), at(3));
        assert_eq!(names(&messages), ["example.test"]);
    }

    #[test]
    fn one_segment_can_carry_several_messages() {
        let mut streams = DnsStreamReassembler::default();
        let mut payload = framed_query(1, "one.test");
        payload.extend(framed_query(2, "two.test"));
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        let messages = streams.observe(&segment(100, 0, &payload), at(1));
        assert_eq!(names(&messages), ["one.test", "two.test"]);
    }

    /// Loopback shows every segment leaving and arriving, and TCP retransmits.
    #[test]
    fn bytes_seen_before_do_not_repeat_a_message() {
        let mut streams = DnsStreamReassembler::default();
        let first = framed_query(1, "one.test");
        let second = framed_query(2, "two.test");
        let after_first = 100 + u32::try_from(first.len()).expect("length");
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        assert_eq!(streams.observe(&segment(100, 0, &first), at(1)).len(), 1);
        assert!(streams.observe(&segment(100, 0, &first), at(1)).is_empty());
        // A retransmission that also carries the next message yields only the new one.
        let mut both = first.clone();
        both.extend_from_slice(&second);
        let messages = streams.observe(&segment(100, 0, &both), at(2));
        assert_eq!(names(&messages), ["two.test"]);
        assert!(
            streams
                .observe(&segment(after_first, 0, &second), at(3))
                .is_empty()
        );
    }

    #[test]
    fn a_connection_joined_late_is_followed_from_the_first_segment_seen() {
        let mut streams = DnsStreamReassembler::default();
        let messages = streams.observe(&segment(5_000, 0, &framed_query(3, "late.test")), at(0));
        assert_eq!(names(&messages), ["late.test"]);
    }

    #[test]
    fn missing_bytes_drop_what_was_buffered_and_start_again() {
        let mut streams = DnsStreamReassembler::default();
        let framed = framed_query(1, "lost.test");
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        assert!(
            streams
                .observe(&segment(100, 0, &framed[..5]), at(1))
                .is_empty()
        );
        // The rest of that message never arrives; a later one does.
        let messages = streams.observe(&segment(900, 0, &framed_query(2, "next.test")), at(2));
        assert_eq!(names(&messages), ["next.test"]);
    }

    #[test]
    fn a_message_too_long_to_keep_is_passed_over_without_losing_the_next() {
        let mut streams = DnsStreamReassembler::default();
        let oversized = MAX_MESSAGE_LEN + 1;
        let mut payload = u16::try_from(oversized)
            .expect("length")
            .to_be_bytes()
            .to_vec();
        payload.extend(vec![0xaa; 1_000]);
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        assert!(
            streams
                .observe(&segment(100, 0, &payload), at(1))
                .is_empty()
        );
        assert_eq!(
            streams
                .streams
                .values()
                .map(|s| s.buffered.len())
                .sum::<usize>(),
            0,
            "nothing of the oversized message is kept"
        );
        let mut rest = vec![0xaa; oversized - 1_000];
        rest.extend(framed_query(9, "after.test"));
        let messages = streams.observe(&segment(1_102, 0, &rest), at(2));
        assert_eq!(names(&messages), ["after.test"]);
    }

    #[test]
    fn a_message_of_no_length_ends_the_stream() {
        let mut streams = DnsStreamReassembler::default();
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        assert_eq!(streams.observe(&segment(100, 0, &[0, 0]), at(1)), []);
        assert_eq!(streams.streams.len(), 0);
    }

    /// `packet` cut to `len` bytes, with an IPv4 total length that says so.
    fn cut(packet: &[u8], len: usize) -> Vec<u8> {
        let mut packet = packet[..len].to_vec();
        packet[2..4].copy_from_slice(&u16::try_from(len).expect("length").to_be_bytes());
        packet
    }

    #[test]
    fn a_transport_header_cut_short_or_longer_than_its_segment_is_not_dns() {
        let query = dns_message(7, "example.test", None, 0);
        let datagram = ipv4_udp(CLIENT, SERVER, &query);
        let segment = segment(100, 0, &dns_over_tcp(&query));
        let mut streams = DnsStreamReassembler::default();
        assert_eq!(names(&streams.observe(&datagram, at(0))), ["example.test"]);

        // After the 20 bytes of IPv4 header, a UDP header is 8 bytes and a TCP header 20.
        let mut packets: Vec<Vec<u8>> = (24..28).map(|len| cut(&datagram, len)).collect();
        packets.extend((24..40).map(|len| cut(&segment, len)));
        // A TCP header length under 20 bytes, and one past the end of the segment.
        for words in [4, 15] {
            let mut packet = segment.clone();
            packet[32] = words << 4;
            packets.push(packet);
        }
        for packet in packets {
            assert_eq!(streams.observe(&packet, at(1)), [], "{packet:?}");
        }
        assert_eq!(streams.streams.len(), 0);
    }

    #[test]
    fn a_reset_forgets_both_directions_and_a_fin_only_its_own() {
        let mut streams = DnsStreamReassembler::default();
        let framed = framed_query(1, "example.test");
        streams.observe(&segment(99, TCP_SYN, &[]), at(0));
        streams.observe(&segment(100, 0, &framed[..5]), at(1));
        assert_eq!(streams.streams.len(), 1);
        streams.observe(&segment(105, TCP_FIN, &[]), at(2));
        assert!(streams.streams.is_empty());

        streams.observe(&segment(99, TCP_SYN, &[]), at(3));
        streams.observe(&segment(100, TCP_RST, &[]), at(4));
        assert!(streams.streams.is_empty());
    }

    #[test]
    fn streams_followed_are_bounded() {
        let mut streams = full_reassembler();
        for port in 0..50 {
            streams.observe(&segment_from(20_000 + port, 99, TCP_SYN, &[]), at(1_000));
        }
        assert_eq!(streams.streams.len(), MAX_STREAMS);
    }

    #[test]
    fn a_full_reassembler_forgets_every_stream_silent_for_thirty_seconds() {
        let mut streams = full_reassembler();
        // The first stream has now been silent for exactly that long, the second for a
        // millisecond less.
        streams.observe(&segment_from(20_000, 99, TCP_SYN, &[]), at(0) + STREAM_IDLE);
        assert!(!follows(&streams, 10_000));
        assert!(follows(&streams, 10_001));
        assert!(follows(&streams, 20_000));
        assert_eq!(streams.streams.len(), MAX_STREAMS);
    }

    #[test]
    fn a_full_reassembler_with_no_silent_stream_forgets_the_one_heard_from_longest_ago() {
        let mut streams = full_reassembler();
        // The oldest stream carries bytes, so the second oldest is now the quietest.
        let framed = framed_query(1, "example.test");
        streams.observe(&segment_from(10_000, 100, 0, &framed[..3]), at(300));
        streams.observe(&segment_from(20_000, 99, TCP_SYN, &[]), at(301));
        assert!(follows(&streams, 10_000));
        assert!(!follows(&streams, 10_001));
        assert!(follows(&streams, 10_002));
        assert!(follows(&streams, 20_000));
        assert_eq!(streams.streams.len(), MAX_STREAMS);
    }

    /// Which stream went used to follow the hash map's order, which differs from run to
    /// run.
    #[test]
    fn of_streams_heard_from_at_one_moment_a_full_reassembler_forgets_the_least_endpoints() {
        let mut streams = DnsStreamReassembler::default();
        for port in (0..u16::try_from(MAX_STREAMS).expect("port")).rev() {
            streams.observe(&segment_from(10_000 + port, 99, TCP_SYN, &[]), at(0));
        }
        streams.observe(&segment_from(20_000, 99, TCP_SYN, &[]), at(1));
        assert!(!follows(&streams, 10_000));
        assert_eq!(streams.streams.len(), MAX_STREAMS);
    }

    proptest! {
        #[test]
        fn mutated_segments_never_panic_or_keep_more_than_one_message(
            segments in proptest::collection::vec(
                (
                    any::<u32>(),
                    any::<u8>(),
                    proptest::collection::vec((any::<usize>(), any::<u8>()), 0..6),
                    0_usize..96,
                ),
                0..24,
            ),
        ) {
            let mut streams = DnsStreamReassembler::default();
            for (now, (sequence, flags, edits, keep)) in (0_u64..).zip(segments) {
                let seed = segment(sequence % 512, flags, &framed_query(7, "example.test"));
                let _ = streams.observe(&mutate(seed, &edits, keep), at(now));
                for stream in streams.streams.values() {
                    prop_assert!(stream.buffered.len() < 2 + MAX_MESSAGE_LEN);
                }
            }
        }
    }
}
