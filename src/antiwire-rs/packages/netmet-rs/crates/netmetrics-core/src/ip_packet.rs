use crate::Protocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_EXTENSION_HEADERS: usize = 8;
const MAX_EXTENSION_BYTES: usize = 256;

/// Bounds-checked location of an IP packet's transport header.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpTransport {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: Protocol,
    pub offset: usize,
    pub total_len: usize,
}

/// Locates TCP or UDP after a bounded set of IPv6 extension headers.
#[doc(hidden)]
#[must_use]
pub fn locate_transport(packet: &[u8]) -> Option<IpTransport> {
    match packet.first()? >> 4 {
        4 => locate_ipv4(packet),
        6 => locate_ipv6(packet),
        _ => None,
    }
}

fn locate_ipv4(packet: &[u8]) -> Option<IpTransport> {
    let (header, addresses) = packet.split_first_chunk::<12>()?;
    let (source, addresses) = addresses.split_first_chunk::<4>()?;
    let destination = addresses.first_chunk::<4>()?;
    // At most 60: the header length is four bits.
    let offset = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if offset < 20 || total_len < offset + 4 || total_len > packet.len() {
        return None;
    }
    let fragment = u16::from_be_bytes([header[6], header[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    Some(IpTransport {
        source: IpAddr::V4(Ipv4Addr::from(*source)),
        destination: IpAddr::V4(Ipv4Addr::from(*destination)),
        protocol: Protocol::from_ip_number(header[9])?,
        offset,
        total_len,
    })
}

fn locate_ipv6(packet: &[u8]) -> Option<IpTransport> {
    let (header, addresses) = packet.split_first_chunk::<8>()?;
    let (source, addresses) = addresses.split_first_chunk::<16>()?;
    let destination = addresses.first_chunk::<16>()?;
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    if payload_len == 0 {
        return None;
    }
    let total_len = 40_usize.checked_add(payload_len)?;
    if total_len > packet.len() {
        return None;
    }
    let source = IpAddr::V6(Ipv6Addr::from(*source));
    let destination = IpAddr::V6(Ipv6Addr::from(*destination));
    let mut protocol = header[6];
    let mut offset = 40_usize;
    let mut extension_bytes = 0_usize;
    for _ in 0..=MAX_EXTENSION_HEADERS {
        if let Some(protocol) = Protocol::from_ip_number(protocol) {
            return (offset.checked_add(4)? <= total_len).then_some(IpTransport {
                source,
                destination,
                protocol,
                offset,
                total_len,
            });
        }
        if matches!(protocol, 50 | 59) {
            return None;
        }
        // Every extension header is at least eight bytes: the next header, a length, and
        // for a fragment the offset and flags.
        let &[next, length, fragment_high, fragment_low] =
            packet.get(offset..total_len)?.first_chunk()?;
        // At most 2,040 bytes: the length is one byte.
        let header_len = match protocol {
            0 | 43 | 60 => (usize::from(length) + 1) * 8,
            44 if u16::from_be_bytes([fragment_high, fragment_low]) == 0 => 8,
            51 => (usize::from(length) + 2) * 4,
            _ => return None,
        };
        extension_bytes += header_len;
        offset = offset.checked_add(header_len)?;
        if extension_bytes > MAX_EXTENSION_BYTES || offset > total_len {
            return None;
        }
        protocol = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::mutate;
    use proptest::prelude::*;

    #[test]
    fn locates_udp_after_ipv6_destination_options() {
        let mut packet = vec![0_u8; 56];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&16_u16.to_be_bytes());
        packet[6] = 60;
        packet[40] = 17;
        packet[48..50].copy_from_slice(&1234_u16.to_be_bytes());
        packet[50..52].copy_from_slice(&53_u16.to_be_bytes());
        let located = locate_transport(&packet).unwrap();
        assert_eq!(located.protocol, Protocol::Udp);
        assert_eq!(located.offset, 48);
    }

    #[test]
    fn rejects_fragments_and_jumbograms() {
        let mut fragment = vec![0_u8; 56];
        fragment[0] = 0x60;
        fragment[4..6].copy_from_slice(&16_u16.to_be_bytes());
        fragment[6] = 44;
        fragment[40] = 17;
        fragment[42..44].copy_from_slice(&1_u16.to_be_bytes());
        assert!(locate_transport(&fragment).is_none());

        fragment[4..6].fill(0);
        assert!(locate_transport(&fragment).is_none());
    }

    /// An IPv6 UDP packet behind destination-options headers of these lengths in bytes.
    fn behind_extensions(lengths: &[usize]) -> Vec<u8> {
        let extensions: usize = lengths.iter().sum();
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&u16::try_from(extensions + 8).unwrap().to_be_bytes());
        packet[6] = if lengths.is_empty() { 17 } else { 60 };
        for (index, length) in lengths.iter().enumerate() {
            let mut header = vec![0_u8; *length];
            header[0] = if index + 1 == lengths.len() { 17 } else { 60 };
            header[1] = u8::try_from(length / 8 - 1).unwrap();
            packet.extend(header);
        }
        packet.extend([0; 8]);
        packet
    }

    #[test]
    fn an_extension_chain_is_followed_for_eight_headers_and_256_bytes() {
        let located = locate_transport(&behind_extensions(&[8; MAX_EXTENSION_HEADERS])).unwrap();
        assert_eq!((located.protocol, located.offset), (Protocol::Udp, 40 + 64));
        assert_eq!(locate_transport(&behind_extensions(&[8; 9])), None);

        let located = locate_transport(&behind_extensions(&[MAX_EXTENSION_BYTES])).unwrap();
        assert_eq!(located.offset, 40 + MAX_EXTENSION_BYTES);
        assert_eq!(locate_transport(&behind_extensions(&[264])), None);
        assert_eq!(locate_transport(&behind_extensions(&[248, 16])), None);
    }

    #[test]
    fn a_header_cut_short_or_longer_than_its_packet_locates_nothing() {
        let v4 = ipv4_tcp_seed();
        let v6 = behind_extensions(&[16]);
        assert!(locate_transport(&v4).is_some() && locate_transport(&v6).is_some());
        for packet in [&v4, &v6] {
            for len in 0..packet.len() {
                assert_eq!(locate_transport(&packet[..len]), None, "cut to {len}");
            }
        }
        // A header length under 20 bytes, or one that leaves no room for the ports.
        for header_len in [4, 10] {
            let mut packet = v4.clone();
            packet[0] = 0x40 | header_len;
            assert_eq!(locate_transport(&packet), None, "{header_len} words");
        }
        // An extension header that claims more than the packet's payload.
        let mut packet = v6.clone();
        packet[41] = 2;
        assert_eq!(locate_transport(&packet), None);
    }

    #[test]
    fn only_tcp_and_udp_are_located() {
        for (number, protocol) in [
            (6, Some(Protocol::Tcp)),
            (17, Some(Protocol::Udp)),
            (1, None),
        ] {
            let mut v4 = ipv4_tcp_seed();
            v4[9] = number;
            let mut v6 = behind_extensions(&[]);
            v6[6] = number;
            for packet in [v4, v6] {
                let located = locate_transport(&packet).map(|located| located.protocol);
                assert_eq!(located, protocol, "protocol {number}");
            }
        }
    }

    #[test]
    fn bytes_after_the_packet_are_not_part_of_it() {
        for mut packet in [ipv4_tcp_seed(), behind_extensions(&[16])] {
            let located = locate_transport(&packet).unwrap();
            packet.extend([0xff; 32]);
            assert_eq!(locate_transport(&packet), Some(located));
        }
    }

    fn ipv6_udp_seed() -> Vec<u8> {
        let mut packet = vec![0_u8; 56];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&16_u16.to_be_bytes());
        packet[6] = 60;
        packet[40] = 17;
        packet
    }

    fn ipv4_tcp_seed() -> Vec<u8> {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
        packet[9] = 6;
        packet
    }

    /// Any located transport header lies inside the packet.
    fn assert_in_bounds(packet: &[u8]) {
        if let Some(located) = locate_transport(packet) {
            assert!(located.offset + 4 <= located.total_len);
            assert!(located.total_len <= packet.len());
        }
    }

    proptest! {
        #[test]
        fn mutated_packets_never_locate_out_of_bounds(
            v6 in any::<bool>(),
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
            keep in 0_usize..64,
        ) {
            let seed = if v6 { ipv6_udp_seed() } else { ipv4_tcp_seed() };
            assert_in_bounds(&mutate(seed, &edits, keep));
        }
    }
}
