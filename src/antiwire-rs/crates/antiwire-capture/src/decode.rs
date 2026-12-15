//! What a captured packet's headers say, decoded with `etherparse`.
//!
//! A packet is decoded once, into typed addresses and ports, as it is captured. An
//! application capture matches those against the application's flows, and only the
//! packets that are kept are formatted into a [`CaptureFrame`].

use std::net::{IpAddr, SocketAddr};

use etherparse::err::{Layer, ip::LaxHeaderSliceError, packet::SliceError};
use etherparse::{
    EtherType, IpNumber, Ipv6ExtensionSlice, LaxIpPayloadSlice, LaxNetSlice, LaxSlicedPacket,
    TcpHeaderSlice, UdpHeaderSlice,
};

use crate::app_filter::Transport;
use crate::native::NativePacket;
use crate::session::CaptureFrame;

// Link-layer header types, from https://www.tcpdump.org/linktypes.html.
const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
/// `DLT_RAW` as most platforms number it; pcap files carry it as `LINKTYPE_RAW`.
const DLT_RAW: u32 = 12;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_LINUX_SLL: u32 = 113;
/// The BSD loopback header: the address family, four bytes in host order.
const NULL_HEADER_BYTES: usize = 4;
/// The `LINUX_SLL` header; its last two bytes are the protocol type.
const SLL_HEADER_BYTES: usize = 16;

/// A captured packet and what its headers say, before anything is formatted.
pub(crate) struct Decoded {
    packet: NativePacket,
    link_layer: u32,
    headers: Headers,
}

enum Headers {
    /// A link-layer type, ether type or IP version this does not decode.
    Link,
    Arp,
    TruncatedIp(IpVersion),
    Ip {
        source: IpAddr,
        destination: IpAddr,
        content: IpContent,
    },
}

#[derive(Clone, Copy)]
enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    fn of(address: IpAddr) -> Self {
        if address.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

#[derive(Clone, Copy)]
enum IpContent {
    /// An IPv4 fragment after the first, which carries no transport header.
    Ipv4Fragment {
        offset_bytes: u16,
    },
    /// An IPv6 fragment after the first, which carries no transport header.
    Ipv6Fragment {
        next_header: u8,
    },
    TruncatedExtension,
    NoNextHeader,
    Icmp,
    Icmpv6,
    Other(u8),
    TruncatedTransport(Transport),
    Tcp {
        source: u16,
        destination: u16,
        flags: u8,
    },
    Udp {
        source: u16,
        destination: u16,
    },
}

impl Decoded {
    pub(crate) fn new(packet: NativePacket, link_layer: u32) -> Self {
        let headers = decode(&packet.data, link_layer);
        Self {
            packet,
            link_layer,
            headers,
        }
    }

    /// The TCP or UDP endpoints, when the packet has them.
    ///
    /// Fragments after the first, ICMP, and non-IP frames have no ports; neither
    /// does a truncated transport header, nor one with port zero. None can be
    /// matched to a flow.
    pub(crate) fn endpoints(&self) -> Option<(Transport, SocketAddr, SocketAddr)> {
        let Headers::Ip {
            source,
            destination,
            content,
        } = &self.headers
        else {
            return None;
        };
        let (transport, source_port, destination_port) = match *content {
            IpContent::Tcp {
                source,
                destination,
                ..
            } => (Transport::Tcp, source, destination),
            IpContent::Udp {
                source,
                destination,
            } => (Transport::Udp, source, destination),
            _ => return None,
        };
        (source_port != 0 && destination_port != 0).then(|| {
            (
                transport,
                SocketAddr::new(*source, source_port),
                SocketAddr::new(*destination, destination_port),
            )
        })
    }

    /// Heap memory the packet holds.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.packet.data.capacity()
    }

    /// The frame shown to the client, with its headers described.
    pub(crate) fn into_frame(self) -> CaptureFrame {
        let mut frame = CaptureFrame {
            sequence: 0,
            timestamp_us: self.packet.timestamp_us,
            captured_length: self.packet.captured_length,
            original_length: self.packet.original_length,
            link_layer: self.link_layer,
            protocol: String::new(),
            source: String::new(),
            destination: String::new(),
            source_port: 0,
            destination_port: 0,
            info: String::new(),
            payload: self.packet.data,
        };
        let (protocol, info) = match self.headers {
            Headers::Link => (
                "OTHER".to_owned(),
                format!("Link-layer frame (DLT {})", self.link_layer),
            ),
            Headers::Arp => ("ARP".to_owned(), "Address Resolution Protocol".to_owned()),
            Headers::TruncatedIp(version) => (
                version.label().to_owned(),
                format!("Truncated {} packet", version.label()),
            ),
            Headers::Ip {
                source,
                destination,
                content,
            } => {
                frame.source = source.to_string();
                frame.destination = destination.to_string();
                describe_ip(&mut frame, IpVersion::of(source), content)
            }
        };
        frame.protocol = protocol;
        frame.info = info;
        frame
    }
}

/// The protocol and summary of an IP packet; sets the frame's ports when it has them.
fn describe_ip(
    frame: &mut CaptureFrame,
    version: IpVersion,
    content: IpContent,
) -> (String, String) {
    let ip = version.label().to_owned();
    match content {
        IpContent::Ipv4Fragment { offset_bytes } => {
            (ip, format!("Fragment at byte {offset_bytes}"))
        }
        IpContent::Ipv6Fragment { next_header } => {
            (ip, format!("Fragment (next header {next_header})"))
        }
        IpContent::TruncatedExtension => {
            let info = format!("Truncated {ip} extension header");
            (ip, info)
        }
        IpContent::NoNextHeader => (ip, "No next header".to_owned()),
        IpContent::Icmp => ("ICMP".to_owned(), "ICMP".to_owned()),
        IpContent::Icmpv6 => ("ICMPv6".to_owned(), "ICMPv6".to_owned()),
        IpContent::Other(number) => (format!("IP/{number}"), format!("IP protocol {number}")),
        IpContent::TruncatedTransport(transport) => {
            let label = transport_label(transport);
            (label.to_owned(), format!("Truncated {label} header"))
        }
        IpContent::Tcp {
            source,
            destination,
            flags,
        } => {
            frame.source_port = u32::from(source);
            frame.destination_port = u32::from(destination);
            (
                "TCP".to_owned(),
                format!("{source} → {destination}{}", tcp_flags(flags)),
            )
        }
        IpContent::Udp {
            source,
            destination,
        } => {
            frame.source_port = u32::from(source);
            frame.destination_port = u32::from(destination);
            ("UDP".to_owned(), format!("{source} → {destination}"))
        }
    }
}

fn transport_label(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "TCP",
        Transport::Udp => "UDP",
    }
}

fn tcp_flags(flags: u8) -> String {
    let labels = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x20, "URG"),
    ]
    .into_iter()
    .filter_map(|(mask, label)| (flags & mask != 0).then_some(label))
    .collect::<Vec<_>>();
    if labels.is_empty() {
        String::new()
    } else {
        format!(" [{}]", labels.join(", "))
    }
}

/// Only the raw-IP link layers, which have no protocol field, are told apart by the IP
/// version. A link layer that has one is never guessed from header bytes, which would
/// read MAC or protocol fields as an IP version and invent addresses.
fn decode(data: &[u8], link_layer: u32) -> Headers {
    let packet = match link_layer {
        LINKTYPE_ETHERNET => LaxSlicedPacket::from_ethernet(data).ok(),
        LINKTYPE_LINUX_SLL => data
            .get(SLL_HEADER_BYTES - 2..SLL_HEADER_BYTES)
            .zip(data.get(SLL_HEADER_BYTES..))
            .map(|(protocol, payload)| {
                let protocol = EtherType(u16::from_be_bytes([protocol[0], protocol[1]]));
                LaxSlicedPacket::from_ether_type(protocol, payload)
            }),
        LINKTYPE_NULL => return data.get(NULL_HEADER_BYTES..).map_or(Headers::Link, from_ip),
        DLT_RAW | LINKTYPE_RAW => return from_ip(data),
        _ => None,
    };
    packet.as_ref().map_or(Headers::Link, from_sliced)
}

fn from_ip(data: &[u8]) -> Headers {
    match LaxSlicedPacket::from_ip(data) {
        Ok(packet) => from_sliced(&packet),
        Err(LaxHeaderSliceError::Len(error)) => truncated(error.layer),
        Err(LaxHeaderSliceError::Content(_)) => Headers::Link,
    }
}

/// What a packet cut short in `layer` is shown as.
fn truncated(layer: Layer) -> Headers {
    match layer {
        Layer::Arp => Headers::Arp,
        Layer::Ipv4Header => Headers::TruncatedIp(IpVersion::V4),
        Layer::Ipv6Header => Headers::TruncatedIp(IpVersion::V6),
        _ => Headers::Link,
    }
}

fn from_sliced(packet: &LaxSlicedPacket<'_>) -> Headers {
    let (source, destination, fragment, payload) = match &packet.net {
        None => {
            return match &packet.stop_err {
                Some((SliceError::Len(error), _)) => truncated(error.layer),
                _ => Headers::Link,
            };
        }
        Some(LaxNetSlice::Arp(_)) => return Headers::Arp,
        Some(LaxNetSlice::Ipv4(ipv4)) => {
            let header = ipv4.header();
            let offset = header.fragments_offset();
            let fragment = (offset.value() != 0).then(|| IpContent::Ipv4Fragment {
                offset_bytes: offset.byte_offset(),
            });
            (
                IpAddr::V4(header.source_addr()),
                IpAddr::V4(header.destination_addr()),
                fragment,
                ipv4.payload(),
            )
        }
        Some(LaxNetSlice::Ipv6(ipv6)) => {
            let header = ipv6.header();
            let fragment =
                ipv6.extensions()
                    .clone()
                    .into_iter()
                    .find_map(|extension| match extension {
                        Ipv6ExtensionSlice::Fragment(fragment)
                            if fragment.fragment_offset().value() != 0 =>
                        {
                            Some(IpContent::Ipv6Fragment {
                                next_header: fragment.next_header().0,
                            })
                        }
                        _ => None,
                    });
            (
                IpAddr::V6(header.source_addr()),
                IpAddr::V6(header.destination_addr()),
                fragment,
                ipv6.payload(),
            )
        }
    };
    let extension_truncated = matches!(
        packet.stop_err,
        Some((
            _,
            Layer::IpAuthHeader
                | Layer::Ipv6ExtHeader
                | Layer::Ipv6HopByHopHeader
                | Layer::Ipv6DestOptionsHeader
                | Layer::Ipv6RouteHeader
                | Layer::Ipv6FragHeader
        ))
    );
    let content = fragment.unwrap_or_else(|| {
        if extension_truncated {
            IpContent::TruncatedExtension
        } else {
            transport(payload)
        }
    });
    Headers::Ip {
        source,
        destination,
        content,
    }
}

/// The transport header at the start of the IP payload. A first fragment has one, so
/// this reads it even when the payload is fragmented.
fn transport(payload: &LaxIpPayloadSlice<'_>) -> IpContent {
    match payload.ip_number {
        IpNumber::TCP => TcpHeaderSlice::from_slice(payload.payload).map_or(
            IpContent::TruncatedTransport(Transport::Tcp),
            |tcp| IpContent::Tcp {
                source: tcp.source_port(),
                destination: tcp.destination_port(),
                // Byte 13 of a TCP header holds the flags (RFC 9293, section 3.1).
                flags: tcp.slice().get(13).copied().unwrap_or_default(),
            },
        ),
        IpNumber::UDP => UdpHeaderSlice::from_slice(payload.payload).map_or(
            IpContent::TruncatedTransport(Transport::Udp),
            |udp| IpContent::Udp {
                source: udp.source_port(),
                destination: udp.destination_port(),
            },
        ),
        IpNumber::ICMP => IpContent::Icmp,
        IpNumber::IPV6_ICMP => IpContent::Icmpv6,
        IpNumber::IPV6_NO_NEXT_HEADER => IpContent::NoNextHeader,
        number => IpContent::Other(number.0),
    }
}

#[cfg(test)]
pub(crate) mod test_packets {
    use super::*;
    use etherparse::PacketBuilder;

    /// A raw-IP packet between two endpoints, decoded.
    pub(crate) fn decoded(
        transport: Transport,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Decoded {
        let builder = match (source.ip(), destination.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                PacketBuilder::ipv4(from.octets(), to.octets(), 64)
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                PacketBuilder::ipv6(from.octets(), to.octets(), 64)
            }
            _ => panic!("both endpoints must have the same IP version"),
        };
        let mut data = Vec::new();
        match transport {
            Transport::Tcp => builder
                .tcp(source.port(), destination.port(), 1, 1024)
                .write(&mut data, &[]),
            Transport::Udp => builder
                .udp(source.port(), destination.port())
                .write(&mut data, &[]),
        }
        .unwrap();
        raw(data, LINKTYPE_RAW)
    }

    pub(crate) fn raw(data: Vec<u8>, link_layer: u32) -> Decoded {
        let length = u32::try_from(data.len()).unwrap();
        Decoded::new(
            NativePacket {
                timestamp_us: 0,
                captured_length: length,
                original_length: length,
                data,
            },
            link_layer,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_packets::raw;
    use super::*;
    use etherparse::{LinuxSllPacketType, PacketBuilder};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SOURCE: [u8; 4] = [192, 168, 1, 10];
    const DESTINATION: [u8; 4] = [1, 1, 1, 1];

    fn ethernet_ipv4_tcp_packet() -> Vec<u8> {
        let mut packet = Vec::new();
        PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(SOURCE, DESTINATION, 64)
            .tcp(52_000, 443, 1, 1024)
            .syn()
            .ack(1)
            .write(&mut packet, &[])
            .unwrap();
        packet
    }

    fn ethernet_ipv6_hop_by_hop_udp_packet() -> Vec<u8> {
        let mut packet = vec![0_u8; 14 + 40 + 8 + 8];
        packet[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
        packet[14] = 0x60;
        packet[18..20].copy_from_slice(&16_u16.to_be_bytes());
        packet[20] = 0;
        packet[22..38].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[38..54].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        packet[54] = 17;
        packet[55] = 0;
        packet[62..64].copy_from_slice(&53_000_u16.to_be_bytes());
        packet[64..66].copy_from_slice(&53_u16.to_be_bytes());
        packet[66..68].copy_from_slice(&8_u16.to_be_bytes());
        packet
    }

    #[test]
    fn ethernet_tcp_packet_is_described() {
        let decoded = raw(ethernet_ipv4_tcp_packet(), LINKTYPE_ETHERNET);
        assert_eq!(
            decoded.endpoints(),
            Some((
                Transport::Tcp,
                SocketAddr::from((SOURCE, 52_000)),
                SocketAddr::from((DESTINATION, 443)),
            ))
        );
        let frame = decoded.into_frame();
        assert_eq!(frame.protocol, "TCP");
        assert_eq!(frame.source, "192.168.1.10");
        assert_eq!(frame.destination, "1.1.1.1");
        assert_eq!(frame.source_port, 52_000);
        assert_eq!(frame.destination_port, 443);
        assert_eq!(frame.info, "52000 → 443 [SYN, ACK]");
    }

    #[test]
    fn vlan_tagged_packet_is_decoded() {
        let mut packet = Vec::new();
        PacketBuilder::ethernet2([2; 6], [4; 6])
            .single_vlan(7.try_into().unwrap())
            .ipv4(SOURCE, DESTINATION, 64)
            .udp(5353, 5353)
            .write(&mut packet, &[])
            .unwrap();
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "UDP");
        assert_eq!(frame.info, "5353 → 5353");
    }

    #[test]
    fn ipv6_extension_headers_are_followed_to_udp() {
        let frame = raw(ethernet_ipv6_hop_by_hop_udp_packet(), LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "UDP");
        assert_eq!(frame.source, "::1");
        assert_eq!(frame.destination, "2001:db8::1");
        assert_eq!(frame.source_port, 53_000);
        assert_eq!(frame.destination_port, 53);
    }

    #[test]
    fn a_truncated_ipv6_extension_header_is_reported() {
        let mut packet = ethernet_ipv6_hop_by_hop_udp_packet();
        packet.truncate(14 + 40 + 1);
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "IPv6");
        assert_eq!(frame.info, "Truncated IPv6 extension header");
    }

    #[test]
    fn linux_cooked_capture_is_decoded() {
        let mut packet = Vec::new();
        PacketBuilder::linux_sll(LinuxSllPacketType::OUTGOING, 6, [2; 8])
            .ipv4(SOURCE, DESTINATION, 64)
            .tcp(52_000, 443, 1, 1024)
            .write(&mut packet, &[])
            .unwrap();
        let frame = raw(packet, LINKTYPE_LINUX_SLL).into_frame();
        assert_eq!(frame.protocol, "TCP");
        assert_eq!(frame.info, "52000 → 443");
    }

    #[test]
    fn arp_is_named() {
        let mut packet = ethernet_ipv4_tcp_packet();
        packet[12..14].copy_from_slice(&0x0806_u16.to_be_bytes());
        packet.truncate(20);
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "ARP");
    }

    #[test]
    fn later_fragments_have_no_ports_and_first_ones_do() {
        let mut first = ethernet_ipv4_tcp_packet();
        // More fragments, offset zero.
        first[20] = 0x20;
        assert!(raw(first, LINKTYPE_ETHERNET).endpoints().is_some());

        let mut later = ethernet_ipv4_tcp_packet();
        later[20..22].copy_from_slice(&0x0003_u16.to_be_bytes());
        let later = raw(later, LINKTYPE_ETHERNET);
        assert!(later.endpoints().is_none());
        let frame = later.into_frame();
        assert_eq!(frame.protocol, "IPv4");
        assert_eq!(frame.info, "Fragment at byte 24");
    }

    #[test]
    fn icmp_and_port_zero_have_no_endpoints() {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(SOURCE, DESTINATION, 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut packet, &[])
            .unwrap();
        let icmp = raw(packet, LINKTYPE_RAW);
        assert!(icmp.endpoints().is_none());
        assert_eq!(icmp.into_frame().protocol, "ICMP");

        let source = SocketAddr::from((Ipv4Addr::from(SOURCE), 0));
        let destination = SocketAddr::from((Ipv4Addr::from(DESTINATION), 443));
        let port_zero = test_packets::decoded(Transport::Tcp, source, destination);
        assert!(port_zero.endpoints().is_none());
    }

    #[test]
    fn a_truncated_transport_header_is_reported() {
        let mut packet = ethernet_ipv4_tcp_packet();
        packet.truncate(14 + 20 + 10);
        let decoded = raw(packet, LINKTYPE_ETHERNET);
        assert!(decoded.endpoints().is_none());
        assert_eq!(decoded.into_frame().info, "Truncated TCP header");
    }

    #[test]
    fn ethernet_unknown_ethertype_is_not_version_sniffed() {
        let mut packet = ethernet_ipv4_tcp_packet();
        packet[12..14].copy_from_slice(&0x88b5_u16.to_be_bytes());
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "OTHER");
        assert!(frame.info.contains("DLT 1"));
    }

    #[test]
    fn raw_ipv4_frame_is_version_sniffed() {
        let packet = ethernet_ipv4_tcp_packet()[14..].to_vec();
        let frame = raw(packet, LINKTYPE_RAW).into_frame();
        assert_eq!(frame.protocol, "TCP");
        assert_eq!(frame.source, "192.168.1.10");
    }

    #[test]
    fn a_truncated_ip_header_names_its_version() {
        let packet = ethernet_ipv4_tcp_packet()[..14 + 12].to_vec();
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "IPv4");
        assert_eq!(frame.info, "Truncated IPv4 packet");
    }

    #[test]
    fn truncated_ethernet_frame_is_left_unclassified() {
        let mut packet = ethernet_ipv4_tcp_packet()[..12].to_vec();
        packet[0] = 0x45;
        let frame = raw(packet, LINKTYPE_ETHERNET).into_frame();
        assert_eq!(frame.protocol, "OTHER");
    }

    #[test]
    fn unhandled_link_layer_is_left_unclassified() {
        let packet = ethernet_ipv4_tcp_packet()[14..].to_vec();
        let frame = raw(packet, 276).into_frame();
        assert_eq!(frame.protocol, "OTHER");
        assert!(frame.info.contains("DLT 276"));
    }
}
