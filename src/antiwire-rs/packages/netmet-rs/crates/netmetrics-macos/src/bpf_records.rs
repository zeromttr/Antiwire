pub(crate) const DLT_PKTAP: u32 = 149;

/// The capture buffer lengths to ask the kernel for, most wanted first.
///
/// A BPF descriptor starts with a buffer of 4096 bytes (`BPF_BUFSIZE` in XNU's
/// `bsd/net/bpf.c`), and the kernel cuts a packet that does not fit the buffer down to it
/// (`catchpacket`: "transfer the whole packet (unless we hit the buffer size limit)"). A
/// cut packet cannot be decoded, so with that buffer no packet over about 3.9 KiB was
/// counted, which is every full segment on loopback, whose MTU is 16384.
///
/// The buffer also bounds what the kernel can hold while the reader is not reading: it
/// keeps two buffers of this length, and drops what arrives when both are full. On a
/// macOS runner 512 KiB, the `BPF_MAXBUFSIZE` libpcap asks for, lost 238 of the packets of
/// a 2 MiB loopback transfer. So the first length asked for is 4 MiB. `BIOCSBLEN` accepts
/// up to `BPF_BUFSIZE_CAP` since XNU 8792 (macOS 13) and writes back the length it set.
/// The shorter lengths are tried when the kernel cannot allocate the buffers.
pub(crate) const BUFFER_LENGTHS: [u32; 6] = [
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
    512 * 1024,
    256 * 1024,
    MIN_BUFFER_LEN,
];

/// The shortest buffer capture accepts: one that holds the largest IP packet, 65535
/// bytes, whole, with the headers BPF and PKTAP put before it.
pub(crate) const MIN_BUFFER_LEN: u32 = 128 * 1024;
// The largest IP packet, the PKTAP header before it and the BPF header before that, each
// rounded up generously.
const _: () = assert!(MIN_BUFFER_LEN >= 65_535 + 1_024 + 256);

const BPF_HEADER_MIN_LEN: usize = 18;
const BPF_ALIGNMENT: usize = 4;

/// Refuses a device whose data-link type is not the one live PKTAP capture has.
pub(crate) fn validate_data_link(value: u32) -> Result<(), String> {
    if value == DLT_PKTAP {
        Ok(())
    } else {
        Err(format!(
            "data-link type is {value}, expected live PKTAP ({DLT_PKTAP})"
        ))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BpfRecord<'a> {
    pub(crate) packet: &'a [u8],
    pub(crate) timestamp: Option<std::time::Duration>,
}

/// The start of `struct bpf_hdr` in XNU's `bsd/net/bpf.h`, [`BPF_HEADER_MIN_LEN`] bytes
/// that every version of the header has.
struct Header {
    /// The capture time: Darwin BPF uses a 32-bit seconds/microseconds timeval.
    seconds: i32,
    micros: i32,
    /// How many bytes of the packet follow the header.
    caplen: usize,
    /// How long the packet was.
    datalen: usize,
    /// How long the header is, with the padding that aligns the packet after it.
    length: usize,
}

impl Header {
    /// Reads the header at the start of `bytes`, or `None` when they are too few.
    fn read(bytes: &[u8]) -> Option<Self> {
        let (seconds, bytes) = bytes.split_first_chunk()?;
        let (micros, bytes) = bytes.split_first_chunk()?;
        let (caplen, bytes) = bytes.split_first_chunk()?;
        let (datalen, bytes) = bytes.split_first_chunk()?;
        let length = bytes.first_chunk()?;
        Some(Self {
            seconds: i32::from_ne_bytes(*seconds),
            micros: i32::from_ne_bytes(*micros),
            caplen: u32::from_ne_bytes(*caplen) as usize,
            datalen: u32::from_ne_bytes(*datalen) as usize,
            length: usize::from(u16::from_ne_bytes(*length)),
        })
    }
}

/// The records of one read from the device, in order. The walk ends at the end of the
/// buffer, or at bytes that are not a whole record, which [`Records::malformed`] then says.
pub(crate) struct Records<'a> {
    buffer: &'a [u8],
    offset: usize,
    malformed: bool,
}

pub(crate) fn records(buffer: &[u8]) -> Records<'_> {
    Records {
        buffer,
        offset: 0,
        malformed: false,
    }
}

impl<'a> Records<'a> {
    /// Whether the walk ended at bytes that are not a whole record: a header cut short or
    /// shorter than it says, a captured length over the packet's, or a record that runs
    /// past the buffer. Nothing after them can be found, so the rest of the buffer went
    /// unread.
    pub(crate) fn malformed(&self) -> bool {
        self.malformed
    }

    /// The record at the offset, which is then moved past it, or `None` when the bytes
    /// there are not a whole record.
    fn read(&mut self) -> Option<BpfRecord<'a>> {
        let remaining = self.buffer.get(self.offset..)?;
        let Header {
            seconds,
            micros,
            caplen,
            datalen,
            length: header_len,
        } = Header::read(remaining)?;
        if header_len < BPF_HEADER_MIN_LEN || caplen > datalen {
            return None;
        }
        let record_len = header_len.checked_add(caplen)?;
        let frame = remaining.get(header_len..record_len)?;
        let aligned_len = record_len.checked_add(BPF_ALIGNMENT - 1)? & !(BPF_ALIGNMENT - 1);
        if aligned_len > remaining.len() && record_len != remaining.len() {
            return None;
        }

        self.offset += aligned_len.min(remaining.len());
        let timestamp = u64::try_from(seconds)
            .ok()
            .zip(u32::try_from(micros).ok())
            .filter(|(_, micros)| *micros < 1_000_000)
            .map(|(seconds, micros)| std::time::Duration::new(seconds, micros * 1_000));
        Some(BpfRecord {
            packet: frame,
            timestamp,
        })
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = BpfRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.malformed || self.offset == self.buffer.len() {
            return None;
        }
        let record = self.read();
        self.malformed = record.is_none();
        record
    }
}

/// A record as BPF writes it: a header of `header_len` bytes saying `caplen` bytes of a
/// `datalen`-byte packet follow, then `payload`, then padding to four bytes.
#[cfg(test)]
pub(crate) fn record(caplen: u32, datalen: u32, header_len: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0_u8; usize::from(header_len)];
    bytes[8..12].copy_from_slice(&caplen.to_ne_bytes());
    bytes[12..16].copy_from_slice(&datalen.to_ne_bytes());
    bytes[16..18].copy_from_slice(&header_len.to_ne_bytes());
    bytes.extend_from_slice(payload);
    let aligned = bytes.len().div_ceil(4) * 4;
    bytes.resize(aligned, 0);
    bytes
}

#[cfg(test)]
mod tests {
    use super::{BUFFER_LENGTHS, DLT_PKTAP, MIN_BUFFER_LEN, record, records, validate_data_link};
    use proptest::prelude::*;

    #[test]
    fn every_buffer_length_asked_for_holds_a_whole_packet() {
        assert!(
            BUFFER_LENGTHS
                .iter()
                .all(|length| *length >= MIN_BUFFER_LEN)
        );
        assert!(BUFFER_LENGTHS.is_sorted_by(|larger, smaller| larger > smaller));
    }

    #[test]
    fn capture_timestamp_is_preserved_and_invalid_microseconds_are_rejected() {
        let mut bytes = record(1, 1, 18, &[42]);
        bytes[..4].copy_from_slice(&123_i32.to_ne_bytes());
        bytes[4..8].copy_from_slice(&456_789_i32.to_ne_bytes());
        assert_eq!(
            records(&bytes).next().unwrap().timestamp,
            Some(std::time::Duration::new(123, 456_789_000))
        );
        bytes[4..8].copy_from_slice(&1_000_000_i32.to_ne_bytes());
        assert_eq!(records(&bytes).next().unwrap().timestamp, None);
        bytes[..4].copy_from_slice(&(-1_i32).to_ne_bytes());
        assert_eq!(records(&bytes).next().unwrap().timestamp, None);
    }

    /// Walks every record; the iterator must end, and each packet must fit its record.
    fn drain(buffer: &[u8]) {
        for record in records(buffer).take(buffer.len() + 1) {
            let _ = record.packet.len();
        }
    }

    proptest! {
        #[test]
        fn arbitrary_buffers_never_panic(
            buffer in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            drain(&buffer);
        }

        #[test]
        fn mutated_buffers_never_panic(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
            keep in 0_usize..64,
        ) {
            let mut buffer = record(3, 3, 18, &[1, 2, 3]);
            buffer.extend(record(2, 2, 22, &[4, 5]));
            let len = buffer.len();
            for (index, value) in edits {
                buffer[index % len] = value;
            }
            buffer.truncate(keep);
            drain(&buffer);
        }

        #[test]
        fn well_formed_records_round_trip(
            payloads in proptest::collection::vec(
                (proptest::collection::vec(any::<u8>(), 0..40), 18_u16..32),
                0..6,
            ),
        ) {
            let mut buffer = Vec::new();
            for (payload, header_len) in &payloads {
                let len = u32::try_from(payload.len()).expect("small payload");
                buffer.extend(record(len, len, *header_len, payload));
            }
            let mut records = records(&buffer);
            let decoded: Vec<Vec<u8>> = records
                .by_ref()
                .map(|record| record.packet.to_vec())
                .collect();
            let expected: Vec<Vec<u8>> = payloads.into_iter().map(|(payload, _)| payload).collect();
            prop_assert_eq!(decoded, expected);
            prop_assert!(!records.malformed());
        }
    }

    #[test]
    fn live_pktap_uses_darwin_dlt_user2() {
        assert_eq!(DLT_PKTAP, 149);
        assert!(validate_data_link(149).is_ok());
        assert!(validate_data_link(258).is_err());
    }

    #[test]
    fn decodes_timeval32_header_offsets_and_four_byte_alignment() {
        let mut buffer = record(3, 3, 18, &[1, 2, 3]);
        buffer.extend(record(2, 2, 22, &[4, 5]));

        let mut records = records(&buffer);
        let decoded: Vec<_> = records
            .by_ref()
            .map(|record| record.packet.to_vec())
            .collect();

        assert_eq!(decoded, vec![vec![1, 2, 3], vec![4, 5]]);
        assert!(
            !records.malformed(),
            "the walk ended at the end of the buffer"
        );
    }

    /// The packets `buffer` holds before its first malformed record, and whether it has one.
    fn walk(buffer: &[u8]) -> (Vec<Vec<u8>>, bool) {
        let mut records = records(buffer);
        let packets = records
            .by_ref()
            .map(|record| record.packet.to_vec())
            .collect();
        (packets, records.malformed())
    }

    #[test]
    fn rejects_invalid_lengths_without_panicking() {
        let mut too_short_header = record(0, 0, 18, &[]);
        too_short_header[16..18].copy_from_slice(&17_u16.to_ne_bytes());
        assert_eq!(walk(&too_short_header), (vec![], true));

        let truncated = record(4, 4, 18, &[1, 2]);
        assert_eq!(walk(&truncated[..20]), (vec![], true));

        let caplen_exceeds_datalen = record(4, 3, 18, &[1, 2, 3, 4]);
        assert_eq!(walk(&caplen_exceeds_datalen), (vec![], true));

        assert_eq!(walk(&[0; 17]), (vec![], true), "a header cut short");
    }

    /// The records before a malformed one are whole and are read; what follows it cannot
    /// be found, and the walk says that it stopped short.
    #[test]
    fn a_malformed_record_ends_the_walk_and_is_told_from_the_end_of_the_buffer() {
        let mut buffer = record(3, 3, 18, &[1, 2, 3]);
        let whole = buffer.len();
        buffer.extend(record(4, 3, 18, &[4, 5, 6, 7]));
        buffer.extend(record(2, 2, 18, &[8, 9]));
        assert_eq!(walk(&buffer), (vec![vec![1, 2, 3]], true));

        let mut records = records(&buffer);
        assert_eq!(records.by_ref().count(), 1);
        assert!(records.next().is_none(), "the walk does not start again");
        assert!(records.malformed());

        assert_eq!(walk(&buffer[..whole]), (vec![vec![1, 2, 3]], false));
        assert_eq!(
            walk(&[]),
            (vec![], false),
            "an empty read holds nothing malformed"
        );
    }
}
