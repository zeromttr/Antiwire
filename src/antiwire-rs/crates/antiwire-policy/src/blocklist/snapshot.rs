//! Local, native-endian snapshots. Authenticate the fixed header before using
//! any length, then verify the payload in its final allocations before use.
//! Bump the magic for changes to the layout, xorf lookup, or domain semantics.

use std::io::{self, Read, Write};
use std::sync::Arc;

use antiwire_tuning::HOSTS_SNAPSHOT_NAME_BYTES as MAX_NAME_BYTES;
use ring::{digest, hmac};
use xorf::{BinaryFuse16, Descriptor};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

use super::{BlocklistSnapshot, MAX_BLOCKLIST_ENTRIES, NamedList, PreparedBlocklist};

// An integer makes a file written with the opposite byte order a cache miss.
const MAGIC: u64 = u64::from_le_bytes(*b"AWBL0003");

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Header {
    magic: u64,
    hint: [u8; 32],
    sources: [u8; 32],
    payload: [u8; 32],
    seed: u64,
    segment: u32,
    span: u32,
    unique: u32,
    single_label: u32,
    fingerprints: u32,
    deep: u32,
    relationships: u32,
    names: u32,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid blocklist snapshot")
}

fn count(n: usize) -> io::Result<u32> {
    u32::try_from(n).map_err(|_| invalid())
}

impl Header {
    fn validate(&self) -> io::Result<()> {
        let n = self.unique as usize;
        if n > MAX_BLOCKLIST_ENTRIES
            || self.single_label > 1
            || self.deep > self.unique
            || self.relationships as usize > MAX_BLOCKLIST_ENTRIES
            || self.names > self.relationships
            || (self.names == 0) != (self.relationships == 0)
            || self.names as usize > MAX_NAME_BYTES
        {
            return Err(invalid());
        }
        if n == 0 {
            if self.fingerprints != 0
                || self.relationships != 0
                || self.single_label != 0
                || self.segment != 0
                || self.span != 0
                || self.seed != 0
            {
                return Err(invalid());
            }
        } else if !self.segment.is_power_of_two()
            || self.span == 0
            || !self.span.is_multiple_of(self.segment)
            || u64::from(self.span) + 2 * u64::from(self.segment) != u64::from(self.fingerprints)
            || self.fingerprints as usize > MAX_BLOCKLIST_ENTRIES * 2
        {
            // xorf probes the base span and the next two aligned segments.
            return Err(invalid());
        }
        Ok(())
    }
}

impl PreparedBlocklist {
    // Sharing the traversal keeps the digest and byte layout identical.
    fn payload(&self, mut emit: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let state = &self.0;
        if let Some(filter) = &state.filter {
            emit(filter.fingerprints.as_bytes())?;
        }
        emit(state.deep_hashes.as_bytes())?;
        let mut remaining = MAX_NAME_BYTES;
        for NamedList { name, hashes } in &state.named_lists {
            emit(&count(hashes.len())?.to_le_bytes())?;
            emit(hashes.as_bytes())?;
            remaining = remaining.checked_sub(name.len()).ok_or_else(invalid)?;
            emit(&count(name.len())?.to_le_bytes())?;
            emit(name.as_bytes())?;
        }
        Ok(())
    }

    fn payload_hash(&self) -> io::Result<[u8; 32]> {
        let mut hash = digest::Context::new(&digest::SHA256);
        self.payload(|bytes| {
            hash.update(bytes);
            Ok(())
        })?;
        Ok(hash
            .finish()
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes"))
    }

    /// Write a machine-local snapshot bound to the selected source files.
    ///
    /// # Errors
    /// Returns encoding and output errors. Discard partial writes.
    pub fn write_snapshot(
        &self,
        mut out: impl Write,
        hint: [u8; 32],
        sources: [u8; 32],
        key: &hmac::Key,
    ) -> io::Result<()> {
        let state = &self.0;
        let mut header = Header {
            magic: MAGIC,
            hint,
            sources,
            payload: self.payload_hash()?,
            unique: count(state.unique_count)?,
            single_label: u32::from(state.has_single_label_entries),
            deep: count(state.deep_hashes.len())?,
            relationships: count(state.named_lists.iter().map(|list| list.hashes.len()).sum())?,
            names: count(state.named_lists.len())?,
            ..Header::new_zeroed()
        };
        if let Some(filter) = &state.filter {
            header.seed = filter.descriptor.seed;
            header.segment = filter.descriptor.segment_length;
            header.span = filter.descriptor.segment_count_length;
            header.fingerprints = count(filter.fingerprints.len())?;
        }
        header.validate()?;
        out.write_all(header.as_bytes())?;
        out.write_all(hmac::sign(key, header.as_bytes()).as_ref())?;
        self.payload(|bytes| out.write_all(bytes))
    }

    /// Decode directly into the final arrays. A stale source or incompatible
    /// version returns no snapshot. Only compute the full source hash once
    /// the version, cheap metadata hint, and authenticated header match.
    ///
    /// # Errors
    /// Rejects malformed, unauthenticated, truncated or extended files.
    pub fn read_snapshot(
        mut input: impl Read,
        hint: [u8; 32],
        sources: impl FnOnce() -> io::Result<[u8; 32]>,
        key: &hmac::Key,
    ) -> io::Result<Option<Self>> {
        let mut header = Header::new_zeroed();
        input.read_exact(header.as_mut_bytes())?;
        if header.magic != MAGIC || header.hint != hint {
            return Ok(None);
        }
        let mut tag = [0; 32];
        input.read_exact(&mut tag)?;
        hmac::verify(key, header.as_bytes(), &tag).map_err(|_| invalid())?;
        header.validate()?;
        // Metadata can reject a snapshot early, never authorize one.
        if header.sources != sources()? {
            return Ok(None);
        }

        let filter = if header.unique == 0 {
            None
        } else {
            Some(BinaryFuse16 {
                descriptor: Descriptor {
                    seed: header.seed,
                    segment_length: header.segment,
                    segment_length_mask: header.segment - 1,
                    segment_count_length: header.span,
                },
                fingerprints: read_array(&mut input, header.fingerprints)?,
            })
        };
        let deep_hashes = read_array(&mut input, header.deep)?;
        let mut named_lists = Vec::new();
        let mut relationships = header.relationships;
        let mut remaining = MAX_NAME_BYTES;
        for _ in 0..header.names {
            let mut len = [0; 4];
            input.read_exact(&mut len)?;
            let entries = u32::from_le_bytes(len);
            relationships = relationships.checked_sub(entries).ok_or_else(invalid)?;
            if entries == 0 || entries > header.unique {
                return Err(invalid());
            }
            let hashes = read_array(&mut input, entries)?;
            if !hashes.is_sorted() {
                return Err(invalid());
            }
            input.read_exact(&mut len)?;
            let len = u32::from_le_bytes(len) as usize;
            remaining = remaining.checked_sub(len).ok_or_else(invalid)?;
            if len == 0 {
                return Err(invalid());
            }
            let mut name = vec![0; len];
            input.read_exact(&mut name)?;
            named_lists.push(NamedList {
                name: String::from_utf8(name).map_err(|_| invalid())?,
                hashes,
            });
        }
        if input.read(&mut [0])? != 0 || !deep_hashes.is_sorted() || relationships != 0 {
            return Err(invalid());
        }
        let prepared = Self(Arc::new(BlocklistSnapshot {
            filter,
            unique_count: header.unique as usize,
            deep_hashes,
            has_single_label_entries: header.single_label != 0,
            named_lists: named_lists.into_boxed_slice(),
        }));
        if prepared.payload_hash()? != header.payload {
            return Err(invalid());
        }
        Ok(Some(prepared))
    }
}

fn read_array<T: FromBytes + IntoBytes>(input: &mut impl Read, len: u32) -> io::Result<Box<[T]>> {
    let mut values = <[T]>::new_box_zeroed_with_elems(len as usize).map_err(|_| invalid())?;
    input.read_exact(values.as_mut_bytes())?;
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlocklistBuilder, RuleEngine, Verdict};

    fn key() -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[7; 32])
    }

    fn encode(builder: BlocklistBuilder) -> Vec<u8> {
        let mut bytes = Vec::new();
        builder
            .prepare()
            .unwrap()
            .write_snapshot(&mut bytes, [0; 32], [1; 32], &key())
            .unwrap();
        bytes
    }

    #[test]
    fn round_trip_preserves_filter_flags_and_ordered_attribution() {
        let mut builder = BlocklistBuilder::new(4);
        let deep = "a.b.c.d.e.f.g.example";
        builder.add_from_list("first", deep);
        builder.add_from_list("second", deep);
        builder.add_from_list("second", "zip");
        builder.add_domain("untagged.example");
        let bytes = encode(builder);
        let loaded = PreparedBlocklist::read_snapshot(&*bytes, [0; 32], || Ok([1; 32]), &key())
            .unwrap()
            .unwrap();
        let mut engine = RuleEngine::new();
        engine.publish_blocklist(loaded);
        assert_eq!(engine.blocklist_domain_count(), 3);
        for name in [deep, "sub.zip", "untagged.example"] {
            assert_eq!(engine.evaluate_domain(name), Some(Verdict::Block));
        }
        assert_eq!(engine.matching_blocklists(deep), ["first", "second"]);
        assert_eq!(engine.matching_blocklists("sub.zip"), ["second"]);
        assert_eq!(
            engine.matching_blocklists("untagged.example"),
            [] as [String; 0]
        );
    }

    #[test]
    fn empty_and_small_filters_round_trip() {
        for n in [0, 1, 2, 7, 63, 256, 1025] {
            let mut builder = BlocklistBuilder::new(n);
            for i in 0..n {
                builder.add_domain(&format!("d{i}.test"));
            }
            let bytes = encode(builder);
            let loaded = PreparedBlocklist::read_snapshot(&*bytes, [0; 32], || Ok([1; 32]), &key())
                .unwrap()
                .unwrap();
            assert_eq!(loaded.unique_count(), n);
            for i in 0..n {
                assert!(loaded.0.lookup::<true>(&format!("d{i}.test")));
            }
        }
    }

    #[test]
    fn rejects_stale_truncated_extended_and_tampered_records() {
        let mut builder = BlocklistBuilder::new(1);
        builder.add_from_list("test", "one.example");
        let mut bytes = encode(builder);
        let decode =
            |data: &[u8]| PreparedBlocklist::read_snapshot(data, [0; 32], || Ok([1; 32]), &key());
        assert!(
            PreparedBlocklist::read_snapshot(&*bytes, [0; 32], || Ok([2; 32]), &key())
                .unwrap()
                .is_none()
        );
        let wrong = hmac::Key::new(hmac::HMAC_SHA256, &[8; 32]);
        assert!(
            PreparedBlocklist::read_snapshot(&*bytes, [0; 32], || Ok([1; 32]), &wrong).is_err()
        );
        for i in 0..bytes.len() {
            assert!(decode(&bytes[..i]).is_err());
            bytes[i] ^= 1;
            assert!(
                !matches!(decode(&bytes), Ok(Some(_))),
                "accepted change at byte {i}"
            );
            bytes[i] ^= 1;
        }
        bytes.push(0);
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn stale_hint_or_invalid_header_skips_source_reads() {
        let mut bytes = encode(BlocklistBuilder::new(0));
        let unexpected = || panic!("should not hash source files");
        assert!(
            PreparedBlocklist::read_snapshot(&*bytes, [9; 32], unexpected, &key())
                .unwrap()
                .is_none()
        );
        bytes[size_of::<Header>()] ^= 1;
        assert!(PreparedBlocklist::read_snapshot(&*bytes, [0; 32], unexpected, &key()).is_err());
        bytes[0] ^= 1;
        assert!(
            PreparedBlocklist::read_snapshot(&*bytes, [0; 32], unexpected, &key())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn invalid_filter_geometry_and_excess_counts_are_rejected() {
        let mut header = Header {
            unique: 1,
            segment: 4,
            span: 4,
            fingerprints: 12,
            ..Header::new_zeroed()
        };
        assert!(header.validate().is_ok());
        header.segment = 0;
        assert!(header.validate().is_err());
        header.segment = 4;
        header.span = u32::MAX - 3;
        assert!(header.validate().is_err());
        header.span = 4;
        header.relationships = u32::MAX;
        header.names = 1;
        assert!(header.validate().is_err());
    }
}
