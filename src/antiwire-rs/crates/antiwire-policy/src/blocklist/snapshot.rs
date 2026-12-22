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
const MAGIC: u64 = u64::from_le_bytes(*b"AWBL0004");

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Header {
    magic: u64,
    hint: [u8; 32],
    sources: [u8; 32],
    payload: [u8; 32],
    /// The combined filter, all zero when no domain is listed.
    filter: Shape,
    unique: u32,
    single_label: u32,
    deep: u32,
    /// Fingerprints of all the lists' filters together.
    list_fingerprints: u32,
}

/// What a filter needs besides its fingerprints, and how many those are.
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Shape {
    seed: u64,
    segment: u32,
    span: u32,
}

/// The most fingerprints one filter, or all the lists' filters, may have.
const MAX_FINGERPRINTS: usize = MAX_BLOCKLIST_ENTRIES * 2;

impl Shape {
    fn of(filter: &BinaryFuse16) -> io::Result<Self> {
        let shape = Self {
            seed: filter.descriptor.seed,
            segment: filter.descriptor.segment_length,
            span: filter.descriptor.segment_count_length,
        };
        if shape.fingerprints()? as usize != filter.fingerprints.len() {
            return Err(invalid());
        }
        Ok(shape)
    }

    /// How many fingerprints the filter has. xorf probes the base span and the
    /// next two aligned segments, so any other number is not a filter.
    fn fingerprints(&self) -> io::Result<u32> {
        if !self.segment.is_power_of_two()
            || self.span == 0
            || !self.span.is_multiple_of(self.segment)
        {
            return Err(invalid());
        }
        self.segment
            .checked_mul(2)
            .and_then(|tail| self.span.checked_add(tail))
            .filter(|&count| count as usize <= MAX_FINGERPRINTS)
            .ok_or_else(invalid)
    }

    fn read(&self, input: &mut impl Read) -> io::Result<BinaryFuse16> {
        let fingerprints = read_array(input, self.fingerprints()?)?;
        Ok(BinaryFuse16 {
            descriptor: Descriptor {
                seed: self.seed,
                segment_length: self.segment,
                segment_length_mask: self.segment - 1,
                segment_count_length: self.span,
            },
            fingerprints,
        })
    }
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
            || self.list_fingerprints as usize > MAX_FINGERPRINTS
        {
            return Err(invalid());
        }
        if n == 0 {
            if self.list_fingerprints != 0
                || self.single_label != 0
                || self.filter.as_bytes().iter().any(|&byte| byte != 0)
            {
                return Err(invalid());
            }
            return Ok(());
        }
        self.filter.fingerprints().map(|_| ())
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
        for NamedList { name, filter } in &state.named_lists {
            emit(Shape::of(filter)?.as_bytes())?;
            emit(filter.fingerprints.as_bytes())?;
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
        let header = Header {
            magic: MAGIC,
            hint,
            sources,
            payload: self.payload_hash()?,
            filter: match &state.filter {
                Some(filter) => Shape::of(filter)?,
                None => Shape::new_zeroed(),
            },
            unique: count(state.unique_count)?,
            single_label: u32::from(state.has_single_label_entries),
            deep: count(state.deep_hashes.len())?,
            list_fingerprints: count(
                state
                    .named_lists
                    .iter()
                    .map(|list| list.filter.fingerprints.len())
                    .sum(),
            )?,
        };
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
            Some(header.filter.read(&mut input)?)
        };
        let deep_hashes = read_array(&mut input, header.deep)?;
        let mut named_lists = Vec::new();
        // Every filter has fingerprints, so the last list uses up the count.
        let mut list_fingerprints = header.list_fingerprints;
        let mut remaining = MAX_NAME_BYTES;
        while list_fingerprints > 0 {
            let mut shape = Shape::new_zeroed();
            input.read_exact(shape.as_mut_bytes())?;
            list_fingerprints = list_fingerprints
                .checked_sub(shape.fingerprints()?)
                .ok_or_else(invalid)?;
            let filter = shape.read(&mut input)?;
            let mut len = [0; 4];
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
                filter,
            });
        }
        if input.read(&mut [0])? != 0 || !deep_hashes.is_sorted() {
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
            filter: Shape {
                seed: 0,
                segment: 4,
                span: 4,
            },
            ..Header::new_zeroed()
        };
        assert!(header.validate().is_ok());
        assert_eq!(header.filter.fingerprints().unwrap(), 12);
        for (segment, span) in [
            (0, 4),
            (3, 6),
            (4, 0),
            (4, 6),
            (4, u32::MAX - 3),
            (1 << 31, 1 << 31),
            (4, count(MAX_FINGERPRINTS).unwrap()),
        ] {
            header.filter = Shape {
                seed: 0,
                segment,
                span,
            };
            assert!(header.validate().is_err(), "{segment} {span}");
        }
        header.filter = Shape {
            seed: 0,
            segment: 4,
            span: 4,
        };
        header.list_fingerprints = u32::MAX;
        assert!(header.validate().is_err());
    }
}
