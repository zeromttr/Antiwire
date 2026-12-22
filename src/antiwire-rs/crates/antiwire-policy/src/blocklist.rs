//! Compact approximate suffix membership for downloaded domain blocklists.
//!
//! An ordinary lookup performs at most six approximate `BinaryFuse16` probes.
//! The union bound gives a combined false-positive probability below 0.01%.
//! Tables containing entries with more than six labels use additional
//! approximate prechecks confirmed by a sorted exact-hash side table, so deep
//! names cannot increase the false-positive probability. Construction is
//! fallible and separate from atomic publication; a failed build leaves the
//! currently published snapshot unchanged.
//!
//! Each named list has a filter of its own, which only says which lists a
//! blocked name came from. It never decides whether a name is blocked.

mod snapshot;

use std::sync::Arc;

use arc_swap::ArcSwap;
use xorf::{BinaryFuse16, Filter};

use crate::blocklist_line::normalized_blocklist_domain;
use crate::hash::reverse_hash_pair;

const MAX_BLOCKLIST_ENTRIES: usize = 5_000_000;
const BLOCKLIST_TOO_LARGE: &str = "blocklist exceeds maximum entry count";

/// Immutable published blocklist state.
pub(crate) struct BlocklistSnapshot {
    filter: Option<BinaryFuse16>,
    unique_count: usize,
    deep_hashes: Box<[u64]>,
    /// Whether any entry is a single label (e.g. `localhost`). When false,
    /// lookups skip the bare-TLD suffix probe that could never match.
    has_single_label_entries: bool,
    /// Which lists a name came from, asked only after a combined hit.
    named_lists: Box<[NamedList]>,
}

struct NamedList {
    name: String,
    /// A list that has the name is always found, and one that does not about
    /// once in 65,536 checks. Exact hashes would never be wrong, but take 3.5
    /// times the memory, only to label a block.
    filter: BinaryFuse16,
}

impl BlocklistSnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            filter: None,
            unique_count: 0,
            deep_hashes: Box::new([]),
            has_single_label_entries: false,
            named_lists: Box::new([]),
        }
    }

    #[inline]
    fn contains_suffix(&self, filter: &BinaryFuse16, hash: u64, label_count: usize) -> bool {
        contains_suffix(filter, &self.deep_hashes, hash, label_count)
    }
}

#[inline]
fn contains_suffix(
    filter: &BinaryFuse16,
    deep_hashes: &[u64],
    hash: u64,
    label_count: usize,
) -> bool {
    filter.contains(&hash) && (label_count <= 6 || deep_hashes.binary_search(&hash).is_ok())
}

#[inline]
const fn no_deeper_entries(has_deep_entries: bool, label_count: usize) -> bool {
    !has_deep_entries && label_count > 6
}

struct NamedListAccum {
    name: String,
    hashes: Vec<u64>,
}

/// Mutable, single-owner input for a blocklist snapshot.
pub struct BlocklistBuilder {
    /// Domains added without a list name. Most builds name every list, so the
    /// `expected_count` reservation waits for the first untagged domain.
    untagged: Vec<u64>,
    untagged_reservation: usize,
    entries: usize,
    deep_hashes: Vec<u64>,
    has_single_label_entries: bool,
    named_lists: Vec<NamedListAccum>,
    last_list: usize,
    max_entries: usize,
    limit_exceeded: bool,
}

impl BlocklistBuilder {
    #[must_use]
    pub fn new(expected_count: usize) -> Self {
        Self::with_entry_limit(expected_count, MAX_BLOCKLIST_ENTRIES)
    }

    fn with_entry_limit(expected_count: usize, max_entries: usize) -> Self {
        Self {
            untagged: Vec::new(),
            untagged_reservation: expected_count.min(max_entries),
            entries: 0,
            deep_hashes: Vec::new(),
            has_single_label_entries: false,
            named_lists: Vec::new(),
            last_list: 0,
            max_entries,
            limit_exceeded: false,
        }
    }

    #[cfg(test)]
    fn with_max_entries(expected_count: usize, max_entries: usize) -> Self {
        Self::with_entry_limit(expected_count, max_entries)
    }

    /// Adds a valid normalized domain and reports whether it was accepted.
    pub fn add_domain(&mut self, domain: &str) -> bool {
        self.add_from_list("", domain)
    }

    /// Adds a domain and attributes it to `list_name` when that name is non-empty.
    pub fn add_from_list(&mut self, list_name: &str, domain: &str) -> bool {
        let Some(trimmed) = normalized_blocklist_domain(domain) else {
            return false;
        };
        if self.entries >= self.max_entries {
            self.limit_exceeded = true;
            return false;
        }

        let label_count = trimmed.bytes().filter(|byte| *byte == b'.').count() + 1;
        let hash = reverse_hash_pair(&trimmed);
        self.entries += 1;
        if label_count > 6 {
            self.deep_hashes.push(hash);
        }
        self.has_single_label_entries |= label_count == 1;
        if list_name.is_empty() {
            if self.untagged.capacity() == 0 {
                self.untagged.reserve(self.untagged_reservation);
            }
            self.untagged.push(hash);
        } else {
            self.named_list_mut(list_name).hashes.push(hash);
        }
        true
    }

    /// Stream one source, rolling back even a late read or decoding failure.
    ///
    /// # Errors
    /// Returns the reader's error without publishing any part of this source.
    pub fn try_add_list<E>(
        &mut self,
        name: &str,
        read: impl FnOnce(&mut dyn FnMut(&str)) -> Result<(), E>,
    ) -> Result<usize, E> {
        let start = self.entries;
        let deep = self.deep_hashes.len();
        let single = self.has_single_label_entries;
        let exceeded = self.limit_exceeded;
        let untagged = self.untagged.len();
        let lists = self.named_lists.len();
        let previous = self
            .named_lists
            .iter()
            .position(|list| list.name == name)
            .map(|i| (i, self.named_lists[i].hashes.len()));
        if let Err(error) = read(&mut |domain| {
            self.add_from_list(name, domain);
        }) {
            self.entries = start;
            self.deep_hashes.truncate(deep);
            self.has_single_label_entries = single;
            self.limit_exceeded = exceeded;
            self.untagged.truncate(untagged);
            self.named_lists.truncate(lists);
            if let Some((index, len)) = previous {
                self.named_lists[index].hashes.truncate(len);
            }
            return Err(error);
        }
        Ok(self.entries - start)
    }

    fn named_list_mut(&mut self, name: &str) -> &mut NamedListAccum {
        // Sequential imports pay for a search only when changing files.
        if self
            .named_lists
            .get(self.last_list)
            .is_none_or(|list| list.name != name)
        {
            self.last_list = self
                .named_lists
                .iter()
                .position(|list| list.name == name)
                .unwrap_or_else(|| {
                    self.named_lists.push(NamedListAccum {
                        name: name.to_owned(),
                        hashes: Vec::new(),
                    });
                    self.named_lists.len() - 1
                });
        }
        &mut self.named_lists[self.last_list]
    }

    /// Deduplicates the accumulated hashes and constructs immutable filters.
    ///
    /// # Errors
    ///
    /// Returns an error when a binary-fuse graph cannot be constructed.
    pub fn prepare(self) -> Result<PreparedBlocklist, &'static str> {
        self.prepare_with(|hashes| BinaryFuse16::try_from(hashes))
    }

    fn prepare_with(
        mut self,
        construct: impl Fn(&[u64]) -> Result<BinaryFuse16, &'static str>,
    ) -> Result<PreparedBlocklist, &'static str> {
        if self.limit_exceeded {
            return Err(BLOCKLIST_TOO_LARGE);
        }
        self.deep_hashes.sort_unstable();
        self.deep_hashes.dedup();
        let deep_hashes = self.deep_hashes.into_boxed_slice();
        for list in &mut self.named_lists {
            list.hashes.sort_unstable();
            list.hashes.dedup();
            list.hashes.shrink_to_fit();
        }
        let mut union = self.untagged;
        // A single named list is the union already, so it is not copied.
        let keys = if self.named_lists.len() == 1 && union.is_empty() {
            self.named_lists[0].hashes.as_slice()
        } else {
            union.reserve_exact(self.named_lists.iter().map(|list| list.hashes.len()).sum());
            for list in &self.named_lists {
                union.extend_from_slice(&list.hashes);
            }
            union.sort_unstable();
            union.dedup();
            union.shrink_to_fit();
            union.as_slice()
        };
        let unique_count = keys.len();
        let filter = if keys.is_empty() {
            None
        } else {
            Some(construct(keys)?)
        };
        // Freed before the lists' filters are built, and each list's hashes
        // after its own, to keep the build's peak down.
        drop(union);
        let named_lists = self
            .named_lists
            .into_iter()
            .map(|list| {
                Ok(NamedList {
                    filter: construct(&list.hashes)?,
                    name: list.name,
                })
            })
            .collect::<Result<_, &'static str>>()?;
        Ok(PreparedBlocklist(Arc::new(BlocklistSnapshot {
            filter,
            unique_count,
            deep_hashes,
            has_single_label_entries: self.has_single_label_entries,
            named_lists,
        })))
    }
}

/// Fully constructed immutable state ready for atomic publication.
#[derive(Clone)]
pub struct PreparedBlocklist(Arc<BlocklistSnapshot>);

impl PreparedBlocklist {
    #[cfg(test)]
    #[must_use]
    fn unique_count(&self) -> usize {
        self.0.unique_count
    }
}

/// Allocation-free suffix-hash lookup over an atomically published filter.
pub(crate) struct BlocklistEngine {
    live: ArcSwap<BlocklistSnapshot>,
}

impl Default for BlocklistEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BlocklistEngine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            live: ArcSwap::from_pointee(BlocklistSnapshot::empty()),
        }
    }

    pub(crate) fn publish(&self, prepared: PreparedBlocklist) {
        self.live.store(prepared.0);
    }

    #[must_use]
    pub(crate) fn load_full(&self) -> Arc<BlocklistSnapshot> {
        self.live.load_full()
    }

    #[cfg(test)]
    pub(crate) fn load_blocklist<I>(&self, domains: I)
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let domains = domains.into_iter();
        let (lower, upper) = domains.size_hint();
        let mut builder = BlocklistBuilder::new(upper.unwrap_or(lower).max(1024));
        for domain in domains {
            builder.add_domain(domain.as_ref());
        }
        self.publish(builder.prepare().expect("prepare test blocklist"));
    }

    #[cfg(test)]
    pub(crate) fn clear_blocklist(&self) {
        self.live.store(Arc::new(BlocklistSnapshot::empty()));
    }

    /// Number of unique domain entries in the currently live snapshot.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.live.load().unique_count
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_domain_blocked(&self, domain: &str) -> bool {
        self.lookup::<false>(domain)
    }

    /// Lookup for callers that guarantee `domain` is already lowercase ASCII.
    #[must_use]
    pub(crate) fn is_normalized_domain_blocked(&self, domain: &str) -> bool {
        self.lookup::<true>(domain)
    }

    /// Named lists that contain `domain` or one of its suffixes.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn matching_blocklists(&self, domain: &str) -> Vec<String> {
        self.matching::<false>(domain)
    }

    /// Attribution for callers that guarantee `domain` is lowercase ASCII.
    #[must_use]
    pub(crate) fn matching_normalized_blocklists(&self, domain: &str) -> Vec<String> {
        self.matching::<true>(domain)
    }

    fn lookup<const NORMALIZED: bool>(&self, domain: &str) -> bool {
        self.live.load().lookup::<NORMALIZED>(domain)
    }

    fn matching<const NORMALIZED: bool>(&self, domain: &str) -> Vec<String> {
        self.live.load().matching::<NORMALIZED>(domain)
    }
}

impl BlocklistSnapshot {
    pub(crate) fn lookup<const NORMALIZED: bool>(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }

        let Some(filter) = &self.filter else {
            return false;
        };
        let has_deep_entries = !self.deep_hashes.is_empty();

        let mut found = false;
        for_each_suffix_hash::<NORMALIZED>(domain, |hash, label_count, is_tld| {
            if is_tld && !self.has_single_label_entries {
                return true;
            }
            if no_deeper_entries(has_deep_entries, label_count) {
                return false;
            }
            if self.contains_suffix(filter, hash, label_count) {
                found = true;
                return false;
            }
            true
        });
        found
    }

    pub(crate) fn matching<const NORMALIZED: bool>(&self, domain: &str) -> Vec<String> {
        if domain.is_empty() {
            return Vec::new();
        }

        let Some(filter) = &self.filter else {
            return Vec::new();
        };
        // Only probe individual lists for suffixes that passed the union filter.
        let mut candidates = Vec::new();
        for_each_suffix_hash::<NORMALIZED>(domain, |hash, labels, is_tld| {
            if no_deeper_entries(!self.deep_hashes.is_empty(), labels) {
                return false;
            }
            if (!is_tld || self.has_single_label_entries)
                && self.contains_suffix(filter, hash, labels)
            {
                candidates.push(hash);
            }
            true
        });
        self.named_lists
            .iter()
            .filter(|list| candidates.iter().any(|hash| list.filter.contains(hash)))
            .map(|list| list.name.clone())
            .collect()
    }
}

/// Walks suffix hashes right-to-left. `visit` receives `(hash, label_count, is_tld)`
/// and returns `false` to stop.
fn for_each_suffix_hash<const NORMALIZED: bool>(
    domain: &str,
    mut visit: impl FnMut(u64, usize, bool) -> bool,
) {
    let bytes = domain.as_bytes();
    let mut h1 = 2_166_136_261_u32;
    let mut h2 = 5_381_u32;
    let mut at_tld_boundary = true;
    let mut label_count = 1_usize;

    for i in (0..bytes.len()).rev() {
        let c = if !NORMALIZED && bytes[i].is_ascii_uppercase() {
            bytes[i].to_ascii_lowercase()
        } else {
            bytes[i]
        };
        h1 = h1.wrapping_mul(16_777_619) ^ u32::from(c);
        h2 = h2
            .wrapping_shl(5)
            .wrapping_add(h2)
            .wrapping_add(u32::from(c));

        if i == 0 || bytes[i - 1] == b'.' {
            let is_tld = at_tld_boundary;
            at_tld_boundary = false;
            let hash = crate::hash::suffix_hash_at_boundary(h1, h2);
            if !visit(hash, label_count, is_tld) {
                return;
            }
            label_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BLOCKLIST_TOO_LARGE, BlocklistBuilder, BlocklistEngine, for_each_suffix_hash,
        no_deeper_entries,
    };
    use xorf::{BinaryFuse16, Filter};

    #[test]
    fn prepared_blocklist_deduplicates_domains() {
        let mut builder = BlocklistBuilder::new(3);
        builder.add_domain("tracker.example");
        builder.add_domain("TRACKER.EXAMPLE.");
        builder.add_domain("*.tracker.example");

        let prepared = builder.prepare().expect("prepare blocklist");

        assert_eq!(prepared.unique_count(), 1);
    }

    #[test]
    fn builder_rejects_impossible_domain_names() {
        let mut builder = BlocklistBuilder::new(4);
        builder.add_domain("valid.example");
        builder.add_domain("bad..example");
        builder.add_domain("embedded.*.example");
        builder.add_domain(&format!("{}.example", "a".repeat(64)));

        let prepared = builder.prepare().expect("prepare blocklist");

        assert_eq!(prepared.unique_count(), 1);
    }

    #[test]
    fn builder_reserves_the_estimate_on_the_first_untagged_domain() {
        let mut builder = BlocklistBuilder::new(1_048_577);
        assert_eq!(builder.untagged.capacity(), 0);
        builder.add_from_list("named", "named.example");
        assert_eq!(builder.untagged.capacity(), 0);

        builder.add_domain("untagged.example");
        assert!(builder.untagged.capacity() >= 1_048_577);
    }

    #[test]
    fn builder_rejects_entries_past_the_aggregate_limit() {
        let mut builder = BlocklistBuilder::with_max_entries(2, 2);
        assert!(builder.add_from_list("first", "one.example"));
        assert!(builder.add_from_list("second", "two.example"));
        assert!(!builder.add_from_list("third", "three.example"));

        assert_eq!(builder.prepare().err(), Some(BLOCKLIST_TOO_LARGE));
    }

    #[test]
    fn ordinary_tables_stop_after_six_approximate_probes_for_deep_domains() {
        let domain = format!("{}.allowed.example", vec!["x"; 100].join("."));
        let mut probes = 0;

        for_each_suffix_hash::<true>(&domain, |_, label_count, _| {
            if no_deeper_entries(false, label_count) {
                return false;
            }
            probes += 1;
            true
        });

        assert_eq!(probes, 6);
    }

    #[test]
    fn many_sources_preserve_order_and_deduplicate_suffixes() {
        let mut builder = BlocklistBuilder::new(0);
        for i in 0..130 {
            let name = format!("source{i}");
            builder.add_from_list(&name, "example.com");
            builder.add_from_list(&name, "example.com");
            builder.add_from_list(&name, "a.example.com");
        }
        assert_eq!(builder.untagged, [] as [u64; 0]);
        let prepared = builder.prepare().unwrap();
        assert_eq!(prepared.unique_count(), 2);
        assert_eq!(
            prepared.0.matching::<true>("a.example.com"),
            (0..130).map(|i| format!("source{i}")).collect::<Vec<_>>()
        );
    }

    #[test]
    fn failed_source_rolls_back_existing_name_and_limit() {
        let mut builder = BlocklistBuilder::with_max_entries(0, 2);
        builder.add_from_list("a", "good.example");
        assert!(
            builder
                .try_add_list("a", |add| {
                    add("invalid.example");
                    add("overflow.example");
                    Err(())
                })
                .is_err()
        );
        assert!(builder.add_domain("plain.example"));
        let prepared = builder.prepare().unwrap();
        assert_eq!(prepared.unique_count(), 2);
        assert_eq!(
            prepared.0.matching::<true>("invalid.example"),
            [] as [String; 0]
        );
    }

    #[test]
    fn publishing_prepared_blocklist_replaces_live_snapshot() {
        let engine = BlocklistEngine::new();
        let mut first = BlocklistBuilder::new(1);
        first.add_domain("first.a.b.c.d.e.example");
        engine.publish(first.prepare().expect("prepare first"));
        assert_eq!(engine.len(), 1);

        let mut second = BlocklistBuilder::new(2);
        second.add_domain("second.a.b.c.d.e.example");
        second.add_domain("another.example");
        engine.publish(second.prepare().expect("prepare second"));

        assert_eq!(engine.len(), 2);
        assert!(engine.is_domain_blocked("second.a.b.c.d.e.example"));
        assert!(engine.is_domain_blocked("another.example"));
    }

    #[test]
    fn failed_preparation_leaves_live_snapshot_unchanged() {
        let engine = BlocklistEngine::new();
        let mut first = BlocklistBuilder::new(1);
        first.add_domain("live.a.b.c.d.e.example");
        engine.publish(first.prepare().expect("prepare live snapshot"));

        let mut replacement = BlocklistBuilder::new(1);
        replacement.add_domain("replacement.a.b.c.d.e.example");
        let failure = replacement.prepare_with(|_| Err("injected construction failure"));

        assert_eq!(failure.err(), Some("injected construction failure"));
        assert_eq!(engine.len(), 1);
        assert!(engine.is_domain_blocked("live.a.b.c.d.e.example"));
    }

    #[test]
    fn successful_preparation_is_invisible_until_publication() {
        let engine = BlocklistEngine::new();
        let mut live = BlocklistBuilder::new(1);
        live.add_domain("live.a.b.c.d.e.example");
        engine.publish(live.prepare().expect("prepare live snapshot"));

        let mut replacement = BlocklistBuilder::new(1);
        replacement.add_domain("replacement.a.b.c.d.e.example");
        let prepared = replacement.prepare().expect("prepare replacement");
        assert_eq!(engine.len(), 1);
        assert!(engine.is_domain_blocked("live.a.b.c.d.e.example"));

        engine.publish(prepared);
        assert_eq!(engine.len(), 1);
        assert!(engine.is_domain_blocked("replacement.a.b.c.d.e.example"));
    }

    #[test]
    fn deep_suffix_entries_have_no_false_negatives() {
        let engine = BlocklistEngine::new();
        let mut builder = BlocklistBuilder::new(1);
        builder.add_domain("blocked.a.b.c.d.e.example");
        engine.publish(builder.prepare().expect("prepare blocklist"));

        assert!(engine.is_domain_blocked("blocked.a.b.c.d.e.example"));
    }

    #[test]
    fn deep_filter_false_positive_is_rejected() {
        let mut builder = BlocklistBuilder::new(1);
        builder.add_domain("blocked.a.b.c.d.e.example");
        let prepared = builder.prepare().expect("prepare blocklist");
        let snapshot = &prepared.0;
        let filter = snapshot.filter.as_ref().expect("nonempty filter");
        let false_positive = (0..2_000_000_u64)
            .find(|hash| filter.contains(hash) && snapshot.deep_hashes.binary_search(hash).is_err())
            .expect("find deterministic deep false positive");

        assert!(!snapshot.contains_suffix(filter, false_positive, 7));
        assert!(snapshot.contains_suffix(filter, false_positive, 6));
    }

    #[test]
    fn filter_has_no_false_negatives_for_inserted_domains() {
        let mut builder = BlocklistBuilder::new(10_000);
        for i in 0..10_000 {
            builder.add_domain(&format!("d{i}.ads.example"));
        }
        let engine = BlocklistEngine::new();
        engine.publish(builder.prepare().expect("prepare blocklist"));

        for i in 0..10_000 {
            assert!(engine.is_domain_blocked(&format!("sub.d{i}.ads.example")));
        }
    }

    #[test]
    fn blocklist_matches_suffixes() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["adserver.net", "tracker.co.uk"]);

        assert!(engine.is_domain_blocked("adserver.net"));
        assert!(engine.is_domain_blocked("sub.adserver.net"));
        assert!(engine.is_domain_blocked("deep.sub.adserver.net"));
        assert!(engine.is_domain_blocked("TRACKER.CO.UK"));
    }

    #[test]
    fn wildcard_prefix_is_stripped_on_insert() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["*.malicious.com"]);

        assert!(engine.is_domain_blocked("malicious.com"));
        assert!(engine.is_domain_blocked("ads.malicious.com"));
    }

    #[test]
    fn inserted_suffix_is_found() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["blocked.test"]);

        assert!(engine.is_domain_blocked("sub.blocked.test"));
    }

    #[test]
    fn len_reports_unique_live_domains() {
        let engine = BlocklistEngine::new();
        assert!(engine.is_empty());
        assert_eq!(engine.len(), 0);

        engine.load_blocklist(["adserver.net", "tracker.co.uk", "adserver.net"]);
        assert_eq!(engine.len(), 2);

        engine.clear_blocklist();
        assert!(engine.is_empty());
    }

    #[test]
    fn empty_blocklist_matches_nothing() {
        let engine = BlocklistEngine::new();
        assert!(!engine.is_domain_blocked("example.com"));

        engine.load_blocklist(["blocked.test"]);
        engine.clear_blocklist();
        assert!(!engine.is_domain_blocked("blocked.test"));
    }

    #[test]
    fn single_label_entries_still_match() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["localhost", "tracker.example"]);

        assert!(engine.is_domain_blocked("localhost"));
        assert!(engine.is_domain_blocked("sub.localhost"));
        assert!(engine.is_domain_blocked("LOCALHOST"));
    }

    #[test]
    fn normalized_lookup_matches_case_insensitive_lookup() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["adserver.net", "localhost"]);

        assert!(engine.is_normalized_domain_blocked("sub.adserver.net"));
        assert!(engine.is_normalized_domain_blocked("localhost"));
    }

    #[test]
    fn untagged_domains_block_without_list_names() {
        let engine = BlocklistEngine::new();
        engine.load_blocklist(["ads.example"]);

        assert!(engine.is_domain_blocked("ads.example"));
        assert_eq!(engine.matching_blocklists("ads.example"), [] as [String; 0]);
    }

    #[test]
    fn matching_blocklists_reports_each_source_in_insertion_order() {
        let mut builder = BlocklistBuilder::new(4);
        builder.add_from_list("hagezi_light", "ads.example");
        builder.add_from_list("hagezi_tif", "malware.example");
        builder.add_from_list("hagezi_tif", "ads.example");
        builder.add_from_list("system_hosts", "local.test");
        builder.add_from_list("hagezi_light", "ads.example");
        let engine = BlocklistEngine::new();
        engine.publish(builder.prepare().expect("prepare named lists"));

        assert_eq!(
            engine.matching_blocklists("sub.ads.example"),
            vec!["hagezi_light".to_owned(), "hagezi_tif".to_owned()]
        );
        assert_eq!(
            engine.matching_normalized_blocklists("malware.example"),
            vec!["hagezi_tif".to_owned()]
        );
        assert_eq!(
            engine.matching_blocklists("LOCAL.TEST"),
            vec!["system_hosts".to_owned()]
        );
        assert_eq!(
            engine.matching_blocklists("unlisted.example"),
            [] as [String; 0]
        );
    }

    /// A list that has the name is always given, and one that does not is
    /// given rarely enough not to matter to someone reading a log.
    #[test]
    fn named_attribution_misses_no_list_and_rarely_adds_one() {
        const DOMAINS: usize = 50_000;
        let mut builder = BlocklistBuilder::new(0);
        for index in 0..DOMAINS {
            builder.add_from_list("ads", &format!("a{index}.ads.example"));
            builder.add_from_list("malware", &format!("m{index}.malware.example"));
        }
        let prepared = builder.prepare().expect("prepare named lists");

        let mut added = 0;
        for index in 0..DOMAINS {
            let lists = prepared
                .0
                .matching::<true>(&format!("sub.a{index}.ads.example"));
            assert_eq!(lists[0], "ads");
            added += lists.len() - 1;
        }
        // One in 65,536 for the single suffix that is listed.
        assert!(added <= 10, "{added} of {DOMAINS} named a wrong list");
    }

    #[test]
    fn a_list_filter_that_cannot_be_built_fails_the_preparation() {
        let mut builder = BlocklistBuilder::new(0);
        builder.add_from_list("one", "one.example");
        builder.add_from_list("two", "two.example");

        let failure = builder.prepare_with(|hashes| {
            if hashes.len() == 1 {
                return Err("injected construction failure");
            }
            BinaryFuse16::try_from(hashes)
        });

        assert_eq!(failure.err(), Some("injected construction failure"));
    }
}
