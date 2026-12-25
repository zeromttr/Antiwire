//! Enumerating this namespace's sublayer and grouping its filters into rules.

use std::collections::{BTreeMap, HashMap};
use std::ptr;

use data_encoding::BASE32_NOPAD;
use firew_core::{Error, ErrorKind, Rule, RuleKey};
use firew_sys::{ManagedMarker, ManagedNamespace};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FWPM_FILTER0,
};

use super::conditions::{app_id_bytes, FilterShape};
use super::{check_status, expected_filter_shape, filter_slots, WfpEngine, ERROR_SUCCESS};

pub(crate) struct EnumeratedWfpState {
    pub(crate) rules: HashMap<RuleKey, Rule>,
    pub(crate) filter_ids: HashMap<RuleKey, Vec<u64>>,
    pub(crate) orphan_ids: HashMap<RuleKey, Vec<u64>>,
    /// Filters in this namespace's sublayer whose names carry no marker. The
    /// sublayer is derived from the namespace, so they are still ours to clear.
    pub(crate) unkeyed_orphan_ids: Vec<u64>,
    pub(crate) drifted: Vec<String>,
}

impl WfpEngine {
    pub(crate) fn enumerate_managed(
        &self,
        namespace: &ManagedNamespace,
    ) -> Result<EnumeratedWfpState, Error> {
        Ok(group_filters(
            self.list_sublayer_filters()?,
            namespace,
            app_id_bytes,
        ))
    }

    /// Every filter in this namespace's sublayer, copied out of WFP's buffers.
    fn list_sublayer_filters(&self) -> Result<Vec<ListedFilter>, Error> {
        let mut handle = HANDLE::default();
        // SAFETY: FwpmFilterCreateEnumHandle0 writes the enumerator for this live engine.
        let status = unsafe { FwpmFilterCreateEnumHandle0(self.handle, None, &raw mut handle) };
        check_status(status, "FwpmFilterCreateEnumHandle0")?;
        if handle.is_invalid() {
            return Err(corrupt("invalid WFP enumerator"));
        }
        let enumerator = FilterEnumerator {
            engine: self,
            handle,
        };
        let mut listed = Vec::new();
        loop {
            let page = enumerator.next_page()?;
            if page.count == 0 {
                return Ok(listed);
            }
            // SAFETY: FwpmFilterEnum0 returned a non-null page of count pointers,
            // bounded by PAGE_SIZE and owned by page for the entire loop.
            let entries = unsafe { std::slice::from_raw_parts(page.entries, page.count) };
            for &entry in entries {
                // SAFETY: Non-null entries point to FWPM_FILTER0s owned by this page.
                let filter = unsafe { entry.as_ref() }.ok_or_else(|| corrupt("null WFP filter"))?;
                if filter.subLayerKey != self.sublayer_key {
                    continue;
                }
                let name = if filter.displayData.name.is_null() {
                    String::new()
                } else {
                    // SAFETY: FWPM_DISPLAY_DATA0 supplies a terminated UTF-16 name valid until page drop.
                    unsafe { filter.displayData.name.to_string() }.unwrap_or_default()
                };
                // SAFETY: The filter and all its conditions belong to this live page.
                let shape = unsafe { FilterShape::of_listed(filter) };
                listed.push(ListedFilter {
                    filter_id: filter.filterId,
                    rule: decode_wfp_filter(&name),
                    shape,
                    name,
                });
            }
        }
    }
}

fn corrupt(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::CorruptNativeState, message)
}

struct FilterEnumerator<'a> {
    engine: &'a WfpEngine,
    handle: HANDLE,
}

const PAGE_SIZE: u32 = 256;

impl FilterEnumerator<'_> {
    fn next_page(&self) -> Result<FilterPage, Error> {
        let mut entries = ptr::null_mut();
        let mut count = 0;
        // SAFETY: FwpmFilterEnum0 receives its parent engine and writable output slots.
        let status = unsafe {
            FwpmFilterEnum0(
                self.engine.handle,
                self.handle,
                PAGE_SIZE,
                &raw mut entries,
                &raw mut count,
            )
        };
        if status != ERROR_SUCCESS.0 {
            return Err(corrupt(format!(
                "WFP FwpmFilterEnum0 failed with status {status:#x}"
            )));
        }
        let mut page = FilterPage { entries, count: 0 };
        page.count = page_len(count, entries.is_null())?;
        Ok(page)
    }
}

fn page_len(count: u32, null: bool) -> Result<usize, Error> {
    if count > PAGE_SIZE || (count != 0 && null) {
        return Err(corrupt("invalid WFP enumeration page"));
    }
    usize::try_from(count).map_err(|_| corrupt("invalid WFP page length"))
}

impl Drop for FilterEnumerator<'_> {
    fn drop(&mut self) {
        // SAFETY: FwpmFilterDestroyEnumHandle0 consumes this unique handle before its parent closes.
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine.handle, self.handle) };
    }
}

struct FilterPage {
    entries: *mut *mut FWPM_FILTER0,
    count: usize,
}

impl Drop for FilterPage {
    fn drop(&mut self) {
        if !self.entries.is_null() {
            let mut memory = self.entries.cast();
            // SAFETY: FwpmFilterEnum0 transfers one allocation, including all nested filters.
            unsafe { FwpmFreeMemory0(&raw mut memory) };
        }
    }
}

/// The rule a filter's display name encodes. Only a claim: [`group_filters`]
/// checks it against the filter's actual shape.
fn decode_wfp_filter(display_name: &str) -> Option<Rule> {
    let encoded = display_name.split_whitespace().nth(1)?;
    let bytes = BASE32_NOPAD.decode(encoded.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// One filter in this namespace's sublayer, with the rule its name encodes
/// when that name decodes, and what the filter actually enforces.
pub(super) struct ListedFilter {
    pub(super) filter_id: u64,
    pub(super) name: String,
    pub(super) rule: Option<Rule>,
    pub(super) shape: FilterShape,
}

/// Sorts listed filters into complete rules and drift. The sublayer is this
/// namespace's own, so a filter without a marker is still ours to clear.
///
/// A filter counts toward its rule only when its layer, action, and
/// conditions are the ones the encoded rule installs for that part. A filter
/// edited natively keeps its name, and the name alone would report the rule
/// as intact while the filter enforces something else.
///
/// `app_id` computes an application's WFP id from its path.
pub(super) fn group_filters(
    listed: Vec<ListedFilter>,
    namespace: &ManagedNamespace,
    app_id: impl Fn(&std::path::Path) -> Option<Vec<u8>>,
) -> EnumeratedWfpState {
    struct MarkedFilter {
        filter_id: u64,
        name: String,
        marker: ManagedMarker,
        rule: Rule,
    }

    let mut drifted = Vec::new();
    let mut orphan_ids: HashMap<RuleKey, Vec<u64>> = HashMap::new();
    let mut unkeyed_orphan_ids: Vec<u64> = Vec::new();
    let mut grouped: BTreeMap<RuleKey, Vec<MarkedFilter>> = BTreeMap::new();
    for filter in listed {
        let Ok(marker) = ManagedMarker::parse(&filter.name, namespace) else {
            unkeyed_orphan_ids.push(filter.filter_id);
            drifted.push(format!("wfp:{}", filter.filter_id));
            continue;
        };
        let rule = filter
            .rule
            .filter(|rule| shape_matches(rule, &marker, filter.shape, &app_id));
        let Some(rule) = rule else {
            orphan_ids
                .entry(marker.key)
                .or_default()
                .push(filter.filter_id);
            drifted.push(filter.name);
            continue;
        };
        grouped
            .entry(marker.key.clone())
            .or_default()
            .push(MarkedFilter {
                filter_id: filter.filter_id,
                name: filter.name,
                marker,
                rule,
            });
    }

    let mut rules = HashMap::with_capacity(grouped.len());
    let mut filter_ids = HashMap::with_capacity(grouped.len());
    for (key, mut parts) in grouped {
        let complete = firew_sys::complete_parts(&mut parts, |row| &row.marker).is_some()
            && parts.iter().all(|row| row.rule == parts[0].rule);
        if !complete {
            for row in parts {
                orphan_ids
                    .entry(key.clone())
                    .or_default()
                    .push(row.filter_id);
                drifted.push(row.name);
            }
            continue;
        }
        rules.insert(key.clone(), parts[0].rule.clone());
        filter_ids.insert(key, parts.into_iter().map(|row| row.filter_id).collect());
    }

    EnumeratedWfpState {
        rules,
        filter_ids,
        orphan_ids,
        unkeyed_orphan_ids,
        drifted,
    }
}

/// Whether `shape` is what `rule` installs as its part `marker.part` of
/// `marker.total`.
fn shape_matches(
    rule: &Rule,
    marker: &ManagedMarker,
    shape: FilterShape,
    app_id: &impl Fn(&std::path::Path) -> Option<Vec<u8>>,
) -> bool {
    // An edited marker cannot redefine the key or shrink the number of
    // filters required to enforce both directions or both address families.
    if rule.logical_key() != &marker.key {
        return false;
    }
    let slots = filter_slots(rule);
    if slots.len() != usize::from(marker.total) {
        return false;
    }
    let Some(slot) = slots.get(usize::from(marker.part)) else {
        return false;
    };
    let known_id = rule.application_path().and_then(app_id);
    // An id that cannot be computed now, such as for an application removed
    // since, cannot be compared byte for byte; only its presence is checked.
    let id_unknown = rule.application_path().is_some() && known_id.is_none();
    let Ok(expected) = expected_filter_shape(rule, slot, known_id.unwrap_or_default()) else {
        return false;
    };
    if id_unknown {
        expected.without_app_id_bytes() == shape.without_app_id_bytes()
    } else {
        expected == shape
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_inconsistent_enumeration_pages() {
        assert_eq!(page_len(0, true).unwrap(), 0);
        assert_eq!(page_len(PAGE_SIZE, false).unwrap(), 256);
        assert!(page_len(1, true).is_err());
        assert!(page_len(PAGE_SIZE + 1, false).is_err());
    }
}
