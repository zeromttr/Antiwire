use firew_core::{Action, RuleKey};
use firew_sys::{ManagedMarker, ManagedNamespace};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB_TYPE, FWP_EMPTY, FWP_MATCH_EQUAL,
    FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0,
};

use super::conditions::{match_type_for, FilterShape, ListedCondition};
use super::listing::{group_filters, ListedFilter};
use super::*;

/// No application in these tests has an id.
fn no_app_id(_: &std::path::Path) -> Option<Vec<u8>> {
    None
}

/// The shape `rule` installs as `part`.
fn shape_of(rule: &Rule, part: usize) -> FilterShape {
    expected_filter_shape(rule, &filter_slots(rule)[part], Vec::new())
}

fn marker_name(namespace: &ManagedNamespace, key: &str, part: u16, total: u16) -> String {
    ManagedMarker {
        key: RuleKey::try_from(key).expect("key"),
        part,
        total,
    }
    .encode(namespace)
    .expect("marker")
}

#[test]
fn icmp_protocols_select_only_their_matching_ip_family_layer() {
    assert_eq!(layers_for_empty_remote(Protocol::IcmpV4), &[false]);
    assert_eq!(layers_for_empty_remote(Protocol::IcmpV6), &[true]);
    assert_eq!(layers_for_empty_remote(Protocol::Tcp), &[false, true]);
}

#[test]
fn grouping_keeps_complete_rules_and_quarantines_the_rest() {
    let namespace = ManagedNamespace::derive("wfp-test", "app");
    // Bidirectional, so each rule installs the two filters the markers name.
    let rule = |key: &str| {
        Rule::builder(key, Action::Block, Direction::Both)
            .remote_address("192.0.2.1/32".parse().expect("net"))
            .build()
            .expect("rule")
    };
    let named = |key: &str, part: u16, total: u16, id: u64| ListedFilter {
        filter_id: id,
        name: marker_name(&namespace, key, part, total),
        rule: Some(rule(key)),
        shape: shape_of(&rule(key), usize::from(part)),
    };
    let listed = vec![
        named("whole", 1, 2, 11),
        named("whole", 0, 2, 10),
        named("half", 0, 2, 20),
        named("short", 0, 1, 21),
        ListedFilter {
            rule: Some(rule("other")),
            ..named("mismatch", 0, 2, 22)
        },
        ListedFilter {
            rule: Some(rule("other")),
            ..named("mismatch", 1, 2, 23)
        },
        ListedFilter {
            filter_id: 30,
            name: "renamed by hand".to_owned(),
            rule: None,
            shape: FilterShape::new(
                windows::core::GUID::zeroed(),
                FWP_ACTION_BLOCK,
                false,
                Vec::new(),
            ),
        },
    ];

    let state = group_filters(listed, &namespace, no_app_id);

    let whole = RuleKey::try_from("whole").expect("key");
    let half = RuleKey::try_from("half").expect("key");
    assert_eq!(state.rules.get(&whole), Some(&rule("whole")));
    assert_eq!(state.filter_ids.get(&whole), Some(&vec![10, 11]));
    assert_eq!(state.orphan_ids.get(&half), Some(&vec![20]));
    assert_eq!(state.unkeyed_orphan_ids, vec![30]);
    assert_eq!(state.orphan_ids[&RuleKey::try_from("short").unwrap()], [21]);
    assert_eq!(
        state.orphan_ids[&RuleKey::try_from("mismatch").unwrap()],
        [22, 23]
    );
    assert!(!state.rules.contains_key(&half));
}

#[test]
fn port_ranges_use_the_range_match_and_everything_else_equality() {
    assert_eq!(match_type_for(FWP_RANGE_TYPE), FWP_MATCH_RANGE);
    for value_type in [FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_MASK, FWP_BYTE_BLOB_TYPE] {
        assert_eq!(match_type_for(value_type), FWP_MATCH_EQUAL);
    }
}

fn tcp_https_block(direction: Direction) -> Rule {
    Rule::builder("shaped", Action::Block, direction)
        .protocol(Protocol::Tcp)
        .remote_address("192.0.2.1/32".parse().expect("net"))
        .remote_port(firew_core::PortRange::single(443).expect("port"))
        .build()
        .expect("rule")
}

/// Groups one filter per part of `rule`, the part `edited` given `shape`.
fn group_with_edited_part(rule: &Rule, edited: usize, shape: &FilterShape) -> bool {
    let namespace = ManagedNamespace::derive("wfp-test", "app");
    let total = filter_slots(rule).len();
    let listed = (0..total)
        .map(|part| ListedFilter {
            filter_id: 100 + u64::try_from(part).expect("id"),
            name: marker_name(
                &namespace,
                "shaped",
                u16::try_from(part).expect("part"),
                u16::try_from(total).expect("total"),
            ),
            rule: Some(rule.clone()),
            shape: if part == edited {
                shape.clone()
            } else {
                shape_of(rule, part)
            },
        })
        .collect();
    let state = group_filters(listed, &namespace, no_app_id);
    state
        .rules
        .contains_key(&RuleKey::try_from("shaped").expect("key"))
}

/// `shape` with its conditions passed through `edit`.
fn edited(shape: &FilterShape, edit: impl FnOnce(&mut Vec<ListedCondition>)) -> FilterShape {
    let mut conditions = shape.conditions.clone();
    edit(&mut conditions);
    FilterShape::new(shape.layer, shape.action, shape.first, conditions)
}

#[test]
fn filters_with_their_installed_shape_group_into_the_rule() {
    let rule = tcp_https_block(Direction::Both);
    assert_eq!(filter_slots(&rule).len(), 2);
    assert!(group_with_edited_part(&rule, 0, &shape_of(&rule, 0)));
}

#[test]
fn a_filter_whose_conditions_were_edited_is_not_trusted_by_name() {
    let rule = tcp_https_block(Direction::Outbound);
    let installed = shape_of(&rule, 0);

    // The remote port condition was removed: the filter now blocks every port.
    let widened = edited(&installed, |conditions| {
        conditions.retain(|condition| !matches!(condition, ListedCondition::RemotePort(_)));
    });
    assert!(!group_with_edited_part(&rule, 0, &widened));

    // Another remote address.
    let moved = edited(&installed, |conditions| {
        for condition in conditions {
            if let ListedCondition::RemoteV4 { addr, .. } = condition {
                *addr = 0xC000_0263;
            }
        }
    });
    assert!(!group_with_edited_part(&rule, 0, &moved));

    // An extra condition the backend never writes.
    let narrowed = edited(&installed, |conditions| {
        conditions.push(ListedCondition::Foreign);
    });
    assert!(!group_with_edited_part(&rule, 0, &narrowed));
}

#[test]
fn a_filter_moved_to_another_layer_or_action_is_not_trusted_by_name() {
    let rule = tcp_https_block(Direction::Both);
    let outbound = shape_of(&rule, 0);
    let inbound = shape_of(&rule, 1);
    assert_ne!(outbound.layer, inbound.layer);

    // Both filters on the outbound layer: inbound traffic is not filtered.
    assert!(!group_with_edited_part(&rule, 1, &outbound));
    let permitted = FilterShape {
        action: FWP_ACTION_PERMIT,
        ..outbound
    };
    assert!(!group_with_edited_part(&rule, 0, &permitted));
}

#[test]
fn a_filter_that_lost_or_gained_precedence_is_not_trusted_by_name() {
    let rule = tcp_https_block(Direction::Both);
    let installed = shape_of(&rule, 1);
    let moved = FilterShape {
        first: !installed.first,
        ..installed.clone()
    };
    assert!(group_with_edited_part(&rule, 1, &installed));
    assert!(!group_with_edited_part(&rule, 1, &moved));
}

#[test]
fn an_application_id_that_cannot_be_computed_matches_any_id_bytes() {
    let rule = Rule::builder("shaped", Action::Block, Direction::Outbound)
        .application_path(r"C:\missing\app.exe")
        .build()
        .expect("rule");
    let installed = expected_filter_shape(&rule, &filter_slots(&rule)[0], b"\\device\\x".to_vec());
    assert!(group_with_edited_part(&rule, 0, &installed));
}

#[test]
fn only_an_existing_object_allows_registration_to_continue() {
    use windows::Win32::Foundation::{FWP_E_IN_USE, FWP_E_ZERO_LENGTH_ARRAY};
    assert!(status_is_exists(FWP_E_ALREADY_EXISTS.0.cast_unsigned()));
    assert!(check_status(FWP_E_ALREADY_EXISTS.0.cast_unsigned(), "FwpmFilterAdd0").is_err());
    assert!(!status_is_exists(FWP_E_IN_USE.0.cast_unsigned()));
    assert!(!is_access_denied(FWP_E_ZERO_LENGTH_ARRAY.0.cast_unsigned()));
    assert!(is_access_denied(ERROR_ACCESS_DENIED.0));
    assert!(check_deleted(FWP_E_FILTER_NOT_FOUND.0.cast_unsigned(), "delete").is_ok());
    assert!(check_deleted(FWP_E_IN_USE.0.cast_unsigned(), "delete").is_err());
}

#[test]
fn native_conditions_round_trip_for_both_families_and_port_kinds() {
    for (address, end) in [("192.0.2.0/24", 443), ("2001:db8::/64", 445)] {
        let rule = Rule::builder("roundtrip", Action::Block, Direction::Outbound)
            .protocol(Protocol::Tcp)
            .remote_address(address.parse().unwrap())
            .remote_port(firew_core::PortRange::range(443, end).unwrap())
            .build()
            .unwrap();
        let expected = shape_of(&rule, 0);
        let id = AppIdBlob::from_rule(&rule).unwrap();
        let mut storage = ConditionStorage::default();
        let mut conditions = storage.build_for_rule(&rule, rule.remote_addresses().first(), &id);
        let filter = FWPM_FILTER0 {
            layerKey: expected.layer,
            action: FWPM_ACTION0 {
                r#type: expected.action,
                ..Default::default()
            },
            numFilterConditions: u32::try_from(conditions.len()).unwrap(),
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: The exact array, storage and ID used to build this filter are all live.
        let listed = unsafe { FilterShape::of_listed(&filter) };
        assert_eq!(listed, expected);
    }
}

#[test]
fn only_a_block_on_an_application_asks_for_the_first_weight_range() {
    let on_application = |action| {
        Rule::builder("first", action, Direction::Outbound)
            .application_path(r"C:\apps\app.exe")
            .build()
            .expect("rule")
    };
    // A block on addresses leaves room for an allow rule on some of them.
    for rule in [
        tcp_https_block(Direction::Outbound),
        on_application(Action::Allow),
    ] {
        assert_eq!(weight_of(&rule).r#type, FWP_EMPTY);
    }
    let weight = weight_of(&on_application(Action::Block));
    assert_eq!(weight.r#type, FWP_UINT8);
    // SAFETY: FWP_UINT8 selects the inline range number.
    assert_eq!(unsafe { weight.Anonymous.uint8 }, 15);
}

#[test]
fn the_weight_in_use_says_whether_a_filter_goes_first() {
    for (mut weight, first) in [
        (0xF000_0000_0000_0000_u64, true),
        (u64::MAX, true),
        (0xEFFF_FFFF_FFFF_FFFF, false),
        (0x0FFF_FFFF_FFFF_FFFF, false),
    ] {
        let filter = FWPM_FILTER0 {
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &raw mut weight,
                },
            },
            ..Default::default()
        };
        // SAFETY: The weight outlives the filter, which has no conditions.
        assert_eq!(unsafe { FilterShape::of_listed(&filter) }.first, first);
    }
    // SAFETY: An empty weight points at nothing, and there are no conditions.
    let unknown = unsafe { FilterShape::of_listed(&FWPM_FILTER0::default()) };
    assert!(!unknown.first);
}

#[test]
fn missing_condition_array_is_drift_instead_of_an_unrestricted_filter() {
    let filter = FWPM_FILTER0 {
        numFilterConditions: 1,
        ..Default::default()
    };
    // SAFETY: The condition pointer is null, with no nested allocations.
    let listed = unsafe { FilterShape::of_listed(&filter) };
    assert_eq!(listed.conditions, [ListedCondition::Foreign]);
}
