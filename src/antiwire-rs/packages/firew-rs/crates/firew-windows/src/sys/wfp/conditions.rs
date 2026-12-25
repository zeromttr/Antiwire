//! Filter conditions and the native buffers they point into.

use std::ptr;

use firew_core::{Action, Error, ErrorKind, Rule};
use ipnet::IpNet;
use windows::core::HSTRING;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE, FWP_MATCH_EQUAL, FWP_MATCH_RANGE,
    FWP_MATCH_TYPE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16,
    FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};

use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;

use super::ERROR_SUCCESS;
use crate::accounts::account_list;

pub(super) struct AppIdBlob {
    blob: *mut FWP_BYTE_BLOB,
}

impl AppIdBlob {
    pub(super) fn from_rule(rule: &Rule) -> Result<Self, Error> {
        let Some(path) = rule.application_path() else {
            return Ok(Self {
                blob: ptr::null_mut(),
            });
        };
        Self::from_path(path).map_err(|status| {
            Error::new(
                ErrorKind::InvalidRule,
                format!("FwpmGetAppIdFromFileName0 status {status:#x}"),
            )
            .with_logical_key(rule.logical_key())
        })
    }

    /// The id WFP derives from `path`, or the failing status, such as when
    /// the file does not exist.
    fn from_path(path: &std::path::Path) -> Result<Self, u32> {
        let path_h = HSTRING::from(path.as_os_str().to_string_lossy().as_ref());
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: COM-style WFP allocation receives a valid output pointer;
        // ownership is retained in `AppIdBlob` and freed once on drop.
        let status = unsafe { FwpmGetAppIdFromFileName0(&path_h, &raw mut blob) };
        if status != ERROR_SUCCESS.0 {
            return Err(status);
        }
        if blob.is_null() {
            return Err(windows::Win32::Foundation::ERROR_INVALID_DATA.0);
        }
        Ok(Self { blob })
    }
}

/// # Safety
/// A non-null pointer must be a live WFP blob with its data allocation intact.
unsafe fn blob_bytes(ptr: *const FWP_BYTE_BLOB) -> Option<Vec<u8>> {
    // SAFETY: The owner keeps any non-null WFP blob alive through the copy.
    let blob = unsafe { ptr.as_ref() }?;
    let len = usize::try_from(blob.size).ok()?;
    if len == 0 || blob.data.is_null() || isize::try_from(len).is_err() {
        return None;
    }
    // SAFETY: FWP_BYTE_BLOB::size counts readable bytes in this live allocation.
    Some(unsafe { std::slice::from_raw_parts(blob.data, len) }.to_vec())
}

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.blob.is_null() {
            let mut memory = self.blob.cast();
            // SAFETY: `blob` came from `FwpmGetAppIdFromFileName0` and is freed
            // once through the matching WFP allocator.
            unsafe { FwpmFreeMemory0(&raw mut memory) };
        }
    }
}

/// The security descriptor `rule`'s account list describes, when it has one.
fn account_descriptor(rule: &Rule) -> Result<Option<Vec<u8>>, Error> {
    let Some(list) = account_list(rule) else {
        return Ok(None);
    };
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut size = 0;
    // SAFETY: ConvertStringSecurityDescriptorToSecurityDescriptorW borrows the
    // string and writes an allocation of `size` bytes to the live output slots.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(list),
            SDDL_REVISION_1,
            &raw mut descriptor,
            Some(&raw mut size),
        )
    }
    .map_err(|source| {
        Error::new(
            ErrorKind::InvalidRule,
            "Windows rejected the exempt account",
        )
        .with_logical_key(rule.logical_key())
        .with_source(source)
    })?;
    let blob = FWP_BYTE_BLOB {
        size,
        data: descriptor.0.cast(),
    };
    // SAFETY: The conversion's allocation holds `size` bytes and is freed below.
    let bytes = unsafe { blob_bytes(&raw const blob) };
    // SAFETY: The conversion allocates with LocalAlloc, and nothing else frees it.
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    Ok(bytes)
}

// At most one address, protocol, port, account list and application per filter.
const MAX_CONDITIONS: usize = 5;

/// Storage stays on the caller's stack until `FwpmFilterAdd0` returns.
#[derive(Default)]
pub(super) struct ConditionStorage {
    v4: FWP_V4_ADDR_AND_MASK,
    v6: FWP_V6_ADDR_AND_MASK,
    range: FWP_RANGE0,
    descriptor: Vec<u8>,
    accounts: FWP_BYTE_BLOB,
}

impl ConditionStorage {
    pub(super) fn build_for_rule(
        &mut self,
        rule: &Rule,
        remote: Option<&IpNet>,
        app_id: &AppIdBlob,
    ) -> Result<Vec<FWPM_FILTER_CONDITION0>, Error> {
        let mut conditions = Vec::with_capacity(MAX_CONDITIONS);
        for matcher in rule_conditions(rule, remote)? {
            conditions.push(match matcher {
                ListedCondition::RemoteV4 { addr, mask } => {
                    self.v4 = FWP_V4_ADDR_AND_MASK { addr, mask };
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V4_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &raw mut self.v4,
                        },
                    )
                }
                ListedCondition::RemoteV6 { addr, prefix } => {
                    self.v6 = FWP_V6_ADDR_AND_MASK {
                        addr,
                        prefixLength: prefix,
                    };
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &raw mut self.v6,
                        },
                    )
                }
                ListedCondition::Protocol(uint8) => condition(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 { uint8 },
                ),
                ListedCondition::RemotePort(uint16) => condition(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16 },
                ),
                ListedCondition::RemotePortRange(start, end) => {
                    let port = |uint16| FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16 },
                    };
                    self.range = FWP_RANGE0 {
                        valueLow: port(start),
                        valueHigh: port(end),
                    };
                    condition(
                        FWPM_CONDITION_IP_REMOTE_PORT,
                        FWP_RANGE_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            rangeValue: &raw mut self.range,
                        },
                    )
                }
                ListedCondition::Accounts(descriptor) => {
                    self.descriptor = descriptor;
                    self.accounts = FWP_BYTE_BLOB {
                        size: u32::try_from(self.descriptor.len())
                            .expect("a descriptor's size was a u32"),
                        data: self.descriptor.as_mut_ptr(),
                    };
                    condition(
                        FWPM_CONDITION_ALE_USER_ID,
                        FWP_SECURITY_DESCRIPTOR_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            sd: &raw mut self.accounts,
                        },
                    )
                }
                ListedCondition::AppId(_) | ListedCondition::Foreign => {
                    unreachable!("the application ID is not derived from the rule")
                }
            });
        }
        if !app_id.blob.is_null() {
            conditions.push(condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id.blob,
                },
            ));
        }
        Ok(conditions)
    }
}

fn condition(
    field_key: windows::core::GUID,
    value_type: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field_key,
        matchType: match_type_for(value_type),
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: value_type,
            Anonymous: value,
        },
    }
}

/// WFP accepts a range value only with `FWP_MATCH_RANGE`; every other value
/// this backend builds, including address masks, is an equality match.
pub(super) fn match_type_for(value_type: FWP_DATA_TYPE) -> FWP_MATCH_TYPE {
    if value_type == FWP_RANGE_TYPE {
        FWP_MATCH_RANGE
    } else {
        FWP_MATCH_EQUAL
    }
}

pub(super) fn map_filter_action(action: Action) -> FWP_ACTION_TYPE {
    match action {
        Action::Allow => FWP_ACTION_PERMIT,
        Action::Block | Action::Reject => FWP_ACTION_BLOCK,
    }
}

/// A filter condition as WFP lists it, reduced to the kinds this backend writes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ListedCondition {
    RemoteV4 {
        addr: u32,
        mask: u32,
    },
    RemoteV6 {
        addr: [u8; 16],
        prefix: u8,
    },
    Protocol(u8),
    RemotePort(u16),
    RemotePortRange(u16, u16),
    /// The descriptor of the accounts the filter applies to.
    Accounts(Vec<u8>),
    AppId(Vec<u8>),
    /// A field, match type, or value this backend never writes.
    Foreign,
}

/// What one filter enforces: its layer, its action, and its conditions in a
/// fixed order. The rule encoded in a filter's name is only a claim; this is
/// what WFP actually applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FilterShape {
    pub(super) layer: windows::core::GUID,
    pub(super) action: FWP_ACTION_TYPE,
    pub(super) conditions: Vec<ListedCondition>,
}

impl FilterShape {
    pub(super) fn new(
        layer: windows::core::GUID,
        action: FWP_ACTION_TYPE,
        mut conditions: Vec<ListedCondition>,
    ) -> Self {
        conditions.sort();
        Self {
            layer,
            action,
            conditions,
        }
    }

    /// Reads the shape of a filter WFP listed.
    ///
    /// # Safety
    ///
    /// `filter` must contain a live array of the indicated length when non-null,
    /// with all nested pointers valid for their tagged types.
    pub(super) unsafe fn of_listed(filter: &FWPM_FILTER0) -> Self {
        let conditions = match usize::try_from(filter.numFilterConditions) {
            Ok(0) => Vec::new(),
            Ok(count) if count <= MAX_CONDITIONS && !filter.filterCondition.is_null() => {
                // SAFETY: FWPM_FILTER0 owns this bounded array until its page is freed.
                unsafe { std::slice::from_raw_parts(filter.filterCondition, count) }
                    .iter()
                    // SAFETY: Each tagged value belongs to the same live page.
                    .map(|condition| unsafe { listed_condition(condition) })
                    .collect()
            }
            _ => vec![ListedCondition::Foreign],
        };
        Self::new(filter.layerKey, filter.action.r#type, conditions)
    }

    /// Drops the bytes of app-id conditions, for when the expected id cannot
    /// be computed because the application no longer exists at its path.
    pub(super) fn without_app_id_bytes(mut self) -> Self {
        for condition in &mut self.conditions {
            if let ListedCondition::AppId(bytes) = condition {
                bytes.clear();
            }
        }
        self.conditions.sort();
        self
    }
}

/// # Safety
///
/// `condition` must have a valid tagged union with live nested allocations.
unsafe fn listed_condition(condition: &FWPM_FILTER_CONDITION0) -> ListedCondition {
    let value = &condition.conditionValue;
    let data = &value.Anonymous;
    match (condition.fieldKey, condition.matchType, value.r#type) {
        (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK) => {
            // SAFETY: FWP_V4_ADDR_MASK selects the live IPv4 mask pointer.
            unsafe { data.v4AddrMask.as_ref() }.map_or(ListedCondition::Foreign, |m| {
                ListedCondition::RemoteV4 {
                    addr: m.addr,
                    mask: m.mask,
                }
            })
        }
        (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_UINT32) => {
            ListedCondition::RemoteV4 {
                // SAFETY: FWP_UINT32 selects the inline IPv4 address.
                addr: unsafe { data.uint32 },
                mask: u32::MAX,
            }
        }
        (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK) => {
            // SAFETY: FWP_V6_ADDR_MASK selects the live IPv6 mask pointer.
            unsafe { data.v6AddrMask.as_ref() }.map_or(ListedCondition::Foreign, |m| {
                ListedCondition::RemoteV6 {
                    addr: m.addr,
                    prefix: m.prefixLength,
                }
            })
        }
        (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_BYTE_ARRAY16_TYPE) => {
            // SAFETY: FWP_BYTE_ARRAY16_TYPE selects the live 16-byte address pointer.
            unsafe { data.byteArray16.as_ref() }.map_or(ListedCondition::Foreign, |m| {
                ListedCondition::RemoteV6 {
                    addr: m.byteArray16,
                    prefix: 128,
                }
            })
        }
        (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8) => {
            // SAFETY: FWP_UINT8 selects the inline protocol.
            ListedCondition::Protocol(unsafe { data.uint8 })
        }
        (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16) => {
            // SAFETY: FWP_UINT16 selects the inline port.
            ListedCondition::RemotePort(unsafe { data.uint16 })
        }
        (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_RANGE, FWP_RANGE_TYPE) => {
            // SAFETY: FWP_RANGE_TYPE selects the live range pointer.
            let Some(range) = (unsafe { data.rangeValue.as_ref() }) else {
                return ListedCondition::Foreign;
            };
            if range.valueLow.r#type != FWP_UINT16 || range.valueHigh.r#type != FWP_UINT16 {
                return ListedCondition::Foreign;
            }
            // SAFETY: Both endpoints are tagged as inline UINT16 values.
            let (start, end) = unsafe {
                (
                    range.valueLow.Anonymous.uint16,
                    range.valueHigh.Anonymous.uint16,
                )
            };
            ListedCondition::RemotePortRange(start, end)
        }
        (FWPM_CONDITION_ALE_USER_ID, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE) => {
            // SAFETY: FWP_SECURITY_DESCRIPTOR_TYPE selects the blob owned by this live page.
            unsafe { blob_bytes(data.sd) }
                .map_or(ListedCondition::Foreign, ListedCondition::Accounts)
        }
        (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE) => {
            // SAFETY: FWP_BYTE_BLOB_TYPE selects the blob owned by this live page.
            unsafe { blob_bytes(data.byteBlob) }
                .map_or(ListedCondition::Foreign, ListedCondition::AppId)
        }
        _ => ListedCondition::Foreign,
    }
}

/// Shared by installation and drift detection. Only the native write needs
/// pointers. The application ID is supplied separately by WFP.
///
/// # Errors
///
/// [`ErrorKind::InvalidRule`] when Windows does not accept the exempt account.
pub(super) fn rule_conditions(
    rule: &Rule,
    remote: Option<&IpNet>,
) -> Result<impl Iterator<Item = ListedCondition>, Error> {
    let address = remote.map(|net| match net {
        IpNet::V4(net) => ListedCondition::RemoteV4 {
            addr: net.network().into(),
            mask: net.netmask().into(),
        },
        IpNet::V6(net) => ListedCondition::RemoteV6 {
            addr: net.network().octets(),
            prefix: net.prefix_len(),
        },
    });
    let protocol = rule.protocol().number().map(ListedCondition::Protocol);
    let port = rule.remote_ports().first().map(|p| {
        if p.is_single() {
            ListedCondition::RemotePort(p.start())
        } else {
            ListedCondition::RemotePortRange(p.start(), p.end())
        }
    });
    let accounts = account_descriptor(rule)?.map(ListedCondition::Accounts);
    Ok([address, protocol, port, accounts].into_iter().flatten())
}

/// The application id WFP derives from `path`, or `None` when it cannot,
/// such as when the file no longer exists.
pub(super) fn app_id_bytes(path: &std::path::Path) -> Option<Vec<u8>> {
    let id = AppIdBlob::from_path(path).ok()?;
    // SAFETY: FwpmGetAppIdFromFileName0 owns the allocation until id drops.
    unsafe { blob_bytes(id.blob) }
}
