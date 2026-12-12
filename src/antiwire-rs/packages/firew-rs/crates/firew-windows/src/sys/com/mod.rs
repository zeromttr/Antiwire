//! `INetFw` COM FFI. Call only from the dedicated `INetFw` worker thread.

use std::collections::HashMap;

use firew_core::{cartesian_exceeds_limits, Direction, Error, ErrorKind, Rule, RuleKey};
use firew_sys::{ManagedMarker, ManagedNamespace};
use windows::core::{Interface, BSTR, HRESULT};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, E_ACCESSDENIED, E_INVALIDARG,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, INetFwRule, INetFwRules};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;

use crate::naming::native_display_name;

// INetFwRule and INetFwRule3 property getters have no input buffers.
macro_rules! property {
    ($rule:ident, $getter:ident) => {{
        // SAFETY: The enumerator keeps the rule alive in its apartment. Getters
        // return owned strings or scalars, and errors propagate before use.
        unsafe { $rule.$getter() }.map_err(com_enumeration_error)
    }};
}

mod decode;
mod encode;
#[cfg(test)]
mod tests;

use decode::decode_rule;

const SET_MODE_TOKEN: &str = "[set]";

fn is_wildcard(value: &str) -> bool {
    value.is_empty() || value == "*"
}

struct ComApartment;

impl Drop for ComApartment {
    fn drop(&mut self) {
        // SAFETY: `ComApartment` is created only after successful initialization
        // on this worker thread and is dropped on that same thread.
        unsafe { CoUninitialize() };
    }
}

/// COM session owning the `INetFw` rules collection.
pub(crate) struct ComInetFwSession {
    rules: INetFwRules,
    _apartment: ComApartment,
}

/// Managed rows recovered from native state, plus rows that drifted.
pub(crate) struct EnumeratedRules {
    pub(crate) rows: Vec<InetFwNativeRow>,
    /// Names of rules in our group whose ownership marker or attributes drifted.
    pub(crate) drifted: Vec<String>,
    /// Native rule names of drifted rows whose logical key is still known from their marker.
    pub(crate) drifted_by_key: HashMap<RuleKey, Vec<String>>,
}

pub(crate) struct InetFwNativeRow {
    pub(crate) marker: ManagedMarker,
    pub(crate) name: String,
    pub(crate) rule: Rule,
}

impl ComInetFwSession {
    /// Initializes COM and opens the `INetFw` rules collection.
    pub(crate) fn open() -> Result<Self, Error> {
        // SAFETY: CoInitializeEx reserves the first argument. The guard balances even S_FALSE on this worker.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .map_err(|source| {
                Error::new(
                    ErrorKind::BackendUnavailable,
                    "failed to initialize the COM apartment",
                )
                .with_source(source)
            })?;
        let apartment = ComApartment;
        // SAFETY: CoCreateInstance runs in the initialized apartment without aggregation.
        let policy: INetFwPolicy2 = unsafe {
            CoCreateInstance(
                &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
                None,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|e| {
            Error::new(
                ErrorKind::BackendUnavailable,
                format!("CoCreateInstance: {e}"),
            )
        })?;
        // SAFETY: INetFwPolicy2::Rules returns an owned interface in this apartment.
        let rules = unsafe { policy.Rules() }
            .map_err(|e| Error::new(ErrorKind::BackendUnavailable, format!("Rules(): {e}")))?;
        Ok(Self {
            rules,
            _apartment: apartment,
        })
    }

    /// `INetFwRules::Item` documents only `ERROR_FILE_NOT_FOUND` as absence.
    /// `INetFwRules::Add` can overwrite an existing identifier, so an uncertain
    /// lookup must never authorize an insert.
    fn lookup(&self, name: &BSTR, key: &RuleKey) -> Result<Option<INetFwRule>, Error> {
        // SAFETY: INetFwRules::Item borrows the name on the session thread.
        let result = unsafe { self.rules.Item(name) };
        item_result(result, key)
    }

    /// Adds a new row or updates one already owned by this group.
    pub(crate) fn write_rule(
        &self,
        rule: &Rule,
        direction: Direction,
        native_name: &str,
        marker: &str,
        native_group: &str,
        replace: bool,
    ) -> Result<(), Error> {
        let key = rule.logical_key();
        let Some(existing) = self.lookup(&BSTR::from(native_name), key)? else {
            return self.create_rule(rule, direction, native_name, marker, native_group);
        };
        // SAFETY: INetFwRule::Grouping reads an owned string in the current apartment.
        let group = unsafe { existing.Grouping() }
            .map_err(|e| map_com_mutation_err(&e, "Rule.Grouping", key))?;
        if !replace || group != native_group {
            return Err(firew_sys::duplicate_rule(key));
        }
        Self::apply_rule_properties(
            &existing,
            rule,
            direction,
            native_name,
            marker,
            native_group,
            true,
        )
    }

    /// Removes a rule by its display name after verifying that it belongs to `expected_group`.
    pub(crate) fn remove_rule(
        &self,
        display_name: &str,
        expected_group: &str,
        logical_key: &RuleKey,
    ) -> Result<(), Error> {
        let bstr_name = BSTR::from(display_name);
        let bstr_group = BSTR::from(expected_group);

        // SAFETY: INetFwRules::Item borrows the name on the session thread.
        match unsafe { self.rules.Item(&bstr_name) } {
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(()),
            Err(_) => {
                // Duplicate or legacy names may require an enumeration.
                if !self.visit_group(&bstr_group, |_, name| Ok(name == bstr_name))? {
                    return Ok(());
                }
            }
            Ok(existing) => {
                // SAFETY: INetFwRule::Grouping uses the live interface in its apartment.
                let group = unsafe { existing.Grouping() }
                    .map_err(|e| map_com_mutation_err(&e, "Rule.Grouping", logical_key))?;
                if group != bstr_group {
                    return Ok(());
                }
            }
        }
        self.remove_verified_rule(display_name, logical_key)
    }

    /// Removes a rule whose group ownership was already verified during enumeration.
    pub(crate) fn remove_verified_rule(
        &self,
        display_name: &str,
        logical_key: &RuleKey,
    ) -> Result<(), Error> {
        let bstr_name = BSTR::from(display_name);

        // SAFETY: INetFwRules::Remove borrows the verified name on the session thread.
        match unsafe { self.rules.Remove(&bstr_name) } {
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(()),
            result => result.map_err(|e| map_com_mutation_err(&e, "Rules.Remove", logical_key)),
        }
    }

    /// Stops at the first matching visit. Ownership is checked before reading the name.
    fn visit_group(
        &self,
        group: &BSTR,
        mut visit: impl FnMut(&INetFwRule, BSTR) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        // SAFETY: INetFwRules::get__NewEnum runs on the collection's apartment thread.
        let unknown = unsafe { self.rules._NewEnum() }.map_err(com_enumeration_error)?;
        let enumerator: IEnumVARIANT = unknown.cast().map_err(com_enumeration_error)?;
        loop {
            let mut values = [VARIANT::default()];
            let mut fetched = 0;
            // SAFETY: IEnumVARIANT::Next receives one initialized variant and a live count.
            unsafe { enumerator.Next(&mut values, &raw mut fetched) }
                .ok()
                .map_err(com_enumeration_error)?;
            if fetched == 0 {
                return Ok(false);
            }
            let dispatch = IDispatch::try_from(&values[0]).map_err(com_enumeration_error)?;
            let native: INetFwRule = dispatch.cast().map_err(com_enumeration_error)?;
            if property!(native, Grouping)? != *group {
                continue;
            }
            let name = property!(native, Name)?;
            if visit(&native, name)? {
                return Ok(true);
            }
        }
    }

    pub(crate) fn enumerate(
        &self,
        namespace: &ManagedNamespace,
        native_group: &str,
    ) -> Result<EnumeratedRules, Error> {
        let mut rows = Vec::new();
        let mut drifted = Vec::new();
        let mut drifted_by_key: HashMap<RuleKey, Vec<String>> = HashMap::new();
        self.visit_group(&BSTR::from(native_group), |native, name| {
            let mut name = name.to_string();
            let description = property!(native, Description)?.to_string();
            let Ok(marker) = ManagedMarker::parse(&description, namespace)
                .or_else(|_| ManagedMarker::parse(&name, namespace))
            else {
                drifted.push(name);
                return Ok(false);
            };

            // Deliberately migrate legacy names in place while holding the
            // group-verified COM object so future removals never use bare names.
            let canonical_name =
                native_display_name(namespace, &marker.key, marker.part, marker.total);
            // SAFETY: INetFwRule::SetName borrows the new name for this call only.
            if name != canonical_name
                && unsafe { native.SetName(&BSTR::from(canonical_name.as_str())) }.is_ok()
            {
                name = canonical_name;
            }

            let Ok(rule) = decode_rule(native, &description, &marker.key) else {
                drifted_by_key
                    .entry(marker.key)
                    .or_default()
                    .push(name.clone());
                drifted.push(name);
                return Ok(false);
            };
            rows.push(InetFwNativeRow { marker, name, rule });
            Ok(false)
        })?;
        Ok(EnumeratedRules {
            rows,
            drifted,
            drifted_by_key,
        })
    }
}

fn item_result<T>(result: windows::core::Result<T>, key: &RuleKey) -> Result<Option<T>, Error> {
    match result {
        Ok(item) => Ok(Some(item)),
        Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
        Err(error) => Err(map_com_mutation_err(&error, "Rules.Item", key)),
    }
}

const HRESULT_RPC_S_INVALID_BOUND: HRESULT = HRESULT(0x8007_06C6_u32.cast_signed());

fn map_com_mutation_err(err: &windows::core::Error, op: &str, logical_key: &RuleKey) -> Error {
    let code = err.code();
    let kind = if code == E_ACCESSDENIED || code == ERROR_ACCESS_DENIED.to_hresult() {
        ErrorKind::PermissionDenied
    } else if code == HRESULT_RPC_S_INVALID_BOUND {
        ErrorKind::LimitExceeded
    } else if code == E_INVALIDARG {
        ErrorKind::InvalidRule
    } else {
        ErrorKind::Internal
    };
    Error::new(kind, format!("{op}: {err}"))
        .with_logical_key(logical_key)
        .with_source(err.clone())
}

pub(crate) fn description_has_set_token(description: &str) -> bool {
    description.split_whitespace().nth(1) == Some(SET_MODE_TOKEN)
}

pub(crate) fn needs_set_mode(
    explicit_set: bool,
    direction: Direction,
    remote_len: usize,
    local_len: usize,
    remote_ports_len: usize,
    local_ports_len: usize,
) -> bool {
    remote_len != 0
        && (explicit_set
            || cartesian_exceeds_limits(
                direction,
                remote_len,
                local_len,
                remote_ports_len,
                local_ports_len,
            ))
}

fn com_enumeration_error(source: windows::core::Error) -> Error {
    Error::new(
        ErrorKind::CorruptNativeState,
        "failed to enumerate or decode managed INetFw state",
    )
    .with_source(source)
}
