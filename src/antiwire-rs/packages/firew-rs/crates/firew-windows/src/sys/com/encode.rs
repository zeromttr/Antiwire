//! Writing logical rules onto `INetFw` rule objects.

use firew_core::{Action, AddressSetMode, Direction, Error, ErrorKind, Protocol, Rule};
use windows::core::{Interface, BSTR};
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwRule, INetFwRule3, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

use super::{com_enumeration_error, map_com_mutation_err, ComInetFwSession, SET_MODE_TOKEN};
use crate::accounts::account_list;

impl ComInetFwSession {
    /// Builds an `INetFw` rule object from a logical rule.
    pub(super) fn create_rule(
        &self,
        rule: &Rule,
        direction: Direction,
        native_name: &str,
        marker: &str,
        native_group: &str,
    ) -> Result<(), Error> {
        firew_sys::reject_unresolved_domains(rule)?;

        // SAFETY: CoCreateInstance runs on the session thread with no aggregation.
        let fw_rule: INetFwRule = unsafe {
            CoCreateInstance(
                &windows::Win32::NetworkManagement::WindowsFirewall::NetFwRule,
                None,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|e| Error::new(ErrorKind::Internal, format!("NetFwRule: {e}")))?;

        Self::apply_rule_properties(
            &fw_rule,
            rule,
            direction,
            native_name,
            marker,
            native_group,
            false,
        )?;
        // SAFETY: INetFwRules::Add receives a live rule from the same apartment.
        unsafe { self.rules.Add(&fw_rule) }
            .map_err(|e| map_com_mutation_err(&e, "Rules.Add", rule.logical_key()))
    }

    /// Applies all properties of `rule` onto an `INetFwRule` COM instance.
    ///
    /// Used both when constructing a new COM rule and when updating an existing
    /// owned COM rule in place so replacement never drops enforcement first.
    pub(super) fn apply_rule_properties(
        fw_rule: &INetFwRule,
        rule: &Rule,
        direction: Direction,
        native_name: &str,
        marker: &str,
        native_group: &str,
        updating: bool,
    ) -> Result<(), Error> {
        macro_rules! set {
            ($property:ident, $value:expr) => {{
                let value = $value;
                // SAFETY: INetFwRule setters borrow the value only during this call
                // on the apartment thread that owns fw_rule.
                unsafe { fw_rule.$property(value) }.map_err(|e| {
                    map_com_mutation_err(&e, stringify!($property), rule.logical_key())
                })?;
            }};
        }
        set!(SetName, &BSTR::from(native_name));
        let label = rule.label().unwrap_or("firew-rs managed rule");
        let description = if rule.address_set_mode() == AddressSetMode::Set {
            format!("{marker} {SET_MODE_TOKEN} {label}")
        } else {
            format!("{marker} {label}")
        };
        set!(SetDescription, &BSTR::from(description.as_str()));
        set!(SetEnabled, VARIANT_TRUE);
        set!(SetAction, map_action(rule.action()));
        set!(SetDirection, map_direction(direction));
        set!(SetProfiles, NET_FW_PROFILE2_ALL.0);

        // INetFwRule::put_LocalPorts and put_RemotePorts require an existing
        // protocol. Only an update can have old port restrictions to clear.
        if updating
            && rule.remote_ports().is_empty()
            && !super::is_wildcard(&property!(fw_rule, RemotePorts)?.to_string())
        {
            set!(SetRemotePorts, &BSTR::from("*"));
        }
        if updating
            && rule.local_ports().is_empty()
            && !super::is_wildcard(&property!(fw_rule, LocalPorts)?.to_string())
        {
            set!(SetLocalPorts, &BSTR::from("*"));
        }

        set!(SetProtocol, map_protocol(rule.protocol()));
        set!(SetGrouping, &BSTR::from(native_group));

        set!(SetRemoteAddresses, &addresses(rule.remote_addresses()));
        set!(SetLocalAddresses, &addresses(rule.local_addresses()));
        if !rule.remote_ports().is_empty() {
            set!(SetRemotePorts, &BSTR::from(join_ports(rule.remote_ports())));
        }

        if !rule.local_ports().is_empty() {
            set!(SetLocalPorts, &BSTR::from(join_ports(rule.local_ports())));
        }

        let app_str = rule
            .application_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        set!(SetApplicationName, &BSTR::from(app_str.as_str()));

        apply_rule3_properties(fw_rule, rule, updating)
    }
}

/// Writes the package SID and the account list, which only `INetFwRule3` has.
/// An update also clears the ones the rule no longer has.
fn apply_rule3_properties(fw_rule: &INetFwRule, rule: &Rule, updating: bool) -> Result<(), Error> {
    let package_sid = rule.package_sid().unwrap_or_default();
    let accounts = account_list(rule).unwrap_or_default();
    let needed = !package_sid.is_empty() || !accounts.is_empty();
    if !needed && !updating {
        return Ok(());
    }
    let fw_rule3: INetFwRule3 = match fw_rule.cast() {
        Ok(fw_rule3) => fw_rule3,
        Err(_) if !needed => return Ok(()),
        Err(source) => {
            return Err(Error::new(
                ErrorKind::UnsupportedMatcher,
                "INetFwRule3 is unavailable for the package SID and account matchers",
            )
            .with_logical_key(rule.logical_key())
            .with_source(source));
        }
    };
    if property!(fw_rule3, LocalAppPackageId)? != package_sid {
        // SAFETY: INetFwRule3::SetLocalAppPackageId borrows the SID in this apartment.
        unsafe { fw_rule3.SetLocalAppPackageId(&BSTR::from(package_sid)) }
            .map_err(|e| map_com_mutation_err(&e, "SetLocalAppPackageId", rule.logical_key()))?;
    }
    if property!(fw_rule3, LocalUserAuthorizedList)? != accounts {
        // SAFETY: INetFwRule3::SetLocalUserAuthorizedList borrows the list in this apartment.
        unsafe { fw_rule3.SetLocalUserAuthorizedList(&BSTR::from(accounts)) }.map_err(|e| {
            map_com_mutation_err(&e, "SetLocalUserAuthorizedList", rule.logical_key())
        })?;
    }
    Ok(())
}

fn map_action(action: Action) -> windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION {
    match action {
        Action::Allow => NET_FW_ACTION_ALLOW,
        Action::Block | Action::Reject => NET_FW_ACTION_BLOCK,
    }
}

fn map_direction(
    direction: Direction,
) -> windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIRECTION {
    match direction {
        Direction::Inbound => NET_FW_RULE_DIR_IN,
        Direction::Outbound => NET_FW_RULE_DIR_OUT,
        Direction::Both => unreachable!("both directions are split before COM conversion"),
    }
}

/// IANA protocol number, or `NET_FW_IP_PROTOCOL_ANY` for any protocol.
fn map_protocol(protocol: Protocol) -> i32 {
    protocol
        .number()
        .map_or(NET_FW_IP_PROTOCOL_ANY.0, i32::from)
}

fn addresses(values: &[ipnet::IpNet]) -> BSTR {
    if values.is_empty() {
        return BSTR::from("*");
    }
    BSTR::from(
        values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn join_ports(ports: &[firew_core::PortRange]) -> String {
    ports
        .iter()
        .map(|port| {
            if port.is_single() {
                port.start().to_string()
            } else {
                format!("{}-{}", port.start(), port.end())
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
