//! The data behind system attribution: the wire signatures every profile
//! shares, each OS's allowlist of service owners, and the profiles built from
//! them.

use netmetrics_core::Protocol;

use super::{
    AddrScope, Impersonation, OwnerKind, ServiceOwner, Signature, SystemProfile, SystemService as S,
};

/// The service host running the Windows DNS Client, which resolves names for
/// other processes.
#[cfg(any(test, target_os = "windows"))]
pub(super) const DNS_CLIENT: OwnerKind = OwnerKind::SvchostService("Dnscache");

const UDP: Option<Protocol> = Some(Protocol::Udp);
const EITHER: Option<Protocol> = None;

const fn server(
    service: S,
    protocol: Option<Protocol>,
    port: u16,
    signal: Impersonation,
) -> Signature {
    signature(service, protocol, port, 0, AddrScope::Any, Some(signal))
}

const fn signature(
    service: S,
    protocol: Option<Protocol>,
    local_port: u16,
    remote_port: u16,
    remote_scope: AddrScope,
    impersonation: Option<Impersonation>,
) -> Signature {
    Signature {
        service,
        protocol,
        local_port,
        remote_port,
        remote_scope,
        impersonation,
    }
}

const fn owner(service: S, kind: OwnerKind) -> ServiceOwner {
    ServiceOwner { service, kind }
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const fn binary(service: S, name: &'static str, dirs: &'static [&'static str]) -> ServiceOwner {
    owner(service, OwnerKind::DirBoundName { name, dirs })
}

/// Wire signatures shared by all three profiles. Matching is first-hit: every
/// server-role entry precedes its client entry, so server-shaped flows never
/// reach the client shape. Client entries therefore leave the impersonation
/// signal empty; only server entries signal.
static SIGNATURES: &[Signature] = &[
    // DHCPv4 server role (e.g. ICS): always an alert.
    server(S::DhcpV4Server, UDP, 67, Impersonation::Alert),
    // DHCPv4 client: fixed source port, broadcast discovery or unicast renewal.
    signature(S::DhcpV4Client, UDP, 68, 67, AddrScope::Any, None),
    server(S::DhcpV6Server, UDP, 547, Impersonation::Alert),
    signature(S::DhcpV6Client, UDP, 546, 547, AddrScope::Any, None),
    // NTP server role. Counted, not alerted: source port 123 is also the
    // Windows client default, so a bound port cannot distinguish server
    // impersonation from an ordinary client.
    server(S::Ntp, UDP, 123, Impersonation::Watch),
    signature(S::Ntp, UDP, 0, 123, AddrScope::Any, None),
    // System DNS server role.
    server(S::SystemDns, EITHER, 53, Impersonation::Alert),
    signature(S::SystemDns, EITHER, 0, 53, AddrScope::Any, None),
    // Link-local discovery, server role first: a responder answering from the
    // service port is the same signature family as the query. Watch tier:
    // legitimate desktop listeners exist. Server entries match any peer, so
    // a known rogue answering unicast still signals.
    server(S::Mdns, UDP, 5353, Impersonation::Watch),
    signature(S::Mdns, UDP, 0, 5353, AddrScope::MulticastOrLoopback, None),
    server(S::Llmnr, UDP, 5355, Impersonation::Watch),
    signature(S::Llmnr, UDP, 0, 5355, AddrScope::MulticastOrLoopback, None),
    server(S::Ssdp, UDP, 1900, Impersonation::Watch),
    signature(S::Ssdp, UDP, 0, 1900, AddrScope::MulticastOrLoopback, None),
    server(S::WsDiscovery, UDP, 3702, Impersonation::Watch),
    signature(
        S::WsDiscovery,
        UDP,
        0,
        3702,
        AddrScope::MulticastOrLoopback,
        None,
    ),
    // NetBIOS-NS: the Windows stack is kernel-resident; a user-mode responder
    // still alerts.
    server(S::NetBiosNs, UDP, 137, Impersonation::Alert),
    signature(S::NetBiosNs, UDP, 0, 137, AddrScope::Any, None),
];

#[cfg(any(test, target_os = "windows"))]
static WINDOWS_ALLOWLIST: &[ServiceOwner] = &[
    owner(S::DhcpV4Client, OwnerKind::SvchostService("Dhcp")),
    owner(S::DhcpV6Client, OwnerKind::SvchostService("Dhcp")),
    owner(S::DhcpV4Server, OwnerKind::SvchostService("SharedAccess")),
    owner(S::DhcpV6Server, OwnerKind::SvchostService("SharedAccess")),
    owner(S::Ntp, OwnerKind::SvchostService("W32Time")),
    owner(S::SystemDns, DNS_CLIENT),
    owner(S::SystemDns, OwnerKind::SvchostService("SharedAccess")),
    owner(S::SystemDns, OwnerKind::SystemBinary("dns.exe")),
    owner(S::Mdns, DNS_CLIENT),
    owner(S::Mdns, OwnerKind::SystemBinary("mDNSResponder.exe")),
    owner(S::Llmnr, DNS_CLIENT),
    owner(S::Ssdp, OwnerKind::SvchostService("SSDPSRV")),
    owner(S::WsDiscovery, OwnerKind::SvchostService("fdPHost")),
    owner(S::NetBiosNs, OwnerKind::SvchostService("lmhsvc")),
];

#[cfg(any(test, target_os = "linux"))]
static LINUX_ALLOWLIST: &[ServiceOwner] = &[
    binary(S::DhcpV4Client, "dhclient", &["/usr/sbin/", "/sbin/"]),
    binary(S::DhcpV6Client, "dhclient", &["/usr/sbin/", "/sbin/"]),
    binary(S::DhcpV4Client, "NetworkManager", &["/usr/sbin/"]),
    binary(S::DhcpV6Client, "NetworkManager", &["/usr/sbin/"]),
    binary(
        S::DhcpV4Client,
        "systemd-networkd",
        &["/usr/lib/systemd/", "/lib/systemd/"],
    ),
    binary(
        S::DhcpV6Client,
        "systemd-networkd",
        &["/usr/lib/systemd/", "/lib/systemd/"],
    ),
    binary(S::DhcpV4Server, "dhcpd", &["/usr/sbin/"]),
    binary(
        S::Ntp,
        "systemd-timesyncd",
        &["/usr/lib/systemd/", "/lib/systemd/"],
    ),
    binary(S::Ntp, "chronyd", &["/usr/sbin/"]),
    binary(S::Ntp, "ntpd", &["/usr/sbin/"]),
    binary(
        S::SystemDns,
        "systemd-resolved",
        &["/usr/lib/systemd/", "/lib/systemd/"],
    ),
    binary(S::Mdns, "avahi-daemon", &["/usr/sbin/"]),
    binary(
        S::Llmnr,
        "systemd-resolved",
        &["/usr/lib/systemd/", "/lib/systemd/"],
    ),
    binary(S::NetBiosNs, "nmbd", &["/usr/sbin/"]),
];

#[cfg(any(test, target_os = "macos"))]
static MACOS_ALLOWLIST: &[ServiceOwner] = &[
    binary(S::DhcpV4Client, "configd", &["/usr/libexec/"]),
    binary(S::DhcpV6Client, "configd", &["/usr/libexec/"]),
    binary(S::DhcpV4Server, "bootpd", &["/usr/libexec/"]),
    binary(S::Ntp, "ntpd", &["/usr/sbin/"]),
    binary(S::Ntp, "timed", &["/usr/libexec/"]),
    binary(S::SystemDns, "mDNSResponder", &["/usr/sbin/"]),
    binary(S::Mdns, "mDNSResponder", &["/usr/sbin/"]),
    binary(S::NetBiosNs, "netbiosd", &["/usr/sbin/"]),
];

#[cfg(any(test, target_os = "windows"))]
pub(super) static WINDOWS_PROFILE: SystemProfile = SystemProfile {
    case_insensitive: true,
    signatures: SIGNATURES,
    allowlist: WINDOWS_ALLOWLIST,
};
#[cfg(any(test, target_os = "linux"))]
pub(super) static LINUX_PROFILE: SystemProfile = SystemProfile {
    case_insensitive: false,
    signatures: SIGNATURES,
    allowlist: LINUX_ALLOWLIST,
};
#[cfg(any(test, target_os = "macos"))]
pub(super) static MACOS_PROFILE: SystemProfile = SystemProfile {
    case_insensitive: false,
    signatures: SIGNATURES,
    allowlist: MACOS_ALLOWLIST,
};
#[cfg(any(
    test,
    not(any(target_os = "windows", target_os = "linux", target_os = "macos"))
))]
static EMPTY_ALLOWLIST: &[ServiceOwner] = &[];
/// Fallback for targets without a dedicated profile: signatures still match
/// (wire shapes are OS-agnostic), but nothing verifies, so nothing folds on a
/// verified basis and every non-allowlisted owner keeps its identity.
#[cfg(any(
    test,
    not(any(target_os = "windows", target_os = "linux", target_os = "macos"))
))]
pub(super) static FALLBACK_PROFILE: SystemProfile = SystemProfile {
    case_insensitive: false,
    signatures: SIGNATURES,
    allowlist: EMPTY_ALLOWLIST,
};
