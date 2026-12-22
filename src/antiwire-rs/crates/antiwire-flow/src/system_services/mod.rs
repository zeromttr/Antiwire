//! Attribution of OS-originated ("system") network requests.
//!
//! Some traffic belongs to the operating system rather than any one program: DHCP renewals,
//! NTP sync, multicast discovery, and the system resolver. The services that send it are
//! processes with names of their own, which would spread the system's traffic over many
//! applications.
//!
//! This module folds a flow into the canonical `System` application identity when its wire
//! shape is one of the curated signatures below and its owner is verified as the OS
//! component that serves that role. Two rules keep the bucket honest:
//!
//! 1. A resolvable, non-allowlisted owner is never replaced. The flow keeps its real
//!    application; at most an impersonation signal is raised.
//! 2. A flow nothing names an owner for is never folded. A wire shape alone names no
//!    application, so the flow stays unknown. It is filed under a no-owner row of its
//!    protocol ([`SystemProfile::unowned_protocol`]), which says what the traffic is and
//!    still names no application.
//!
//! Wire signatures are shared across operating systems; only the owner allowlist differs per
//! OS, because services live in different places but speak the same protocols.
//!
//! Unicast replies to multicast discovery (a peer answering mDNS/LLMNR/SSDP directly) do not
//! match a client signature: the remote scope must be multicast or loopback. Tunneling data
//! through a discovery port to a unicast peer stays attributable.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use moka::sync::Cache;
use netmetrics_core::{FlowKey, Protocol};

use antiwire_tuning::{IMPERSONATION_ALERT_CACHE_CAP, IMPERSONATION_ALERT_TTL_SECS};

use crate::process_resolver::ResolvedIdentity;
#[cfg(any(test, target_os = "windows"))]
use crate::process_resolver::is_system_host_binary;

mod tables;

/// Canonical `System` application identity. The path is synthetic (see
/// `process_resolver`), so it neither raises new-application alerts nor joins
/// any real program's row.
pub(crate) const SYSTEM_APP_PATH: &str = "System";
pub(crate) const SYSTEM_APP_NAME: &str = "system";

/// Returns true for the canonical `System` identity the classifier folds to.
pub(crate) fn is_system_identity(app_path: &str, app_name: &str) -> bool {
    app_path.eq_ignore_ascii_case(SYSTEM_APP_PATH) && app_name.eq_ignore_ascii_case(SYSTEM_APP_NAME)
}

/// A host, as far as telling its DNS resolver from other processes goes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ResolverHost {
    #[cfg(any(test, windows))]
    Windows,
    #[cfg(any(test, target_os = "macos"))]
    Macos,
    #[cfg(target_os = "linux")]
    Linux,
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    Other,
}

impl ResolverHost {
    #[cfg(windows)]
    pub(crate) const CURRENT: Self = Self::Windows;
    #[cfg(target_os = "macos")]
    pub(crate) const CURRENT: Self = Self::Macos;
    #[cfg(target_os = "linux")]
    pub(crate) const CURRENT: Self = Self::Linux;
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    pub(crate) const CURRENT: Self = Self::Other;
}

/// Whether `owner` is, or may be, `host`'s DNS resolver, which sends queries
/// for the processes that ask it: on Windows and macOS a `SystemDns` owner of
/// the host's allowlist (the DNS Client, `dns.exe` and Internet Connection
/// Sharing on Windows, `mDNSResponder` on macOS), and on Linux a system
/// resolver as netmet knows one (`netmetrics::is_system_resolver`).
///
/// The set is closed, and the resolvers a user runs are not in it: a
/// forwarder such as `dnsmasq` or Pi-hole outside a system directory, Acrylic,
/// or `tailscaled` counts as any other process. A block it sends for a caller
/// is then filed under the forwarder, not the caller. Telling those apart by
/// the port-53 listener they hold would need the socket table, which the block
/// recorder does not read.
pub(crate) fn is_dns_resolver(host: ResolverHost, owner: &ResolvedIdentity) -> bool {
    let path = owner.path.as_str();
    match host {
        #[cfg(any(test, windows))]
        // A service host whose services are not known yet (the SCM lookup
        // failed) may be the DNS Client's, so it counts as one.
        ResolverHost::Windows => {
            windows().allows(SystemService::SystemDns, path, &owner.name)
                || is_system_host_binary(path, "svchost.exe")
        }
        #[cfg(any(test, target_os = "macos"))]
        ResolverHost::Macos => macos().allows(SystemService::SystemDns, path, &owner.name),
        #[cfg(target_os = "linux")]
        ResolverHost::Linux => netmetrics::is_system_resolver(path),
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        ResolverHost::Other => false,
    }
}

/// Whether `owner` is the service host running the Windows DNS Client
/// (`Dnscache`), which resolves names for other processes, as the allowlist
/// names it ([`tables::DNS_CLIENT`]).
#[cfg(any(test, windows))]
pub(crate) fn hosts_dns_client(owner: &ResolvedIdentity) -> bool {
    tables::DNS_CLIENT.matches(windows(), &owner.path, &owner.name)
}

/// Well-known service roles recognized by the classifier.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum SystemService {
    DhcpV4Client,
    DhcpV4Server,
    DhcpV6Client,
    DhcpV6Server,
    Ntp,
    SystemDns,
    Mdns,
    Llmnr,
    Ssdp,
    WsDiscovery,
    NetBiosNs,
}

impl SystemService {
    /// Short human label used in alerts and diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DhcpV4Client => "DHCPv4 client",
            Self::DhcpV4Server => "DHCPv4 server",
            Self::DhcpV6Client => "DHCPv6 client",
            Self::DhcpV6Server => "DHCPv6 server",
            Self::Ntp => "NTP",
            Self::SystemDns => "system DNS",
            Self::Mdns => "mDNS",
            Self::Llmnr => "LLMNR",
            Self::Ssdp => "SSDP",
            Self::WsDiscovery => "WS-Discovery",
            Self::NetBiosNs => "NetBIOS-NS",
        }
    }
}

/// What a non-allowlisted owner in the server role produces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Impersonation {
    /// Privileged or takeover-capable role: publish an alert.
    Alert,
    /// Link-local discovery role: count only, so legitimate desktop listeners
    /// (media players, cast senders) do not raise alerts.
    Watch,
}

/// Classifier outcome for one flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SystemVerdict {
    /// No signature matched, or the evidence does not support folding.
    NoMatch,
    /// Attribute the flow to the canonical `System` application: its owner is an
    /// allowlisted OS component.
    FoldSystem { service: SystemService },
    /// Keep the resolved owner, but record the impersonation signal.
    KeepOwner {
        service: SystemService,
        impersonation: Impersonation,
    },
}

/// Owner evidence available at classification time.
///
/// The daemon's own PID is excluded by the caller before classifying (it always
/// resolves normally), so no variant is needed for it here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnerEvidence<'a> {
    /// A PID was observed but resolution produced no real executable
    /// (empty path or a synthetic placeholder).
    Unresolved,
    /// Owner resolved to a real executable identity.
    Known { path: &'a str, name: &'a str },
}

impl<'a> OwnerEvidence<'a> {
    /// Evidence for a resolved identity. An empty path or a synthetic
    /// placeholder carries no executable to verify against the allowlist, so it
    /// can neither fold nor impersonate.
    pub(crate) fn from_identity(path: &'a str, name: &'a str) -> Self {
        if path.is_empty() || crate::process_resolver::is_synthetic_path(path) {
            Self::Unresolved
        } else {
            Self::Known { path, name }
        }
    }
}

/// Remote-address constraint for a signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddrScope {
    /// Any address, including broadcast and unicast.
    Any,
    /// Multicast or loopback only. Unicast peers never match, so data tunneled
    /// through a discovery port to a unicast address stays attributable.
    MulticastOrLoopback,
}

impl AddrScope {
    fn allows(self, addr: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::MulticastOrLoopback => addr.is_multicast() || addr.is_loopback(),
        }
    }
}

/// One oriented wire signature.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Signature {
    service: SystemService,
    /// `None` matches either transport (used for DNS, which runs over both).
    protocol: Option<Protocol>,
    /// `0` matches any port.
    local_port: u16,
    /// `0` matches any port.
    remote_port: u16,
    remote_scope: AddrScope,
    /// Signal for a non-allowlisted owner of this shape. Set on the entries
    /// where the host acts as the server for the service, which fix the
    /// local port, and on no others.
    impersonation: Option<Impersonation>,
}

impl Signature {
    fn matches(self, key: &FlowKey) -> bool {
        // Port zero on the wire is degenerate data, never a real bind.
        if key.local_port == 0 || key.remote_port == 0 {
            return false;
        }
        if self
            .protocol
            .is_some_and(|protocol| protocol != key.protocol)
        {
            return false;
        }
        if self.local_port != 0 && self.local_port != key.local_port {
            return false;
        }
        if self.remote_port != 0 && self.remote_port != key.remote_port {
            return false;
        }
        self.remote_scope.allows(key.remote_addr)
    }
}

/// How an owner is proven to be an OS component.
#[derive(Clone, Copy, Debug)]
enum OwnerKind {
    /// Executable filename that must live directly under one of the directories.
    /// A same-named binary anywhere else (temp, profile, downloads) never matches.
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    DirBoundName {
        name: &'static str,
        dirs: &'static [&'static str],
    },
    /// Windows executable that must be the image directly in the system directory,
    /// `<SystemRoot>\System32` or `<SystemRoot>\SysWOW64`, wherever Windows is
    /// installed. A same-named binary anywhere else never matches.
    #[cfg(any(test, target_os = "windows"))]
    SystemBinary(&'static str),
    /// Windows service-host identity: the disambiguated `path::{label}` form produced by
    /// SCM enumeration, so the tag names a real hosted service rather than a filename.
    #[cfg(any(test, target_os = "windows"))]
    SvchostService(&'static str),
}

/// One allowlist rule binding an OS component to the service it may serve.
#[derive(Clone, Copy, Debug)]
struct ServiceOwner {
    service: SystemService,
    kind: OwnerKind,
}

/// The classifier input: wire signatures shared across systems plus the
/// per-OS component allowlist.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SystemProfile {
    /// Case-insensitive path comparison (Windows profile). A property of the
    /// profile being evaluated, never of the build host, so cross-OS unit
    /// tests are deterministic everywhere.
    case_insensitive: bool,
    signatures: &'static [Signature],
    allowlist: &'static [ServiceOwner],
}

impl SystemProfile {
    /// Signatures matching this flow, if any. First match wins; tables are
    /// ordered so server-role entries precede overlapping client entries.
    pub(crate) fn match_signature(&self, key: &FlowKey) -> Option<Signature> {
        self.signatures.iter().copied().find(|sig| sig.matches(key))
    }

    /// The system protocol a flow with no owner speaks, by its wire shape alone, for the
    /// no-owner row it is filed under.
    ///
    /// A datagram received on a multicast group has the group as its local address and the
    /// peer that sent it as the remote one, so it is matched the other way round: as what
    /// this host would send to the group. Several processes may listen on the group's port
    /// (mDNS on 5353 is shared by the resolver and every browser), and the datagram is
    /// delivered to each, so the system names no one owner for it.
    ///
    /// DNS is left out: a query nothing names a sender for is the unknown worth looking at,
    /// not system traffic.
    pub(crate) fn unowned_protocol(&self, key: &FlowKey) -> Option<SystemService> {
        let sent = if key.local_addr.is_multicast() {
            key.reverse()
        } else {
            *key
        };
        self.match_signature(&sent)
            .map(|signature| signature.service)
            .filter(|service| *service != SystemService::SystemDns)
    }

    /// Whether the resolved identity is an allowlisted OS component for this service.
    fn allows(&self, service: SystemService, path: &str, name: &str) -> bool {
        self.allowlist
            .iter()
            .filter(|owner| owner.service == service)
            .any(|owner| owner.kind.matches(self, path, name))
    }

    fn eq(&self, left: &str, right: &str) -> bool {
        if self.case_insensitive {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    }

    /// Whether a resolved display name corroborates the image's file name.
    ///
    /// On Unix the name comes from the kernel's process name, which keeps only
    /// the first 15 bytes (Linux `comm`) or 16 (macOS `p_comm`). That is undone
    /// here, so `systemd-resolve` corroborates `systemd-resolved`.
    fn name_corroborates(&self, name: &str, file: &str) -> bool {
        if self.case_insensitive {
            return self.eq(name, file);
        }
        name == file || (name.len() >= KERNEL_NAME_MIN_BYTES && file.starts_with(name))
    }

    /// Normalizes a path for allowlist comparison: strips the Win32 `\\?\`
    /// device prefix (Windows profile only). Separators are matched exactly:
    /// forward slashes never occur in canonical Windows paths, so tolerating
    /// them would only admit spellings the resolver itself never produces.
    fn normalize<'a>(&self, path: &'a str) -> &'a str {
        if self.case_insensitive {
            path.strip_prefix(r"\\?\").unwrap_or(path)
        } else {
            path
        }
    }

    /// Whether `dir` (always stored with a trailing separator) is the immediate
    /// parent directory: subdirectories, `..` segments, and bare filenames
    /// never match.
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    fn dir_is_parent(&self, normalized: &str, dir: &str) -> bool {
        parent_dir(normalized).is_some_and(|parent| self.eq(parent, dir))
    }

    /// Matches the disambiguated service-host identity (`{exe}::{label}` with
    /// name `{label} (svchost.exe)`). The executable carrying the label must be
    /// the canonical service host, and the display label must name exactly the
    /// services in the path label: a mismatched pair is a forged identity, not
    /// a service. A self-named binary smuggling a label, or a label on any
    /// other host (including `rundll32.exe`), never matches.
    ///
    /// Labels containing `", "` are rejected outright: the producer joins with
    /// `","`, so an inner space cannot come from disambiguation.
    ///
    /// Byte-safe throughout: every index derives from the ASCII suffix, and
    /// `get` refuses non-boundaries instead of panicking.
    #[cfg(any(test, target_os = "windows"))]
    fn matches_svchost_service(&self, path: &str, name: &str, tag: &str) -> bool {
        const SUFFIX: &str = "(svchost.exe)";
        let Some(split) = name.len().checked_sub(SUFFIX.len()) else {
            return false;
        };
        let (Some(prefix), Some(suffix)) = (name.get(..split), name.get(split..)) else {
            return false;
        };
        let Some(name_label) = self
            .eq(suffix, SUFFIX)
            .then(|| prefix.strip_suffix(' '))
            .flatten()
        else {
            return false;
        };
        let Some((exe, labels)) = path.rsplit_once("::") else {
            return false;
        };
        if !is_system_host_binary(exe, "svchost.exe") {
            return false;
        }
        if labels.contains(", ") {
            return false;
        }
        self.eq(name_label, labels) && labels.split(',').any(|label| self.eq(label.trim(), tag))
    }

    /// Pure classification of a flow against `sig`, the signature
    /// [`Self::match_signature`] found for it. The caller is responsible for
    /// acting on the verdict (folding, alerting, counting), and for a flow with
    /// no owner, which is never classified.
    pub(crate) fn verdict(&self, sig: Signature, owner: OwnerEvidence<'_>) -> SystemVerdict {
        match owner {
            OwnerEvidence::Unresolved => SystemVerdict::NoMatch,
            OwnerEvidence::Known { path, name } if self.allows(sig.service, path, name) => {
                SystemVerdict::FoldSystem {
                    service: sig.service,
                }
            }
            // Only a non-allowlisted owner holding the server role signals.
            OwnerEvidence::Known { .. } => {
                sig.impersonation
                    .map_or(SystemVerdict::NoMatch, |impersonation| {
                        SystemVerdict::KeepOwner {
                            service: sig.service,
                            impersonation,
                        }
                    })
            }
        }
    }
}

impl OwnerKind {
    fn matches(&self, profile: &SystemProfile, path: &str, name: &str) -> bool {
        match self {
            #[cfg(any(test, target_os = "linux", target_os = "macos"))]
            Self::DirBoundName {
                name: expected,
                dirs,
            } => {
                let normalized = profile.normalize(path);
                // The display name must corroborate the path: a mismatched pair
                // is a forged or confused identity, never a verified service.
                file_name(normalized).is_some_and(|file| {
                    profile.eq(file, expected)
                        && profile.name_corroborates(name, file)
                        && dirs
                            .iter()
                            .any(|dir| profile.dir_is_parent(normalized, dir))
                })
            }
            #[cfg(any(test, target_os = "windows"))]
            Self::SystemBinary(file) => {
                profile.name_corroborates(name, file)
                    && is_system_host_binary(profile.normalize(path), file)
            }
            #[cfg(any(test, target_os = "windows"))]
            Self::SvchostService(tag) => profile.matches_svchost_service(path, name, tag),
        }
    }
}

/// Shortest name a Unix kernel truncates a process name to (Linux `comm`).
const KERNEL_NAME_MIN_BYTES: usize = 15;

/// Parent directory of a normalized path, with trailing separator.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn parent_dir(normalized: &str) -> Option<&str> {
    let index = normalized.rfind(['\\', '/'])?;
    normalized.get(..=index)
}

/// Executable filename of a normalized path.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn file_name(normalized: &str) -> Option<&str> {
    let file = normalized.rsplit(['\\', '/']).next()?;
    (!file.is_empty()).then_some(file)
}

/// Profile for the host OS. All three profiles stay compiled and testable on
/// every host; only the selection is platform-gated.
pub(crate) fn current() -> &'static SystemProfile {
    #[cfg(target_os = "windows")]
    {
        windows()
    }
    #[cfg(target_os = "linux")]
    {
        linux()
    }
    #[cfg(target_os = "macos")]
    {
        macos()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        &tables::FALLBACK_PROFILE
    }
}

/// Fallback profile for targets without a dedicated allowlist.
#[cfg(any(
    test,
    not(any(target_os = "windows", target_os = "linux", target_os = "macos"))
))]
pub(crate) fn fallback() -> &'static SystemProfile {
    &tables::FALLBACK_PROFILE
}

/// Windows service allowlist. Pure data; safe to exercise on any host.
#[cfg(any(test, target_os = "windows"))]
pub(crate) fn windows() -> &'static SystemProfile {
    &tables::WINDOWS_PROFILE
}

/// Linux service allowlist. Pure data; safe to exercise on any host.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn linux() -> &'static SystemProfile {
    &tables::LINUX_PROFILE
}

/// macOS service allowlist. Pure data; safe to exercise on any host.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos() -> &'static SystemProfile {
    &tables::MACOS_PROFILE
}

/// Cumulative classification outcomes.
///
/// Loads are independent `Relaxed` reads, so under concurrent updates the
/// fields may reflect slightly different moments: treat snapshots as
/// approximate, never as an exact ledger.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SystemAttributionStats {
    /// Signature matches of any kind.
    pub matched: u64,
    /// Verified service owners folded to `System`.
    pub folded_verified: u64,
    /// Impersonation alerts published (privileged/server roles).
    pub impersonation_alert: u64,
    /// Watch-tier responder matches counted without alerting.
    pub impersonation_watch: u64,
    /// Signature matched but no rule applied (daemon flows, already-`System`
    /// identities, flows with no owner, unresolved owners,
    /// disabled mode).
    pub no_rule: u64,
}

/// What one system-attribution decision did, for [`SystemAttributionStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributionOutcome {
    /// A system-service signature matched the flow.
    Matched,
    FoldedVerified,
    ImpersonationAlert,
    ImpersonationWatch,
    /// A signature matched but no rule applied.
    NoRule,
}

/// Running totals behind [`SystemAttributionStats`].
#[derive(Default)]
struct AttributionCounters {
    matched: AtomicU64,
    folded_verified: AtomicU64,
    impersonation_alert: AtomicU64,
    impersonation_watch: AtomicU64,
    no_rule: AtomicU64,
}

impl AttributionCounters {
    fn counter(&self, outcome: AttributionOutcome) -> &AtomicU64 {
        match outcome {
            AttributionOutcome::Matched => &self.matched,
            AttributionOutcome::FoldedVerified => &self.folded_verified,
            AttributionOutcome::ImpersonationAlert => &self.impersonation_alert,
            AttributionOutcome::ImpersonationWatch => &self.impersonation_watch,
            AttributionOutcome::NoRule => &self.no_rule,
        }
    }

    fn snapshot(&self) -> SystemAttributionStats {
        SystemAttributionStats {
            matched: self.matched.load(Ordering::Relaxed),
            folded_verified: self.folded_verified.load(Ordering::Relaxed),
            impersonation_alert: self.impersonation_alert.load(Ordering::Relaxed),
            impersonation_watch: self.impersonation_watch.load(Ordering::Relaxed),
            no_rule: self.no_rule.load(Ordering::Relaxed),
        }
    }
}

/// Rate-limited impersonation alert gate, owned by the flow processor.
pub(crate) struct SystemAttributor {
    impersonation_seen: Cache<(String, String, SystemService), ()>,
    counters: AttributionCounters,
}

impl SystemAttributor {
    pub(crate) fn new() -> Self {
        Self {
            impersonation_seen: Cache::builder()
                .max_capacity(
                    u64::try_from(IMPERSONATION_ALERT_CACHE_CAP)
                        .unwrap_or(1_024)
                        .max(1),
                )
                .time_to_live(Duration::from_secs(
                    u64::try_from(IMPERSONATION_ALERT_TTL_SECS)
                        .unwrap_or(3_600)
                        .max(1),
                ))
                .build(),
            counters: AttributionCounters::default(),
        }
    }

    /// Counts one attribution decision.
    pub(crate) fn note(&self, outcome: AttributionOutcome) {
        self.counters
            .counter(outcome)
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Totals since this attributor was built.
    pub(crate) fn stats(&self) -> SystemAttributionStats {
        self.counters.snapshot()
    }

    /// Returns true when an impersonation alert for this application and service
    /// may fire now; repeat sightings inside the TTL stay silent.
    ///
    /// Keyed by executable identity rather than application id so unrelated
    /// applications never share suppression — notably the transient `app_id 0`
    /// rows produced while the store is failing. Suppression stays best-effort
    /// under memory pressure: past the cache capacity, an evicted entry may
    /// alert again inside its TTL.
    pub(crate) fn claim_impersonation_alert(
        &self,
        app_path: &str,
        app_name: &str,
        service: SystemService,
    ) -> bool {
        let key = (app_path.to_owned(), app_name.to_owned(), service);
        // Only or_insert_with coalesces concurrent misses for the same key.
        self.impersonation_seen
            .entry(key)
            .or_insert_with(|| ())
            .is_fresh()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn udp_key(local: &str, local_port: u16, remote: &str, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Udp,
            local_addr: local.parse::<IpAddr>().expect("local addr"),
            local_port,
            remote_addr: remote.parse::<IpAddr>().expect("remote addr"),
            remote_port,
            sharer: 0,
        }
    }

    fn tcp_key(local: &str, local_port: u16, remote: &str, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.parse::<IpAddr>().expect("local addr"),
            local_port,
            remote_addr: remote.parse::<IpAddr>().expect("remote addr"),
            remote_port,
            sharer: 0,
        }
    }

    fn dhcp_client_key() -> FlowKey {
        udp_key("192.168.68.50", 68, "192.168.68.1", 67)
    }

    /// Classifies a flow as the processor does: against its first matching
    /// signature, or `NoMatch` without one.
    trait ClassifyFlow {
        fn classify(&self, key: &FlowKey, owner: OwnerEvidence<'_>) -> SystemVerdict;
    }

    impl ClassifyFlow for SystemProfile {
        fn classify(&self, key: &FlowKey, owner: OwnerEvidence<'_>) -> SystemVerdict {
            self.match_signature(key)
                .map_or(SystemVerdict::NoMatch, |sig| self.verdict(sig, owner))
        }
    }

    /// The service whose wire shape `key` has, if any.
    fn matched(profile: &SystemProfile, key: &FlowKey) -> Option<SystemService> {
        profile
            .match_signature(key)
            .map(|signature| signature.service)
    }

    #[test]
    fn profiles_are_selectable_per_host() {
        assert!(!std::ptr::eq(windows(), linux()));
        assert!(!std::ptr::eq(windows(), macos()));
        assert!(!std::ptr::eq(linux(), macos()));
        #[cfg(target_os = "windows")]
        assert!(std::ptr::eq(current(), windows()));
        #[cfg(target_os = "linux")]
        assert!(std::ptr::eq(current(), linux()));
        #[cfg(target_os = "macos")]
        assert!(std::ptr::eq(current(), macos()));
    }

    /// Only a real service host labelled with the DNS Client hosts it.
    #[test]
    fn the_dns_client_host_is_the_allowlisted_one() {
        let hosts = |path: &str, name: &str| {
            let owner = ResolvedIdentity {
                path: path.to_owned(),
                name: name.to_owned(),
                start_ts: 0,
            };
            hosts_dns_client(&owner)
        };
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let shared = format!(r"{root}\System32\svchost.exe::Dnscache,NlaSvc");
        assert!(hosts(&shared, "Dnscache,NlaSvc (svchost.exe)"));
        assert!(!hosts(&shared, "svchost.exe"), "a name that does not match");
        let impostor = r"C:\Users\me\svchost.exe::Dnscache";
        assert!(!hosts(impostor, "Dnscache (svchost.exe)"));
        let bits = format!(r"{root}\System32\svchost.exe::BITS");
        assert!(!hosts(&bits, "BITS (svchost.exe)"));
        let unlabelled = format!(r"{root}\System32\svchost.exe");
        assert!(!hosts(&unlabelled, "svchost.exe"));
    }

    #[test]
    fn fallback_profile_verifies_nothing() {
        let dhcp = dhcp_client_key();
        // Wire signatures still match without an allowlist...
        assert_eq!(
            matched(fallback(), &dhcp),
            Some(SystemService::DhcpV4Client)
        );
        // ...but no owner verifies, so nothing folds on a verified basis.
        assert_eq!(
            fallback().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::Dhcp",
                    name: "Dhcp (svchost.exe)",
                }
            ),
            SystemVerdict::NoMatch
        );
    }

    #[test]
    fn ordinary_traffic_matches_nothing_on_any_profile() {
        let key = tcp_key("192.168.68.50", 50_000, "93.184.216.34", 443);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &key), None);
            assert_eq!(
                profile.classify(
                    &key,
                    OwnerEvidence::Known {
                        path: r"C:\apps\browser.exe",
                        name: "browser.exe",
                    }
                ),
                SystemVerdict::NoMatch
            );
        }
    }

    #[test]
    fn dhcp_client_shapes_match_on_every_profile() {
        let renew = dhcp_client_key();
        let discover = udp_key("0.0.0.0", 68, "255.255.255.255", 67);
        let v6 = FlowKey {
            protocol: Protocol::Udp,
            local_addr: "fe80::1".parse().unwrap(),
            local_port: 546,
            remote_addr: "ff02::1:2".parse().unwrap(),
            remote_port: 547,
            sharer: 0,
        };
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &renew), Some(SystemService::DhcpV4Client));
            assert_eq!(
                matched(profile, &discover),
                Some(SystemService::DhcpV4Client)
            );
            assert_eq!(matched(profile, &v6), Some(SystemService::DhcpV6Client));
        }
    }

    #[test]
    fn dhcp_server_shapes_match_the_server_role() {
        let server = udp_key("192.168.68.1", 67, "192.168.68.50", 68);
        let server_v6 = FlowKey {
            protocol: Protocol::Udp,
            local_addr: "fe80::1".parse().unwrap(),
            local_port: 547,
            remote_addr: "fe80::2".parse().unwrap(),
            remote_port: 546,
            sharer: 0,
        };
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &server), Some(SystemService::DhcpV4Server));
            assert_eq!(
                matched(profile, &server_v6),
                Some(SystemService::DhcpV6Server)
            );
        }
    }

    #[test]
    fn dhcp_over_tcp_is_not_dhcp() {
        let key = tcp_key("192.168.68.50", 68, "192.168.68.1", 67);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &key), None);
        }
    }

    #[test]
    fn server_entry_wins_overlapping_client_shape() {
        // Local 67 matches the server entry first, never the client entry.
        let key = udp_key("192.168.68.1", 67, "192.168.68.50", 67);
        assert_eq!(
            matched(windows(), &key),
            Some(SystemService::DhcpV4Server),
            "local 67 must resolve to the server role"
        );
    }

    #[test]
    fn unix_services_verify_with_the_names_the_resolver_produces() {
        let ntp = udp_key("192.168.68.50", 51_234, "9.9.9.9", 123);
        let path = "/usr/lib/systemd/systemd-timesyncd";
        let classify = |name| linux().classify(&ntp, OwnerEvidence::Known { path, name });
        let verified = SystemVerdict::FoldSystem {
            service: SystemService::Ntp,
        };
        // Linux `comm` keeps 15 bytes.
        assert_eq!(classify("systemd-timesyn"), verified);
        assert_eq!(classify("systemd-timesyncd"), verified);
        // A shorter prefix is not a truncation, and a different name is a mismatch.
        assert_ne!(classify("systemd"), verified);
        assert_ne!(classify("chronyd"), verified);

        let dhcp = dhcp_client_key();
        assert_eq!(
            linux().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: "/usr/lib/systemd/systemd-networkd",
                    name: "systemd-network",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );
    }

    #[test]
    fn ntp_matches_in_both_directions() {
        let client = udp_key("192.168.68.50", 51_234, "9.9.9.9", 123);
        let windows_client = udp_key("192.168.68.50", 123, "9.9.9.9", 123);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &client), Some(SystemService::Ntp));
            assert_eq!(matched(profile, &windows_client), Some(SystemService::Ntp));
        }
    }

    #[test]
    fn dns_requests_and_responder_binds_match() {
        let query = udp_key("192.168.68.50", 51_234, "9.9.9.9", 53);
        let query_tcp = tcp_key("192.168.68.50", 51_235, "9.9.9.9", 53);
        let responder = udp_key("192.168.68.50", 53, "192.168.68.60", 51_234);
        for profile in [windows(), linux(), macos()] {
            for key in [&query, &query_tcp, &responder] {
                assert_eq!(matched(profile, key), Some(SystemService::SystemDns));
            }
        }
    }

    #[test]
    fn discovery_matches_multicast_and_loopback_but_not_unicast() {
        let mdns = udp_key("192.168.68.50", 51_234, "224.0.0.251", 5353);
        let mdns_loopback = udp_key("127.0.0.1", 51_234, "127.0.0.1", 5353);
        let mdns_unicast = udp_key("192.168.68.50", 51_234, "203.0.113.7", 5353);
        let llmnr = udp_key("192.168.68.50", 51_234, "224.0.0.252", 5355);
        let ssdp = udp_key("192.168.68.50", 51_234, "239.255.255.250", 1900);
        let wsd = udp_key("192.168.68.50", 51_234, "239.255.255.250", 3702);
        let wsd_v6 = FlowKey {
            protocol: Protocol::Udp,
            local_addr: "fe80::1".parse().unwrap(),
            local_port: 51_234,
            remote_addr: "ff02::c".parse().unwrap(),
            remote_port: 3702,
            sharer: 0,
        };
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &mdns), Some(SystemService::Mdns));
            assert_eq!(matched(profile, &mdns_loopback), Some(SystemService::Mdns));
            assert_eq!(matched(profile, &mdns_unicast), None);
            assert_eq!(matched(profile, &llmnr), Some(SystemService::Llmnr));
            assert_eq!(matched(profile, &ssdp), Some(SystemService::Ssdp));
            assert_eq!(matched(profile, &wsd), Some(SystemService::WsDiscovery));
            assert_eq!(matched(profile, &wsd_v6), Some(SystemService::WsDiscovery));
        }
    }

    #[test]
    fn netbios_ns_matches() {
        let query = udp_key("192.168.68.50", 137, "192.168.68.255", 137);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &query), Some(SystemService::NetBiosNs));
        }
    }

    #[test]
    fn verified_windows_services_fold() {
        let dhcp = dhcp_client_key();
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::Dhcp",
                    name: "Dhcp (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );

        // A service group also hosting Dhcp still verifies.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::BITS,Dhcp",
                    name: "BITS,Dhcp (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );

        // A group without Dhcp does not verify for DHCP traffic.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::BITS",
                    name: "BITS (svchost.exe)",
                }
            ),
            SystemVerdict::NoMatch
        );

        // A self-named binary has no service label and never verifies.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Users\me\AppData\Local\Temp\svchost.exe",
                    name: "svchost.exe",
                }
            ),
            SystemVerdict::NoMatch
        );

        // The plain image without a disambiguated label does not verify either.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe",
                    name: "svchost.exe",
                }
            ),
            SystemVerdict::NoMatch
        );

        // DNS via the system resolver folds.
        let dns = udp_key("192.168.68.50", 51_234, "9.9.9.9", 53);
        assert_eq!(
            windows().classify(
                &dns,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::Dnscache",
                    name: "Dnscache (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::SystemDns,
            }
        );
    }

    #[test]
    fn verified_linux_and_macos_services_fold() {
        let dhcp = dhcp_client_key();
        let resolved = OwnerEvidence::Known {
            path: "/usr/lib/systemd/systemd-networkd",
            name: "systemd-networkd",
        };
        assert_eq!(
            linux().classify(&dhcp, resolved),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );
        // Same binary name outside the system location proves nothing.
        assert_eq!(
            linux().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: "/tmp/systemd-networkd",
                    name: "systemd-networkd",
                }
            ),
            SystemVerdict::NoMatch
        );

        let mdns = udp_key("192.168.68.50", 51_234, "224.0.0.251", 5353);
        assert_eq!(
            linux().classify(
                &mdns,
                OwnerEvidence::Known {
                    path: "/usr/sbin/avahi-daemon",
                    name: "avahi-daemon",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::Mdns,
            }
        );
        assert_eq!(
            macos().classify(
                &mdns,
                OwnerEvidence::Known {
                    path: "/usr/sbin/mDNSResponder",
                    name: "mDNSResponder",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::Mdns,
            }
        );
        assert_eq!(
            macos().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: "/usr/libexec/configd",
                    name: "configd",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );
        // Cross-OS allowlists do not leak: avahi is not a macOS component.
        assert_eq!(
            macos().classify(
                &mdns,
                OwnerEvidence::Known {
                    path: "/usr/sbin/avahi-daemon",
                    name: "avahi-daemon",
                }
            ),
            SystemVerdict::NoMatch
        );
    }

    #[test]
    fn a_discovery_responder_matches_any_peer() {
        // Our announcement sent to the group.
        let announce = udp_key("192.168.68.50", 5353, "224.0.0.251", 5353);
        // Our socket answering a unicast peer: a known rogue there still
        // signals (see the tiers test).
        let answer = udp_key("192.168.68.50", 5353, "203.0.113.7", 43_210);
        let ssdp_answer = udp_key("192.168.68.50", 1900, "203.0.113.7", 43_211);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &announce), Some(SystemService::Mdns));
            assert_eq!(matched(profile, &answer), Some(SystemService::Mdns));
            assert_eq!(matched(profile, &ssdp_answer), Some(SystemService::Ssdp));
        }
    }

    #[test]
    fn a_verified_dns_responder_folds() {
        // A :53 -> :53 flow matches the server entry first: verified, it folds.
        let both = udp_key("192.168.68.50", 53, "192.168.68.60", 53);
        assert_eq!(
            windows().classify(
                &both,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::SharedAccess",
                    name: "SharedAccess (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::SystemDns,
            }
        );
    }

    #[test]
    fn forged_service_identities_never_verify() {
        let dhcp = dhcp_client_key();
        // A label smuggled outside the canonical service host.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Temp\svchost.exe::Dhcp",
                    name: "Dhcp (svchost.exe)",
                }
            ),
            SystemVerdict::NoMatch
        );
        // A label on a different host entirely.
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\rundll32.exe::Dnscache",
                    name: "Dnscache (svchost.exe)",
                }
            ),
            SystemVerdict::NoMatch
        );
        // A display label that does not name the path's services.
        let dns_query = udp_key("192.168.68.50", 51_234, "9.9.9.9", 53);
        assert_eq!(
            windows().classify(
                &dns_query,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::Dnscache",
                    name: "Evil (svchost.exe)",
                }
            ),
            SystemVerdict::NoMatch
        );
        // Same-named binary one directory deeper than the allowlist.
        let dns = udp_key("192.168.68.50", 51_234, "9.9.9.9", 53);
        assert_eq!(
            windows().classify(
                &dns,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\drivers\dns.exe",
                    name: "dns.exe",
                }
            ),
            SystemVerdict::NoMatch
        );
        assert_eq!(
            linux().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: "/usr/sbin/evil/dhclient",
                    name: "dhclient",
                }
            ),
            SystemVerdict::NoMatch
        );
        // Dot-dot traversal past the system directory.
        assert_eq!(
            linux().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: "/usr/sbin/../tmp/systemd-networkd",
                    name: "systemd-networkd",
                }
            ),
            SystemVerdict::NoMatch
        );
        assert_eq!(
            windows().classify(
                &dns,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\..\Temp\dns.exe",
                    name: "dns.exe",
                }
            ),
            SystemVerdict::NoMatch
        );
        // A display name that does not corroborate the path.
        let mdns = udp_key("192.168.68.50", 51_234, "224.0.0.251", 5353);
        assert_eq!(
            linux().classify(
                &mdns,
                OwnerEvidence::Known {
                    path: "/usr/sbin/avahi-daemon",
                    name: "evil",
                }
            ),
            SystemVerdict::NoMatch
        );
    }

    #[test]
    fn allowlist_matching_tolerates_device_prefix_but_not_slashes() {
        let dns = udp_key("192.168.68.50", 51_234, "9.9.9.9", 53);
        // The Win32 device prefix names the same file.
        assert_eq!(
            windows().classify(
                &dns,
                OwnerEvidence::Known {
                    path: r"\\?\C:\Windows\System32\dns.exe",
                    name: "dns.exe",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::SystemDns,
            }
        );
        // Forward slashes never occur in canonical Windows paths, so they do
        // not verify: tolerating them would admit spellings the resolver
        // itself never produces.
        assert_eq!(
            windows().classify(
                &dns,
                OwnerEvidence::Known {
                    path: r"C:/Windows/System32/dns.exe",
                    name: "dns.exe",
                }
            ),
            SystemVerdict::NoMatch
        );
    }

    #[test]
    fn rundll32_identities_never_verify_but_still_signal() {
        let rundll32 = OwnerEvidence::Known {
            path: r"C:\Windows\System32\rundll32.exe::shell32.dll,Control_RunDLL",
            name: "shell32.dll,Control_RunDLL (rundll32.exe)",
        };
        // mDNS responder role: watched, never folded, never alerted.
        let mdns = udp_key("192.168.68.50", 5353, "224.0.0.251", 5353);
        assert_eq!(
            windows().classify(&mdns, rundll32),
            SystemVerdict::KeepOwner {
                service: SystemService::Mdns,
                impersonation: Impersonation::Watch,
            }
        );
        // DNS responder role: alerts like any other non-allowlisted owner.
        let dns = udp_key("192.168.68.50", 53, "192.168.68.60", 51_234);
        assert_eq!(
            windows().classify(&dns, rundll32),
            SystemVerdict::KeepOwner {
                service: SystemService::SystemDns,
                impersonation: Impersonation::Alert,
            }
        );
        // Client shape: ordinary traffic.
        assert_eq!(
            windows().classify(&dhcp_client_key(), rundll32),
            SystemVerdict::NoMatch
        );
    }

    #[test]
    fn linux_allowlist_matching_is_exact() {
        let mdns = udp_key("192.168.68.50", 51_234, "224.0.0.251", 5353);
        assert_eq!(
            linux().classify(
                &mdns,
                OwnerEvidence::Known {
                    path: "/USR/SBIN/AVAHI-DAEMON",
                    name: "AVAHI-DAEMON",
                }
            ),
            SystemVerdict::NoMatch,
            "linux matching must stay exact"
        );
    }

    #[test]
    fn dhcpv6_server_matches_ics_like_v4() {
        let server_v6 = FlowKey {
            protocol: Protocol::Udp,
            local_addr: "fe80::1".parse().unwrap(),
            local_port: 547,
            remote_addr: "fe80::2".parse().unwrap(),
            remote_port: 546,
            sharer: 0,
        };
        assert_eq!(
            windows().classify(
                &server_v6,
                OwnerEvidence::Known {
                    path: r"C:\Windows\System32\svchost.exe::SharedAccess",
                    name: "SharedAccess (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV6Server,
            }
        );
    }

    #[test]
    fn impersonation_tiers_follow_the_role() {
        let user = OwnerEvidence::Known {
            path: r"C:\apps\evil.exe",
            name: "evil.exe",
        };
        // Hard-alert roles: takeover-capable responders.
        for (key, service) in [
            (
                udp_key("192.168.68.50", 67, "192.168.68.60", 68),
                SystemService::DhcpV4Server,
            ),
            (
                udp_key("192.168.68.50", 53, "192.168.68.60", 51_234),
                SystemService::SystemDns,
            ),
            (
                udp_key("192.168.68.50", 137, "192.168.68.60", 137),
                SystemService::NetBiosNs,
            ),
        ] {
            assert_eq!(
                windows().classify(&key, user),
                SystemVerdict::KeepOwner {
                    service,
                    impersonation: Impersonation::Alert,
                },
                "responder {key:?} must alert"
            );
        }
        // Watch-tier roles: counted, never alerted. NTP joins this tier because
        // source port 123 is also the Windows client default, so a bound port
        // cannot distinguish server impersonation from an ordinary client.
        for (key, service) in [
            (
                udp_key("192.168.68.50", 123, "192.168.68.60", 51_234),
                SystemService::Ntp,
            ),
            (
                udp_key("192.168.68.50", 5353, "224.0.0.251", 5353),
                SystemService::Mdns,
            ),
            (
                udp_key("192.168.68.50", 5355, "224.0.0.252", 5355),
                SystemService::Llmnr,
            ),
            (
                udp_key("192.168.68.50", 1900, "239.255.255.250", 1900),
                SystemService::Ssdp,
            ),
            (
                udp_key("192.168.68.50", 3702, "239.255.255.250", 3702),
                SystemService::WsDiscovery,
            ),
        ] {
            assert_eq!(
                windows().classify(&key, user),
                SystemVerdict::KeepOwner {
                    service,
                    impersonation: Impersonation::Watch,
                },
                "responder {key:?} must watch, not alert"
            );
        }
        // Client shapes with a known owner are ordinary traffic: no signal.
        let client_shapes = [
            dhcp_client_key(),
            udp_key("192.168.68.50", 51_234, "9.9.9.9", 53),
            udp_key("192.168.68.50", 51_234, "224.0.0.251", 5353),
        ];
        for key in client_shapes {
            assert_eq!(
                windows().classify(&key, user),
                SystemVerdict::NoMatch,
                "client {key:?} must stay ordinary traffic"
            );
        }
    }

    #[test]
    fn unresolved_owners_never_fold_or_flag() {
        // The daemon's own PID is excluded by the caller before classifying;
        // anything unresolvable stays on the existing unknown path.
        let key = dhcp_client_key();
        for profile in [windows(), linux(), macos()] {
            assert_eq!(
                profile.classify(&key, OwnerEvidence::Unresolved),
                SystemVerdict::NoMatch
            );
        }
    }

    #[test]
    fn degenerate_ports_never_match() {
        let local_zero = udp_key("192.168.68.50", 0, "9.9.9.9", 123);
        let remote_zero = udp_key("192.168.68.50", 51_234, "9.9.9.9", 0);
        for profile in [windows(), linux(), macos()] {
            assert_eq!(matched(profile, &local_zero), None);
            assert_eq!(matched(profile, &remote_zero), None);
        }
    }

    #[test]
    fn concurrent_claims_have_one_winner() {
        let attributor = SystemAttributor::new();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let claims: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        attributor.claim_impersonation_alert(
                            "app",
                            "name",
                            SystemService::SystemDns,
                        )
                    })
                })
                .collect();
            assert_eq!(
                claims
                    .into_iter()
                    .map(|claim| claim.join().unwrap())
                    .filter(|won| *won)
                    .count(),
                1
            );
        });
    }

    #[test]
    fn impersonation_claims_are_deduplicated() {
        let attributor = SystemAttributor::new();
        let dns = SystemService::SystemDns;
        assert!(attributor.claim_impersonation_alert("/a/evil.exe", "evil.exe", dns));
        assert!(!attributor.claim_impersonation_alert("/a/evil.exe", "evil.exe", dns));
        // A different service is a different claim.
        assert!(attributor.claim_impersonation_alert(
            "/a/evil.exe",
            "evil.exe",
            SystemService::Ntp
        ));
        // A different application is a different claim — including transient
        // store-failure rows, which must never share suppression.
        assert!(attributor.claim_impersonation_alert("/b/evil.exe", "evil.exe", dns));
    }

    #[test]
    fn each_outcome_moves_its_own_counter() {
        let attributor = SystemAttributor::new();
        for outcome in [
            AttributionOutcome::Matched,
            AttributionOutcome::Matched,
            AttributionOutcome::FoldedVerified,
            AttributionOutcome::ImpersonationAlert,
            AttributionOutcome::ImpersonationWatch,
            AttributionOutcome::NoRule,
        ] {
            attributor.note(outcome);
        }
        assert_eq!(
            attributor.stats(),
            SystemAttributionStats {
                matched: 2,
                folded_verified: 1,
                impersonation_alert: 1,
                impersonation_watch: 1,
                no_rule: 1,
            }
        );
    }

    #[test]
    fn windows_allowlist_matching_ignores_case_on_any_host() {
        let dhcp = dhcp_client_key();
        assert_eq!(
            windows().classify(
                &dhcp,
                OwnerEvidence::Known {
                    path: r"C:\WINDOWS\System32\svchost.exe::DHCP",
                    name: "DHCP (svchost.exe)",
                }
            ),
            SystemVerdict::FoldSystem {
                service: SystemService::DhcpV4Client,
            }
        );
        assert!(windows().allows(
            SystemService::SystemDns,
            r"c:\windows\system32\dns.exe",
            "dns.exe"
        ));
    }

    /// Windows can be installed anywhere, so no Windows owner may name a fixed directory:
    /// a hardcoded `C:\Windows` never verified the services of any other install (#30).
    #[test]
    fn no_windows_owner_is_bound_to_a_fixed_directory() {
        assert!(
            windows()
                .allowlist
                .iter()
                .all(|owner| !matches!(owner.kind, OwnerKind::DirBoundName { .. }))
        );
    }
}
