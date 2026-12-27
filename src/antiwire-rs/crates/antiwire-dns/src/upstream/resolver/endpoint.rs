//! Configured-upstream parsing into dialable endpoints.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use rustls::pki_types::ServerName;
use url::Url;

use crate::listener::{dns_listen_addr, dns_listen_addr_v6};
use crate::settings::DnsProtocol;
use crate::{DnsError, Result};

use super::super::providers::{ResolverService, service_for_host, tls_name_for_address};
use super::named::LOOKED_UP_ADDRESS;
use crate::special_use::classify_special_use_with;

/// Parses each configured upstream, collecting the failures of the ones that
/// did not yield any dialable endpoint.
pub(super) fn collect_upstream_endpoints(
    protocol: DnsProtocol,
    upstreams: &[String],
) -> Result<(Vec<UpstreamEndpoint>, Vec<String>)> {
    let mut collected = Vec::new();
    let mut errors = Vec::new();

    for (index, upstream) in upstreams.iter().enumerate() {
        match parse_upstream_endpoints(upstream, protocol) {
            Ok(endpoints) => collected.extend(endpoints),
            Err(error) => errors.push(format!("upstream {}: {error}", index + 1)),
        }
    }

    if collected.is_empty() {
        let detail = if errors.is_empty() {
            "no upstream servers configured".to_owned()
        } else {
            errors.join("; ")
        };
        return Err(DnsError::Config(format!(
            "failed to build upstream resolver: {detail}"
        )));
    }

    Ok((collected, errors))
}

/// One dialable upstream endpoint in flat form.
///
/// 0.26's `NameServerConfig` keeps the port, protocol, and server name behind a
/// `Vec<ConnectionConfig>`, which the parsing pipeline and the health registry's
/// endpoint labels would both have to pick apart again. Parsing produces this
/// instead and converts to a `NameServerConfig` only at pool construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UpstreamEndpoint {
    /// `None` for a custom hostname, which [`super::named`] looks up when a
    /// connection is opened. [`Self::tls_dns_name`] is that hostname.
    pub(super) ip: Option<IpAddr>,
    pub(super) port: u16,
    pub(super) protocol: DnsProtocol,
    pub(super) tls_dns_name: Option<String>,
    pub(super) http_endpoint: Option<String>,
    /// The built-in service this is one address of, when it was configured by
    /// hostname.
    pub(super) service: Option<&'static ResolverService>,
}

impl UpstreamEndpoint {
    /// `address:port`, plus the TLS name, for logs; never the URL path.
    pub(super) fn label(&self) -> String {
        match (self.ip, &self.tls_dns_name) {
            (Some(ip), Some(tls)) => format!("{ip}:{}/{tls}", self.port),
            (Some(ip), None) => format!("{ip}:{}", self.port),
            (None, _) => format!("{}:{}", self.server_name(), self.port),
        }
    }

    /// Server name for the TLS handshake on encrypted transports.
    ///
    /// 0.26 makes this mandatory where 0.25 had it optional. Falling back to the
    /// IP literal keeps 0.25's behaviour of attempting the connection and
    /// failing at the handshake, rather than rejecting the whole upstream set at
    /// configuration time.
    fn server_name(&self) -> Arc<str> {
        match &self.tls_dns_name {
            Some(name) => Arc::from(name.as_str()),
            None => Arc::from(self.dialled_ip().to_string()),
        }
    }

    /// The address Hickory is given to dial.
    fn dialled_ip(&self) -> IpAddr {
        self.ip.unwrap_or(LOOKED_UP_ADDRESS)
    }

    pub(super) fn socket_addr(&self) -> Option<SocketAddr> {
        self.ip.map(|ip| SocketAddr::new(ip, self.port))
    }

    fn http_path(&self) -> Option<Arc<str>> {
        self.http_endpoint
            .as_deref()
            .filter(|path| !path.is_empty())
            .map(Arc::from)
    }

    /// A plain UDP server is also given a TCP connection on the same port.
    /// Hickory asks over UDP first and uses TCP only to repeat a query whose
    /// UDP answer came back truncated (RFC 7766 §5). With UDP alone it has
    /// nothing to retry on and reports the truncated answer as an error, so
    /// a name with a large answer could never resolve.
    pub(super) fn to_name_server_config(&self) -> NameServerConfig {
        let mut connection = match self.protocol {
            DnsProtocol::Udp => ConnectionConfig::udp(),
            DnsProtocol::Tcp => ConnectionConfig::tcp(),
            DnsProtocol::Tls => ConnectionConfig::tls(self.server_name()),
            DnsProtocol::Quic => ConnectionConfig::quic(self.server_name()),
            DnsProtocol::Https => ConnectionConfig::https(self.server_name(), self.http_path()),
            DnsProtocol::H3 => ConnectionConfig::h3(self.server_name(), self.http_path()),
        };
        connection.port = self.port;
        let mut connections = vec![connection];
        if self.protocol == DnsProtocol::Udp {
            let mut truncation_retry = ConnectionConfig::tcp();
            truncation_retry.port = self.port;
            connections.push(truncation_retry);
        }
        NameServerConfig::new(self.dialled_ip(), true, connections)
    }
}

/// Drops one address family of each built-in service that has both: IPv6,
/// unless `has_route` finds a route to that family alone.
///
/// A family this host has no route to would fail every query sent to it, and
/// with both kept Hickory asks one server over each of them at once. Without
/// any route, as while the host is offline, IPv4 is kept; the pools are built
/// again when a network comes up.
pub(super) fn keep_one_family(
    endpoints: &mut Vec<UpstreamEndpoint>,
    has_route: impl Fn(SocketAddr) -> bool,
) {
    let routed = |ipv6: bool| {
        endpoints
            .iter()
            .filter(|endpoint| endpoint.service.is_some())
            .filter_map(UpstreamEndpoint::socket_addr)
            .any(|address| address.is_ipv6() == ipv6 && has_route(address))
    };
    let ipv6 = !routed(false) && routed(true);
    endpoints.retain(|endpoint| {
        let (Some(ip), Some(service)) = (endpoint.ip, endpoint.service) else {
            return true;
        };
        let kept = if ipv6 { service.ipv6 } else { service.ipv4 };
        ip.is_ipv6() == ipv6 || kept.is_empty()
    });
}

/// Parses one upstream entry into dialable endpoints: every address of a
/// built-in service named by its host, else the one server it names.
///
/// An entry that leads back to this resolver is refused. Another resolver on this host is a
/// valid upstream, on any other loopback address or port.
pub(super) fn parse_upstream_endpoints(
    input: &str,
    protocol: DnsProtocol,
) -> Result<Vec<UpstreamEndpoint>> {
    let endpoints = parse_endpoints(input, protocol)?;
    match endpoints
        .iter()
        .filter_map(UpstreamEndpoint::socket_addr)
        .find(|address| reaches_this_resolver(*address))
    {
        Some(own) => Err(DnsError::Config(format!(
            "upstream {own} is this resolver's own address, so it would answer its own queries"
        ))),
        None => Ok(endpoints),
    }
}

/// Whether a query sent to `address` comes back to this resolver: one of the two sockets it
/// listens on, or the unspecified address with their port, which an operating system
/// delivers to this host.
fn reaches_this_resolver(address: SocketAddr) -> bool {
    let ip = address.ip().to_canonical();
    [dns_listen_addr(), dns_listen_addr_v6()]
        .iter()
        .any(|listener| {
            address.port() == listener.port() && (ip.is_unspecified() || ip == listener.ip())
        })
}

fn parse_endpoints(input: &str, protocol: DnsProtocol) -> Result<Vec<UpstreamEndpoint>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.contains("://") {
        return parse_url_upstream(trimmed, protocol);
    }

    if trimmed.contains('/') {
        return parse_url_upstream(&format!("https://{trimmed}"), protocol);
    }

    if let Ok(addr) = SocketAddr::from_str(trimmed) {
        return Ok(vec![UpstreamEndpoint {
            ip: Some(addr.ip()),
            port: addr.port(),
            protocol,
            tls_dns_name: tls_dns_name_for_addr(protocol, addr),
            http_endpoint: None,
            service: None,
        }]);
    }

    // A bare IPv6 literal has colons but no port; it takes the default below.
    let bare_ip = IpAddr::from_str(trimmed).is_ok();
    if let Some((host, port)) = trimmed.split_once(':').filter(|_| !bare_ip) {
        let port = port
            .parse::<u16>()
            .map_err(|error| DnsError::Config(format!("invalid upstream port: {error}")))?;
        let tls_hint = tls_name_for_hostname(protocol, host);
        return expand_host_endpoints(host, port, protocol, None, tls_hint);
    }

    let default_port = default_port_for(protocol);
    expand_host_endpoints(trimmed, default_port, protocol, None, None)
}

fn parse_url_upstream(input: &str, protocol: DnsProtocol) -> Result<Vec<UpstreamEndpoint>> {
    let url = Url::parse(input)
        .map_err(|error| DnsError::Config(format!("invalid upstream URL: {error}")))?;

    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| DnsError::Config("upstream URL missing host".to_owned()))?;
    // `url` serializes IPv6 hosts bracketed ("[2001:db8::1]"); every parser
    // below — `IpAddr::from_str`, the bootstrap table, TLS naming — wants the
    // bare address.
    let host = host.trim_start_matches('[').trim_end_matches(']');

    if scheme == "http" {
        return Err(DnsError::Config(
            "plain http:// DNS upstreams are not supported; use https://".to_owned(),
        ));
    }
    let (upstream_protocol, default_port) = protocol_from_scheme(scheme, protocol);
    let port = url.port().unwrap_or(default_port);
    let path = url.path();
    let http_endpoint = match scheme {
        "https" if path.is_empty() || path == "/" => Some("/dns-query".to_owned()),
        "https" => Some(path.to_owned()),
        _ => None,
    };

    let tls_hint = if IpAddr::from_str(host).is_ok() {
        tls_name_for_address(host).map(std::borrow::ToOwned::to_owned)
    } else {
        Some(host.to_owned())
    };

    expand_host_endpoints(host, port, upstream_protocol, http_endpoint, tls_hint)
}

fn expand_host_endpoints(
    host: &str,
    port: u16,
    protocol: DnsProtocol,
    http_endpoint: Option<String>,
    tls_hint: Option<String>,
) -> Result<Vec<UpstreamEndpoint>> {
    let hostname_tls = tls_hint.or_else(|| tls_name_for_hostname(protocol, host));
    let at = |ip: IpAddr, service| UpstreamEndpoint {
        ip: Some(ip),
        port,
        protocol,
        tls_dns_name: hostname_tls
            .clone()
            .or_else(|| tls_name_for_address(&ip.to_string()).map(std::borrow::ToOwned::to_owned)),
        http_endpoint: http_endpoint.clone(),
        service,
    };

    if let Ok(ip) = IpAddr::from_str(host) {
        return Ok(vec![at(ip, None)]);
    }
    if let Some(service) = service_for_host(host) {
        // The table holds only addresses, which its tests parse.
        return Ok(service
            .addresses()
            .filter_map(|address| Some(at(address.parse().ok()?, Some(service))))
            .collect());
    }
    check_custom_host(host, protocol)?;
    Ok(vec![UpstreamEndpoint {
        ip: None,
        port,
        protocol,
        tls_dns_name: Some(host.to_ascii_lowercase()),
        http_endpoint,
        service: None,
    }])
}

/// Whether a custom upstream can be reached by its name, `host`.
///
/// Another resolver has to be asked for its address. An encrypted upstream
/// then proves with its certificate that it is the server the user named;
/// over plain DNS a wrong address would go unnoticed.
fn check_custom_host(host: &str, protocol: DnsProtocol) -> Result<()> {
    let problem = if host.ends_with('.') {
        // `ServerName` allows the dot, but `own_query` cannot ask for such a name.
        "ends with a dot; remove it"
    } else if !protocol.is_encrypted() {
        "is not a known resolver; use its IP address, or an encrypted protocol"
    } else if !host.contains('.')
        || !matches!(ServerName::try_from(host), Ok(ServerName::DnsName(_)))
    {
        "is not a full hostname"
    } else if classify_special_use_with(host, true).is_some() {
        "is a reserved name, which public DNS does not know; use its IP address"
    } else {
        return Ok(());
    };
    Err(DnsError::Config(format!("upstream host {host} {problem}")))
}

fn tls_dns_name_for_addr(protocol: DnsProtocol, addr: SocketAddr) -> Option<String> {
    match protocol {
        DnsProtocol::Tls | DnsProtocol::Https | DnsProtocol::H3 | DnsProtocol::Quic => {
            tls_name_for_address(&addr.ip().to_string()).map(std::borrow::ToOwned::to_owned)
        }
        DnsProtocol::Udp | DnsProtocol::Tcp => None,
    }
}

fn tls_name_for_hostname(protocol: DnsProtocol, host: &str) -> Option<String> {
    if IpAddr::from_str(host).is_ok() {
        return None;
    }
    match protocol {
        DnsProtocol::Tls | DnsProtocol::Https | DnsProtocol::H3 | DnsProtocol::Quic => {
            Some(host.to_owned())
        }
        DnsProtocol::Udp | DnsProtocol::Tcp => None,
    }
}

fn protocol_from_scheme(scheme: &str, settings_protocol: DnsProtocol) -> (DnsProtocol, u16) {
    match scheme {
        "https" => match settings_protocol {
            DnsProtocol::H3 => (DnsProtocol::H3, 443),
            _ => (DnsProtocol::Https, 443),
        },
        "quic" => (DnsProtocol::Quic, 853),
        "tls" | "dot" => (DnsProtocol::Tls, 853),
        _ => (settings_protocol, default_port_for(settings_protocol)),
    }
}

fn default_port_for(protocol: DnsProtocol) -> u16 {
    match protocol {
        DnsProtocol::Udp | DnsProtocol::Tcp => 53,
        DnsProtocol::Tls | DnsProtocol::Quic => 853,
        DnsProtocol::Https | DnsProtocol::H3 => 443,
    }
}
