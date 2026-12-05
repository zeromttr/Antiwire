//! Configured-upstream parsing into dialable endpoints.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use url::Url;

use crate::listener::{dns_listen_addr, dns_listen_addr_v6};
use crate::settings::DnsProtocol;
use crate::special_use::is_localhost;
use crate::{DnsError, Result};

use super::super::providers::{bootstrap_ipv4_for_host, tls_name_for_address};

/// Parses each configured upstream, collecting the failures of the ones that
/// did not yield any dialable endpoint. An upstream named by a host is dialled
/// at `bootstrap` when that is not empty.
pub(super) fn collect_upstream_endpoints(
    protocol: DnsProtocol,
    upstreams: &[String],
    bootstrap: &[String],
) -> Result<(Vec<UpstreamEndpoint>, Vec<String>)> {
    let mut collected = Vec::new();
    let mut errors = Vec::new();

    for (index, upstream) in upstreams.iter().enumerate() {
        match parse_upstream_endpoints(upstream, protocol, bootstrap) {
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
    pub(super) socket_addr: SocketAddr,
    pub(super) protocol: DnsProtocol,
    pub(super) tls_dns_name: Option<String>,
    pub(super) http_endpoint: Option<String>,
}

impl UpstreamEndpoint {
    /// `address:port`, plus the TLS name, for logs; never the URL path.
    pub(super) fn label(&self) -> String {
        let mut label = format!("{}:{}", self.socket_addr.ip(), self.socket_addr.port());
        if let Some(tls) = &self.tls_dns_name {
            label.push('/');
            label.push_str(tls);
        }
        label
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
            None => Arc::from(self.socket_addr.ip().to_string()),
        }
    }

    /// Whether this is DNS over HTTPS to an IPv6 address with no name to give it.
    ///
    /// Hickory 0.26 uses the one server name both for the TLS handshake, which takes an
    /// IPv6 address only without brackets, and as the authority of every HTTP request,
    /// which takes one only with them (`hickory-net` `h2.rs` and `http.rs`,
    /// `RequestContext::build`; `http` `uri::Authority`). No form of the address serves
    /// both, so every request to it would fail.
    fn is_unnamed_https_on_ipv6(&self) -> bool {
        matches!(self.protocol, DnsProtocol::Https | DnsProtocol::H3)
            && self.socket_addr.is_ipv6()
            && self.tls_dns_name.is_none()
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
        connection.port = self.socket_addr.port();
        let mut connections = vec![connection];
        if self.protocol == DnsProtocol::Udp {
            let mut truncation_retry = ConnectionConfig::tcp();
            truncation_retry.port = self.socket_addr.port();
            connections.push(truncation_retry);
        }
        NameServerConfig::new(self.socket_addr.ip(), true, connections)
    }
}

/// Parses one upstream entry into dialable endpoints (may expand hostnames to bootstrap IPs).
///
/// An entry that leads back to this resolver is refused. Another resolver on this host is a
/// valid upstream, on any other loopback address or port, and so is one on the local network.
/// So is DNS over HTTPS to an IPv6 address with no name: see
/// [`UpstreamEndpoint::is_unnamed_https_on_ipv6`].
pub(super) fn parse_upstream_endpoints(
    input: &str,
    protocol: DnsProtocol,
    bootstrap: &[String],
) -> Result<Vec<UpstreamEndpoint>> {
    let endpoints = parse_endpoints(input, protocol, bootstrap)?;
    if let Some(own) = endpoints
        .iter()
        .find(|endpoint| reaches_this_resolver(endpoint.socket_addr))
    {
        return Err(DnsError::Config(format!(
            "upstream {} is this resolver's own address, so it would answer its own queries",
            own.socket_addr
        )));
    }
    if let Some(unnamed) = endpoints
        .iter()
        .find(|endpoint| endpoint.is_unnamed_https_on_ipv6())
    {
        return Err(DnsError::Config(format!(
            "DNS over HTTPS cannot reach {} by its IPv6 address alone; name the resolver by a host name and give {} as its bootstrap address",
            unnamed.socket_addr,
            unnamed.socket_addr.ip()
        )));
    }
    Ok(endpoints)
}

/// Whether a query sent to `address` comes back to this resolver: one of the two sockets it
/// listens on, or the unspecified address with their port, which an operating system
/// delivers to this host.
fn reaches_this_resolver(address: SocketAddr) -> bool {
    let listeners = [dns_listen_addr(), dns_listen_addr_v6()];
    listeners.contains(&address)
        || (address.ip().is_unspecified()
            && listeners
                .iter()
                .any(|listener| listener.port() == address.port()))
}

fn parse_endpoints(
    input: &str,
    protocol: DnsProtocol,
    bootstrap: &[String],
) -> Result<Vec<UpstreamEndpoint>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.contains("://") {
        return parse_url_upstream(trimmed, protocol, bootstrap);
    }

    if trimmed.contains('/') {
        return parse_url_upstream(&format!("https://{trimmed}"), protocol, bootstrap);
    }

    if let Ok(addr) = SocketAddr::from_str(trimmed) {
        let tls = tls_dns_name_for_addr(protocol, addr);
        return Ok(vec![endpoint_for_socket(addr, protocol, tls, None)]);
    }

    // A host or an address alone takes the default port below. An IPv6 address has
    // colons of its own, bracketed or not.
    let alone = bare_host(trimmed);
    let address = IpAddr::from_str(alone).is_ok();
    if let Some((host, port)) = trimmed.split_once(':').filter(|_| !address) {
        let port = port
            .parse::<u16>()
            .map_err(|error| DnsError::Config(format!("invalid upstream port: {error}")))?;
        let host = bare_host(host);
        let tls_hint = tls_name_for_hostname(protocol, host);
        return expand_host_endpoints(host, port, protocol, None, tls_hint, bootstrap);
    }

    let default_port = default_port_for(protocol);
    expand_host_endpoints(alone, default_port, protocol, None, None, bootstrap)
}

/// `host` as the parsers below take it: without the trailing dot a fully qualified
/// name may carry, which a TLS server name must not (RFC 6066 §3), and an IPv6
/// address without its brackets.
fn bare_host(host: &str) -> &str {
    let host = host.strip_suffix('.').unwrap_or(host);
    match host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) if Ipv6Addr::from_str(inner).is_ok() => inner,
        _ => host,
    }
}

/// `input` without the variable RFC 8484 publishes a `DoH` endpoint with, as the URI
/// template `{?dns}`, or `{&dns}` after a query of its own. It stands for the query a
/// GET request carries; Hickory sends POST, which has none.
fn without_doh_template(input: &str) -> &str {
    input
        .strip_suffix("{?dns}")
        .or_else(|| input.strip_suffix("{&dns}"))
        .unwrap_or(input)
}

fn parse_url_upstream(
    input: &str,
    protocol: DnsProtocol,
    bootstrap: &[String],
) -> Result<Vec<UpstreamEndpoint>> {
    let url = Url::parse(without_doh_template(input))
        .map_err(|error| DnsError::Config(format!("invalid upstream URL: {error}")))?;

    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| DnsError::Config("upstream URL missing host".to_owned()))?;
    // `url` serializes IPv6 hosts bracketed ("[2001:db8::1]"), and keeps a name's
    // trailing dot; every parser below — `IpAddr::from_str`, the bootstrap table,
    // TLS naming — wants neither.
    let host = bare_host(host);

    if scheme == "http" {
        return Err(DnsError::Config(
            "plain http:// DNS upstreams are not supported; use https://".to_owned(),
        ));
    }
    let (upstream_protocol, default_port) = protocol_from_scheme(scheme, protocol)?;
    let port = url.port().unwrap_or(default_port);
    // A query, such as an access token, goes with the path.
    let http_endpoint = (scheme == "https").then(|| {
        let path = match url.path() {
            "" | "/" => "/dns-query",
            path => path,
        };
        match url.query().filter(|query| !query.is_empty()) {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        }
    });

    let tls_hint = if IpAddr::from_str(host).is_ok() {
        tls_name_for_address(host).map(std::borrow::ToOwned::to_owned)
    } else {
        Some(host.to_owned())
    };

    expand_host_endpoints(
        host,
        port,
        upstream_protocol,
        http_endpoint,
        tls_hint,
        bootstrap,
    )
}

/// The endpoints for `host` on `port`. An address is dialled as it is, and a
/// host at its [`host_addresses`]; the handshake still names the host.
fn expand_host_endpoints(
    host: &str,
    port: u16,
    protocol: DnsProtocol,
    http_endpoint: Option<String>,
    tls_hint: Option<String>,
    bootstrap: &[String],
) -> Result<Vec<UpstreamEndpoint>> {
    if host.is_empty() {
        return Err(DnsError::Config("upstream names no host".to_owned()));
    }
    let hostname_tls = tls_hint.or_else(|| tls_name_for_hostname(protocol, host));

    if let Ok(ip) = IpAddr::from_str(host) {
        let tls =
            hostname_tls.or_else(|| tls_name_for_address(host).map(std::borrow::ToOwned::to_owned));
        return Ok(vec![endpoint_for_socket(
            SocketAddr::new(ip, port),
            protocol,
            tls,
            http_endpoint,
        )]);
    }

    // IPv6 endpoints are kept like any other: hickory dials them, and the
    // health registry sinks unreachable ones instead of this parser silently
    // discarding reachability.
    Ok(host_addresses(host, bootstrap)?
        .into_iter()
        .map(|ip| {
            let tls = hostname_tls.clone().or_else(|| {
                tls_name_for_address(&ip.to_string()).map(std::borrow::ToOwned::to_owned)
            });
            endpoint_for_socket(
                SocketAddr::new(ip, port),
                protocol,
                tls,
                http_endpoint.clone(),
            )
        })
        .collect())
}

/// The addresses to dial for `host`.
///
/// System DNS points at this resolver once it runs, so it cannot look up its
/// own upstream: a host is dialled at the bootstrap addresses the user gave for
/// it, or else at those its resolver service publishes. A `localhost` name needs
/// neither: it is this host's loopback addresses, as this resolver answers it.
fn host_addresses(host: &str, bootstrap: &[String]) -> Result<Vec<IpAddr>> {
    if !bootstrap.is_empty() {
        return bootstrap
            .iter()
            .map(|address| {
                let bare = address.trim().trim_start_matches('[').trim_end_matches(']');
                IpAddr::from_str(bare).map_err(|_| {
                    DnsError::Config(format!("bootstrap address {address} is not an IP address"))
                })
            })
            .collect();
    }
    if is_localhost(host) {
        return Ok(vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]);
    }
    let published = bootstrap_ipv4_for_host(host).ok_or_else(|| {
        DnsError::Config(format!(
            "upstream host {host} is not a known resolver, so it cannot be looked up; give its IP address as a bootstrap address"
        ))
    })?;
    Ok(published
        .iter()
        .filter_map(|address| IpAddr::from_str(address).ok())
        .collect())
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

fn endpoint_for_socket(
    socket_addr: SocketAddr,
    protocol: DnsProtocol,
    tls_dns_name: Option<String>,
    http_endpoint: Option<String>,
) -> UpstreamEndpoint {
    UpstreamEndpoint {
        socket_addr,
        protocol,
        tls_dns_name,
        http_endpoint,
    }
}

/// The transport a URL's scheme names, and its default port. `https` follows the
/// settings between HTTP/2 and HTTP/3. `udp` and `tcp` are plain DNS, for a
/// resolver on this host or the local network that speaks nothing else.
fn protocol_from_scheme(
    scheme: &str,
    settings_protocol: DnsProtocol,
) -> Result<(DnsProtocol, u16)> {
    let protocol = match scheme {
        "https" if settings_protocol == DnsProtocol::H3 => DnsProtocol::H3,
        "https" => DnsProtocol::Https,
        "quic" => DnsProtocol::Quic,
        "tls" | "dot" => DnsProtocol::Tls,
        "udp" => DnsProtocol::Udp,
        "tcp" => DnsProtocol::Tcp,
        _ => {
            return Err(DnsError::Config(format!(
                "{scheme}:// DNS upstreams are not supported; use https://, tls://, quic://, udp:// or tcp://"
            )))
        }
    };
    Ok((protocol, default_port_for(protocol)))
}

fn default_port_for(protocol: DnsProtocol) -> u16 {
    match protocol {
        DnsProtocol::Udp | DnsProtocol::Tcp => 53,
        DnsProtocol::Tls | DnsProtocol::Quic => 853,
        DnsProtocol::Https | DnsProtocol::H3 => 443,
    }
}
