//! Connects to an upstream the user configured by hostname.
//!
//! System DNS points at this resolver once it runs, so the system cannot look
//! up the resolver's own upstream. The default built-in provider is asked
//! instead, over an encrypted connection to an address compiled into the
//! daemon. Its answer need not be trusted: the upstream's certificate must
//! still match the name the user entered.
//!
//! The name is looked up when a connection is opened, not when the pools are
//! built, so the resolver starts while the host is offline and follows a
//! server that moves.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use futures_util::future::{Either, select};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::rr::{RData, RecordType};
use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::xfer::DnsExchange;
use hickory_resolver::{ConnectionProvider, PoolContext};
use tracing::{debug, warn};

use antiwire_tuning::DNS_UPSTREAM_IPV6_ANSWER_DELAY;

use super::UpstreamDns;
use super::route::has_route;
use super::runtime::UpstreamRuntime;
use crate::messages::own_query;
use crate::upstream::address_cache::Known;
use crate::upstream::{AddressCache, DOH_PORT};

/// Given to Hickory, which must have one, as the address of a server that is
/// looked up by name. It is the discard prefix's (RFC 6666), so no server has
/// it.
pub(super) const LOOKED_UP_ADDRESS: IpAddr = IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0));

/// How long an address may take to connect before the next one is tried as
/// well: the Connection Attempt Delay of RFC 8305 §5.
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Opens connections to upstreams configured by hostname.
pub(super) struct NamedServers {
    /// Where the names are looked up.
    lookups: Arc<UpstreamDns>,
    cache: AddressCache,
    runtime: UpstreamRuntime,
    context: Arc<PoolContext>,
}

impl NamedServers {
    pub(super) fn new(
        lookups: UpstreamDns,
        context: Arc<PoolContext>,
        cache: AddressCache,
    ) -> Self {
        Self {
            lookups: Arc::new(lookups),
            cache,
            runtime: UpstreamRuntime::new(),
            context,
        }
    }

    /// Connects to the server `config` names for its TLS handshake.
    pub(super) async fn connect(
        &self,
        config: &ConnectionConfig,
    ) -> Result<DnsExchange<UpstreamRuntime>, NetError> {
        match &config.protocol {
            ProtocolConfig::Tls { server_name }
            | ProtocolConfig::Https { server_name, .. }
            | ProtocolConfig::Quic { server_name }
            | ProtocolConfig::H3 { server_name, .. } => self.connect_to(server_name, config).await,
            ProtocolConfig::Udp | ProtocolConfig::Tcp => {
                Err("a plain DNS upstream has no name to look up".into())
            }
        }
    }

    async fn connect_to(
        &self,
        host: &str,
        config: &ConnectionConfig,
    ) -> Result<DnsExchange<UpstreamRuntime>, NetError> {
        let dial =
            |addresses: Vec<IpAddr>| async move { self.open_first(&addresses, config).await };
        let Some(known) = self.cache.known(host) else {
            let found = self.refresh(host, None).await?;
            return dial(found.addresses.clone()).await;
        };
        connect_known(host, &known, self.refresh(host, Some(&known)), dial).await
    }

    async fn refresh(
        &self,
        host: &str,
        previous: Option<&Arc<Known>>,
    ) -> Result<Arc<Known>, NetError> {
        let lookups = Arc::clone(&self.lookups);
        let name = host.to_owned();
        self.cache
            .refresh(host, previous, async move {
                Self::look_up(&lookups, &name).await
            })
            .await
    }

    async fn look_up(
        lookups: &UpstreamDns,
        host: &str,
    ) -> Result<(Vec<IpAddr>, Duration), NetError> {
        let (ipv4, ipv6) = both_families(
            pin!(Self::addresses(lookups, host, RecordType::A)),
            pin!(Self::addresses(lookups, host, RecordType::AAAA)),
            // The port has no part in the route.
            |ip| has_route(SocketAddr::new(ip, DOH_PORT)),
        )
        .await;
        let (mut addresses, mut ttl) = (Vec::new(), u32::MAX);
        let mut failure = None;
        for answer in [Some(ipv4), ipv6].into_iter().flatten() {
            match answer {
                Ok((found, found_ttl)) if !found.is_empty() => {
                    addresses.extend(found);
                    ttl = ttl.min(found_ttl);
                }
                Ok(_) => {}
                Err(error) => failure = Some(error),
            }
        }
        if addresses.is_empty() {
            let error = failure.unwrap_or_else(|| NetError::from(format!("{host} has no address")));
            warn!(host, %error, "could not look up the address of the dns upstream");
            return Err(error);
        }
        debug!(host, ?addresses, ttl, "looked up the dns upstream");
        Ok((addresses, Duration::from_secs(ttl.into())))
    }

    /// The addresses of one type `host` has, and how long they may be kept.
    async fn addresses(lookups: &UpstreamDns, host: &str, record_type: RecordType) -> Answer {
        let query = own_query(host, record_type)
            .ok_or_else(|| NetError::from(format!("{host} is not a hostname")))?;
        let answer = lookups
            .exchange(&query, None)
            .await
            .map_err(|error| NetError::from(format!("looking up {host}: {error}")))?;
        let answers = &answer.message.answers;
        let addresses = answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some(IpAddr::V4(address.0)),
                RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                _ => None,
            })
            .collect();
        // An alias on the way expires as the address does.
        let ttl = answers.iter().map(|record| record.ttl).min().unwrap_or(0);
        Ok((addresses, ttl))
    }

    /// Connects to the first of `addresses` that answers. Each next one is
    /// tried when the one before fails, or has not answered within
    /// [`CONNECTION_ATTEMPT_DELAY`] (RFC 8305 §5).
    async fn open_first(
        &self,
        addresses: &[IpAddr],
        config: &ConnectionConfig,
    ) -> Result<DnsExchange<UpstreamRuntime>, NetError> {
        let mut waiting =
            in_dial_order(addresses, |ip| has_route(SocketAddr::new(ip, config.port))).into_iter();
        let mut opening = FuturesUnordered::new();
        let mut failure = NetError::NoConnections;
        loop {
            if let Some(ip) = waiting.next() {
                match self.runtime.new_connection(ip, config, &self.context) {
                    Ok(connection) => opening.push(connection),
                    Err(error) => {
                        failure = error;
                        continue;
                    }
                }
            } else if opening.is_empty() {
                return Err(failure);
            }
            let head_start = if waiting.len() == 0 {
                Duration::MAX
            } else {
                CONNECTION_ATTEMPT_DELAY
            };
            match tokio::time::timeout(head_start, opening.next()).await {
                Ok(Some(Ok(connection))) => return Ok(connection),
                Ok(Some(Err(error))) => failure = error,
                Ok(None) | Err(_) => {}
            }
        }
    }
}

/// The addresses of one family, and how many seconds they may be kept.
type Answer = Result<(Vec<IpAddr>, u32), NetError>;

/// The answers of a server's two lookups. `None` for IPv6 when it has not come
/// [`DNS_UPSTREAM_IPV6_ANSWER_DELAY`] after an IPv4 address that `has_route`
/// finds a route to.
///
/// IPv4 is always waited for, because it is what is dialled first: see
/// [`in_dial_order`].
async fn both_families(
    ipv4: impl Future<Output = Answer> + Unpin,
    ipv6: impl Future<Output = Answer> + Unpin,
    has_route: impl Fn(IpAddr) -> bool,
) -> (Answer, Option<Answer>) {
    match select(ipv4, ipv6).await {
        Either::Left((ipv4, ipv6)) => {
            let usable = |(found, _): &(Vec<IpAddr>, u32)| found.iter().any(|&ip| has_route(ip));
            let limit = if ipv4.as_ref().is_ok_and(usable) {
                DNS_UPSTREAM_IPV6_ANSWER_DELAY
            } else {
                Duration::MAX
            };
            (ipv4, tokio::time::timeout(limit, ipv6).await.ok())
        }
        Either::Right((ipv6, ipv4)) => (ipv4.await, Some(ipv6)),
    }
}

/// Connects to `host`, last found at `known`, with `dial`, which connects to the
/// first of some addresses that answers. An expired address is dialled while
/// `refresh` looks for a newer one, any other is looked up again once it fails.
async fn connect_known<C, F>(
    host: &str,
    known: &Known,
    refresh: impl Future<Output = Result<Arc<Known>, NetError>>,
    dial: impl Fn(Vec<IpAddr>) -> F,
) -> Result<C, NetError>
where
    F: Future<Output = Result<C, NetError>>,
{
    tokio::pin!(refresh);
    // Start the refresh first, so it runs even if the address connects at once.
    if known.expired()
        && let Poll::Ready(result) = futures_util::poll!(refresh.as_mut())
    {
        // Another connection has just found newer addresses, or failed to.
        let addresses =
            result.map_or_else(|_| known.addresses.clone(), |found| found.addresses.clone());
        return dial(addresses).await;
    }

    // The dial is polled first, so it is under way before a refresh can end the wait.
    let cached = dial(known.addresses.clone());
    tokio::pin!(cached);
    let (found, failure) = tokio::select! {
        biased;
        result = &mut cached => match result {
            Ok(connection) => return Ok(connection),
            Err(error) => match refresh.await {
                Ok(found) => (found, Some(error)),
                Err(lookup) => {
                    debug!(host, error = %lookup, "no newer address for the dns upstream");
                    return Err(error);
                }
            },
        },
        result = &mut refresh, if known.expired() => match result {
            Ok(found) => (found, None),
            Err(_) => return cached.await,
        },
    };

    let new: Vec<IpAddr> = found
        .addresses
        .iter()
        .copied()
        .filter(|ip| !known.addresses.contains(ip))
        .collect();
    match failure {
        Some(error) if new.is_empty() => Err(error),
        Some(_) => dial(new).await,
        None if new.is_empty() => cached.await,
        None => {
            // The attempt under way may still be the one that connects.
            let newer = pin!(dial(new));
            let (connection, _) = futures_util::future::select_ok([newer, cached]).await?;
            Ok(connection)
        }
    }
}

/// `addresses` in the order to try them: the families alternate, so a broken
/// one costs a single delay (RFC 8305 §4). IPv4 goes first, as it does for the
/// built-in providers. Addresses `has_route` finds no route to are left out,
/// unless that is all of them.
fn in_dial_order(addresses: &[IpAddr], has_route: impl Fn(IpAddr) -> bool) -> Vec<IpAddr> {
    let mut routed: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|&ip| has_route(ip))
        .collect();
    if routed.is_empty() {
        routed = addresses.to_vec();
    }
    let (ipv4, ipv6): (Vec<IpAddr>, Vec<IpAddr>) = routed.iter().partition(|ip| ip.is_ipv4());
    (0..ipv4.len().max(ipv6.len()))
        .flat_map(|index| [ipv4.get(index), ipv6.get(index)])
        .flatten()
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::op::Message;
    use hickory_resolver::TlsConfig;
    use parking_lot::Mutex;
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::super::{build_upstream_dns, resolver_opts_from_tuning};
    use super::*;
    use crate::settings::DnsProtocol;
    use crate::test_support::{a_record, serve_udp, udp_socket};

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    /// Nothing listens here on the port the tests use.
    const DEAD: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    /// Named servers whose lookups find [`LOOPBACK`], or nothing at all, and
    /// how many queries that took.
    async fn named(found: bool) -> (NamedServers, Arc<AtomicUsize>) {
        let release = CancellationToken::new();
        release.cancel();
        named_after(found, release).await
    }

    async fn named_after(
        found: bool,
        release: CancellationToken,
    ) -> (NamedServers, Arc<AtomicUsize>) {
        let (socket, addr) = udp_socket().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        serve_udp(socket, move |socket, peer, wire| {
            count.fetch_add(1, Ordering::SeqCst);
            let release = release.clone();
            async move {
                release.cancelled().await;
                let query = Message::from_vec(&wire).expect("a query");
                let question = &query.queries[0];
                let mut answer = Message::response(query.id, query.op_code);
                answer.queries.clone_from(&query.queries);
                if found && question.query_type() == RecordType::A {
                    let name = question.name().to_ascii();
                    answer.add_answer(a_record(&name, 60, Ipv4Addr::LOCALHOST));
                }
                let wire = answer.to_vec().expect("encode");
                let _ = socket.send_to(&wire, peer).await;
            }
        });
        (named_from(addr), asked)
    }

    /// Named servers that are looked up at `addr`.
    fn named_from(addr: SocketAddr) -> NamedServers {
        let lookups = build_upstream_dns(DnsProtocol::Udp, &[addr.to_string()]).expect("lookups");
        let context = PoolContext::new(
            resolver_opts_from_tuning(),
            TlsConfig::new().expect("a TLS configuration"),
        );
        NamedServers::new(lookups, Arc::new(context), AddressCache::default())
    }

    /// The regression this guards: the first connection waited for the IPv6
    /// lookup to time out, with the IPv4 address at hand.
    #[tokio::test]
    async fn an_ipv6_lookup_without_an_answer_does_not_hold_up_the_first_connection() {
        let (socket, addr) = udp_socket().await;
        serve_udp(socket, |socket, peer, wire| async move {
            let query = Message::from_vec(&wire).expect("a query");
            if query.queries[0].query_type() == RecordType::A {
                let mut answer = Message::response(query.id, query.op_code);
                answer.queries.clone_from(&query.queries);
                let name = query.queries[0].name().to_ascii();
                answer.add_answer(a_record(&name, 60, Ipv4Addr::LOCALHOST));
                let wire = answer.to_vec().expect("encode");
                let _ = socket.send_to(&wire, peer).await;
            }
        });
        let named = named_from(addr);
        let (_listener, config) = server().await;
        let connecting = named.connect_to("half.resolver.example", &config);
        let _connection = tokio::time::timeout(antiwire_tuning::DNS_TRANSPORT_TIMEOUT, connecting)
            .await
            .expect("do not wait out the IPv6 lookup")
            .expect("connected");
    }

    /// A server to connect to, and how: plain TCP, which needs no certificate.
    async fn server() -> (TcpListener, ConnectionConfig) {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
        let mut config = ConnectionConfig::tcp();
        config.port = listener.local_addr().expect("address").port();
        (listener, config)
    }

    #[tokio::test]
    async fn a_name_is_looked_up_once_while_its_address_is_fresh() {
        let (named, asked) = named(true).await;
        let (listener, config) = server().await;
        for _ in 0..2 {
            let (connected, accepted) = tokio::join!(
                named.connect_to("fresh.resolver.example", &config),
                listener.accept()
            );
            let _connection = connected.expect("connected");
            accepted.expect("accepted");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2, "one A and one AAAA query");
        assert_eq!(
            named
                .cache
                .known("fresh.resolver.example")
                .unwrap()
                .addresses,
            [LOOPBACK]
        );
    }

    #[tokio::test]
    async fn another_pool_can_connect_when_its_bootstrap_provider_is_unavailable() {
        let (first, _) = named(true).await;
        let (mut second, asked) = named(false).await;
        second.cache = first.cache.clone();
        let (_listener, config) = server().await;
        let host = "shared.resolver.example";
        drop(
            first
                .connect_to(host, &config)
                .await
                .expect("learn address"),
        );
        drop(first);
        drop(
            second
                .connect_to(host, &config)
                .await
                .expect("reuse address"),
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_server_that_moved_is_looked_up_again() {
        let (named, asked) = named(true).await;
        let (_listener, config) = server().await;
        let host = "moved.resolver.example";
        named
            .cache
            .remember(host, vec![DEAD], Duration::from_secs(60));

        let _connection = named.connect_to(host, &config).await.expect("connected");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert_eq!(named.cache.known(host).unwrap().addresses, [LOOPBACK]);
    }

    /// A resolver may give the same addresses in another order, or fewer of them.
    #[tokio::test]
    async fn addresses_that_just_failed_are_not_tried_again() {
        let (named, asked) = named(true).await;
        let (listener, plain) = server().await;
        let host = "down.resolver.example";
        let mut config = ConnectionConfig::tls(host.into());
        config.port = plain.port;
        named
            .cache
            .remember(host, vec![DEAD, LOOPBACK], Duration::from_secs(60));

        // Every handshake fails, for the server hangs up at once.
        let dialled = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&dialled);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert!(named.connect_to(host, &config).await.is_err());
        assert_eq!(asked.load(Ordering::SeqCst), 2, "it may have moved");
        assert_eq!(dialled.load(Ordering::SeqCst), 1);
    }

    /// A network can block the default provider and not the user's own.
    #[tokio::test]
    async fn an_expired_address_is_used_when_the_lookup_fails() {
        let (named, asked) = named(false).await;
        let (_listener, config) = server().await;
        let host = "expired.resolver.example";
        named.cache.remember(host, vec![LOOPBACK], Duration::ZERO);

        let previous = named.cache.known(host).unwrap();
        let _connection = named.connect_to(host, &config).await.expect("connected");
        assert!(named.refresh(host, Some(&previous)).await.is_err());
        assert!(Arc::ptr_eq(&previous, &named.cache.known(host).unwrap()));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn expired_connections_do_not_wait_for_the_one_background_refresh() {
        let release = CancellationToken::new();
        let (named, asked) = named_after(true, release.clone()).await;
        let (_listener, config) = server().await;
        let host = "slow.resolver.example";
        named.cache.remember(host, vec![LOOPBACK], Duration::ZERO);
        let previous = named.cache.known(host).unwrap();

        // The bootstrap server cannot answer until both connections finish.
        let connected = Box::pin(async {
            tokio::try_join!(
                named.connect_to(host, &config),
                named.connect_to(host, &config)
            )
        });
        let _connections = tokio::time::timeout(antiwire_tuning::DNS_TRANSPORT_TIMEOUT, connected)
            .await
            .expect("do not wait for bootstrap")
            .expect("cached connections");
        // Wait for the worker to run without initiating a refresh ourselves.
        tokio::time::timeout(antiwire_tuning::DNS_TRANSPORT_TIMEOUT, async {
            while asked.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background lookup started");
        release.cancel();
        let updated = named
            .refresh(host, Some(&previous))
            .await
            .expect("refreshed");
        assert!(!updated.expired());
        assert_eq!(asked.load(Ordering::SeqCst), 2, "one A and one AAAA");
    }

    /// Runs [`both_families`] on the paused clock, with each answer given as the
    /// milliseconds it takes and whether it has an address. Returns whether the
    /// IPv6 answer was waited for, and how long that took.
    async fn wait_for_both(ipv4: (u64, bool), ipv6: (u64, bool), routed: bool) -> (bool, u64) {
        let answer = |(millis, found): (u64, bool), ip| async move {
            after(millis).await;
            Ok((found.then_some(ip).into_iter().collect(), 60))
        };
        let started = tokio::time::Instant::now();
        let (_, ipv6) = both_families(
            pin!(answer(ipv4, LOOPBACK)),
            pin!(answer(ipv6, DEAD)),
            |_| routed,
        )
        .await;
        let took = started.elapsed().as_millis().try_into().expect("short");
        (ipv6.is_some(), took)
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv6_answer_is_waited_for_only_as_long_as_it_is_worth() {
        const LATE: u64 = 1600;
        let limit = u64::try_from(DNS_UPSTREAM_IPV6_ANSWER_DELAY.as_millis()).expect("short");
        for (ipv4, ipv6, routed, expected) in [
            // An IPv4 address is at hand.
            ((10, true), (LATE, true), true, (false, 10 + limit)),
            ((10, true), (limit, true), true, (true, limit)),
            // There is nothing to connect to without IPv6.
            ((10, false), (LATE, true), true, (true, LATE)),
            ((10, true), (LATE, true), false, (true, LATE)),
            // IPv4 is dialled first, so it is never given up.
            ((LATE, true), (10, true), true, (true, LATE)),
        ] {
            assert_eq!(
                wait_for_both(ipv4, ipv6, routed).await,
                expected,
                "IPv4 {ipv4:?}, IPv6 {ipv6:?}, IPv4 route: {routed}"
            );
        }
    }

    const OLD: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const NEW: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const FRESH: Duration = Duration::from_secs(60);
    const EXPIRED: Duration = Duration::ZERO;
    /// A dial that outlasts everything it is raced against.
    const HANGS: (u64, bool) = (3_600_000, false);

    async fn after(millis: u64) {
        // Even an empty sleep takes a turn of the timer.
        if millis > 0 {
            tokio::time::sleep(Duration::from_millis(millis)).await;
        }
    }

    /// Runs [`connect_known`] for a server known at [`OLD`] for `ttl`, on the
    /// paused clock. `lookup` ends after so many milliseconds with an address
    /// or a failure, and a dial to [`OLD`] or [`NEW`] connects or fails after
    /// those of `old` or `new`. Returns the address connected to, or the
    /// error, and the addresses dialled.
    async fn race(
        ttl: Duration,
        lookup: (u64, Option<IpAddr>),
        old: (u64, bool),
        new: (u64, bool),
    ) -> (Result<IpAddr, String>, Vec<IpAddr>) {
        let host = "raced.resolver.example";
        let cache = AddressCache::default();
        cache.remember(host, vec![OLD], ttl);
        let known = cache.known(host).unwrap();
        let refresh = async {
            after(lookup.0).await;
            let found = lookup.1.ok_or("the lookup failed")?;
            cache.remember(host, vec![found], FRESH);
            Ok(cache.known(host).unwrap())
        };
        let dialled = Mutex::new(Vec::new());
        let dial = |addresses: Vec<IpAddr>| {
            let dialled = &dialled;
            async move {
                let ip = addresses[0];
                dialled.lock().extend(addresses);
                let (millis, connects) = if ip == OLD { old } else { new };
                after(millis).await;
                connects
                    .then_some(ip)
                    .ok_or_else(|| NetError::from(format!("{ip} failed")))
            }
        };
        let result = connect_known(host, &known, refresh, dial).await;
        (
            result.map_err(|error| error.to_string()),
            dialled.into_inner(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_already_superseded_is_not_dialled() {
        let raced = race(EXPIRED, (0, Some(NEW)), (0, true), (10, true)).await;
        assert_eq!(raced, (Ok(NEW), vec![NEW]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_address_is_dialled_while_its_refresh_is_held() {
        let raced = race(EXPIRED, (0, None), (10, true), HANGS).await;
        assert_eq!(raced, (Ok(OLD), vec![OLD]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_address_rescues_an_attempt_that_hangs() {
        let raced = race(EXPIRED, (10, Some(NEW)), HANGS, (10, true)).await;
        assert_eq!(raced, (Ok(NEW), vec![OLD, NEW]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_address_wins_a_tie() {
        let raced = race(EXPIRED, (10, Some(NEW)), (30, true), (20, true)).await;
        assert_eq!(raced, (Ok(NEW), vec![OLD, NEW]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_under_way_outlives_a_newer_address_that_fails() {
        let raced = race(EXPIRED, (10, Some(NEW)), (50, true), (10, false)).await;
        assert_eq!(raced, (Ok(OLD), vec![OLD, NEW]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unchanged_address_is_not_dialled_twice() {
        let raced = race(EXPIRED, (10, Some(OLD)), (50, true), HANGS).await;
        assert_eq!(raced, (Ok(OLD), vec![OLD]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_address_that_fails_waits_for_the_refresh() {
        let raced = race(EXPIRED, (50, Some(NEW)), (10, false), (10, true)).await;
        assert_eq!(raced, (Ok(NEW), vec![OLD, NEW]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_does_not_hide_why_the_address_failed() {
        for ttl in [EXPIRED, FRESH] {
            let raced = race(ttl, (50, None), (10, false), HANGS).await;
            assert_eq!(raced, (Err(format!("{OLD} failed")), vec![OLD]));
        }
    }

    #[tokio::test]
    async fn a_name_without_an_address_cannot_be_connected_to() {
        let (named, _) = named(false).await;
        let (_listener, config) = server().await;
        let error = named
            .connect_to("missing.resolver.example", &config)
            .await
            .err()
            .expect("nothing to connect to");
        assert!(error.to_string().contains("has no address"), "{error}");
    }

    #[tokio::test]
    async fn the_next_address_is_tried_when_one_fails() {
        let (named, _) = named(false).await;
        let (_listener, config) = server().await;
        let _connection = named
            .open_first(&[DEAD, LOOPBACK], &config)
            .await
            .expect("connected to the one that works");
    }

    #[test]
    fn families_alternate_and_unrouted_addresses_are_left_out() {
        let ip = |text: &str| text.parse::<IpAddr>().expect("address");
        let all = [
            ip("2001:db8::1"),
            ip("2001:db8::2"),
            ip("192.0.2.1"),
            ip("192.0.2.2"),
        ];
        assert_eq!(
            in_dial_order(&all, |_| true),
            [all[2], all[0], all[3], all[1]]
        );
        assert_eq!(in_dial_order(&all, |ip| ip.is_ipv6()), [all[0], all[1]]);
        assert_eq!(
            in_dial_order(&all, |_| false),
            [all[2], all[0], all[3], all[1]],
            "offline, there is nothing to choose by"
        );
    }
}
