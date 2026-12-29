//! The connections of the upstream pools, which keep what Hickory drops.
//!
//! Hickory reports a negative answer, `SERVFAIL` and the like as an error made
//! from the response (`DnsError::from_response`). A negative one keeps its
//! authority records, any other only its code. Whether the upstream validated
//! the answer (AD) and why it failed (RFC 8914) are lost, so each such response
//! is kept here for the attempt that is waiting for it.

use std::cell::RefCell;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::stream::{Inspect, StreamExt};
use hickory_proto::op::{DnsRequest, DnsResponse, ResponseCode};
use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::net::NetError;
use hickory_resolver::net::xfer::{DnsExchange, DnsHandle};
use hickory_resolver::{ConnectionProvider, PoolContext};

use super::named::{LOOKED_UP_ADDRESS, NamedServers};
use super::runtime::UpstreamRuntime;

tokio::task_local! {
    static FAILED: RefCell<Vec<DnsResponse>>;
}

/// Runs `sending`, a query sent through a pool, and returns with its result
/// every response to it that Hickory makes an error of.
///
/// A pool polls its connections on the task that sends the query. Only one
/// that joins the same question of another task may get an error here without
/// its response.
pub(super) async fn with_failed_responses<F: Future>(sending: F) -> (F::Output, Vec<DnsResponse>) {
    let sending = async {
        let output = sending.await;
        (output, FAILED.with(RefCell::take))
    };
    FAILED.scope(RefCell::default(), sending).await
}

fn keep_failed(result: &Result<DnsResponse, NetError>) {
    let Ok(response) = result else { return };
    let failed = match response.metadata.response_code {
        ResponseCode::NoError | ResponseCode::NXDomain => !response.contains_answer(),
        ResponseCode::Unknown(_) => false,
        _ => true,
    };
    if failed {
        // Outside `with_failed_responses` nobody asked for it.
        let _ = FAILED.try_with(|kept| kept.borrow_mut().push(response.clone()));
    }
}

/// Opens the pools' connections as [`UpstreamRuntime`] does, and those to a
/// server configured by hostname through [`NamedServers`].
#[derive(Clone)]
pub(super) struct UpstreamConnections {
    runtime: UpstreamRuntime,
    /// `None` when every server is configured by address.
    named: Option<Arc<NamedServers>>,
}

impl UpstreamConnections {
    pub(super) fn new(named: Option<Arc<NamedServers>>) -> Self {
        Self {
            runtime: UpstreamRuntime::new(),
            named,
        }
    }
}

impl ConnectionProvider for UpstreamConnections {
    type Conn = UpstreamConnection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send>>;
    type RuntimeProvider = UpstreamRuntime;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        if ip == LOOKED_UP_ADDRESS
            && let Some(named) = self.named.clone()
        {
            let config = config.clone();
            return Ok(Box::pin(async move {
                named.connect(&config).await.map(UpstreamConnection)
            }));
        }
        let opening = self.runtime.new_connection(ip, config, cx)?;
        Ok(Box::pin(async { opening.await.map(UpstreamConnection) }))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.runtime
    }
}

/// One connection, whose failed responses are kept.
#[derive(Clone)]
pub(super) struct UpstreamConnection(DnsExchange<UpstreamRuntime>);

impl DnsHandle for UpstreamConnection {
    type Response = Inspect<
        <DnsExchange<UpstreamRuntime> as DnsHandle>::Response,
        fn(&Result<DnsResponse, NetError>),
    >;
    type Runtime = UpstreamRuntime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        self.0.send(request).inspect(keep_failed)
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::DnsRequestOptions;
    use hickory_resolver::net::xfer::FirstAnswer;
    use hickory_resolver::{NameServerPool, TlsConfig};

    use super::super::endpoint::parse_upstream_endpoints;
    use super::super::resolver_opts_from_tuning;
    use super::*;
    use crate::settings::DnsProtocol;
    use crate::test_support::{a_query, serve_udp, udp_socket};

    #[tokio::test]
    async fn a_failed_response_comes_back_whole() {
        for (code, failed) in [
            (ResponseCode::NXDomain, true),
            (ResponseCode::NoError, true),
            (ResponseCode::Refused, true),
            (ResponseCode::Unknown(3000), false),
        ] {
            let (socket, addr) = udp_socket().await;
            let _server = serve_udp(socket, move |socket, peer, wire| async move {
                let request =
                    DnsRequest::from(hickory_proto::op::Message::from_vec(&wire).expect("a query"));
                let mut response =
                    hickory_proto::op::Message::response(request.id, request.op_code);
                response.queries.clone_from(&request.queries);
                response.metadata.response_code = code;
                response.metadata.authentic_data = true;
                response.set_edns(hickory_proto::op::Edns::new());
                let wire = response.to_vec().expect("encode");
                let _ = socket.send_to(&wire, peer).await;
            });
            let endpoints = parse_upstream_endpoints(&addr.to_string(), DnsProtocol::Udp);
            let context = PoolContext::new(
                resolver_opts_from_tuning(),
                TlsConfig::new().expect("a TLS configuration"),
            );
            let pool = NameServerPool::from_config(
                [endpoints.expect("an endpoint")[0].to_name_server_config()],
                Arc::new(context),
                UpstreamConnections::new(None),
            );
            let request = DnsRequest::new(a_query(7, "name.test."), DnsRequestOptions::default());

            let (result, kept) = with_failed_responses(pool.send(request).first_answer()).await;
            assert_eq!(result.is_err(), failed, "{code}");
            assert_eq!(kept.len(), usize::from(failed), "{code}");
            for response in kept {
                assert_eq!(response.metadata.response_code, code);
                assert!(response.metadata.authentic_data);
                assert!(response.edns.is_some());
            }
        }
    }
}
