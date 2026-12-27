//! Servers that do not know EDNS.

use hickory_proto::op::ResponseCode;

use super::*;
use crate::test_support::{serve_udp, udp_socket};

/// What such a server does with a query that has an OPT record.
#[derive(Clone, Copy, Debug)]
enum Reaction {
    Refuse(ResponseCode),
    /// Refuses with a header alone, which Hickory ignores over UDP because the
    /// question is missing.
    RefuseWithoutQuestion,
    Drop,
}

/// A UDP server without EDNS, and whether each query it received had an OPT
/// record.
struct OldUdp {
    addr: SocketAddr,
    had_opt: Arc<parking_lot::Mutex<Vec<bool>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl OldUdp {
    async fn start(reaction: Reaction) -> Self {
        let (socket, addr) = udp_socket().await;
        let had_opt = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen = Arc::clone(&had_opt);
        let task = serve_udp(socket, move |socket, peer, wire| {
            let request = Message::from_vec(&wire).expect("a query");
            seen.lock().push(request.edns.is_some());
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.queries.clone_from(&request.queries);
            let answered = match reaction {
                _ if request.edns.is_none() => {
                    let name = request.queries[0].name().to_ascii();
                    let address = std::net::Ipv4Addr::new(192, 0, 2, 7);
                    response.add_answer(crate::test_support::a_record(&name, 30, address));
                    true
                }
                Reaction::Refuse(code) => {
                    response.metadata.response_code = code;
                    true
                }
                Reaction::RefuseWithoutQuestion => {
                    response.metadata.response_code = ResponseCode::FormErr;
                    response.queries.clear();
                    true
                }
                Reaction::Drop => false,
            };
            async move {
                if answered {
                    let wire = response.to_vec().expect("encode");
                    let _ = socket.send_to(&wire, peer).await;
                }
            }
        });
        Self {
            addr,
            had_opt,
            _task: task,
        }
    }
}

/// The regression this guards: every query sent upstream has an OPT record,
/// so a server without EDNS answered none of them.
#[tokio::test]
async fn a_server_without_edns_is_asked_without_it() {
    for reaction in [
        Reaction::Refuse(ResponseCode::FormErr),
        Reaction::Refuse(ResponseCode::NotImp),
        Reaction::RefuseWithoutQuestion,
        Reaction::Drop,
    ] {
        let server = OldUdp::start(reaction).await;
        let upstream =
            build_upstream_dns(DnsProtocol::Udp, &[server.addr.to_string()]).expect("upstream");

        let first = upstream.exchange(&query(1, "first.test."), None).await;
        let first = first.unwrap_or_else(|error| panic!("{reaction:?}: {error}"));
        assert_eq!(first.message.answers.len(), 1, "{reaction:?}");
        assert_eq!(upstream.tiers[0].health.consecutive_failures(), 0);

        // The server is known now, so the next query is right the first time.
        server.had_opt.lock().clear();
        let next = upstream.exchange(&query(2, "next.test."), None).await;
        assert!(next.is_ok(), "{reaction:?}");
        assert_eq!(*server.had_opt.lock(), [false], "{reaction:?}");
    }
}

/// Packets are lost and servers go offline. Neither may cost a server that knows
/// EDNS its DNSSEC records and extended errors.
#[tokio::test]
async fn a_server_that_has_answered_edns_is_asked_with_it_when_it_goes_silent() {
    let server = SwitchableUdp::start(true).await;
    let upstream =
        build_upstream_dns(DnsProtocol::Udp, &[server.addr.to_string()]).expect("upstream");
    let answered = upstream.exchange(&query(1, "first.test."), None).await;
    assert!(answered.is_ok());

    server.responding.store(false, Ordering::Relaxed);
    let silent = upstream.exchange(&query(2, "next.test."), None).await;
    assert!(silent.is_err());
    let last = server.last_query.lock().take().expect("a query");
    assert_eq!(last.queries[0].name().to_ascii(), "next.test.");
    assert!(last.edns.is_some());
}

/// A server also refuses a query it does not support, with EDNS or without it.
#[tokio::test]
async fn a_refusal_of_the_query_itself_is_passed_on_and_keeps_edns() {
    let (socket, addr) = udp_socket().await;
    let had_opt = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = Arc::clone(&had_opt);
    let _server = serve_udp(socket, move |socket, peer, wire| {
        let request = Message::from_vec(&wire).expect("a query");
        seen.lock().push(request.edns.is_some());
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.queries.clone_from(&request.queries);
        response.metadata.response_code = ResponseCode::NotImp;
        if let Some(mut edns) = request.edns {
            let reason = crate::ede::build_ede_option(crate::ede::EDE_BLOCKED, None);
            edns.options_mut().insert(reason);
            response.set_edns(edns);
        }
        let wire = response.to_vec().expect("encode");
        async move {
            let _ = socket.send_to(&wire, peer).await;
        }
    });
    let upstream = build_upstream_dns(DnsProtocol::Udp, &[addr.to_string()]).expect("upstream");

    for id in 1..=2 {
        had_opt.lock().clear();
        let result = upstream.exchange(&query(id, "refused.test."), None).await;
        let Err(UpstreamError::Answered(failure)) = result else {
            panic!("the refusal is the answer");
        };
        assert_eq!(failure.code, ResponseCode::NotImp);
        assert_eq!(failure.extended_errors.len(), 1, "the reason is kept");
        assert_eq!(had_opt.lock().first(), Some(&true), "query {id}");
    }
    assert_eq!(upstream.tiers[0].health.consecutive_failures(), 0);
}
