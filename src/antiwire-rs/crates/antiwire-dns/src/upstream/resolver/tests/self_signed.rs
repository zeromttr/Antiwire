//! A resolver with a self-signed certificate, reached through the real Hickory
//! pool over DNS over TLS and DNS over QUIC.

use std::io::{Read, Write};

use hickory_resolver::net::quic::QuicServer;

use super::super::tls::self_signed_server_config;
use super::*;

/// A DNS over TLS server presenting [`self_signed_server_config`], answering
/// every query with [`answer`].
fn serve_dot() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("DoT listener");
    let addr = listener.local_addr().expect("DoT address");
    let config = Arc::new(self_signed_server_config());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let session = rustls::ServerConnection::new(config).expect("DoT session");
                let mut tls = rustls::StreamOwned::new(session, stream);
                let mut length = [0u8; 2];
                while tls.read_exact(&mut length).is_ok() {
                    let mut wire = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if tls.read_exact(&mut wire).is_err() {
                        return;
                    }
                    let Ok(request) = Message::from_vec(&wire) else {
                        return;
                    };
                    let reply = crate::messages::encode_message(&answer(&request)).expect("encode");
                    let length = u16::try_from(reply.len()).expect("frame").to_be_bytes();
                    let sent = tls
                        .write_all(&length)
                        .and_then(|()| tls.write_all(&reply))
                        .and_then(|()| tls.flush());
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A DNS over QUIC server presenting [`self_signed_server_config`], answering
/// every query with [`answer`].
async fn serve_doq() -> SocketAddr {
    let mut config = self_signed_server_config();
    // The ALPN RFC 9250 gives DNS over QUIC.
    config.alpn_protocols = vec![b"doq".to_vec()];
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("DoQ socket");
    let mut server =
        QuicServer::with_socket_and_tls_config(socket, Arc::new(config)).expect("DoQ server");
    let addr = server.local_addr().expect("DoQ address");
    tokio::spawn(async move {
        loop {
            // A client that refuses the certificate fails its handshake here;
            // the next client is still served.
            let Ok(accepted) = server.next().await else {
                continue;
            };
            let Some((mut streams, _)) = accepted else {
                return;
            };
            tokio::spawn(async move {
                while let Some(Ok(mut stream)) = streams.next().await {
                    // `receive` takes only responses; this side reads queries.
                    let Ok(wire) = stream.receive_bytes().await else {
                        return;
                    };
                    let Ok(request) = Message::from_vec(&wire) else {
                        return;
                    };
                    if stream.send(answer(&request)).await.is_ok() {
                        let _ = stream.finish().await;
                    }
                }
            });
        }
    });
    addr
}

/// Skipping the check reaches a self-signed resolver over both transports,
/// through the same pool and TLS settings a configured upstream gets; checking
/// still refuses it.
#[tokio::test]
async fn a_self_signed_resolver_answers_only_once_the_check_is_skipped() {
    let servers = [
        (DnsProtocol::Tls, format!("tls://{}", serve_dot())),
        (DnsProtocol::Quic, format!("quic://{}", serve_doq().await)),
    ];
    for (protocol, server) in servers {
        for certificates in [CertificateCheck::Verify, CertificateCheck::Skip] {
            let access = UpstreamAccess {
                bootstrap: Vec::new(),
                certificates,
            };
            let upstream = build_upstream_dns(protocol, std::slice::from_ref(&server), &access)
                .expect("upstream");
            let result = upstream
                .exchange(&query(1, "self-signed.test."), None)
                .await;
            match certificates {
                CertificateCheck::Verify => {
                    assert!(
                        result.is_err(),
                        "{server} answered with its certificate checked"
                    );
                }
                CertificateCheck::Skip => {
                    let answered = result.unwrap_or_else(|error| panic!("{server}: {error}"));
                    assert_eq!(answered.message.answers.len(), 1, "{server}");
                }
            }
        }
    }
}
