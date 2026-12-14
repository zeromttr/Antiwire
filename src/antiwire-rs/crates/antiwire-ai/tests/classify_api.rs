//! The classifier sends Jev's noul questions and reads the probabilities back.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antiwire_ai::{
    AiBackend, BackendError, Connection, DomainUse, Error, RegistrationEvidence, YES_THRESHOLD,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn classifies_a_domain_with_jev_nouls() {
    let request = Arc::new(Mutex::new((String::new(), Vec::new())));
    let recorded = Arc::clone(&request);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let request = read_http(&mut socket).await.expect("request");
        *recorded.lock().expect("body") = request;
        let response = json!({
            "model": "jev-1.13.0",
            "usage": {"input_tokens": 40, "output_tokens": 7},
            "answers": {
                "advertising": {"type": "noul", "noul": 0.93},
                "tracking": {"type": "noul", "noul": 0.81},
                "telemetry": {"type": "noul", "noul": 0.04},
                "analytics": {"type": "noul", "noul": 0.22},
                "malicious": {"type": "noul", "noul": 0.01},
                "security_fraud": {"type": "noul", "noul": 0.08},
                "cryptomining": {"type": "noul", "noul": 0.02},
                "tunnel": {"type": "noul", "noul": 0.04}
            }
        });
        write_json(&mut socket, &response).await.expect("write");
    });

    let assessment = local_backend(address)
        .classify_domain("Ads.Example.COM.")
        .await
        .expect("assessment");
    server.await.expect("server");

    assert_eq!(assessment.domain, "ads.example.com");
    assert_eq!(assessment.model, "jev-1.13.0");
    let flagged = assessment
        .above(YES_THRESHOLD)
        .map(|(use_, _)| use_)
        .collect::<Vec<_>>();
    assert_eq!(flagged, vec![DomainUse::Advertising, DomainUse::Tracking]);
    assert!((assessment.score(DomainUse::Malicious) - 0.01).abs() < 1e-9);

    let (head, body) = request.lock().expect("request").clone();
    let sent: Value = serde_json::from_slice(&body).expect("json");
    assert!(head.starts_with("POST /v1/systemone "), "{head}");
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-key")),
        "{head}"
    );
    assert_eq!(sent["model"], "jev-latest");
    assert_eq!(sent["state"]["domain"], "ads.example.com");
    for id in [
        "advertising",
        "tracking",
        "telemetry",
        "analytics",
        "malicious",
        "security_fraud",
        "cryptomining",
        "tunnel",
    ] {
        let question = &sent["questions"][id];
        assert_eq!(question["type"], "noul", "{id}");
        assert!(
            question["instructions"]
                .as_str()
                .is_some_and(|text| text.contains("`domain`"))
        );
        assert!(question["criteria"]["true"].is_string());
        assert!(question["criteria"]["false"].is_string());
    }
}

#[tokio::test]
async fn advanced_check_sends_registration_state_and_twelve_nouls() {
    let request = Arc::new(Mutex::new((String::new(), Vec::new())));
    let recorded = Arc::clone(&request);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let request = read_http(&mut socket).await.expect("request");
        *recorded.lock().expect("body") = request;
        let mut answers = serde_json::Map::new();
        for id in [
            "advertising",
            "tracking",
            "telemetry",
            "analytics",
            "malicious",
            "security_fraud",
            "cryptomining",
            "tunnel",
            "newly_registered",
            "registry_hold",
            "hidden_registrant",
            "abusive_registrar",
        ] {
            answers.insert(id.to_owned(), json!({"type": "noul", "noul": 0.1}));
        }
        write_json(
            &mut socket,
            &json!({"model": "jev-1.13.0", "usage": {}, "answers": answers}),
        )
        .await
        .expect("write");
    });
    let evidence = RegistrationEvidence {
        domain: "Example.COM".to_owned(),
        source: "rdap".to_owned(),
        registrar: Some("Reserved".to_owned()),
        registrar_id: Some("376".to_owned()),
        statuses: vec!["client delete prohibited".to_owned()],
        registered_at: None,
        expires_at: None,
        redacted: true,
        dnssec: Some(true),
    };
    let advanced = local_backend(address)
        .classify_domain_advanced(&evidence)
        .await
        .expect("advanced");
    server.await.expect("server");
    assert_eq!(advanced.assessment.domain, "example.com");
    assert!((advanced.hidden_registrant - 0.1).abs() < 1e-9);
    let body = request.lock().expect("request").1.clone();
    let sent: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(sent["state"]["registration_age"], "unknown");
    assert_eq!(sent["state"]["redacted"], true);
    assert!(sent["state"].get("registrant_name").is_none());
    assert_eq!(sent["questions"].as_object().expect("questions").len(), 12);
}

#[tokio::test]
async fn missing_noul_is_incomplete_and_urls_are_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http(&mut socket).await;
        write_json(
            &mut socket,
            &json!({
                "model": "jev-latest",
                "usage": {},
                "answers": {"advertising": {"type": "noul", "noul": 0.5}}
            }),
        )
        .await
        .expect("write");
    });
    let backend = local_backend(address);
    let error = backend
        .classify_domain("https://ads.example")
        .await
        .expect_err("url");
    assert!(matches!(error, Error::InvalidDomain));
    let error = backend
        .classify_domain("ads.example")
        .await
        .expect_err("incomplete");
    assert!(matches!(
        error,
        Error::Incomplete {
            category: "tracking"
        }
    ));
    server.await.expect("server");
}

#[tokio::test]
async fn an_error_status_carries_the_server_message() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http(&mut socket).await;
        write_response(
            &mut socket,
            "401 Unauthorized",
            &json!({"error": {"message": "invalid API key"}}),
        )
        .await
        .expect("write");
    });
    let error = local_backend(address)
        .classify_domain("ads.example")
        .await
        .expect_err("unauthorized");
    server.await.expect("server");
    let Error::Backend(BackendError::Status { status, message }) = &error else {
        panic!("expected a status error, got {error:?}");
    };
    assert_eq!(*status, 401);
    assert_eq!(message, "invalid API key");
}

#[test]
fn saved_key_backend_rejects_blank_keys() {
    let timeout = Duration::from_secs(1);
    assert!(matches!(
        AiBackend::with_api_key("  ", timeout),
        Err(Error::MissingApiKey)
    ));
    assert!(AiBackend::with_api_key(" saved-key ", timeout).is_ok());
}

#[test]
fn a_remote_plain_http_endpoint_is_refused() {
    assert!(matches!(
        Connection::with_base_url("http://api.example.com"),
        Err(BackendError::InvalidBaseUrl(_))
    ));
}

/// A backend for a mock listening at `address`, with key `test-key`.
fn local_backend(address: SocketAddr) -> AiBackend {
    let connection = Connection::with_base_url(&format!("http://{address}")).expect("connection");
    AiBackend::connect(&connection, "test-key", Duration::from_secs(5)).expect("backend")
}

/// The request head (request line and headers) and its body.
async fn read_http(socket: &mut tokio::net::TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let header_end = loop {
        let read = socket.read(&mut tmp).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        buf.extend_from_slice(&tmp[..read]);
        if let Some(position) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let body_at = header_end + 4;
    while buf.len() < body_at + length {
        let read = socket.read(&mut tmp).await?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..read]);
    }
    let body = buf
        .get(body_at..body_at + length)
        .unwrap_or_default()
        .to_vec();
    Ok((head, body))
}

async fn write_json(socket: &mut tokio::net::TcpStream, body: &Value) -> std::io::Result<()> {
    write_response(socket, "200 OK", body).await
}

async fn write_response(
    socket: &mut tokio::net::TcpStream,
    status: &str,
    body: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).expect("json");
    let head = format!(
        "HTTP/1.1 {status}\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        payload.len()
    );
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(&payload).await?;
    socket.flush().await
}
