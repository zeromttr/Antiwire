//! The one `TypeSafe` call classification makes: `POST /v1/systemone` with
//! noul questions, sent through the shared outbound client.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use antiwire_http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use antiwire_http::{Destinations, HttpClient, HttpError, Method, Url};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use crate::classify::NoulPrompt;

/// Environment variable that replaces [`DEFAULT_BASE_URL`], for a local mock.
const BASE_URL_ENV: &str = "TYPESAFE_BASE_URL";
const DEFAULT_BASE_URL: &str = "https://api.typesafe.ai";
/// Model every classification asks for.
const MODEL: &str = "jev-latest";
const SYSTEM_ONE_PATH: &str = "/v1/systemone";
const USER_AGENT: &str = concat!("antiwire-ai/", env!("CARGO_PKG_VERSION"));
/// Far above any classification. A larger answer is refused rather than buffered.
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
/// Longest server error message kept.
const MAX_ERROR_CHARS: usize = 200;

/// Failure of the `TypeSafe` call itself.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    /// The base URL is not HTTPS, or plain HTTP to this machine.
    #[error("the AI API base URL must use HTTPS, or HTTP to this machine: {0}")]
    InvalidBaseUrl(String),

    /// The API key cannot be sent in an `Authorization` header.
    #[error("the AI API key contains characters not allowed in an HTTP header")]
    InvalidApiKey,

    /// The request could not be sent or its answer read.
    #[error("AI request failed: {0}")]
    Http(#[from] HttpError),

    /// The server answered with an unsuccessful status.
    #[error("AI API returned HTTP {status}: {message}")]
    Status {
        /// HTTP status code.
        status: u16,
        /// The server's message, shortened.
        message: String,
    },

    /// The request or the answer was not the JSON expected.
    #[error("AI API exchange was not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// API root classification requests are sent to: `TYPESAFE_BASE_URL` when it
/// is set and valid, else the default.
pub(crate) fn resolved_base_url() -> String {
    env_base_url()
        .and_then(|base| normalize_base_url(&base).ok())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned())
}

fn env_base_url() -> Option<String> {
    std::env::var(BASE_URL_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// `base` without trailing slashes, refused unless it is HTTPS or HTTP to
/// this machine: every request carries the API key.
fn normalize_base_url(base: &str) -> Result<String, BackendError> {
    let trimmed = base.trim_end_matches('/');
    let invalid = || BackendError::InvalidBaseUrl(base.to_owned());
    let parsed = Url::parse(trimmed).map_err(|_| invalid())?;
    let allowed = match parsed.scheme() {
        "https" => true,
        "http" => is_loopback(&parsed),
        _ => false,
    };
    if parsed.cannot_be_a_base() || !allowed {
        return Err(invalid());
    }
    Ok(trimmed.to_owned())
}

fn is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The connection pool to the `TypeSafe` API.
///
/// Building one sets up TLS, so build it once: clones share the pool, and each
/// [`crate::AiBackend`] made from it only adds its API key.
#[derive(Clone, Debug)]
pub struct Connection {
    http: HttpClient,
    url: Url,
}

impl Connection {
    /// Connect to `TYPESAFE_BASE_URL`, or the default API root.
    ///
    /// # Errors
    ///
    /// When the base URL is refused or the HTTP client cannot be built.
    pub fn new() -> Result<Self, BackendError> {
        Self::with_base_url(env_base_url().as_deref().unwrap_or(DEFAULT_BASE_URL))
    }

    /// Connect to `base_url`. Plain HTTP is allowed only to this machine,
    /// which only a local mock is.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn with_base_url(base_url: &str) -> Result<Self, BackendError> {
        let base = normalize_base_url(base_url)?;
        let url = Url::parse(&format!("{base}{SYSTEM_ONE_PATH}"))
            .map_err(|_| BackendError::InvalidBaseUrl(base_url.to_owned()))?;
        let local_mock = is_loopback(&url);
        let http = HttpClient::builder(USER_AGENT)
            .destinations(if local_mock {
                Destinations::PublicPrivateAndLoopback
            } else {
                Destinations::Public
            })
            .https_only(!local_mock)
            .max_redirects(0)
            .build()?;
        Ok(Self { http, url })
    }
}

/// A [`Connection`] with one API key and timeout.
#[derive(Clone)]
pub(crate) struct Client {
    connection: Connection,
    authorization: HeaderValue,
    timeout: Duration,
}

/// Leaves out the API key.
impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("url", &self.connection.url.as_str())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub(crate) fn new(
        connection: Connection,
        api_key: &str,
        timeout: Duration,
    ) -> Result<Self, BackendError> {
        let mut authorization = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .map_err(|_| BackendError::InvalidApiKey)?;
        authorization.set_sensitive(true);
        Ok(Self {
            connection,
            authorization,
            timeout,
        })
    }

    /// Ask `questions` about `state` in one call, never retried.
    pub(crate) async fn system_one<'a, I>(
        &self,
        state: &Value,
        questions: I,
    ) -> Result<SystemOneResponse, BackendError>
    where
        I: Iterator<Item = &'a NoulPrompt> + Clone,
    {
        let body = serde_json::to_vec(&SystemOneRequest {
            state,
            model: MODEL,
            questions: Questions(questions),
        })?;
        let response = self
            .connection
            .http
            .request(Method::POST, self.connection.url.clone())?
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .timeout(self.timeout)
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let body = antiwire_http::read_limited(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(BackendError::Status {
                status: status.as_u16(),
                message: server_message(&body),
            });
        }
        Ok(serde_json::from_slice(&body)?)
    }
}

#[derive(Serialize)]
#[serde(bound(serialize = "Questions<I>: Serialize"))]
struct SystemOneRequest<'a, I> {
    state: &'a Value,
    model: &'static str,
    questions: Questions<I>,
}

/// Serializes as an object from question id to noul question, in order.
struct Questions<I>(I);

impl<'a, I> Serialize for Questions<I>
where
    I: Iterator<Item = &'a NoulPrompt> + Clone,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.clone().map(|prompt| {
            (
                prompt.id,
                NoulQuestion {
                    kind: "noul",
                    instructions: prompt.instructions,
                    criteria: NoulCriteria {
                        yes: prompt.yes,
                        no: prompt.no,
                    },
                },
            )
        }))
    }
}

#[derive(Serialize)]
struct NoulQuestion {
    #[serde(rename = "type")]
    kind: &'static str,
    instructions: &'static str,
    criteria: NoulCriteria,
}

#[derive(Serialize)]
struct NoulCriteria {
    #[serde(rename = "true")]
    yes: &'static str,
    #[serde(rename = "false")]
    no: &'static str,
}

/// `POST /v1/systemone` answer. Fields classification does not read are ignored.
#[derive(Debug, Deserialize)]
pub(crate) struct SystemOneResponse {
    /// Model that answered.
    pub(crate) model: String,
    #[serde(default)]
    answers: HashMap<String, Answer>,
}

impl SystemOneResponse {
    /// The noul answer named `id`, if it came back as one.
    pub(crate) fn noul(&self, id: &str) -> Option<f64> {
        match self.answers.get(id) {
            Some(Answer::Noul { noul }) => Some(*noul),
            Some(Answer::Other) | None => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Answer {
    Noul {
        noul: f64,
    },
    /// An answer type added after this client: ignored, not a failure.
    #[serde(other)]
    Other,
}

/// The message in an error body, shortened: `error`, `error.message`,
/// `message` or `detail` when the body is JSON, else its text.
fn server_message(body: &[u8]) -> String {
    let json = serde_json::from_slice::<Value>(body).ok();
    let message = json.as_ref().and_then(|value| {
        value
            .as_str()
            .or_else(|| {
                let error = value.get("error")?;
                error.as_str().or_else(|| error.get("message")?.as_str())
            })
            .or_else(|| value.get("message")?.as_str())
            .or_else(|| value.get("detail")?.as_str())
    });
    let text = message.map_or_else(|| String::from_utf8_lossy(body), Cow::Borrowed);
    let text = text.trim();
    if text.is_empty() {
        return "no message".to_owned();
    }
    text.chars().take(MAX_ERROR_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_must_be_https_unless_it_is_this_machine() {
        assert!(normalize_base_url("http://api.example.com").is_err());
        assert!(normalize_base_url("http://192.168.1.5:8080").is_err());
        assert!(normalize_base_url("ftp://api.example.com").is_err());
        assert!(normalize_base_url("not a url").is_err());
        for local in [
            "http://127.0.0.1:9000",
            "http://localhost:9000",
            "http://[::1]:9000",
        ] {
            assert_eq!(normalize_base_url(local).expect(local), local);
        }
        assert_eq!(
            normalize_base_url("https://api.example.com/root///").expect("https"),
            "https://api.example.com/root"
        );
    }

    #[test]
    fn connection_targets_the_system_one_path() {
        let connection = Connection::with_base_url("https://api.example.com/").expect("https");
        assert_eq!(
            connection.url.as_str(),
            "https://api.example.com/v1/systemone"
        );
        assert!(Connection::with_base_url("http://api.example.com").is_err());
    }

    #[test]
    fn debug_output_leaves_out_the_api_key() {
        let connection = Connection::with_base_url(DEFAULT_BASE_URL).expect("connection");
        let client =
            Client::new(connection, "sk-secret-key", Duration::from_secs(1)).expect("client");
        let shown = format!("{client:?}");
        assert!(!shown.contains("sk-secret-key"), "{shown}");
        assert!(shown.contains("api.typesafe.ai"), "{shown}");
    }

    #[test]
    fn a_key_that_cannot_be_a_header_is_refused() {
        let connection = Connection::with_base_url(DEFAULT_BASE_URL).expect("connection");
        assert!(matches!(
            Client::new(connection, "key\nwith newline", Duration::from_secs(1)),
            Err(BackendError::InvalidApiKey)
        ));
    }

    #[test]
    fn questions_serialize_as_noul_objects_in_order() {
        let prompts = [
            NoulPrompt {
                id: "b",
                instructions: "Is `domain` b?",
                yes: "yes b",
                no: "no b",
            },
            NoulPrompt {
                id: "a",
                instructions: "Is `domain` a?",
                yes: "yes a",
                no: "no a",
            },
        ];
        let state = serde_json::json!({ "domain": "example.com" });
        let body = serde_json::to_string(&SystemOneRequest {
            state: &state,
            model: MODEL,
            questions: Questions(prompts.iter()),
        })
        .expect("json");
        assert_eq!(
            body,
            r#"{"state":{"domain":"example.com"},"model":"jev-latest","questions":{"b":{"type":"noul","instructions":"Is `domain` b?","criteria":{"true":"yes b","false":"no b"}},"a":{"type":"noul","instructions":"Is `domain` a?","criteria":{"true":"yes a","false":"no a"}}}}"#
        );
    }

    #[test]
    fn unknown_answer_types_are_ignored_and_bad_nouls_fail() {
        let response: SystemOneResponse = serde_json::from_str(
            r#"{"model":"jev-1","usage":{},"answers":{
                "a":{"type":"noul","noul":0.25},
                "b":{"type":"choice","choice":"x","confidence":1.0,"probabilities":{}},
                "c":{"type":"future-kind","anything":[1,2]}
            }}"#,
        )
        .expect("response");
        assert_eq!(response.model, "jev-1");
        assert_eq!(response.noul("a"), Some(0.25));
        assert_eq!(response.noul("b"), None);
        assert_eq!(response.noul("c"), None);
        assert_eq!(response.noul("missing"), None);

        assert!(
            serde_json::from_str::<SystemOneResponse>(
                r#"{"model":"m","answers":{"a":{"type":"noul","noul":"high"}}}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<SystemOneResponse>(r#"{"answers":{}}"#).is_err());
    }

    #[test]
    fn server_messages_are_extracted_and_shortened() {
        assert_eq!(server_message(br#"{"error":"bad key"}"#), "bad key");
        assert_eq!(
            server_message(br#"{"error":{"message":"rate limited"}}"#),
            "rate limited"
        );
        assert_eq!(server_message(br#"{"message":"m"}"#), "m");
        assert_eq!(server_message(br#"{"detail":"d"}"#), "d");
        assert_eq!(server_message(br#""plain json""#), "plain json");
        assert_eq!(server_message(b"Bad Gateway\n"), "Bad Gateway");
        assert_eq!(server_message(b""), "no message");
        assert_eq!(
            server_message(&[b'x'; 1000]).chars().count(),
            MAX_ERROR_CHARS
        );
    }
}
