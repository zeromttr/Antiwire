//! Sending a download request and reading its body within the configured limits.

use std::time::Duration;

use antiwire_http::{HttpRequestBuilder, HttpResponse};
use bytes::Bytes;

use crate::DownloadConfig;
use crate::error::DownloadError;

/// Sends `request` and returns a successful response.
///
/// # Errors
///
/// [`DownloadError::IdleTimeout`] when no response arrives within
/// `config.idle_timeout`, or the request or status error otherwise.
pub(crate) async fn send(
    request: HttpRequestBuilder,
    config: &DownloadConfig,
) -> Result<HttpResponse, DownloadError> {
    match tokio::time::timeout(config.idle_timeout, request.send()).await {
        Ok(result) => Ok(result?.error_for_status()?),
        Err(_) => Err(DownloadError::IdleTimeout),
    }
}

/// A response body read chunk by chunk, each chunk timed against the idle
/// timeout, failing once more than `max_bytes` have arrived.
pub(crate) struct LimitedBody {
    response: HttpResponse,
    idle_timeout: Duration,
    max_bytes: u64,
    read: u64,
}

impl LimitedBody {
    pub(crate) fn new(response: HttpResponse, config: &DownloadConfig, max_bytes: u64) -> Self {
        Self {
            response,
            idle_timeout: config.idle_timeout,
            max_bytes,
            read: 0,
        }
    }

    /// The next chunk, or `None` at the end of the body.
    pub(crate) async fn next(&mut self) -> Result<Option<Bytes>, DownloadError> {
        let Ok(chunk) = tokio::time::timeout(self.idle_timeout, self.response.chunk()).await else {
            return Err(DownloadError::IdleTimeout);
        };
        let chunk = chunk?;
        if let Some(chunk) = &chunk {
            self.read = self.read.saturating_add(chunk.len() as u64);
            if self.read > self.max_bytes {
                return Err(DownloadError::SizeLimitExceeded(self.max_bytes));
            }
        }
        Ok(chunk)
    }
}

/// Reads the body at `url` into memory, refusing more than `max_bytes`.
pub(crate) async fn fetch_limited_bytes(
    client: &antiwire_http::HttpClient,
    url: &str,
    config: &DownloadConfig,
    max_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let response = send(client.get(url)?, config).await?;
    let mut body = LimitedBody::new(response, config, max_bytes);
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await? {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
