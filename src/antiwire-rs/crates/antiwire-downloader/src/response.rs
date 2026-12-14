//! Sending a download request and reading its body within the configured limits.

use antiwire_http::{HttpRequestBuilder, HttpResponse};
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio_util::io::StreamReader;

use crate::DownloadConfig;
use crate::error::{DownloadError, map_stream_io_error};
use crate::limited_reader::ByteLimitedReader;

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

/// The body of `response` as a reader that fails once more than `max_bytes`
/// have been read. Callers still time each read against the idle timeout.
pub(crate) fn limited_body(
    response: HttpResponse,
    max_bytes: u64,
) -> ByteLimitedReader<impl AsyncRead + Unpin> {
    let byte_stream = response
        .bytes_stream()
        .map(|result| result.map_err(std::io::Error::other));
    ByteLimitedReader::new(StreamReader::new(byte_stream), max_bytes)
}

/// Reads the body at `url` into memory, refusing more than `max_bytes`.
pub(crate) async fn fetch_limited_bytes(
    client: &antiwire_http::HttpClient,
    url: &str,
    config: &DownloadConfig,
    max_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let response = send(client.get(url)?, config).await?;
    let mut reader = BufReader::new(limited_body(response, max_bytes));
    let mut out = Vec::new();
    loop {
        let available = match tokio::time::timeout(config.idle_timeout, reader.fill_buf()).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(error)) => {
                let limit_exceeded = reader.get_ref().limit_exceeded();
                return Err(map_stream_io_error(error, limit_exceeded, max_bytes));
            }
            Err(_) => return Err(DownloadError::IdleTimeout),
        };
        if available.is_empty() {
            break;
        }
        let consume = available.len();
        out.extend_from_slice(available);
        reader.consume(consume);
    }
    Ok(out)
}
