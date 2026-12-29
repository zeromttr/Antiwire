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

#[cfg(test)]
mod tests {
    use antiwire_http::test_support::serve_once;
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::DownloadClient;

    /// Each chunk arrives within the idle timeout, and all of them together take longer.
    #[tokio::test(start_paused = true)]
    async fn idle_timeout_resets_on_progress() {
        const LINE: &[u8] = b"0.0.0.0 a.example.com\n";
        const LINES: usize = 3;
        // A paused clock jumps to the next timeout while a line is still on its way
        // through the socket, but not while a blocking task runs. This one runs until the
        // test ends, so time passes only with `advance`.
        let (_running, test_ended) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || test_ended.recv());
        let (send_line, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let addr = serve_once(move |mut socket| async move {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                LINE.len() * LINES
            );
            socket.write_all(header.as_bytes()).await.expect("header");
            while let Some(()) = requests.recv().await {
                socket.write_all(LINE).await.expect("line");
            }
        })
        .await;
        let config = DownloadConfig {
            max_bytes: 1024,
            idle_timeout: Duration::from_millis(250),
        };
        let client = DownloadClient::for_local_tests();
        let request = client.inner.get(&format!("http://{addr}/")).expect("url");
        let response = send(request, &config).await.expect("response");
        let mut body = LimitedBody::new(response, &config, config.max_bytes);

        for _ in 0..LINES {
            let (chunk, ()) = tokio::join!(body.next(), async {
                tokio::time::advance(Duration::from_millis(150)).await;
                send_line.send(()).expect("the server is running");
            });
            assert_eq!(chunk.expect("no timeout").as_deref(), Some(LINE));
        }
        assert_eq!(body.next().await.expect("no timeout"), None);
    }
}
