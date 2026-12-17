use std::path::Path;

use sha2::{Digest, Sha256};

use crate::DownloadConfig;
use crate::error::DownloadError;
use crate::response::{LimitedBody, send};
use crate::writer::AtomicWriter;

/// Streams `url` to `dest_path`. With `expected_sha256`, the body is hashed as
/// it is written and the file is committed only if it matches; otherwise the
/// staged file is dropped and the existing destination is left untouched.
/// `on_chunk` is told the size of each chunk written.
pub(crate) async fn download_file(
    client: &antiwire_http::HttpClient,
    url: &str,
    dest_path: &Path,
    config: &DownloadConfig,
    expected_sha256: Option<&[u8; 32]>,
    on_chunk: impl Fn(u64) + Send,
) -> Result<(), DownloadError> {
    if let Some(parent) = dest_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let request = client
        .get(url)?
        .header(antiwire_http::header::ACCEPT_ENCODING, "identity");
    let response = send(request, config).await?;
    let writer = AtomicWriter::new(dest_path.to_path_buf());

    let result = async {
        let mut body = LimitedBody::new(response, config, config.max_bytes);
        let mut hasher = expected_sha256.map(|_| Sha256::new());

        while let Some(chunk) = body.next().await? {
            if let Some(hasher) = hasher.as_mut() {
                hasher.update(&chunk);
            }
            let size = chunk.len() as u64;
            writer.write(chunk).await.map_err(DownloadError::from)?;
            on_chunk(size);
        }

        if let (Some(hasher), Some(expected)) = (hasher, expected_sha256)
            && hasher.finalize().as_slice() != expected
        {
            return Err(DownloadError::HashMismatch);
        }
        writer.commit().await.map_err(DownloadError::from)?;
        Ok(())
    }
    .await;

    writer.complete(result).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::download_file;
    use crate::DownloadConfig;
    use crate::client::DownloadClient;
    use antiwire_http::test_support::{serve_once, spawn_http_server};
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn download_file_writes_raw_bytes() {
        let binary = Arc::new((0..=255_u8).cycle().take(5000).collect::<Vec<u8>>());
        let body = Arc::clone(&binary);
        let url = spawn_http_server(move || (*body).clone()).await;

        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("blob.bin");
        let client = DownloadClient::for_local_tests();
        let config = DownloadConfig {
            max_bytes: 1024 * 1024,
            idle_timeout: Duration::from_secs(5),
        };

        let written = AtomicU64::new(0);
        download_file(&client.inner, &url, &dest, &config, None, |size| {
            written.fetch_add(size, Ordering::Relaxed);
        })
        .await
        .expect("download");

        let content = tokio::fs::read(dest).await.expect("read");
        assert_eq!(content, *binary);
        assert_eq!(written.into_inner(), 5000);
    }

    #[tokio::test]
    async fn download_file_aborts_when_size_limit_exceeded() {
        let url = spawn_http_server(|| vec![b'x'; 128]).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let client = DownloadClient::for_local_tests();
        let dest = dir.path().join("big.bin");
        let config = DownloadConfig {
            max_bytes: 16,
            idle_timeout: Duration::from_secs(5),
        };

        let error = download_file(&client.inner, &url, &dest, &config, None, |_| {})
            .await
            .expect_err("size limit");
        assert!(matches!(error, crate::DownloadError::SizeLimitExceeded(16)));
    }

    #[tokio::test]
    async fn download_file_idle_timeout_fails_on_stall() {
        let addr=serve_once(|mut socket| async move {
                let partial = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello";
                let _ = socket.write_all(partial.as_bytes()).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
}).await;

        let dir = tempfile::tempdir().expect("tempdir");
        let client = DownloadClient::for_local_tests();
        let url = format!("http://{addr}/");
        let dest = dir.path().join("stall.bin");
        let config = DownloadConfig {
            max_bytes: 1024,
            idle_timeout: Duration::from_millis(100),
        };

        let error = download_file(&client.inner, &url, &dest, &config, None, |_| {})
            .await
            .expect_err("stall");
        assert!(matches!(error, crate::DownloadError::IdleTimeout));
    }

    #[tokio::test]
    async fn download_file_preserves_underlying_io_error() {
        let url = spawn_http_server(|| vec![b'y'; 128]).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let blocking_file = dir.path().join("not_a_dir");
        tokio::fs::write(&blocking_file, b"obstacle")
            .await
            .expect("write");
        let dest = blocking_file.join("subfile.bin");

        let client = DownloadClient::for_local_tests();
        let config = DownloadConfig {
            max_bytes: 1024,
            idle_timeout: Duration::from_secs(5),
        };

        let error = download_file(&client.inner, &url, &dest, &config, None, |_| {})
            .await
            .expect_err("should fail with io error");
        match error {
            crate::DownloadError::Io(err) => {
                assert_ne!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe,
                    "underlying OS error was masked by BrokenPipe: {err:?}"
                );
            }
            other => panic!("expected DownloadError::Io, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn verified_download_commits_only_a_matching_body() {
        use sha2::{Digest, Sha256};

        let body = b"verified database".to_vec();
        let digest: [u8; 32] = Sha256::digest(&body).into();
        let served = body.clone();
        let url = spawn_http_server(move || served.clone()).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("db.gz");
        let client = DownloadClient::for_local_tests();
        let config = DownloadConfig {
            max_bytes: 1024,
            idle_timeout: Duration::from_secs(5),
        };

        download_file(&client.inner, &url, &dest, &config, Some(&digest), |_| {})
            .await
            .expect("matching download");
        assert_eq!(tokio::fs::read(&dest).await.expect("read"), body);
    }

    #[tokio::test]
    async fn verified_download_mismatch_keeps_the_existing_file() {
        let url = spawn_http_server(|| b"tampered".to_vec()).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("db.gz");
        tokio::fs::write(&dest, b"previous").await.expect("seed");
        let client = DownloadClient::for_local_tests();
        let config = DownloadConfig {
            max_bytes: 1024,
            idle_timeout: Duration::from_secs(5),
        };

        let error = download_file(
            &client.inner,
            &url,
            &dest,
            &config,
            Some(&[0_u8; 32]),
            |_| {},
        )
        .await
        .expect_err("mismatch");
        assert!(matches!(error, crate::DownloadError::HashMismatch));
        assert_eq!(tokio::fs::read(&dest).await.expect("read"), b"previous");
        let leftovers = std::fs::read_dir(dir.path()).expect("list").count();
        assert_eq!(leftovers, 1, "the staged file must be removed");
    }
}
