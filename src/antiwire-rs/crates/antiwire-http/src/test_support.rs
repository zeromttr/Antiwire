//! Loopback HTTP/1.1 fixture for fixed-length requests.
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub struct Server(TcpListener);
impl Server {
    /// # Panics
    /// Panics if the loopback listener cannot bind to a free port.
    pub async fn bind() -> Self {
        Self(TcpListener::bind("127.0.0.1:0").await.expect("bind"))
    }

    /// # Panics
    /// Panics if the listener cannot report its local address.
    pub fn addr(&self) -> SocketAddr {
        self.0.local_addr().expect("local addr")
    }

    /// # Panics
    /// Panics if accepting the connection or reading the request fails.
    pub async fn accept(&self) -> (TcpStream, String, Vec<u8>) {
        let (mut socket, _) = self.0.accept().await.expect("accept");
        let (head, body) = read_http(&mut socket).await.expect("read request");
        (socket, head, body)
    }
}

/// Serve one request, allowing the handler to stream or delay its response.
pub async fn serve_once<F: Future<Output = ()> + Send + 'static>(
    handler: impl FnOnce(TcpStream) -> F + Send + 'static,
) -> SocketAddr {
    let server = Server::bind().await;
    let addr = server.addr();
    tokio::spawn(async move {
        handler(server.accept().await.0).await;
    });
    addr
}

pub async fn spawn_http_server(body: impl FnOnce() -> Vec<u8> + Send + 'static) -> String {
    let addr = serve_once(move |mut socket| async move {
        let body = body();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.write_all(&body).await;
    })
    .await;
    format!("http://{addr}/")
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
