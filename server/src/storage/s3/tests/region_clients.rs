//! Connection reuse by the clients for other regions.

use super::*;

use std::sync::atomic::AtomicUsize;

use tokio::io::AsyncReadExt;

/// A minimal keep-alive HTTP/1.1 server that answers every request with a fixed
/// GetObject body and counts the TCP connections it accepted.
struct KeepAliveS3 {
    addr: String,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl KeepAliveS3 {
    const BODY: &[u8] = b"hello";

    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let thread = {
            let connections = connections.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    connections.fetch_add(1, Ordering::SeqCst);
                    let stream = stream.unwrap();
                    std::thread::spawn(move || Self::serve(stream));
                }
            })
        };

        Self {
            addr,
            connections,
            stop,
            thread: Some(thread),
        }
    }

    /// Answers requests on one connection until the client closes it. GetObject
    /// requests have no body, so a request ends at the blank line after its headers.
    fn serve(mut stream: TcpStream) {
        let mut pending = Vec::new();
        let mut buf = [0; 4096];
        loop {
            while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                pending.drain(..end + 4);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"etag\"\r\n\r\n",
                    Self::BODY.len()
                );
                if stream.write_all(head.as_bytes()).is_err()
                    || stream.write_all(Self::BODY).is_err()
                {
                    return;
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for KeepAliveS3 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocking accept so the thread sees the flag.
        let _ = TcpStream::connect(&self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Streams `file` to the end `n` times, one download after another, so that each
/// finished response hands its connection back to the pool before the next starts.
async fn stream_n_times(backend: &S3Backend, file: &RemoteFile, n: usize) {
    for _ in 0..n {
        let Download::AsyncRead(mut body) = backend.download_file_db(file, true).await.unwrap()
        else {
            panic!("prefer_stream = true must return a stream");
        };
        let mut data = Vec::new();
        body.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, KeepAliveS3::BODY);
        // hyper returns a finished connection to the pool from a spawned task; let it
        // run, or the next checkout may race it and open a second connection.
        tokio::task::yield_now().await;
    }
}

/// Files stored under another region reuse one client, and so one HTTP connection,
/// across requests, as files in the configured region do.
#[tokio::test]
async fn region_clients_reuse_connections() {
    for region in ["eu-west-1", "us-west-2"] {
        let s3 = KeepAliveS3::start();
        let mut config = backend_config();
        config.endpoint = Some(s3.endpoint());
        let backend = S3Backend::new(config).await.unwrap();

        stream_n_times(&backend, &s3_file(region, "bucket", "key"), 5).await;

        assert_eq!(s3.connections(), 1, "region {region}");
    }
}
