use super::*;

use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures::stream;
use google_cloud_auth::signer::{SigningError, SigningProvider};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use tokio::io::AsyncReadExt;

/// Set on the re-executed test binary to the name of the child test that should run for real.
const CHILD_ENV: &str = "ATTICUS_TEST_GCS_CHILD";

const RS256_PRIVATE_KEY_PEM: &str = include_str!("../../config/testdata/rs256-private.pem");

/// A service account key file under the system temp dir, removed on drop.
struct KeyFile(PathBuf);

impl KeyFile {
    fn new() -> Self {
        let key = rsa::PrivateKey::from_pkcs1_pem(RS256_PRIVATE_KEY_PEM).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let json = serde_json::json!({
            "type": "service_account",
            "project_id": "project",
            "client_email": "atticus@project.iam.gserviceaccount.com",
            "private_key_id": "key-id",
            "private_key": pem.as_str(),
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "atticus-gcs-test-{}-{nanos}.json",
            std::process::id()
        ));
        std::fs::write(&path, json.to_string()).unwrap();
        Self(path)
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn backend_config(credentials_file: &Path) -> GcsStorageConfig {
    toml::from_str(&format!(
        r#"
        bucket = "configured-bucket"
        credentials-file = "{}"
        "#,
        credentials_file.display()
    ))
    .unwrap()
}

fn gcs_file(bucket: &str, name: &str) -> RemoteFile {
    RemoteFile::Gcs(GcsRemoteFile {
        bucket: bucket.to_owned(),
        name: name.to_owned(),
    })
}

/// A reader that yields `chunks` in order, then fails if `fail` is set.
fn reader(chunks: Vec<Bytes>, fail: bool) -> impl AsyncRead + Unpin + Send {
    let items = chunks
        .into_iter()
        .map(Ok)
        .chain(fail.then(|| Err(io::Error::other("client went away"))));
    StreamReader::new(stream::iter(items))
}

/// Drives the bridge over `stream` and returns every item the source yielded.
async fn drain(mut stream: impl AsyncRead + Unpin + Send) -> Vec<io::Result<Bytes>> {
    let (mut source, feed) = reader_source(&mut stream);
    let collect = async {
        let mut items = Vec::new();
        while let Some(item) = source.next().await {
            items.push(item);
        }
        items
    };
    let ((), items) = tokio::join!(feed, collect);
    items
}

#[test]
fn config_keys() {
    let config: GcsStorageConfig = toml::from_str(
        r#"
        bucket = "bucket"
        credentials-file = "/run/secrets/gcs.json"
        endpoint = "http://127.0.0.1:4443"
        grpc-endpoint = "http://127.0.0.1:8888"
        "#,
    )
    .unwrap();

    assert_eq!(config.bucket, "bucket");
    assert_eq!(
        config.credentials_file.as_deref(),
        Some(Path::new("/run/secrets/gcs.json"))
    );
    assert_eq!(config.endpoint.as_deref(), Some("http://127.0.0.1:4443"));
    assert_eq!(
        config.grpc_endpoint.as_deref(),
        Some("http://127.0.0.1:8888")
    );
    assert!(config.unknown_keys().is_empty());

    let config: GcsStorageConfig = toml::from_str(r#"bucket = "bucket""#).unwrap();
    assert!(config.credentials_file.is_none());
    assert!(config.endpoint.is_none());
    assert!(config.grpc_endpoint.is_none());
}

#[test]
fn remote_file_json_shape() {
    let file = gcs_file("bucket", "dir/abc.chunk");
    let json = r#"{"GCS":{"bucket":"bucket","name":"dir/abc.chunk"}}"#;

    assert_eq!(serde_json::to_string(&file).unwrap(), json);
    assert_eq!(serde_json::from_str::<RemoteFile>(json).unwrap(), file);
    assert_eq!(file.remote_file_id(), "gcs:bucket/dir/abc.chunk");
}

#[tokio::test]
async fn reader_source_yields_every_byte_in_order() {
    let data: Vec<u8> = (0..2 * CHUNK_SIZE + 12345)
        .map(|i| (i % 251) as u8)
        .collect();
    let pieces = data.chunks(1 << 20).map(Bytes::copy_from_slice).collect();

    let items = drain(reader(pieces, false)).await;

    assert_eq!(items.len(), 3);
    let received: Vec<u8> = items
        .into_iter()
        .flat_map(|item| item.unwrap().to_vec())
        .collect();
    assert_eq!(received, data);
}

#[tokio::test]
async fn reader_source_passes_on_a_read_error() {
    let pieces = vec![
        Bytes::from(vec![1; CHUNK_SIZE]),
        Bytes::from_static(b"tail"),
    ];

    let items = drain(reader(pieces, true)).await;

    assert_eq!(items.len(), 2, "the source must end after the error");
    assert_eq!(items[0].as_ref().unwrap().len(), CHUNK_SIZE);
    let err = items[1].as_ref().unwrap_err();
    assert_eq!(err.to_string(), "client went away");
}

#[tokio::test]
async fn reader_source_of_an_empty_reader_is_empty() {
    assert!(drain(reader(Vec::new(), false)).await.is_empty());
}

#[tokio::test]
async fn missing_credentials_file_is_an_error() {
    let config = backend_config(Path::new("/nonexistent/atticus-gcs.json"));
    let e = GcsBackend::new(config).await.unwrap_err();
    assert!(
        e.to_string()
            .contains("Failed to read GCS credentials file /nonexistent/atticus-gcs.json"),
        "{e}"
    );
}

#[tokio::test]
async fn signed_url_for_the_file() {
    let key = KeyFile::new();
    let backend = GcsBackend::new(backend_config(&key.0)).await.unwrap();

    let file = gcs_file("other-bucket", "dir/abc.chunk");
    let Download::Url(url) = backend.download_file_db(&file, false).await.unwrap() else {
        panic!("prefer_stream = false must return a signed URL");
    };

    let (base, query) = url.split_once('?').unwrap();
    assert_eq!(
        base,
        "https://storage.googleapis.com/other-bucket/dir/abc.chunk"
    );
    let params: Vec<_> = query.split('&').collect();
    for param in [
        "X-Goog-Algorithm=GOOG4-RSA-SHA256",
        "X-Goog-Expires=600",
        "X-Goog-SignedHeaders=host",
    ] {
        assert!(params.contains(&param), "{param} not in {url}");
    }
}

#[tokio::test]
async fn signed_url_uses_the_endpoint() {
    let key = KeyFile::new();
    let mut config = backend_config(&key.0);
    config.endpoint = Some("http://127.0.0.1:4443".to_owned());
    let backend = GcsBackend::new(config).await.unwrap();

    let file = gcs_file("bucket", "abc.chunk");
    let Download::Url(url) = backend.download_file_db(&file, false).await.unwrap() else {
        panic!("prefer_stream = false must return a signed URL");
    };
    assert!(
        url.starts_with("http://127.0.0.1:4443/bucket/abc.chunk?"),
        "{url}"
    );
}

/// An endpoint with a username or password is refused when the configuration is
/// loaded: the SDK copies it into the signed URLs that the server redirects every
/// downloading client to.
#[test]
fn endpoint_with_userinfo_is_rejected() {
    for endpoint in [
        "http://proxyuser:proxysecret@127.0.0.1:4443",
        "http://proxyuser@127.0.0.1:4443",
    ] {
        let err = toml::from_str::<GcsStorageConfig>(&format!(
            r#"
            bucket = "configured-bucket"
            endpoint = "{endpoint}"
            "#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("username or password"), "{err}");
    }
}

/// A `grpc-endpoint` with a username or password is refused when the
/// configuration is loaded, like `endpoint`.
#[test]
fn grpc_endpoint_with_userinfo_is_rejected() {
    for grpc_endpoint in [
        "http://proxyuser:proxysecret@127.0.0.1:8888",
        "http://proxyuser@127.0.0.1:8888",
    ] {
        let err = toml::from_str::<GcsStorageConfig>(&format!(
            r#"
            bucket = "configured-bucket"
            grpc-endpoint = "{grpc_endpoint}"
            "#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("username or password"), "{err}");
    }
}

/// A signer whose every signature fails, as when the account lacks `signBlob`.
#[derive(Debug)]
struct FailingSigner;

impl SigningProvider for FailingSigner {
    async fn client_email(&self) -> Result<String, SigningError> {
        Ok("atticus@project.iam.gserviceaccount.com".to_owned())
    }

    async fn sign(&self, _content: &[u8]) -> Result<Bytes, SigningError> {
        Err(SigningError::from_msg("permission denied"))
    }
}

/// Serves one request with `status` and `body` as a GCS media download and returns
/// the request line.
fn serve_object_once(
    listener: TcpListener,
    status: &'static str,
    body: &'static [u8],
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
        }
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nx-goog-generation: 1\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
        let request = String::from_utf8_lossy(&request);
        request.lines().next().unwrap_or_default().to_owned()
    })
}

#[tokio::test]
async fn signing_failure_falls_back_to_streaming() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let key = KeyFile::new();
    let mut config = backend_config(&key.0);
    config.endpoint = Some(format!("http://{}", listener.local_addr().unwrap()));
    let mut backend = GcsBackend::new(config).await.unwrap();
    backend.signer = Some(Signer::from(FailingSigner));
    let server = serve_object_once(listener, "200 OK", b"nar bytes");

    let file = gcs_file("bucket", "abc.chunk");
    let Download::AsyncRead(mut stream) = backend.download_file_db(&file, false).await.unwrap()
    else {
        panic!("a failed signature must fall back to streaming");
    };
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();

    assert_eq!(body, b"nar bytes");
    let request = server.join().unwrap();
    assert!(
        request.starts_with("GET /storage/v1/b/bucket/o/abc.chunk?"),
        "{request}"
    );
}

/// Streams `configured-bucket/dir/abc.chunk` from an endpoint that answers with
/// `status` and `body`, and returns the download's error.
async fn streamed_download_error(status: &'static str, body: &'static [u8]) -> ServerError {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let key = KeyFile::new();
    let mut config = backend_config(&key.0);
    config.endpoint = Some(format!("http://{}", listener.local_addr().unwrap()));
    let backend = GcsBackend::new(config).await.unwrap();
    let server = serve_object_once(listener, status, body);

    let file = gcs_file("configured-bucket", "dir/abc.chunk");
    let Err(e) = backend.download_file_db(&file, true).await else {
        panic!("the download must fail");
    };

    let request = server.join().unwrap();
    assert!(
        request.starts_with("GET /storage/v1/b/configured-bucket/o/dir%2Fabc.chunk?"),
        "{request}"
    );
    e
}

/// A streamed download of an object missing from the bucket is `IncompleteNar`
/// (503), whether the 404 body is a JSON error or plain text, and the
/// client-facing error names no bucket, object or endpoint.
#[tokio::test]
async fn streaming_a_missing_object_is_incomplete_nar() {
    let bodies: [&'static [u8]; 2] = [
        br#"{"error":{"code":404,"message":"No such object: configured-bucket/dir/abc.chunk","errors":[{"message":"No such object: configured-bucket/dir/abc.chunk","domain":"global","reason":"notFound"}]}}"#,
        b"No such object: configured-bucket/dir/abc.chunk",
    ];
    for missing in bodies {
        let e = streamed_download_error("404 Not Found", missing).await;

        let response = axum::response::IntoResponse::into_response(e);
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert!(body.contains("\"IncompleteNar\""), "{body}");
        for secret in ["configured-bucket", "abc.chunk", "127.0.0.1"] {
            assert!(!body.contains(secret), "{secret} leaked: {body}");
        }
    }
}

/// A 404 for a missing bucket is a misconfiguration, not a missing object: it
/// stays a storage error (500).
#[tokio::test]
async fn streaming_from_a_missing_bucket_is_a_storage_error() {
    let e = streamed_download_error(
        "404 Not Found",
        br#"{"error":{"code":404,"message":"The specified bucket does not exist.","errors":[{"message":"The specified bucket does not exist.","domain":"global","reason":"notFound"}]}}"#,
    )
    .await;

    assert!(e.to_string().starts_with("Storage error:"), "{e}");
}

#[tokio::test]
async fn foreign_remote_files_are_rejected() {
    let key = KeyFile::new();
    let backend = GcsBackend::new(backend_config(&key.0)).await.unwrap();
    let foreign = [
        RemoteFile::S3(crate::storage::S3RemoteFile {
            region: "us-east-1".to_owned(),
            bucket: "configured-bucket".to_owned(),
            key: "abc".to_owned(),
        }),
        RemoteFile::Local(crate::storage::LocalRemoteFile {
            name: "abc".to_owned(),
        }),
    ];

    for file in &foreign {
        for prefer_stream in [false, true] {
            let Err(e) = backend.download_file_db(file, prefer_stream).await else {
                panic!("{file:?} must be rejected");
            };
            assert!(e.to_string().starts_with("Storage error:"), "{e}");
        }
        let e = backend.delete_file_db(file).await.unwrap_err();
        assert!(e.to_string().starts_with("Storage error:"), "{e}");
    }
}

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_new_with_adc() {
    if std::env::var_os(CHILD_ENV).is_none_or(|v| v != "storage::gcs::tests::child_new_with_adc") {
        return;
    }

    let config: GcsStorageConfig = toml::from_str(r#"bucket = "bucket""#).unwrap();
    let Ok(backend) = tokio::time::timeout(Duration::from_secs(30), GcsBackend::new(config)).await
    else {
        // A panic would leave the runtime waiting for the pending metadata request on drop.
        eprintln!("building the backend waited for the metadata server");
        std::process::exit(1);
    };
    backend.unwrap();
}

/// Building the backend with Application Default Credentials and no ADC file must
/// not contact the GCE metadata server.
#[test]
fn adc_does_not_probe_metadata_server() {
    const TEST: &str = "storage::gcs::tests::child_new_with_adc";
    let mds = TcpListener::bind("127.0.0.1:0").unwrap();
    let home = std::env::temp_dir().join(format!("atticus-gcs-test-home-{}", std::process::id()));

    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, TEST)
        .env("HOME", &home);
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if key_str.starts_with("GOOGLE_") || key_str.starts_with("GCE_") {
            child.env_remove(key);
        }
    }
    child.env("GCE_METADATA_HOST", mds.local_addr().unwrap().to_string());

    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {}\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "child did not run the test:\n{stdout}"
    );

    // Connections the child made are queued on the listener even if it has exited.
    mds.set_nonblocking(true).unwrap();
    let mut connections = 0;
    loop {
        match mds.accept() {
            Ok(_) => connections += 1,
            Err(e) if e.kind() == IoErrorKind::WouldBlock => break,
            Err(e) => panic!("accept failed: {e}"),
        }
    }
    assert_eq!(connections, 0, "the child connected to the metadata server");
}

/// A minimal resumable-upload endpoint. It opens a session for each POST, answers
/// a PUT whose `Content-Range` has an open total (`/*`) with 308, and completes
/// the object for a PUT with a known total. Records the `Content-Range` of each PUT.
struct FakeUploadServer {
    addr: String,
    content_ranges: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeUploadServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let content_ranges = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread = {
            let addr = addr.clone();
            let content_ranges = content_ranges.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    Self::serve(stream.unwrap(), &addr, &content_ranges);
                }
            })
        };

        Self {
            addr,
            content_ranges,
            stop,
            thread: Some(thread),
        }
    }

    /// Answers one request and closes the connection.
    fn serve(mut stream: std::net::TcpStream, addr: &str, content_ranges: &Mutex<Vec<String>>) {
        let mut request = Vec::new();
        let mut buf = [0; 65536];
        let header_end = loop {
            if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                return;
            }
            request.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
        let header = |name: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                .map(str::to_owned)
        };

        // Drains the body. A chunked body ends with an empty chunk; the test data
        // never contains that sequence itself.
        let mut body = request.split_off(header_end);
        let length = header("content-length").map(|v| v.parse::<usize>().unwrap());
        loop {
            let done = match length {
                Some(length) => body.len() >= length,
                None => {
                    !head.contains("transfer-encoding: chunked") || body.ends_with(b"0\r\n\r\n")
                }
            };
            if done {
                break;
            }
            let n = stream.read(&mut buf).unwrap();
            assert_ne!(n, 0, "connection closed mid-body");
            body.extend_from_slice(&buf[..n]);
        }

        let response = if head.starts_with("post ") {
            format!(
                "HTTP/1.1 200 OK\r\nLocation: http://{addr}/upload/session\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        } else {
            let range = header("content-range").unwrap_or_default();
            content_ranges.lock().unwrap().push(range.clone());
            if range.ends_with("/*") {
                // `bytes <first>-<last>/*`: everything up to <last> is persisted.
                let last = range
                    .trim_end_matches("/*")
                    .rsplit('-')
                    .next()
                    .unwrap()
                    .to_owned();
                format!(
                    "HTTP/1.1 308 Resume Incomplete\r\nRange: bytes=0-{last}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                let object = r#"{"bucket":"configured-bucket","name":"abc.chunk"}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{object}",
                    object.len()
                )
            }
        };
        let _ = stream.write_all(response.as_bytes());
    }

    fn content_ranges(&self) -> Vec<String> {
        self.content_ranges.lock().unwrap().clone()
    }
}

impl Drop for FakeUploadServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocking accept so the thread sees the flag.
        let _ = std::net::TcpStream::connect(&self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A client stream that fails partway must fail the upload without the final
/// request that would complete a truncated object.
#[tokio::test]
async fn failing_upload_is_not_finalized() {
    let server = FakeUploadServer::start();
    let key = KeyFile::new();
    let mut config = backend_config(&key.0);
    config.endpoint = Some(format!("http://{}", server.addr));
    let backend = GcsBackend::new(config).await.unwrap();

    let pieces = vec![
        Bytes::from(vec![1; CHUNK_SIZE]),
        Bytes::from(vec![2; CHUNK_SIZE]),
        Bytes::from_static(b"tail"),
    ];
    let mut stream = reader(pieces, true);

    let result = backend
        .upload_file("abc.chunk".to_owned(), &mut stream)
        .await;

    let Err(e) = result else {
        panic!("the upload must fail");
    };
    assert!(
        e.to_string().contains("client went away"),
        "the upload failed for another reason: {e}"
    );
    let content_ranges = server.content_ranges();
    assert!(
        !content_ranges.is_empty(),
        "no data was sent before the failure"
    );
    for range in &content_ranges {
        assert!(
            range.ends_with("/*"),
            "a PUT finalized the object: {content_ranges:?}"
        );
    }
}

#[tokio::test]
async fn debug_redacts_private_key() {
    let key = KeyFile::new();
    let backend = GcsBackend::new(backend_config(&key.0)).await.unwrap();
    let pem = rsa::PrivateKey::from_pkcs1_pem(RS256_PRIVATE_KEY_PEM)
        .unwrap()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap();
    let key_line = pem.lines().nth(1).unwrap();

    for debug in [format!("{backend:?}"), format!("{backend:#?}")] {
        assert!(!debug.contains(key_line), "{debug}");
        assert!(debug.contains(r#"bucket: "configured-bucket""#), "{debug}");
    }
    assert_eq!(
        format!("{backend:?}"),
        format!("GcsBackend {{ config: {:?}, .. }}", backend.config)
    );
}
