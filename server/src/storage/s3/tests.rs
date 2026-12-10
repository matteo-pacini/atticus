use super::*;

use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

/// Set on the re-executed test binary to the name of the child test that should run for real.
const CHILD_ENV: &str = "ATTICUS_TEST_S3_CHILD";

/// Role name and access key served by [`FakeImds`].
const IMDS_ROLE: &str = "test-role";
const IMDS_ACCESS_KEY: &str = "IMDSKEY";

fn backend_config() -> S3StorageConfig {
    toml::from_str(
        r#"
        region = "eu-west-1"
        bucket = "configured-bucket"
        endpoint = "http://127.0.0.1:9"
        credentials = { access_key_id = "AKID", secret_access_key = "SECRET" }
        "#,
    )
    .unwrap()
}

fn s3_file(region: &str, bucket: &str, key: &str) -> RemoteFile {
    RemoteFile::S3(S3RemoteFile {
        region: region.to_owned(),
        bucket: bucket.to_owned(),
        key: key.to_owned(),
    })
}

/// Whether this process is the re-executed child for `test`.
fn is_child(test: &str) -> bool {
    std::env::var_os(CHILD_ENV).is_some_and(|v| v == test)
}

/// A directory under the system temp dir, removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("atticus-s3-test-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Re-executes this test binary to run only `test`, with no ambient AWS configuration
/// and `imds` as the EC2 instance metadata endpoint, and asserts that it passed.
fn run_child(test: &str, imds: &str) {
    let scratch = ScratchDir::new();
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, test)
        .env("HOME", &scratch.0);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("AWS_") {
            child.env_remove(key);
        }
    }
    child
        .env(
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            format!("http://{imds}"),
        )
        .env("AWS_CONFIG_FILE", scratch.0.join("no-config"))
        .env(
            "AWS_SHARED_CREDENTIALS_FILE",
            scratch.0.join("no-credentials"),
        );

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
}

/// A minimal IMDSv2 that hands out role credentials and records the request lines it saw.
struct FakeImds {
    addr: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakeImds {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread = {
            let requests = requests.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let line = Self::serve(stream.unwrap());
                    requests.lock().unwrap().push(line);
                }
            })
        };

        Self {
            addr,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    /// Answers one request and returns its request line.
    fn serve(mut stream: TcpStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
        }
        let request = String::from_utf8_lossy(&request);
        let line = request.lines().next().unwrap_or_default().to_owned();

        let role_path = format!("/latest/meta-data/iam/security-credentials/{IMDS_ROLE} ");
        let (status, body) = if line.starts_with("PUT /latest/api/token ") {
            ("200 OK", "token".to_owned())
        } else if line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
            ("200 OK", IMDS_ROLE.to_owned())
        } else if line.starts_with("GET ") && line.contains(&role_path) {
            (
                "200 OK",
                format!(
                    r#"{{"Code":"Success","LastUpdated":"2026-01-01T00:00:00Z","Type":"AWS-HMAC","AccessKeyId":"{IMDS_ACCESS_KEY}","SecretAccessKey":"SECRET","Token":"TOKEN","Expiration":"2099-01-01T00:00:00Z"}}"#
                ),
            )
        } else {
            ("404 Not Found", String::new())
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nx-aws-ec2-metadata-token-ttl-seconds: 21600\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        line
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for FakeImds {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocking accept so the thread sees the flag.
        let _ = TcpStream::connect(&self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_presign_cross_region() {
    if !is_child("storage::s3::tests::child_presign_cross_region") {
        return;
    }

    let backend = S3Backend::new(backend_config()).await.unwrap();
    let file = s3_file("us-west-2", "other-bucket", "key");
    let download = backend.download_file_db(&file, false).await.unwrap();
    assert!(matches!(download, Download::Url(_)));
}

/// Building the backend and presigning for another region must not contact the
/// EC2 instance metadata service: the region is configured explicitly.
#[test]
fn explicit_region_does_not_probe_imds() {
    let imds = TcpListener::bind("127.0.0.1:0").unwrap();

    run_child(
        "storage::s3::tests::child_presign_cross_region",
        &imds.local_addr().unwrap().to_string(),
    );

    // Connections the child made are queued on the listener even if it has exited.
    imds.set_nonblocking(true).unwrap();
    let mut connections = 0;
    loop {
        match imds.accept() {
            Ok(_) => connections += 1,
            Err(e) if e.kind() == IoErrorKind::WouldBlock => break,
            Err(e) => panic!("accept failed: {e}"),
        }
    }
    assert_eq!(connections, 0, "the child connected to IMDS");
}

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_presign_with_instance_credentials() {
    if !is_child("storage::s3::tests::child_presign_with_instance_credentials") {
        return;
    }

    let mut config = backend_config();
    config.credentials = None;
    let backend = S3Backend::new(config).await.unwrap();

    for region in ["eu-west-1", "us-west-2", "us-west-2", "ap-south-1"] {
        let file = s3_file(region, "bucket", "key");
        let Download::Url(url) = backend.download_file_db(&file, false).await.unwrap() else {
            panic!("prefer_stream = false must return a presigned URL");
        };
        assert!(
            url.contains(&format!("X-Amz-Credential={IMDS_ACCESS_KEY}%2F")),
            "{url}"
        );
    }
}

/// Instance credentials are resolved once and shared by the clients for other regions.
#[test]
fn instance_credentials_are_fetched_once() {
    let imds = FakeImds::start();

    run_child(
        "storage::s3::tests::child_presign_with_instance_credentials",
        &imds.addr,
    );

    // One resolution is three requests: a session token PUT, a GET listing the role
    // name, and a GET of that role's credentials. Count the last kind: a credentials
    // cache per client would fetch once per region switch instead of once overall.
    let requests = imds.requests();
    let role_path = format!("/latest/meta-data/iam/security-credentials/{IMDS_ROLE} ");
    let fetches = requests.iter().filter(|r| r.contains(&role_path)).count();
    assert_eq!(fetches, 1, "IMDS requests: {requests:#?}");
}

/// Presigns a download and splits the URL into the part before `?` and its query pairs.
async fn presign(backend: &S3Backend, file: &RemoteFile) -> (String, Vec<(String, String)>) {
    let Download::Url(url) = backend.download_file_db(file, false).await.unwrap() else {
        panic!("prefer_stream = false must return a presigned URL");
    };
    let (base, query) = url.split_once('?').unwrap();
    let pairs = query
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect();
    (base.to_owned(), pairs)
}

fn param<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("missing query parameter {key} in {pairs:?}"))
}

/// The credential scope without its date: `<key id>/<region>/<service>/aws4_request`.
fn scope_without_date(pairs: &[(String, String)]) -> String {
    let parts: Vec<_> = param(pairs, "X-Amz-Credential").split("%2F").collect();
    assert_eq!(parts.len(), 5, "{parts:?}");
    [parts[0], parts[2], parts[3], parts[4]].join("/")
}

#[tokio::test]
async fn presigned_url_is_path_style_on_endpoint() {
    let backend = S3Backend::new(backend_config()).await.unwrap();

    let (base, pairs) = presign(
        &backend,
        &s3_file("eu-west-1", "configured-bucket", "dir/abc.chunk"),
    )
    .await;

    assert_eq!(base, "http://127.0.0.1:9/configured-bucket/dir/abc.chunk");
    assert_eq!(param(&pairs, "X-Amz-Expires"), "600");
    assert_eq!(param(&pairs, "X-Amz-Algorithm"), "AWS4-HMAC-SHA256");
    assert_eq!(param(&pairs, "X-Amz-SignedHeaders"), "host");
    assert_eq!(scope_without_date(&pairs), "AKID/eu-west-1/s3/aws4_request");
    assert_eq!(param(&pairs, "X-Amz-Signature").len(), 64);
}

#[tokio::test]
async fn presign_uses_region_and_bucket_of_the_file() {
    let backend = S3Backend::new(backend_config()).await.unwrap();

    let (base, pairs) = presign(&backend, &s3_file("us-west-2", "other-bucket", "k")).await;

    assert_eq!(base, "http://127.0.0.1:9/other-bucket/k");
    assert_eq!(scope_without_date(&pairs), "AKID/us-west-2/s3/aws4_request");

    // The cross-region client must not replace the backend's own client.
    let (_, pairs) = presign(&backend, &s3_file("eu-west-1", "configured-bucket", "k")).await;
    assert_eq!(scope_without_date(&pairs), "AKID/eu-west-1/s3/aws4_request");
}

#[tokio::test]
async fn foreign_remote_files_are_rejected() {
    let backend = S3Backend::new(backend_config()).await.unwrap();
    let foreign = [
        RemoteFile::Local(crate::storage::LocalRemoteFile {
            name: "abc".to_owned(),
        }),
        RemoteFile::Http(crate::storage::HttpRemoteFile {
            url: "https://example.com/abc".to_owned(),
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
