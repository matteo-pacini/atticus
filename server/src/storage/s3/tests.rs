use super::*;

use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::testing::eventually;

/// Set on the re-executed test binary to the name of the child test that should run for real.
const CHILD_ENV: &str = "ATTICUS_TEST_S3_CHILD";

mod region_clients;
mod region_names;

/// Role name and access key served by [`FakeImds`].
const IMDS_ROLE: &str = "test-role";
const IMDS_ACCESS_KEY: &str = "IMDSKEY";

pub(super) fn backend_config() -> S3StorageConfig {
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

pub(super) fn s3_file(region: &str, bucket: &str, key: &str) -> RemoteFile {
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
    run_child_with(test, imds, |_| Vec::new());
}

/// Returns the variables to set on a child, given its home directory.
type ChildVars = fn(&Path) -> Vec<(&'static str, String)>;

/// Like [`run_child`], with the variables that `vars` returns also set. `vars` is given
/// the child's home directory, which is removed after the child exits.
fn run_child_with(test: &str, imds: &str, vars: ChildVars) {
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
        )
        .envs(vars(&scratch.0));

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

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_public_endpoint_with_instance_credentials() {
    if !is_child("storage::s3::tests::child_public_endpoint_with_instance_credentials") {
        return;
    }

    let (addr, requests) = start_no_such_key_s3();
    let mut config = public_backend_config();
    config.endpoint = Some(format!("http://{addr}"));
    config.credentials = None;
    let backend = S3Backend::new(config).await.unwrap();

    // A signed request through the I/O client...
    let file = s3_file("eu-west-1", "configured-bucket", "dir/abc.chunk");
    assert!(backend.download_file_db(&file, true).await.is_err());
    assert_eq!(requests.lock().unwrap().len(), 1);

    // ...and presigned URLs through the public client, in its region and another.
    for region in ["eu-west-1", "us-west-2"] {
        let (base, pairs) = presign(&backend, &s3_file(region, "bucket", "key")).await;
        assert_eq!(base, "http://public.example:9000/bucket/key");
        assert!(
            param(&pairs, "X-Amz-Credential").starts_with(&format!("{IMDS_ACCESS_KEY}%2F")),
            "{pairs:?}"
        );
    }
}

/// The public-endpoint client shares the I/O client's credentials cache: instance
/// credentials are fetched once for streaming and presigning together.
#[test]
fn public_endpoint_client_shares_instance_credentials() {
    let imds = FakeImds::start();

    run_child(
        "storage::s3::tests::child_public_endpoint_with_instance_credentials",
        &imds.addr,
    );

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

/// [`backend_config`] with `public-endpoint` set to a host that is never contacted.
fn public_backend_config() -> S3StorageConfig {
    let mut config = backend_config();
    config.public_endpoint = Some("http://public.example:9000".to_owned());
    config
}

#[tokio::test]
async fn presigned_url_is_path_style_on_public_endpoint() {
    let backend = S3Backend::new(public_backend_config()).await.unwrap();

    let (base, pairs) = presign(
        &backend,
        &s3_file("eu-west-1", "configured-bucket", "dir/abc.chunk"),
    )
    .await;

    assert_eq!(
        base,
        "http://public.example:9000/configured-bucket/dir/abc.chunk"
    );
    assert_eq!(param(&pairs, "X-Amz-SignedHeaders"), "host");
    assert_eq!(scope_without_date(&pairs), "AKID/eu-west-1/s3/aws4_request");
}

#[tokio::test]
async fn public_endpoint_presign_uses_region_and_bucket_of_the_file() {
    let backend = S3Backend::new(public_backend_config()).await.unwrap();

    let (base, pairs) = presign(&backend, &s3_file("us-west-2", "other-bucket", "k")).await;

    assert_eq!(base, "http://public.example:9000/other-bucket/k");
    assert_eq!(scope_without_date(&pairs), "AKID/us-west-2/s3/aws4_request");
}

/// Path-style addressing follows the endpoint that is set, even when `endpoint`
/// itself is not.
#[tokio::test]
async fn public_endpoint_without_endpoint_is_path_style() {
    let mut config = public_backend_config();
    config.endpoint = None;
    let backend = S3Backend::new(config).await.unwrap();

    let (base, _) = presign(&backend, &s3_file("eu-west-1", "configured-bucket", "k")).await;

    assert_eq!(base, "http://public.example:9000/configured-bucket/k");
}

/// An endpoint with a username or password is refused when the configuration is
/// loaded: the SDK copies it into the presigned URLs that the server redirects
/// every downloading client to.
#[test]
fn endpoint_with_userinfo_is_rejected() {
    for endpoint in [
        "http://proxyuser:proxysecret@127.0.0.1:9",
        "http://proxyuser@127.0.0.1:9",
    ] {
        let err = toml::from_str::<S3StorageConfig>(&format!(
            r#"
            region = "eu-west-1"
            bucket = "configured-bucket"
            endpoint = "{endpoint}"
            "#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("username or password"), "{err}");
    }
}

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_ambient_endpoint_with_userinfo() {
    if !is_child("storage::s3::tests::child_ambient_endpoint_with_userinfo") {
        return;
    }

    let mut config = backend_config();
    config.endpoint = None;
    let err = S3Backend::new(config.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("the S3 endpoint from the AWS environment or config file"),
        "{err}"
    );
    assert!(!err.contains("proxysecret"), "{err}");

    // `endpoint` replaces the ambient one, which is then never used.
    config.endpoint = Some("http://127.0.0.1:9".to_owned());
    S3Backend::new(config).await.unwrap();
}

/// An endpoint with a username or password that the AWS SDK picks up from the
/// environment or the shared config file is refused when `endpoint` is not set:
/// presigned download URLs are built on it, as on `endpoint`. So is one that is not
/// a valid URL, which the SDK would repeat in its errors.
#[test]
fn ambient_endpoint_with_userinfo_is_rejected() {
    const URL: &str = "http://proxyuser:proxysecret@127.0.0.1:9";
    let cases: [ChildVars; 5] = [
        |_| vec![("AWS_ENDPOINT_URL", URL.to_owned())],
        |_| {
            let invalid_port = "http://proxyuser:proxysecret@127.0.0.1:99999";
            vec![("AWS_ENDPOINT_URL", invalid_port.to_owned())]
        },
        |_| vec![("AWS_ENDPOINT_URL_S3", URL.to_owned())],
        |home| {
            let path = home.join("config");
            std::fs::write(&path, format!("[default]\nendpoint_url = {URL}\n")).unwrap();
            vec![("AWS_CONFIG_FILE", path.to_str().unwrap().to_owned())]
        },
        |home| {
            let path = home.join("config");
            std::fs::write(
                &path,
                format!(
                    "[default]\nservices = local\n\n[services local]\ns3 =\n  endpoint_url = {URL}\n"
                ),
            )
            .unwrap();
            vec![("AWS_CONFIG_FILE", path.to_str().unwrap().to_owned())]
        },
    ];
    for vars in cases {
        run_child_with(
            "storage::s3::tests::child_ambient_endpoint_with_userinfo",
            "127.0.0.1:9",
            vars,
        );
    }
}

/// Runs in a re-executed copy of the test binary with a controlled environment;
/// does nothing in a normal test run.
#[tokio::test]
async fn child_ignored_ambient_endpoint() {
    if !is_child("storage::s3::tests::child_ignored_ambient_endpoint") {
        return;
    }

    let mut config = backend_config();
    config.endpoint = None;
    let file = s3_file("eu-west-1", "bucket", "key");
    let other_region = s3_file("us-east-1", "bucket", "key");
    let backend = S3Backend::new(config.clone()).await.unwrap();
    let (url, _) = presign(&backend, &file).await;
    assert!(url.contains(".amazonaws.com/"), "{url}");

    // `endpoint` and `public-endpoint` are not ambient, so every client keeps them.
    config.endpoint = Some("http://127.0.0.1:9".to_owned());
    let io = S3Backend::new(config.clone()).await.unwrap();
    config.public_endpoint = Some("http://public.example:9000".to_owned());
    let public = S3Backend::new(config).await.unwrap();
    for file in [&file, &other_region] {
        let (url, _) = presign(&io, file).await;
        assert_eq!(url, "http://127.0.0.1:9/bucket/key");
        let (url, _) = presign(&public, file).await;
        assert_eq!(url, "http://public.example:9000/bucket/key");
    }
}

/// With `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS` set, the SDK uses no ambient endpoint,
/// so one that would be refused does not stop the backend.
#[test]
fn ignored_ambient_endpoint_is_not_checked() {
    run_child_with(
        "storage::s3::tests::child_ignored_ambient_endpoint",
        "127.0.0.1:9",
        |_| {
            let url = "http://proxyuser:proxysecret@127.0.0.1:9";
            vec![
                ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true".to_owned()),
                ("AWS_ENDPOINT_URL", url.to_owned()),
                ("AWS_ENDPOINT_URL_S3", url.to_owned()),
            ]
        },
    );
}

/// A `public-endpoint` with a username or password is refused when the
/// configuration is loaded: presigned download URLs are built on it.
#[test]
fn public_endpoint_with_userinfo_is_rejected() {
    for public_endpoint in [
        "http://proxyuser:proxysecret@public.example:9000",
        "http://proxyuser@public.example:9000",
    ] {
        let err = toml::from_str::<S3StorageConfig>(&format!(
            r#"
            region = "eu-west-1"
            bucket = "configured-bucket"
            public-endpoint = "{public_endpoint}"
            "#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("username or password"), "{err}");
    }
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

/// Part size for the multipart tests: small, so they move little data.
const TEST_PART_SIZE: usize = 1024;

/// What [`FakeS3`] saw.
///
/// Events are ordered by connection sequence number, the order in which the
/// listener accepted the connections, not by when their threads logged them.
/// The fake closes every connection after one answer, so each request has its own.
#[derive(Default)]
struct FakeS3Log {
    /// Part numbers of `UploadPart` requests, with their connection's sequence number.
    parts_started: Vec<(i32, u64)>,
    /// Part numbers answered with success.
    parts_served: Vec<i32>,
    /// Part numbers whose client had hung up by the time the answer was due.
    parts_cancelled: Vec<i32>,
    in_flight: usize,
    max_in_flight: usize,
    /// The connection sequence number of `AbortMultipartUpload`.
    aborted: Option<u64>,
    /// The body of `CompleteMultipartUpload`.
    completion: Option<String>,
    /// Every request, in the order the fake finished reading them.
    requests: Vec<RecordedRequest>,
}

/// A request's head (request line and headers) and body.
type RecordedRequest = (String, Vec<u8>);

/// How [`FakeS3`] answers `UploadPart`.
#[derive(Clone, Copy)]
struct PartBehaviour {
    /// How long a successful part takes, unless its client hangs up first.
    delay: Duration,
    /// A part answered at once with `403 AccessDenied`.
    fail: Option<i32>,
}

/// A minimal S3 endpoint for one object, one thread per connection.
struct FakeS3 {
    addr: String,
    log: Arc<Mutex<FakeS3Log>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakeS3 {
    /// The body of every `GetObject` answer.
    const OBJECT: &str = "nar bytes";

    fn start(behaviour: PartBehaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let log = Arc::new(Mutex::new(FakeS3Log::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread = {
            let log = log.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for (seq, stream) in (0..).zip(listener.incoming()) {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let log = log.clone();
                    let stream = stream.unwrap();
                    std::thread::spawn(move || Self::serve(stream, seq, behaviour, &log));
                }
            })
        };

        Self {
            addr,
            log,
            stop,
            thread: Some(thread),
        }
    }

    async fn backend(&self) -> S3Backend {
        let mut config = backend_config();
        config.endpoint = Some(format!("http://{}", self.addr));
        S3Backend::new(config).await.unwrap()
    }

    /// Reads one request, answering `Expect: 100-continue`, and returns its head and body.
    fn read_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
        let mut request = Vec::new();
        let mut buf = [0; 64 * 1024];
        let header_end = loop {
            if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = stream.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            request.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let header = |name: &str| {
            head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case(name).then(|| v.trim())
            })
        };
        if header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok()?;
        }
        let length = header("content-length").map_or(0, |v| v.parse::<usize>().unwrap());
        let mut body = request[header_end..].to_vec();
        while body.len() < length {
            let n = stream.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            body.extend_from_slice(&buf[..n]);
        }
        Some((head, body))
    }

    /// The request's `x-amz-checksum-*` header lines, each ending in CRLF, as S3
    /// returns them for an `UploadPart`.
    fn checksum_headers(head: &str) -> String {
        head.lines()
            .filter(|l| {
                let name = l.split_once(':').map_or("", |(k, _)| k);
                name.to_ascii_lowercase().starts_with("x-amz-checksum-")
                    && !name.eq_ignore_ascii_case("x-amz-checksum-type")
            })
            .map(|l| format!("{l}\r\n"))
            .collect()
    }

    /// Whether the client closed the connection.
    fn client_gone(stream: &TcpStream) -> bool {
        stream.set_nonblocking(true).unwrap();
        let gone = !matches!(stream.peek(&mut [0]), Err(e) if e.kind() == IoErrorKind::WouldBlock);
        stream.set_nonblocking(false).unwrap();
        gone
    }

    fn serve(mut stream: TcpStream, seq: u64, behaviour: PartBehaviour, log: &Mutex<FakeS3Log>) {
        let Some((head, body)) = Self::read_request(&mut stream) else {
            return;
        };
        let line = head.lines().next().unwrap_or_default().to_owned();
        log.lock()
            .unwrap()
            .requests
            .push((head.clone(), body.clone()));
        let part_number = line
            .split(['?', '&', ' '])
            .find_map(|p| p.strip_prefix("partNumber="))
            .map(|n| n.parse::<i32>().unwrap());

        let (status, headers, body) = if let Some(part) = part_number {
            {
                let mut log = log.lock().unwrap();
                log.parts_started.push((part, seq));
                log.in_flight += 1;
                log.max_in_flight = log.max_in_flight.max(log.in_flight);
            }
            let answer = if behaviour.fail == Some(part) {
                Some((
                    "403 Forbidden",
                    String::new(),
                    "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>".to_owned(),
                ))
            } else {
                let due = Instant::now() + behaviour.delay;
                while Instant::now() < due && !Self::client_gone(&stream) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if Self::client_gone(&stream) {
                    log.lock().unwrap().parts_cancelled.push(part);
                    None
                } else {
                    log.lock().unwrap().parts_served.push(part);
                    Some((
                        "200 OK",
                        format!("ETag: \"etag-{part}\"\r\n{}", Self::checksum_headers(&head)),
                        String::new(),
                    ))
                }
            };
            log.lock().unwrap().in_flight -= 1;
            match answer {
                Some(answer) => answer,
                None => return,
            }
        } else if line.starts_with("POST ") && line.contains("uploads") {
            (
                "200 OK",
                String::new(),
                "<InitiateMultipartUploadResult><Bucket>configured-bucket</Bucket><Key>key</Key><UploadId>upload-1</UploadId></InitiateMultipartUploadResult>".to_owned(),
            )
        } else if line.starts_with("POST ") && line.contains("uploadId=") {
            log.lock().unwrap().completion = Some(String::from_utf8_lossy(&body).into_owned());
            (
                "200 OK",
                String::new(),
                "<CompleteMultipartUploadResult><Bucket>configured-bucket</Bucket><Key>key</Key><ETag>\"done\"</ETag></CompleteMultipartUploadResult>".to_owned(),
            )
        } else if line.starts_with("DELETE ") && line.contains("uploadId=") {
            log.lock().unwrap().aborted = Some(seq);
            ("204 No Content", String::new(), String::new())
        } else if line.starts_with("PUT ") {
            ("200 OK", "ETag: \"etag\"\r\n".to_owned(), String::new())
        } else if line.starts_with("GET ") {
            ("200 OK", String::new(), Self::OBJECT.to_owned())
        } else if line.starts_with("DELETE ") {
            ("204 No Content", String::new(), String::new())
        } else {
            ("404 Not Found", String::new(), String::new())
        };

        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    /// Waits up to five seconds for `AbortMultipartUpload` and returns its
    /// connection sequence number.
    async fn wait_for_abort(&self) -> u64 {
        for _ in 0..500 {
            if let Some(at) = self.log.lock().unwrap().aborted {
                return at;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("AbortMultipartUpload was not sent");
    }
}

impl Drop for FakeS3 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocking accept so the thread sees the flag.
        let _ = TcpStream::connect(&self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// `parts` full parts and one short last part.
fn multipart_data(parts: usize) -> Vec<u8> {
    vec![0x5a; parts * TEST_PART_SIZE + 100]
}

#[tokio::test(flavor = "multi_thread")]
async fn multipart_upload_bounds_parts_in_flight() {
    let s3 = FakeS3::start(PartBehaviour {
        delay: Duration::from_millis(100),
        fail: None,
    });
    let backend = s3.backend().await;
    let data = multipart_data(10);

    backend
        .upload_with_part_size("key".to_owned(), &mut data.as_slice(), TEST_PART_SIZE)
        .await
        .unwrap();

    let log = s3.log.lock().unwrap();
    assert_eq!(log.parts_started.len(), 11);
    assert!(
        log.max_in_flight <= MAX_PARTS_IN_FLIGHT,
        "{}",
        log.max_in_flight
    );
    assert!(log.max_in_flight >= 2, "parts did not overlap");
    assert!(log.aborted.is_none());

    // Parts finish out of order; the completion must still list them in order.
    let completion = log.completion.as_deref().unwrap();
    let numbers: Vec<i32> = completion
        .split("<PartNumber>")
        .skip(1)
        .map(|s| s.split('<').next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(numbers, (1..=11).collect::<Vec<_>>(), "{completion}");
    for part in 1..=11 {
        assert!(completion.contains(&format!("etag-{part}")), "{completion}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_part_ends_multipart_upload_early() {
    let s3 = FakeS3::start(PartBehaviour {
        delay: Duration::from_secs(5),
        fail: Some(2),
    });
    let backend = s3.backend().await;
    let data = multipart_data(20);

    let start = Instant::now();
    let e = backend
        .upload_with_part_size("key".to_owned(), &mut data.as_slice(), TEST_PART_SIZE)
        .await
        .unwrap_err();
    let elapsed = start.elapsed();

    assert!(e.to_string().starts_with("Storage error:"), "{e}");
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");

    let aborted = s3.wait_for_abort().await;
    let log = s3.log.lock().unwrap();
    assert!(
        log.parts_started.len() <= MAX_PARTS_IN_FLIGHT,
        "{} parts started",
        log.parts_started.len()
    );
    assert!(
        log.parts_started.iter().all(|(_, seq)| *seq < aborted),
        "parts connected after the abort: {:?}",
        log.parts_started
    );
    assert!(log.completion.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_multipart_upload_cancels_parts_before_abort() {
    let s3 = FakeS3::start(PartBehaviour {
        // Longer than any wait below: no part can be served before the drop.
        delay: Duration::from_secs(60),
        fail: None,
    });
    let backend = s3.backend().await;
    let data = multipart_data(20);

    let mut reader = data.as_slice();
    let upload = backend.upload_with_part_size("key".to_owned(), &mut reader, TEST_PART_SIZE);
    tokio::select! {
        _ = upload => panic!("the upload finished"),
        () = eventually("every part in flight to start", || async {
            s3.log.lock().unwrap().parts_started.len() >= MAX_PARTS_IN_FLIGHT
        }) => {}
    }

    let aborted = s3.wait_for_abort().await;
    eventually("every started part to be answered or cancelled", || async {
        let log = s3.log.lock().unwrap();
        log.parts_served.len() + log.parts_cancelled.len() == log.parts_started.len()
    })
    .await;

    let log = s3.log.lock().unwrap();
    assert_eq!(log.parts_started.len(), MAX_PARTS_IN_FLIGHT);
    assert!(
        log.parts_started.iter().all(|(_, seq)| *seq < aborted),
        "parts connected after the abort: {:?}",
        log.parts_started
    );
    assert!(
        log.parts_served.is_empty(),
        "parts served: {:?}",
        log.parts_served
    );
    assert_eq!(log.parts_cancelled.len(), log.parts_started.len());
    assert!(log.completion.is_none());
}

/// Panics while sending any `UploadPart` request.
#[derive(Debug)]
struct PanicOnUploadPart;

impl aws_sdk_s3::config::Intercept for PanicOnUploadPart {
    fn name(&self) -> &'static str {
        "PanicOnUploadPart"
    }

    fn read_before_transmit(
        &self,
        context: &aws_sdk_s3::config::interceptors::BeforeTransmitInterceptorContextRef<'_>,
        _runtime_components: &aws_sdk_s3::config::RuntimeComponents,
        _cfg: &mut aws_sdk_s3::config::ConfigBag,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        assert!(
            !context.request().uri().contains("partNumber="),
            "UploadPart panicked"
        );
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn panicking_part_is_a_storage_error() {
    let s3 = FakeS3::start(PartBehaviour {
        delay: Duration::ZERO,
        fail: None,
    });
    let mut backend = s3.backend().await;
    backend.client = Client::from_conf(
        backend
            .client
            .config()
            .to_builder()
            .interceptor(PanicOnUploadPart)
            .build(),
    );
    let data = multipart_data(3);

    let e = backend
        .upload_with_part_size("key".to_owned(), &mut data.as_slice(), TEST_PART_SIZE)
        .await
        .unwrap_err();
    assert!(e.to_string().starts_with("Storage error:"), "{e}");
    s3.wait_for_abort().await;
}

/// A credential the SDK cannot put in a header fails the upload with an error.
#[tokio::test(flavor = "multi_thread")]
async fn credential_with_line_break_is_a_storage_error() {
    let s3 = FakeS3::start(PartBehaviour {
        delay: Duration::ZERO,
        fail: None,
    });
    let mut config = backend_config();
    config.endpoint = Some(format!("http://{}", s3.addr));
    config.credentials = Some(
        toml::from_str("access_key_id = \"AKID\\n\"\nsecret_access_key = \"SECRET\"").unwrap(),
    );
    let backend = S3Backend::new(config).await.unwrap();

    for len in [100, CHUNK_SIZE] {
        let data = vec![0x5a; len];
        let e = backend
            .upload_file("key".to_owned(), &mut data.as_slice())
            .await
            .unwrap_err();
        let e = e.to_string();
        assert!(e.starts_with("Storage error:"), "{e}");
        assert!(e.contains("failed to parse header value"), "{e}");
    }
}

#[tokio::test]
async fn debug_redacts_secret_access_key() {
    let config: S3StorageConfig = toml::from_str(
        r#"
        region = "eu-west-1"
        bucket = "configured-bucket"
        endpoint = "http://127.0.0.1:9"
        credentials = { access_key_id = "AKIDVISIBLE", secret_access_key = "Wq8sEcReTk3yZp" }
        "#,
    )
    .unwrap();

    let debug = format!("{config:?}");
    assert!(!debug.contains("Wq8sEcReTk3yZp"), "{debug}");
    assert!(debug.contains(r#"access_key_id: "AKIDVISIBLE""#), "{debug}");
    assert!(debug.contains("secret_access_key: <redacted>"), "{debug}");

    let backend = S3Backend::new(config).await.unwrap();
    for debug in [format!("{backend:?}"), format!("{backend:#?}")] {
        assert!(!debug.contains("Wq8sEcReTk3yZp"), "{debug}");
        assert!(debug.contains(r#"bucket: "configured-bucket""#), "{debug}");
    }
    assert_eq!(
        format!("{backend:?}"),
        format!("S3Backend {{ config: {:?}, .. }}", backend.config)
    );
}

/// Answers every request with a modeled S3 `NoSuchKey` and records the request lines.
fn start_no_such_key_s3() -> (String, Arc<Mutex<Vec<String>>>) {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>dir/abc.chunk</Key><RequestId>req</RequestId></Error>";
    start_fake_s3(format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ))
}

/// Answers every request with `response` and records the request lines.
fn start_fake_s3(response: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    // Detached: it blocks in accept until the test binary exits.
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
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
            seen.lock()
                .unwrap()
                .push(request.lines().next().unwrap_or_default().to_owned());

            let _ = stream.write_all(response.as_bytes());
        }
    });
    (addr, requests)
}

/// A streamed download of an object missing from the bucket is `IncompleteNar`
/// (503), and the client-facing error names no bucket, key or endpoint.
#[tokio::test]
async fn streaming_a_missing_object_is_incomplete_nar() {
    let (addr, requests) = start_no_such_key_s3();
    let mut config = backend_config();
    config.endpoint = Some(format!("http://{addr}"));
    let backend = S3Backend::new(config).await.unwrap();

    let file = s3_file("eu-west-1", "configured-bucket", "dir/abc.chunk");
    let Err(e) = backend.download_file_db(&file, true).await else {
        panic!("a missing object must not open");
    };

    let response = axum::response::IntoResponse::into_response(e);
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("\"IncompleteNar\""), "{body}");
    for secret in ["configured-bucket", "abc.chunk", "127.0.0.1", "AKID"] {
        assert!(!body.contains(secret), "{secret} leaked: {body}");
    }

    assert_eq!(
        *requests.lock().unwrap(),
        ["GET /configured-bucket/dir/abc.chunk?x-id=GetObject HTTP/1.1"]
    );
}

/// With `prefer-stream`, a download that asks for a redirect is streamed through
/// the I/O client from `endpoint` instead, even with `public-endpoint` set.
#[tokio::test]
async fn prefer_stream_streams_from_endpoint() {
    let body = "nar bytes";
    let (addr, requests) = start_fake_s3(format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    let mut config = public_backend_config();
    config.endpoint = Some(format!("http://{addr}"));
    config.prefer_stream = true;
    let backend = S3Backend::new(config).await.unwrap();

    let file = s3_file("eu-west-1", "configured-bucket", "dir/abc.chunk");
    let Download::AsyncRead(mut stream) = backend.download_file_db(&file, false).await.unwrap()
    else {
        panic!("prefer-stream must stream");
    };
    let mut read = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut read)
        .await
        .unwrap();

    assert_eq!(read, body);
    assert_eq!(
        *requests.lock().unwrap(),
        ["GET /configured-bucket/dir/abc.chunk?x-id=GetObject HTTP/1.1"]
    );
}

/// Only presigning uses `public-endpoint`: streaming and deleting go to `endpoint`,
/// also when both happen in the same other region on one backend, which caches a
/// client per region.
#[tokio::test]
async fn public_endpoint_is_not_used_for_io() {
    let (addr, requests) = start_no_such_key_s3();
    let mut config = public_backend_config();
    config.endpoint = Some(format!("http://{addr}"));
    let backend = S3Backend::new(config).await.unwrap();

    for region in ["eu-west-1", "us-west-2"] {
        let file = s3_file(region, "configured-bucket", "dir/abc.chunk");
        let public_url = "http://public.example:9000/configured-bucket/dir/abc.chunk";
        assert_eq!(presign(&backend, &file).await.0, public_url);
        assert!(backend.download_file_db(&file, true).await.is_err());
        let _ = backend.delete_file_db(&file).await;
        assert_eq!(presign(&backend, &file).await.0, public_url);
    }

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 4, "{requests:#?}");
    for (line, method) in requests.iter().zip(["GET", "DELETE", "GET", "DELETE"]) {
        assert!(
            line.starts_with(&format!("{method} /configured-bucket/dir/abc.chunk?x-id=")),
            "{line}"
        );
    }
}

/// A file of two full parts and a short one is sent as `CreateMultipartUpload`,
/// three `UploadPart`s and a `CompleteMultipartUpload` that lists the parts in order
/// with their ETags and nothing else: Garage and AWS reject the completion with
/// `InvalidDigest` if it echoes the parts' checksums (upstream issue 267).
#[tokio::test(flavor = "multi_thread")]
async fn upload_file_above_part_size_is_multipart() {
    let s3 = FakeS3::start(PartBehaviour {
        delay: Duration::ZERO,
        fail: None,
    });
    let backend = s3.backend().await;
    let data: Vec<u8> = (0..2 * CHUNK_SIZE + 100).map(|i| (i % 251) as u8).collect();

    let file = backend
        .upload_file("key".to_owned(), &mut data.as_slice())
        .await
        .unwrap();
    assert_eq!(file, s3_file("eu-west-1", "configured-bucket", "key"));

    let log = s3.log.lock().unwrap();
    let requests = &log.requests;
    let lines: Vec<&str> = requests
        .iter()
        .map(|(head, _)| head.lines().next().unwrap())
        .collect();
    assert_eq!(lines.len(), 5, "{lines:#?}");
    assert!(
        lines[0].starts_with("POST /configured-bucket/key?uploads"),
        "{lines:#?}"
    );
    let mut parts: Vec<(&str, &[u8])> = requests[1..4]
        .iter()
        .map(|(head, body)| {
            // The fake echoes these, so an echo in the completion is caught below.
            assert!(
                !FakeS3::checksum_headers(head).is_empty(),
                "UploadPart without a checksum:\n{head}"
            );
            let line = head.lines().next().unwrap();
            assert!(line.starts_with("PUT /configured-bucket/key?"), "{line}");
            assert!(line.contains("uploadId=upload-1"), "{line}");
            let part = line
                .split(['?', '&', ' '])
                .find_map(|p| p.strip_prefix("partNumber="))
                .unwrap();
            (part, body.as_slice())
        })
        .collect();
    parts.sort();
    assert_eq!(
        parts.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        ["1", "2", "3"]
    );
    assert_eq!(
        parts.iter().map(|(_, b)| *b).collect::<Vec<_>>().concat(),
        data
    );

    let (head, body) = &requests[4];
    let line = head.lines().next().unwrap();
    assert!(
        line.starts_with("POST /configured-bucket/key?uploadId=upload-1"),
        "{line}"
    );
    let completion = String::from_utf8_lossy(body);
    let expected: String = (1..=3)
        .map(|n| {
            format!("<Part><ETag>&quot;etag-{n}&quot;</ETag><PartNumber>{n}</PartNumber></Part>")
        })
        .collect();
    assert!(completion.contains(&expected), "{completion}");
    assert!(!completion.contains("Checksum"), "{completion}");
}

fn parse_s3_config(s: &str) -> S3StorageConfig {
    toml::from_str(s).expect("failed to parse S3StorageConfig")
}

#[test]
fn prefer_stream_defaults_to_false() {
    let cfg = parse_s3_config(
        r#"
        region = "us-east-1"
        bucket = "my-bucket"
        "#,
    );
    assert!(!cfg.prefer_stream);
}

#[test]
fn prefer_stream_can_be_enabled() {
    let cfg = parse_s3_config(
        r#"
        region = "us-east-1"
        bucket = "my-bucket"
        prefer-stream = true
        "#,
    );
    assert!(cfg.prefer_stream);
}

#[test]
fn prefer_stream_can_be_explicitly_disabled() {
    let cfg = parse_s3_config(
        r#"
        region = "us-east-1"
        bucket = "my-bucket"
        prefer-stream = false
        "#,
    );
    assert!(!cfg.prefer_stream);
}
