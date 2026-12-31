use super::*;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use base64::Engine;
use tokio::io::AsyncReadExt;

use super::super::tests::{backend_config, s3_file};
use crate::storage::s3::S3Backend;
use crate::storage::{Download, StorageBackend};

/// The ETag [`FakeRangeS3`] sends with every reply.
const FAKE_ETAG: &str = "\"fake-etag\"";

/// The size of the object [`FakeRangeS3`] serves in these tests.
const OBJECT_SIZE: usize = 1_000_000;

/// One scripted reply of [`FakeRangeS3`].
#[derive(Clone, Copy)]
enum RangeReply {
    /// `200` with the whole object, cut off after this many body bytes if given.
    Whole(Option<usize>),
    /// `200` with the whole object and an `x-amz-checksum-crc32` that does not
    /// match it.
    WholeWithWrongChecksum,
    /// `206` from the start of the requested `Range` to the end of the object,
    /// cut off after this many body bytes if given.
    Partial(Option<usize>),
    /// A complete `206` for only this many bytes from the start of the
    /// requested `Range`, as a server may send fewer bytes than asked for.
    ShortPartial(usize),
    /// `206` from the start of the requested `Range` to the end of the object,
    /// carrying the whole object's `x-amz-checksum-crc32`.
    PartialWithObjectChecksum,
    /// `412 Precondition Failed`, as for an `If-Match` that no longer matches.
    PreconditionFailed,
}

/// A GetObject request as [`FakeRangeS3`] saw it.
#[derive(Debug, PartialEq, Eq)]
struct SeenRequest {
    /// The `Range` header.
    range: Option<String>,
    /// The `If-Match` header.
    if_match: Option<String>,
}

/// An S3 server that serves one object, answering its requests with scripted
/// replies in order, one connection each. A cut reply announces its full
/// `Content-Length` and then closes the connection, as a dropped transfer does.
struct FakeRangeS3 {
    endpoint: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Vec<SeenRequest>>>,
}

impl FakeRangeS3 {
    fn start(object: Vec<u8>, replies: Vec<RangeReply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));

        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut seen = Vec::new();
                for reply in replies {
                    let (stream, _) = listener.accept().unwrap();
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    seen.push(Self::serve(stream, &object, reply));
                }
                seen
            })
        };

        Self {
            endpoint,
            stop,
            thread: Some(thread),
        }
    }

    fn serve(mut stream: TcpStream, object: &[u8], reply: RangeReply) -> SeenRequest {
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).unwrap();
            assert_ne!(n, 0, "connection closed mid-request");
            request.extend_from_slice(&buf[..n]);
        }
        let request = String::from_utf8_lossy(&request);
        let header = |name: &str| {
            request.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
            })
        };
        let seen = SeenRequest {
            range: header("range"),
            if_match: header("if-match"),
        };
        let range_start = || -> usize {
            seen.range
                .as_deref()
                .and_then(|r| r.strip_prefix("bytes=")?.strip_suffix('-')?.parse().ok())
                .expect("a 206 reply needs a `bytes=N-` request")
        };

        let total = object.len();
        let (status, mut headers, body, cut) = match reply {
            RangeReply::Whole(cut) => ("200 OK", String::new(), object, cut),
            RangeReply::WholeWithWrongChecksum => {
                ("200 OK", checksum_header(!crc32(object)), object, None)
            }
            RangeReply::Partial(cut) => (
                "206 Partial Content",
                String::new(),
                &object[range_start()..],
                cut,
            ),
            RangeReply::ShortPartial(len) => {
                let start = range_start();
                (
                    "206 Partial Content",
                    String::new(),
                    &object[start..start + len],
                    None,
                )
            }
            RangeReply::PartialWithObjectChecksum => (
                "206 Partial Content",
                checksum_header(crc32(object)),
                &object[range_start()..],
                None,
            ),
            RangeReply::PreconditionFailed => {
                ("412 Precondition Failed", String::new(), &[][..], None)
            }
        };
        if status.starts_with("206") {
            let start = range_start();
            let end = start + body.len() - 1;
            headers.push_str(&format!("Content-Range: bytes {start}-{end}/{total}\r\n"));
        }
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}ETag: {FAKE_ETAG}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(&body[..cut.unwrap_or(body.len())]);
        seen
    }

    /// Stops serving and returns the requests seen. Call it once the client is
    /// done, so that a request the client never made does not block the test.
    async fn finish(mut self) -> Vec<SeenRequest> {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes a blocking accept so the thread sees the flag.
        let _ = TcpStream::connect(self.endpoint.trim_start_matches("http://"));
        let thread = self.thread.take().unwrap();
        // Joined off the runtime thread: the server thread may be blocked
        // writing a body the client dropped unread, and only the client's
        // connection task, which runs on this runtime, closes that socket.
        tokio::task::spawn_blocking(move || thread.join().unwrap())
            .await
            .unwrap()
    }
}

/// The CRC-32 (IEEE) of `data`, as S3's `x-amz-checksum-crc32` carries it.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// The `x-amz-checksum-crc32` header line for `crc`.
fn checksum_header(crc: u32) -> String {
    let checksum = base64::engine::general_purpose::STANDARD.encode(crc.to_be_bytes());
    format!("x-amz-checksum-crc32: {checksum}\r\n")
}

/// Starts a [`FakeRangeS3`] for a fresh test object and returns it with the object.
fn start_fake(replies: Vec<RangeReply>) -> (FakeRangeS3, Vec<u8>) {
    let object = attic::testing::get_fake_data(OBJECT_SIZE);
    (FakeRangeS3::start(object.clone(), replies), object)
}

/// Streams the object from `server` and returns what was read and how reading ended.
async fn stream_object(server: &FakeRangeS3) -> (Vec<u8>, std::io::Result<usize>) {
    let mut config = backend_config();
    config.endpoint = Some(server.endpoint.clone());
    let backend = S3Backend::new(config).await.unwrap();
    let file = s3_file("eu-west-1", "configured-bucket", "k.chunk");
    let Download::AsyncRead(mut reader) = backend.download_file_db(&file, true).await.unwrap()
    else {
        panic!("prefer_stream = true must return a stream");
    };
    let mut data = Vec::new();
    let result = reader.read_to_end(&mut data).await;
    (data, result)
}

const FIRST_REQUEST: SeenRequest = SeenRequest {
    range: None,
    if_match: None,
};

fn resume_request(offset: usize) -> SeenRequest {
    SeenRequest {
        range: Some(format!("bytes={offset}-")),
        if_match: Some(FAKE_ETAG.to_owned()),
    }
}

#[tokio::test]
async fn truncated_body_is_resumed_with_range() {
    let (server, object) = start_fake(vec![
        RangeReply::Whole(Some(300_000)),
        RangeReply::Partial(None),
    ]);

    let (data, result) = stream_object(&server).await;

    assert_eq!(result.unwrap(), object.len());
    assert!(data == object, "the resumed stream differs from the object");
    assert_eq!(
        server.finish().await,
        [FIRST_REQUEST, resume_request(300_000)]
    );
}

#[tokio::test]
async fn short_partial_reply_is_resumed_again() {
    let (server, object) = start_fake(vec![
        RangeReply::Whole(Some(300_000)),
        RangeReply::ShortPartial(200_000),
        RangeReply::Partial(None),
    ]);

    let (data, result) = stream_object(&server).await;

    assert_eq!(result.unwrap(), object.len());
    assert!(data == object, "the resumed stream differs from the object");
    assert_eq!(
        server.finish().await,
        [
            FIRST_REQUEST,
            resume_request(300_000),
            resume_request(500_000)
        ]
    );
}

#[tokio::test]
async fn resume_fails_when_object_changed() {
    let (server, object) = start_fake(vec![
        RangeReply::Whole(Some(300_000)),
        RangeReply::PreconditionFailed,
    ]);

    let (data, result) = stream_object(&server).await;

    result.unwrap_err();
    assert!(
        data == object[..300_000],
        "the stream must stop where the body broke off"
    );
    assert_eq!(
        server.finish().await,
        [FIRST_REQUEST, resume_request(300_000)]
    );
}

#[tokio::test]
async fn resume_rejects_a_reply_that_ignores_range() {
    let (server, object) = start_fake(vec![
        RangeReply::Whole(Some(300_000)),
        RangeReply::Whole(None),
    ]);

    let (data, result) = stream_object(&server).await;

    result.unwrap_err();
    assert!(
        data == object[..300_000],
        "the whole object must not be appended"
    );
    assert_eq!(
        server.finish().await,
        [FIRST_REQUEST, resume_request(300_000)]
    );
}

/// The SDK withholds the last data it received when the checksum does not
/// match, so the mismatch arrives before the end of the object. Resuming there
/// would fetch the rest without a checksum and complete a corrupt download.
#[tokio::test]
async fn checksum_mismatch_fails_without_resuming() {
    let (server, object) = start_fake(vec![
        RangeReply::WholeWithWrongChecksum,
        RangeReply::Partial(None),
    ]);

    let (data, result) = stream_object(&server).await;

    let error = result.unwrap_err();
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
    assert!(data.len() < object.len(), "the mismatch arrived at the end");
    assert_eq!(server.finish().await, [FIRST_REQUEST]);
}

/// The SDK validates any checksum header against the body it receives, so a
/// server that sends the whole object's checksum with a range fails the
/// resumed body. That must end the download, not resume past it.
#[tokio::test]
async fn object_checksum_on_a_range_fails_without_resuming_again() {
    let (server, object) = start_fake(vec![
        RangeReply::Whole(Some(300_000)),
        RangeReply::PartialWithObjectChecksum,
    ]);

    let (data, result) = stream_object(&server).await;

    let error = result.unwrap_err();
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
    assert!(data.len() >= 300_000 && object.starts_with(&data));
    assert_eq!(
        server.finish().await,
        [FIRST_REQUEST, resume_request(300_000)]
    );
}

#[tokio::test]
async fn resume_gives_up_after_repeated_drops() {
    let resumes = MAX_RESUMES as usize;
    // Each reply makes progress, so only the bound on resumes ends the download.
    let mut replies = vec![RangeReply::Whole(Some(100_000))];
    replies.extend([RangeReply::Partial(Some(100_000)); MAX_RESUMES as usize]);
    let (server, object) = start_fake(replies);

    let (data, result) = stream_object(&server).await;

    let error = result.unwrap_err();
    assert!(error.to_string().contains("gave up"), "{error}");
    assert!(data == object[..(resumes + 1) * 100_000]);
    let expected: Vec<_> = std::iter::once(FIRST_REQUEST)
        .chain((1..=resumes).map(|i| resume_request(i * 100_000)))
        .collect();
    assert_eq!(server.finish().await, expected);
}
