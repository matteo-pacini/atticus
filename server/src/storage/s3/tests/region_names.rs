//! Region names that the AWS SDK refuses.

use super::*;

use tokio::io::AsyncReadExt;

/// A region that is not a valid host label.
const REFUSED: &str = "eu_west_1";

fn start_s3() -> FakeS3 {
    FakeS3::start(PartBehaviour {
        delay: Duration::ZERO,
        fail: None,
    })
}

/// A backend for `s3` with the configured `region`.
async fn backend(s3: &FakeS3, region: &str) -> S3Backend {
    let mut config = backend_config();
    config.region = region.to_owned();
    config.endpoint = Some(format!("http://{}", s3.addr));
    S3Backend::new(config).await.unwrap()
}

/// The request line of `head`.
fn request_line(head: &str) -> &str {
    head.lines().next().unwrap()
}

/// The region in the credential scope of the `Authorization` header of `head`.
fn signed_region(head: &str) -> &str {
    let (_, credential) = head.split_once("Credential=").unwrap();
    let scope: Vec<_> = credential.split(',').next().unwrap().split('/').collect();
    let [key, _date, region, service, request] = scope[..] else {
        panic!("unexpected credential scope {scope:?}");
    };
    assert_eq!([key, service, request], ["AKID", "s3", "aws4_request"]);
    region
}

/// Every kind of request is sent to the endpoint and signed with the configured
/// region, which is also the one recorded for new files.
#[tokio::test(flavor = "multi_thread")]
async fn refused_region_signs_every_request() {
    let s3 = start_s3();
    let backend = backend(&s3, REFUSED).await;
    let file = s3_file(REFUSED, "configured-bucket", "key");

    let uploaded = backend
        .upload_file("key".to_owned(), &mut [0x5a; 100].as_slice())
        .await
        .unwrap();
    assert_eq!(uploaded, file);
    let uploaded = backend
        .upload_with_part_size(
            "key".to_owned(),
            &mut multipart_data(1).as_slice(),
            TEST_PART_SIZE,
        )
        .await
        .unwrap();
    assert_eq!(uploaded, file);

    let Download::AsyncRead(mut body) = backend.download_file_db(&file, true).await.unwrap() else {
        panic!("prefer_stream = true must return a stream");
    };
    let mut data = Vec::new();
    body.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, FakeS3::OBJECT.as_bytes());

    let (url, pairs) = presign(&backend, &file).await;
    assert_eq!(url, format!("http://{}/configured-bucket/key", s3.addr));
    assert_eq!(scope_without_date(&pairs), "AKID/eu_west_1/s3/aws4_request");

    backend.delete_file("key".to_owned()).await.unwrap();
    backend.delete_file_db(&file).await.unwrap();

    let log = s3.log.lock().unwrap();
    let mut methods = Vec::new();
    for (head, _) in &log.requests {
        let (method, target) = request_line(head).split_once(' ').unwrap();
        assert!(target.starts_with("/configured-bucket/key?"), "{head}");
        assert_eq!(signed_region(head), REFUSED, "{head}");
        methods.push(method);
    }
    // PutObject; a multipart upload's start, two parts and completion;
    // GetObject; two DeleteObject.
    assert_eq!(
        methods,
        [
            "PUT", "POST", "PUT", "PUT", "POST", "GET", "DELETE", "DELETE"
        ]
    );
}

/// A file is signed with the region it is stored under, whichever of the two
/// regions the SDK refuses. It refuses an empty region too. `us-east-1` is also
/// the placeholder region.
#[tokio::test]
async fn requests_are_signed_with_the_region_of_the_file() {
    for (configured, stored) in [
        (REFUSED, "us-east-1"),
        (REFUSED, "eu-west-1"),
        (REFUSED, "other_region"),
        ("us-east-1", REFUSED),
        ("eu-west-1", REFUSED),
        ("", "eu-west-1"),
        ("eu-west-1", ""),
    ] {
        let s3 = start_s3();
        let backend = backend(&s3, configured).await;
        let mut config = backend.config.clone();
        config.public_endpoint = Some("http://public.example:9000".to_owned());
        let public = S3Backend::new(config).await.unwrap();

        // The configured region comes last too: the client for the other region
        // must not replace the backend's own.
        for region in [configured, stored, configured] {
            let file = s3_file(region, "configured-bucket", "key");
            let scope = format!("AKID/{region}/s3/aws4_request");

            backend.delete_file_db(&file).await.unwrap();
            let (head, _) = s3.log.lock().unwrap().requests.pop().unwrap();
            assert_eq!(signed_region(&head), region, "configured {configured}");

            let (_, pairs) = presign(&backend, &file).await;
            assert_eq!(scope_without_date(&pairs), scope, "configured {configured}");

            let (url, pairs) = presign(&public, &file).await;
            assert_eq!(url, "http://public.example:9000/configured-bucket/key");
            assert_eq!(scope_without_date(&pairs), scope, "configured {configured}");
        }
    }
}

/// With a region that the SDK accepts, a request is the one that a client with
/// the SDK's own endpoint resolver sends.
#[tokio::test]
async fn accepted_region_sends_the_same_request() {
    let s3 = start_s3();
    let backend = backend(&s3, "eu-west-1").await;
    let mut plain = backend.client.config().to_builder();
    plain.set_endpoint_resolver(None);
    let plain = Client::from_conf(plain.build());

    for client in [&backend.client, &plain] {
        client
            .delete_object()
            .bucket("configured-bucket")
            .key("key")
            .send()
            .await
            .unwrap();
    }

    let log = s3.log.lock().unwrap();
    let [ours, sdk] = [0, 1].map(|i| {
        let head = &log.requests[i].0;
        // These differ from one request to the next.
        let stable: Vec<_> = head
            .lines()
            .filter(|line| {
                let name = line.split(':').next().unwrap().to_ascii_lowercase();
                !["amz-sdk-invocation-id", "authorization", "x-amz-date"].contains(&name.as_str())
            })
            .collect();
        (stable, signed_region(head))
    });
    assert_eq!(ours, sdk);
}

/// Without an explicit endpoint, a refused region is the SDK's error: a
/// placeholder would send the request to a real AWS region. `public-endpoint`
/// covers only the client that uses it.
#[tokio::test]
async fn refused_region_without_an_endpoint_is_an_error() {
    let mut config = public_backend_config();
    config.region = REFUSED.to_owned();
    config.endpoint = None;
    let backend = S3Backend::new(config.clone()).await.unwrap();
    let file = s3_file(REFUSED, "configured-bucket", "key");

    let e = backend.delete_file_db(&file).await.unwrap_err().to_string();
    assert!(e.contains("must be a valid host label"), "{e}");
    let (url, pairs) = presign(&backend, &file).await;
    assert_eq!(url, "http://public.example:9000/configured-bucket/key");
    assert_eq!(scope_without_date(&pairs), "AKID/eu_west_1/s3/aws4_request");

    config.public_endpoint = None;
    let backend = S3Backend::new(config).await.unwrap();
    let Err(e) = backend.download_file_db(&file, false).await else {
        panic!("a refused region must not be presigned for AWS");
    };
    let e = e.to_string();
    assert!(e.contains("must be a valid host label"), "{e}");
}
