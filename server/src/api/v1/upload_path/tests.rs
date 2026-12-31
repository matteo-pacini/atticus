use std::collections::HashMap;
use std::io;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, StatusCode};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use futures::{StreamExt, TryStreamExt};
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
};
use tokio::sync::Barrier;
use tower::ServiceExt;

use super::{PENDING_UPLOAD_HEARTBEAT, PendingRow, refresh_pending_row, upload_path_new_chunked};
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::Entity as Object;
use crate::gc::{PENDING_UPLOAD_TIMEOUT, run_reap_stale_pending_uploads};
use crate::testing::{
    TestServer, TokenSpec, body_bytes, body_string, connect_test_database, eventually,
    fake_nar_info,
};
use attic::api::v1::upload_path::{
    ATTIC_NAR_INFO, ATTIC_NAR_INFO_PREAMBLE_SIZE, UploadPathNarInfo, UploadPathResult,
    UploadPathResultKind,
};
use attic::chunking::chunk_stream;
use attic::hash::Hash;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// A change to otherwise valid upload info.
type Mutation = fn(&mut UploadPathNarInfo);

/// Uploads `nar` with `info` in the `X-Attic-Nar-Info` header using an admin
/// token, returning the status and body.
async fn put(server: &TestServer, info: &UploadPathNarInfo, nar: &[u8]) -> (StatusCode, String) {
    put_as(server, Some(&server.admin_token()), info, nar).await
}

#[tokio::test]
async fn test_rejects_upload_info_that_corrupts_narinfo() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    let cases: [(&str, Mutation); 11] = [
        (
            "store path without parent",
            (|i| i.store_path = "/".to_string()),
        ),
        ("empty store path", (|i| i.store_path = String::new())),
        (
            "store path in no directory",
            (|i| i.store_path = format!("{STORE_PATH_HASH}-test")),
        ),
        (
            "store path with another hash",
            (|i| i.store_path = "/nix/store/1n58xw4373jp0ljirf06d8077j15pc4j-test".to_string()),
        ),
        (
            "store path hash without name",
            (|i| i.store_path = format!("/nix/store/{STORE_PATH_HASH}")),
        ),
        (
            "newline in store path",
            (|i| i.store_path = format!("/nix/store/{STORE_PATH_HASH}-test\nCA: x")),
        ),
        (
            "newline in deriver",
            (|i| i.deriver = Some("x.drv\nURL: http://example.com/x.nar".to_string())),
        ),
        (
            "newline in system",
            (|i| i.system = Some("x86_64-linux\nURL: x".to_string())),
        ),
        (
            "carriage return in ca",
            (|i| i.ca = Some("fixed:r:sha256:abc\rSig: k:x".to_string())),
        ),
        (
            "space in reference",
            (|i| i.references = vec!["a-b c-d".to_string()]),
        ),
        (
            "newline in reference",
            (|i| i.references = vec!["a-b\nURL: x".to_string()]),
        ),
    ];

    for (label, mutate) in cases {
        let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
        mutate(&mut info);
        let (status, body) = put(&server, &info, &nar).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert!(body.contains("RequestError"), "{label}: {body}");
        assert_eq!(
            Object::find().count(server.db()).await.unwrap(),
            0,
            "{label}: object was created"
        );
    }
}

#[tokio::test]
async fn test_accepts_well_formed_upload_info() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.references = vec![
        "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56".to_string(),
        format!("{STORE_PATH_HASH}-test"),
    ];
    info.deriver = Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv".to_string());
    info.ca =
        Some("fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy".to_string());
    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let res = server
        .get(
            &format!("/demo/{STORE_PATH_HASH}.narinfo"),
            Some(&server.admin_token()),
        )
        .await;
    let narinfo = body_string(res).await;
    for line in [
        format!(
            "References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 {STORE_PATH_HASH}-test\n"
        ),
        "Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv\n".to_string(),
        "CA: fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy\n".to_string(),
    ] {
        assert!(narinfo.contains(&line), "missing {line:?} in:\n{narinfo}");
    }
}

/// Small chunks and no compression, so that a NAR of about 1.6 MiB has
/// over a thousand chunks.
const SMALL_CHUNKS: &str = r#"
[compression]
type = "none"

[chunking]
nar-size-threshold = 1
min-size = 256
avg-size = 1024
max-size = 4096
"#;

/// Returns a NAR whose first 512 KiB repeat at its end, so that some chunks
/// occur twice in it.
fn nar_with_repeated_chunks() -> Vec<u8> {
    let data = attic::testing::get_fake_data(1152 * 1024);
    let mut nar = data.clone();
    nar.extend_from_slice(&data[..512 * 1024]);
    nar
}

/// Returns the hashes of the chunks `nar` is split into with [`SMALL_CHUNKS`].
async fn chunk_hashes(nar: &[u8]) -> Vec<String> {
    chunk_stream(Cursor::new(nar.to_vec()), 256, 1024, 4096)
        .map_ok(|chunk| Hash::sha256_from_bytes(&chunk).to_typed_base16())
        .try_collect()
        .await
        .unwrap()
}

/// A chunked upload stores one chunkref per chunk, in order, and releases
/// every chunk it held, including chunks that occur more than once.
#[tokio::test]
async fn test_chunked_upload_stores_chunkrefs_in_order_and_releases_chunks() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let nar = nar_with_repeated_chunks();
    let expected = chunk_hashes(&nar).await;

    server.upload("demo", &nar, STORE_PATH_HASH).await;
    server.wait_holders_zero().await;

    let nar_row = Nar::find()
        .filter(nar::Column::State.eq(NarState::Valid))
        .one(server.db())
        .await
        .unwrap()
        .expect("no valid NAR");
    assert_eq!(nar_row.num_chunks as usize, expected.len());

    let chunk_hash_by_id: HashMap<i64, String> = Chunk::find()
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|c| (c.id, c.chunk_hash))
        .collect();
    let refs = ChunkRef::find()
        .filter(chunkref::Column::NarId.eq(nar_row.id))
        .order_by_asc(chunkref::Column::Seq)
        .all(server.db())
        .await
        .unwrap();
    let seqs: Vec<i32> = refs.iter().map(|r| r.seq).collect();
    let hashes: Vec<String> = refs
        .iter()
        .map(|r| chunk_hash_by_id[&r.chunk_id.unwrap()].clone())
        .collect();
    assert_eq!(seqs, (0..expected.len() as i32).collect::<Vec<_>>());
    assert_eq!(hashes, expected);
    assert!(
        chunk_hash_by_id.len() < expected.len(),
        "the NAR should contain repeated chunks"
    );
}

/// A chunked upload of N chunks issues a few statements per new chunk, but
/// creates its chunkrefs and releases its chunk holds in batches.
#[tokio::test]
async fn test_chunked_upload_batches_chunkrefs_and_releases() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let cache = server.find_cache("demo").await.unwrap();
    let nar = nar_with_repeated_chunks();
    let num_chunks = chunk_hashes(&nar).await.len();

    let total = Arc::new(AtomicUsize::new(0));
    let chunkref_inserts = Arc::new(AtomicUsize::new(0));
    let releases = Arc::new(AtomicUsize::new(0));
    let mut database = server.db().clone();
    database.set_metric_callback({
        let (total, chunkref_inserts, releases) =
            (total.clone(), chunkref_inserts.clone(), releases.clone());
        move |info| {
            let sql = &info.statement.sql;
            total.fetch_add(1, Ordering::SeqCst);
            if sql.starts_with(r#"INSERT INTO "chunkref""#) {
                chunkref_inserts.fetch_add(1, Ordering::SeqCst);
            }
            if sql.contains(r#""holders_count" = "holders_count" -"#) {
                releases.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    let _ = upload_path_new_chunked(
        None,
        cache,
        fake_nar_info("demo", &nar, STORE_PATH_HASH),
        Cursor::new(nar),
        &database,
        server.state(),
    )
    .await
    .unwrap();
    server.wait_holders_zero().await;

    let (total, chunkref_inserts, releases) = (
        total.load(Ordering::SeqCst),
        chunkref_inserts.load(Ordering::SeqCst),
        releases.load(Ordering::SeqCst),
    );
    println!(
        "{num_chunks} chunks: {total} statements, {chunkref_inserts} chunkref inserts, {releases} releases"
    );
    assert!(
        chunkref_inserts <= num_chunks.div_ceil(300),
        "{chunkref_inserts} chunkref inserts for {num_chunks} chunks"
    );
    // Chunks held once and chunks held twice are released separately.
    assert!(
        releases <= 2 * num_chunks.div_ceil(500),
        "{releases} releases for {num_chunks} chunks"
    );
    // At most three statements per new chunk (lookup, insert, update).
    assert!(
        total <= 3 * num_chunks + 10,
        "{total} statements for {num_chunks} chunks"
    );
}

const OTHER_HASH: &str = "1n58xw4373jp0ljirf06d8077j15pc4j";

/// Pseudo-random, incompressible bytes, so that content-defined chunking finds
/// boundaries.
fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Uploads `nar` with `info` as `token`, returning the status and body.
async fn put_as(
    server: &TestServer,
    token: Option<&str>,
    info: &UploadPathNarInfo,
    nar: &[u8],
) -> (StatusCode, String) {
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", token)
        .header(ATTIC_NAR_INFO, serde_json::to_string(info).unwrap())
        .body(Body::from(nar.to_vec()))
        .unwrap();
    let res = server.send(req).await;
    (res.status(), body_string(res).await)
}

/// Uploads with the upload info in a body preamble of `size` bytes.
async fn put_preamble(server: &TestServer, size: &str, body: Vec<u8>) -> (StatusCode, String) {
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO_PREAMBLE_SIZE, size)
    .body(Body::from(body))
    .unwrap();
    let res = server.send(req).await;
    (res.status(), body_string(res).await)
}

async fn count<E: EntityTrait>(server: &TestServer) -> u64
where
    E::Model: Sync,
{
    E::find().count(server.db()).await.unwrap()
}

/// Waits until a failed upload has left no NAR, chunk, chunkref or object
/// rows and no files behind.
async fn wait_cleaned_up(server: &TestServer) {
    eventually("a failed upload to be cleaned up", || async {
        count::<Nar>(server).await == 0
            && count::<Chunk>(server).await == 0
            && count::<ChunkRef>(server).await == 0
            && count::<Object>(server).await == 0
            && server.storage_files().is_empty()
    })
    .await;
}

async fn narinfo(server: &TestServer, cache: &str, hash: &str) -> (StatusCode, String) {
    let res = server
        .get(
            &format!("/{cache}/{hash}.narinfo"),
            Some(&server.admin_token()),
        )
        .await;
    (res.status(), body_string(res).await)
}

#[tokio::test]
async fn test_upload_with_header() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = random_bytes(4096, 1);

    let result = server.upload("demo", &nar, STORE_PATH_HASH).await;
    assert_eq!(result.kind, UploadPathResultKind::Uploaded);
    assert!(result.file_size.unwrap() > 0);
    assert_eq!(result.frac_deduplicated, None);

    let nar_row = Nar::find()
        .filter(nar::Column::State.eq(NarState::Valid))
        .one(server.db())
        .await
        .unwrap()
        .expect("no valid NAR");
    assert_eq!(nar_row.num_chunks, 1);
    assert_eq!(nar_row.nar_size, nar.len() as i64);
    assert_eq!(
        nar_row.nar_hash,
        Hash::sha256_from_bytes(&nar).to_typed_base16()
    );

    let object = Object::find().one(server.db()).await.unwrap().unwrap();
    assert_eq!(object.store_path_hash, STORE_PATH_HASH);
    assert_eq!(object.created_by.as_deref(), Some("tester"));

    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_upload_with_preamble() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let info = serde_json::to_vec(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();

    let mut body = info.clone();
    body.extend_from_slice(&nar);
    let (status, body) = put_preamble(&server, &info.len().to_string(), body).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let res = server
        .get(
            &format!("/demo/nar/{STORE_PATH_HASH}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_rejects_bad_preamble() {
    let server = TestServer::with_config("max-nar-info-size = 512\n").await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let info = serde_json::to_vec(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();
    let with_nar = |prefix: &[u8]| [prefix, nar.as_slice()].concat();

    let cases = [
        (
            "abc".to_string(),
            with_nar(&info),
            "must be a valid unsigned integer",
        ),
        (
            "513".to_string(),
            with_nar(&[b' '; 513]),
            "Upload info is too large",
        ),
        (
            (info.len() + 10).to_string(),
            info.clone(),
            "Upload info doesn't match specified size",
        ),
        ("5".to_string(), with_nar(b"nope!"), "RequestError"),
        ("0".to_string(), with_nar(b""), "RequestError"),
    ];
    for (size, body, message) in cases {
        let (status, response) = put_preamble(&server, &size, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "size {size}: {response}");
        assert!(response.contains(message), "size {size}: {response}");
    }
    assert_eq!(count::<Object>(&server).await, 0);
}

#[tokio::test]
async fn test_rejects_missing_upload_info() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .body(Body::from("contents"))
    .unwrap();
    let res = server.send(req).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(
        body_string(res)
            .await
            .contains("X-Attic-Nar-Info must be set")
    );
}

#[tokio::test]
async fn test_preamble_takes_precedence_over_header() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let preamble = serde_json::to_vec(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();
    let header = serde_json::to_string(&fake_nar_info("demo", &nar, OTHER_HASH)).unwrap();

    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO_PREAMBLE_SIZE, preamble.len().to_string())
    .header(ATTIC_NAR_INFO, header)
    .body(Body::from([preamble.as_slice(), &nar].concat()))
    .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::OK);

    let object = Object::find().one(server.db()).await.unwrap().unwrap();
    assert_eq!(object.store_path_hash, STORE_PATH_HASH);
}

#[tokio::test]
async fn test_rejects_wrong_nar_hash() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = random_bytes(4096, 1);
    let info = fake_nar_info("demo", &random_bytes(4096, 2), STORE_PATH_HASH);

    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Bad NAR Hash or Size"), "{body}");
    wait_cleaned_up(&server).await;
}

#[tokio::test]
async fn test_nar_size_bounds_the_body() {
    let server = TestServer::with_config("[compression]\ntype = \"none\"\n").await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    // Claiming more bytes than are sent fails.
    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.nar_size += 10;
    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    wait_cleaned_up(&server).await;

    // Bytes past nar_size are ignored.
    let info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    let (status, body) = put(&server, &info, &[nar.as_slice(), b"trailing"].concat()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let res = server
        .get(
            &format!("/demo/nar/{STORE_PATH_HASH}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(body_bytes(res).await.as_ref(), nar.as_slice());
}

#[tokio::test]
async fn test_chunked_upload() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = random_bytes(256 * 1024, 1);

    let result = server.upload("demo", &nar, STORE_PATH_HASH).await;
    assert_eq!(result.kind, UploadPathResultKind::Uploaded);
    assert_eq!(result.frac_deduplicated, Some(0.0));

    let nar_row = Nar::find()
        .filter(nar::Column::State.eq(NarState::Valid))
        .one(server.db())
        .await
        .unwrap()
        .expect("no valid NAR");
    assert!(
        nar_row.num_chunks > 1,
        "num_chunks = {}",
        nar_row.num_chunks
    );
    assert_eq!(count::<ChunkRef>(&server).await, nar_row.num_chunks as u64);
    assert_eq!(count::<Chunk>(&server).await, nar_row.num_chunks as u64);
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_chunked_upload_rejects_wrong_nar_hash() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = random_bytes(256 * 1024, 1);
    let info = fake_nar_info("demo", &random_bytes(256 * 1024, 2), STORE_PATH_HASH);

    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Bad NAR Hash or Size"), "{body}");

    // The chunks themselves are valid and may stay for deduplication, but
    // nothing may refer to the rejected NAR.
    eventually("the rejected NAR to be removed", || async {
        count::<Nar>(&server).await == 0
            && count::<ChunkRef>(&server).await == 0
            && count::<Object>(&server).await == 0
    })
    .await;
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_chunks_are_deduplicated() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let first = random_bytes(256 * 1024, 1);
    let mut second = first[..192 * 1024].to_vec();
    second.extend(random_bytes(64 * 1024, 2));

    server.upload("demo", &first, STORE_PATH_HASH).await;
    let result = server.upload("demo", &second, OTHER_HASH).await;
    let frac = result.frac_deduplicated.unwrap();
    assert!(frac > 0.5 && frac < 1.0, "frac_deduplicated = {frac}");

    let chunkrefs = count::<ChunkRef>(&server).await;
    let chunks = count::<Chunk>(&server).await;
    assert!(
        chunks < chunkrefs,
        "{chunks} chunks for {chunkrefs} chunkrefs"
    );
    server.wait_holders_zero().await;

    let res = server
        .get(
            &format!("/demo/nar/{OTHER_HASH}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_nar_is_deduplicated_across_caches() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(4096, 1);

    server.upload("a", &nar, STORE_PATH_HASH).await;
    let result = server.upload("b", &nar, STORE_PATH_HASH).await;
    assert_eq!(result.kind, UploadPathResultKind::Deduplicated);

    assert_eq!(count::<Nar>(&server).await, 1);
    assert_eq!(count::<Object>(&server).await, 2);
    assert_eq!(
        narinfo(&server, "b", STORE_PATH_HASH).await.0,
        StatusCode::OK
    );
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_nar_deduplication_requires_possession() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(4096, 1);
    server.upload("a", &nar, STORE_PATH_HASH).await;

    // The right hash, but not the data.
    let info = fake_nar_info("b", &nar, STORE_PATH_HASH);
    let (status, body) = put(&server, &info, &random_bytes(4096, 2)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Bad NAR Hash or Size"), "{body}");

    // The right data, but the wrong size.
    let mut info = fake_nar_info("b", &nar, STORE_PATH_HASH);
    info.nar_size += 1;
    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    assert_eq!(count::<Object>(&server).await, 1);
    assert_eq!(
        narinfo(&server, "b", STORE_PATH_HASH).await.0,
        StatusCode::NOT_FOUND
    );
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_nar_deduplication_without_proof_of_possession() {
    let server = TestServer::with_config("require-proof-of-possession = false\n").await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(4096, 1);
    server.upload("a", &nar, STORE_PATH_HASH).await;

    let info = fake_nar_info("b", &nar, STORE_PATH_HASH);
    let (status, body) = put(&server, &info, b"").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result: UploadPathResult = serde_json::from_str(&body).unwrap();
    assert_eq!(result.kind, UploadPathResultKind::Deduplicated);
    assert_eq!(
        narinfo(&server, "b", STORE_PATH_HASH).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn test_chunk_deduplication_requires_possession() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(4096, 1);
    server.upload("a", &nar, STORE_PATH_HASH).await;

    // Hide the NAR from NAR-level deduplication, leaving its chunk.
    let nar_row = Nar::find().one(server.db()).await.unwrap().unwrap();
    nar::ActiveModel {
        id: Set(nar_row.id),
        state: Set(NarState::ConfirmedDeduplicated),
        ..Default::default()
    }
    .update(server.db())
    .await
    .unwrap();

    let info = fake_nar_info("b", &nar, STORE_PATH_HASH);
    let (status, body) = put(&server, &info, &random_bytes(4096, 2)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Bad NAR Hash or Size"), "{body}");

    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(count::<Chunk>(&server).await, 1);
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_reupload_replaces_object() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let first = random_bytes(4096, 1);
    let second = random_bytes(4096, 2);

    server.upload("demo", &first, STORE_PATH_HASH).await;
    server.upload("demo", &second, STORE_PATH_HASH).await;

    assert_eq!(count::<Object>(&server).await, 1);
    let (_, body) = narinfo(&server, "demo", STORE_PATH_HASH).await;
    let expected = format!(
        "NarHash: {}\n",
        Hash::sha256_from_bytes(&second).to_typed_base16()
    );
    assert!(body.contains(&expected), "{body}");
}

#[tokio::test]
async fn test_upload_permissions() {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.create_cache("public", true).await;
    let nar = b"contents".to_vec();

    let pull_only = server.token("private", |p| p.pull = true);
    let push_all = server.token("*", |p| p.push = true);
    let pusher = server.token("private", |p| p.push = true);

    let cases = [
        ("private", None, StatusCode::UNAUTHORIZED),
        ("nonexistent", None, StatusCode::UNAUTHORIZED),
        ("private", Some(&pull_only), StatusCode::FORBIDDEN),
        // Anonymous clients are refused before the cache is known.
        ("public", None, StatusCode::UNAUTHORIZED),
        ("nonexistent", Some(&push_all), StatusCode::NOT_FOUND),
        ("private", Some(&pusher), StatusCode::OK),
    ];
    for (cache, token, expected) in cases {
        let info = fake_nar_info(cache, &nar, STORE_PATH_HASH);
        let (status, body) = put_as(&server, token.map(String::as_str), &info, &nar).await;
        assert_eq!(status, expected, "{cache} with {token:?}: {body}");
    }
    assert_eq!(count::<Object>(&server).await, 1);
}

#[tokio::test]
async fn test_compression_types() {
    for (config_type, name) in [
        ("none", "none"),
        ("brotli", "br"),
        ("zstd", "zstd"),
        ("xz", "xz"),
    ] {
        for len in [4096, 256 * 1024] {
            let server =
                TestServer::with_config(&format!("[compression]\ntype = \"{config_type}\"\n"))
                    .await;
            server.create_cache("demo", false).await;
            let result = server
                .upload("demo", &random_bytes(len, 1), STORE_PATH_HASH)
                .await;

            let nar_row = Nar::find().one(server.db()).await.unwrap().unwrap();
            assert_eq!(nar_row.compression, name);
            let chunks = Chunk::find().all(server.db()).await.unwrap();
            assert!(chunks.iter().all(|c| c.compression == name));
            let stored: i64 = chunks.iter().map(|c| c.file_size.unwrap()).sum();
            assert_eq!(
                result.file_size,
                Some(stored as usize),
                "{config_type} {len}"
            );

            let (_, body) = narinfo(&server, "demo", STORE_PATH_HASH).await;
            assert!(
                body.contains(&format!("\nCompression: {name}\n")),
                "{config_type} {len}: {body}"
            );
        }
    }
}

/// Sends the same upload twice at once through clones of the router.
async fn upload_concurrently(
    server: &TestServer,
    caches: [&str; 2],
    nar: &[u8],
) -> [StatusCode; 2] {
    let barrier = Arc::new(Barrier::new(2));
    let tasks = caches.map(|cache| {
        let router = server.router();
        let barrier = barrier.clone();
        let info = serde_json::to_string(&fake_nar_info(cache, nar, STORE_PATH_HASH)).unwrap();
        let req = TestServer::req(
            Method::PUT,
            "/_api/v1/upload-path",
            Some(&server.admin_token()),
        )
        .header(ATTIC_NAR_INFO, info)
        .body(Body::from(nar.to_vec()))
        .unwrap();
        tokio::spawn(async move {
            barrier.wait().await;
            let res = router.oneshot(req).await.unwrap();
            let status = res.status();
            assert_eq!(status, StatusCode::OK, "{}", body_string(res).await);
            status
        })
    });
    let [a, b] = tasks;
    [a.await.unwrap(), b.await.unwrap()]
}

#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_uploads_to_one_cache() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = random_bytes(256 * 1024, 1);

    upload_concurrently(&server, ["demo", "demo"], &nar).await;

    assert_eq!(count::<Object>(&server).await, 1);
    let nars = count::<Nar>(&server).await;
    assert!((1..=2).contains(&nars), "{nars} NARs");
    let res = server
        .get(
            &format!("/demo/nar/{STORE_PATH_HASH}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    server.wait_holders_zero().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_uploads_to_two_caches() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(256 * 1024, 1);

    upload_concurrently(&server, ["a", "b"], &nar).await;

    assert_eq!(count::<Object>(&server).await, 2);
    for cache in ["a", "b"] {
        assert_eq!(
            narinfo(&server, cache, STORE_PATH_HASH).await.0,
            StatusCode::OK
        );
    }
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_system_is_served() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.system = Some("x86_64-linux".to_string());
    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, body) = narinfo(&server, "demo", STORE_PATH_HASH).await;
    assert!(body.contains("\nSystem: x86_64-linux\n"), "{body}");
}

#[tokio::test]
async fn test_empty_nar() {
    let server = TestServer::with_config("[compression]\ntype = \"none\"\n").await;
    server.create_cache("demo", false).await;

    server.upload("demo", b"", STORE_PATH_HASH).await;
    let res = server
        .get(
            &format!("/demo/nar/{STORE_PATH_HASH}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_bytes(res).await.is_empty());
}

/// Uploads a NAR of `len` bytes in a body that fails after `sent` bytes, and
/// checks the answer and that no error is logged.
///
/// With `preamble`, the body starts with the upload info.
async fn upload_interrupted(server: &TestServer, len: usize, sent: usize, preamble: bool) {
    let nar = random_bytes(len, 1);
    let info = serde_json::to_string(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    );
    let (req, mut body) = if preamble {
        let req = req.header(ATTIC_NAR_INFO_PREAMBLE_SIZE, info.len());
        (req, [info.as_bytes(), &nar].concat())
    } else {
        (req.header(ATTIC_NAR_INFO, info), nar)
    };
    body.truncate(sent);
    let parts = [
        Ok(Bytes::from(body)),
        Err(io::Error::other("client went away")),
    ];
    let req = req
        .body(Body::from_stream(futures::stream::iter(parts)))
        .unwrap();

    let logs = LogBuffer::default();
    let (status, body) = {
        let _default = logs.capture();
        let res = server.send(req).await;
        (res.status(), body_string(res).await)
    };

    let label = format!("{len} bytes, {sent} sent, preamble: {preamble}");
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{label}: {body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "code": 408,
            "error": "UploadInterrupted",
            "message": "The upload was cut off before all of it arrived",
        }),
        "{label}"
    );
    let logs = logs.contents();
    assert!(!logs.contains("ERROR"), "{label}: {logs}");
}

#[tokio::test]
async fn test_interrupted_chunked_body() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    upload_interrupted(&server, 256 * 1024, 128 * 1024, false).await;
    eventually("the interrupted upload to be cleaned up", || async {
        count::<Nar>(&server).await == 0
            && count::<ChunkRef>(&server).await == 0
            && count::<Object>(&server).await == 0
    })
    .await;
    server.wait_holders_zero().await;
}

#[tokio::test]
async fn test_interrupted_unchunked_body() {
    for compression in ["none", "brotli", "zstd", "xz"] {
        let config = format!("[compression]\ntype = \"{compression}\"\n");
        let server = TestServer::with_config(&config).await;
        server.create_cache("demo", false).await;

        upload_interrupted(&server, 4096, 2048, false).await;
        wait_cleaned_up(&server).await;
    }
}

#[tokio::test]
async fn test_interrupted_body_gives_one_answer() {
    for (config, stored, hidden) in [
        (UNCHUNKED, false, false),
        (CHUNKED, false, false),
        (UNCHUNKED, true, false),
        (CHUNKED, true, false),
        (UNCHUNKED, true, true),
    ] {
        let server = TestServer::with_config(config).await;
        server.create_cache("demo", false).await;
        server.create_cache("other", false).await;
        if stored {
            let nar = random_bytes(16 * 1024, 1);
            server.upload("other", &nar, STORE_PATH_HASH).await;
        }
        if hidden {
            hide_nars(&server).await;
        }

        // Before the first byte, and in the NAR.
        for sent in [0, 10_000] {
            upload_interrupted(&server, 16 * 1024, sent, false).await;
        }
        // In the preamble, and in the NAR.
        for sent in [10, 10_000] {
            upload_interrupted(&server, 16 * 1024, sent, true).await;
        }
        server.wait_holders_zero().await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_storage_failure() {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    let root = server.storage_path().to_owned();
    set_permissions(&root, Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(root.join("probe"), b"").is_ok() {
        // Permissions are not enforced, e.g. for root.
        set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let nar = b"contents".to_vec();
    let info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    let (status, body) = put(&server, &info, &nar).await;
    set_permissions(&root, Permissions::from_mode(0o755)).unwrap();

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("\"error\":\"InternalServerError\""), "{body}");
    wait_cleaned_up(&server).await;
}

/// Returns a request body that yields `head`, then `tail` from a part that
/// sets `read` when the server reads it.
fn tracked_body(head: Vec<u8>, tail: Vec<u8>, read: Arc<AtomicBool>) -> Body {
    let head = futures::stream::iter([Ok::<_, io::Error>(Bytes::from(head))]);
    let tail = futures::stream::once(async move {
        read.store(true, Ordering::SeqCst);
        Ok(Bytes::from(tail))
    });
    Body::from_stream(head.chain(tail))
}

#[tokio::test]
async fn test_unauthorised_upload_is_refused_before_reading_the_body() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let info = serde_json::to_vec(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();
    let pull_only = server.token("demo", |p| p.pull = true);

    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(pull_only.as_str()), StatusCode::FORBIDDEN),
    ] {
        let read = Arc::new(AtomicBool::new(false));
        let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", token)
            .header(ATTIC_NAR_INFO_PREAMBLE_SIZE, info.len().to_string())
            .body(tracked_body(
                vec![],
                [info.as_slice(), &nar].concat(),
                read.clone(),
            ))
            .unwrap();
        let res = server.send(req).await;
        assert_eq!(res.status(), expected, "{token:?}");
        assert!(
            !read.load(Ordering::SeqCst),
            "{token:?}: the preamble was read before authorisation"
        );
    }
    assert_eq!(count::<Object>(&server).await, 0);
}

#[tokio::test]
async fn test_deduplication_reads_only_nar_size() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    let nar = random_bytes(4096, 1);
    server.upload("a", &nar, STORE_PATH_HASH).await;

    let read = Arc::new(AtomicBool::new(false));
    let info = fake_nar_info("b", &nar, STORE_PATH_HASH);
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
    .body(tracked_body(nar.clone(), vec![0; 1 << 20], read.clone()))
    .unwrap();
    let res = server.send(req).await;
    let status = res.status();
    let body = body_string(res).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let result: UploadPathResult = serde_json::from_str(&body).unwrap();
    assert_eq!(result.kind, UploadPathResultKind::Deduplicated);
    assert!(
        !read.load(Ordering::SeqCst),
        "the body was read past nar_size"
    );
    server.wait_holders_zero().await;
}

#[test]
fn heartbeat_is_well_below_the_pending_upload_timeout() {
    assert!(PENDING_UPLOAD_HEARTBEAT * 4 < PENDING_UPLOAD_TIMEOUT.to_std().unwrap());
}

#[tokio::test]
async fn heartbeat_refreshes_only_pending_rows() {
    let server = TestServer::new().await;
    let old = Utc::now() - ChronoDuration::hours(25);
    let pending_nar = server
        .seed_nar(|n| {
            n.state = Set(NarState::PendingUpload);
            n.created_at = Set(old);
        })
        .await;
    let pending_chunk = server
        .seed_chunk(|c| {
            c.state = Set(ChunkState::PendingUpload);
            c.created_at = Set(old);
        })
        .await;
    let valid_nar = server.seed_nar(|n| n.created_at = Set(old)).await;
    let valid_chunk = server.seed_chunk(|c| c.created_at = Set(old)).await;

    let before = Utc::now();
    for row in [
        PendingRow::Nar(pending_nar.id),
        PendingRow::Chunk(pending_chunk.id),
        PendingRow::Nar(valid_nar.id),
        PendingRow::Chunk(valid_chunk.id),
    ] {
        refresh_pending_row(server.db().clone(), row, futures::stream::iter([()])).await;
    }

    assert!(server.nar_created_at(pending_nar.id).await >= before);
    assert!(server.chunk_created_at(pending_chunk.id).await >= before);
    assert_eq!(
        server.nar_created_at(valid_nar.id).await,
        valid_nar.created_at
    );
    assert_eq!(
        server.chunk_created_at(valid_chunk.id).await,
        valid_chunk.created_at
    );

    run_reap_stale_pending_uploads(server.state(), Utc::now())
        .await
        .unwrap();
    let pending_nars = Nar::find()
        .filter(nar::Column::Id.eq(pending_nar.id))
        .filter(nar::Column::State.eq(NarState::PendingUpload))
        .count(server.db())
        .await
        .unwrap();
    assert_eq!(pending_nars, 1);
    let pending_chunks = Chunk::find()
        .filter(chunk::Column::Id.eq(pending_chunk.id))
        .filter(chunk::Column::State.eq(ChunkState::PendingUpload))
        .count(server.db())
        .await
        .unwrap();
    assert_eq!(pending_chunks, 1);
}

/// A writer into a shared buffer.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    /// Collects this thread's logs until the returned guard is dropped.
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Returns the logged lines about rejected uploads.
    fn rejections(&self) -> Vec<String> {
        self.contents()
            .lines()
            .filter(|line| line.contains("Rejected upload"))
            .map(str::to_string)
            .collect()
    }
}

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn failed_heartbeat_is_logged_and_retried() {
    // A database without tables: every refresh fails.
    let database = connect_test_database("sqlite::memory:").await;
    let buffer = LogBuffer::default();

    {
        let _default = buffer.capture();
        refresh_pending_row(
            database,
            PendingRow::Nar(1),
            futures::stream::iter([(), ()]),
        )
        .await;
    }

    let output = buffer.contents();
    let warnings: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("Failed to refresh pending upload Nar(1)"))
        .collect();
    assert_eq!(warnings.len(), 2, "{output}");
    assert!(
        warnings.iter().all(|line| line.contains("WARN")),
        "{output}"
    );
}

/// Upload info whose store path is in another store directory than the
/// cache's is refused: Nix rejects a narinfo for a path outside its store,
/// and the object could never be pinned.
#[tokio::test]
async fn test_rejects_store_path_outside_cache_store_dir() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.store_path = format!("/tmp/evil/{STORE_PATH_HASH}-test");

    let (status, response) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(count::<Object>(&server).await, 0);
}

/// `max-nar-info-size` bounds the upload info wherever it is sent, so upload
/// info in the `X-Attic-Nar-Info` header larger than it is refused, as it is
/// in a preamble.
#[tokio::test]
async fn test_max_nar_info_size_bounds_header_upload_info() {
    let server = TestServer::with_config("max-nar-info-size = 512\n").await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.deriver = Some(format!("{}-x.drv", "a".repeat(2048)));
    assert!(serde_json::to_vec(&info).unwrap().len() > 512);

    let (status, response) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(response.contains("Upload info is too large"), "{response}");
    assert_eq!(count::<Object>(&server).await, 0);
}

/// A successful upload releases every handle it took on the storage backend.
#[tokio::test]
async fn test_successful_uploads_release_the_storage_backend() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let storage = server.state().storage().await.unwrap();
    let before = Arc::strong_count(storage);

    server
        .upload("demo", &random_bytes(64 * 1024, 1), STORE_PATH_HASH)
        .await;
    server.wait_holders_zero().await;

    let after = Arc::strong_count(storage);
    assert_eq!(
        after,
        before,
        "{} handles on the storage backend were kept after the upload",
        after - before
    );
}

/// Stores every NAR as a single chunk.
const UNCHUNKED: &str = "[chunking]\nnar-size-threshold = 0\n";

/// Splits every NAR into chunks.
const CHUNKED: &str = "[chunking]\nnar-size-threshold = 1\n";

/// Returns the body of a 400 response with `message`.
fn request_error(message: &str) -> serde_json::Value {
    serde_json::json!({
        "code": 400,
        "error": "RequestError",
        "message": format!("General request error: {message}"),
    })
}

fn base32(data: &[u8]) -> String {
    Hash::sha256_from_bytes(data).to_typed_base32()
}

/// Hides every NAR from NAR-level deduplication, leaving its chunks.
async fn hide_nars(server: &TestServer) {
    Nar::update_many()
        .set(nar::ActiveModel {
            state: Set(NarState::ConfirmedDeduplicated),
            ..Default::default()
        })
        .exec(server.db())
        .await
        .unwrap();
}

#[tokio::test]
async fn test_mismatch_gives_one_message_and_one_log_line() {
    let nar = random_bytes(16 * 1024, 1);
    let other = random_bytes(16 * 1024, 2);
    let longer = [other.as_slice(), &[0; 100]].concat();
    let declared = base32(&nar);

    // (what, declared size, body, message, received data)
    let cases = [
        (
            "same size",
            16384,
            other.as_slice(),
            format!(
                "the first 16384 bytes received have hash {}, not the declared {declared}",
                base32(&other)
            ),
            other.as_slice(),
        ),
        (
            "too short",
            16384,
            &nar[..10000],
            "the upload ended after 10000 of the declared 16384 bytes".to_string(),
            &nar[..10000],
        ),
        (
            "too long",
            16384,
            longer.as_slice(),
            format!(
                "the first 16384 bytes received have hash {}, not the declared {declared}",
                base32(&other)
            ),
            other.as_slice(),
        ),
        (
            "size declared too small",
            12000,
            nar.as_slice(),
            format!(
                "the first 12000 bytes received have hash {}, not the declared {declared}",
                base32(&nar[..12000])
            ),
            &nar[..12000],
        ),
        (
            "size declared too large",
            20000,
            nar.as_slice(),
            "the upload ended after 16384 of the declared 20000 bytes".to_string(),
            nar.as_slice(),
        ),
    ];

    for (config, stored, hidden) in [
        (UNCHUNKED, false, false),
        (CHUNKED, false, false),
        (UNCHUNKED, true, false),
        (CHUNKED, true, false),
        (UNCHUNKED, true, true),
    ] {
        let server = TestServer::with_config(config).await;
        server.create_cache("a", false).await;
        server.create_cache("b", false).await;
        if stored {
            server.upload("a", &nar, STORE_PATH_HASH).await;
        }
        if hidden {
            hide_nars(&server).await;
        }

        for (what, declared_size, body, message, received) in &cases {
            let label = format!("{what}, {config:?}, stored: {stored}, hidden: {hidden}");
            let mut info = fake_nar_info("b", &nar, STORE_PATH_HASH);
            info.nar_size = *declared_size;

            let logs = LogBuffer::default();
            let (status, response) = {
                let _default = logs.capture();
                put(&server, &info, body).await
            };

            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(
                response,
                request_error(&format!("Bad NAR Hash or Size: {message}")),
                "{label}"
            );

            let lines = logs.rejections();
            assert_eq!(lines.len(), 1, "{label}: {lines:?}");
            assert!(lines[0].contains("ERROR"), "{label}: {}", lines[0]);
            let expected = format!(
                "Rejected upload: bad NAR hash or size cache=\"b\" \
                 store_path_hash=\"{STORE_PATH_HASH}\" sub=\"tester\" \
                 declared=\"{declared} ({declared_size} bytes)\" \
                 received=\"{} ({} bytes)\"",
                base32(received),
                received.len()
            );
            assert!(lines[0].ends_with(&expected), "{label}: {}", lines[0]);
        }
        server.wait_holders_zero().await;
    }
}

#[tokio::test]
async fn test_mismatch_log_line_without_a_token_subject() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let mut claims = server.claims(TokenSpec::default().grant("demo", |p| p.push = true));
    claims.subject = None;
    let token = server.sign_claims(claims);
    let nar = random_bytes(4096, 1);
    let info = fake_nar_info("demo", &nar, STORE_PATH_HASH);

    let logs = LogBuffer::default();
    let _default = logs.capture();
    let (status, body) = put_as(&server, Some(&token), &info, &nar[1..]).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let lines = logs.rejections();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(!lines[0].contains("sub="), "{}", lines[0]);
}

#[tokio::test]
async fn test_unauthorised_mismatch_is_not_logged() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let pull_only = server.token("demo", |p| p.pull = true);
    let push_elsewhere = server.token("other", |p| p.push = true);
    let pull_here_push_elsewhere = server.token_with(
        TokenSpec::default()
            .grant("demo", |p| p.pull = true)
            .grant("other", |p| p.push = true),
    );
    let nar = random_bytes(4096, 1);
    let info = fake_nar_info("demo", &nar, STORE_PATH_HASH);

    let logs = LogBuffer::default();
    let _default = logs.capture();
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(&pull_only), StatusCode::FORBIDDEN),
        (Some(&push_elsewhere), StatusCode::UNAUTHORIZED),
        (Some(&pull_here_push_elsewhere), StatusCode::FORBIDDEN),
    ] {
        let (status, body) = put_as(&server, token.map(String::as_str), &info, &nar[1..]).await;
        assert_eq!(status, expected, "{body}");
    }
    assert!(logs.rejections().is_empty(), "{}", logs.contents());
}

/// A stored row that records the wrong size fails correct uploads too.
#[tokio::test]
async fn test_damaged_row_gives_the_bare_message() {
    const DAMAGED_SIZE: i64 = 987_654_321;

    let nar = random_bytes(4096, 1);
    for hidden in [false, true] {
        let server = TestServer::new().await;
        server.create_cache("a", false).await;
        server.create_cache("b", false).await;
        server.upload("a", &nar, STORE_PATH_HASH).await;
        let nar_id = Nar::find().one(server.db()).await.unwrap().unwrap().id;
        let chunk_id = Chunk::find().one(server.db()).await.unwrap().unwrap().id;
        let row = if hidden {
            hide_nars(&server).await;
            chunk::ActiveModel {
                id: Set(chunk_id),
                chunk_size: Set(DAMAGED_SIZE),
                ..Default::default()
            }
            .update(server.db())
            .await
            .unwrap();
            format!("chunk_id={chunk_id}")
        } else {
            nar::ActiveModel {
                id: Set(nar_id),
                nar_size: Set(DAMAGED_SIZE),
                ..Default::default()
            }
            .update(server.db())
            .await
            .unwrap();
            format!("nar_id={nar_id}")
        };
        let info = fake_nar_info("b", &nar, STORE_PATH_HASH);

        let logs = LogBuffer::default();
        let _default = logs.capture();
        let (status, response) = put(&server, &info, &nar).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response, request_error("Bad NAR Hash or Size"));
        let lines = logs.rejections();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let expected = format!(
            "Rejected upload: bad NAR hash or size cache=\"b\" \
             store_path_hash=\"{STORE_PATH_HASH}\" sub=\"tester\" {row}"
        );
        assert!(lines[0].ends_with(&expected), "{}", lines[0]);

        // Data that doesn't match the declaration gets the usual message.
        let (_, response) = put(&server, &info, &nar[..1000]).await;
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(
            response,
            request_error(
                "Bad NAR Hash or Size: the upload ended after 1000 of the declared 4096 bytes"
            )
        );
        assert!(!logs.contents().contains(&DAMAGED_SIZE.to_string()));
    }
}

#[tokio::test]
async fn test_rejects_nar_size_that_does_not_fit_in_the_database() {
    let nar = random_bytes(4096, 1);
    for config in [UNCHUNKED, CHUNKED] {
        let server = TestServer::with_config(config).await;
        server.create_cache("demo", false).await;
        let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
        info.nar_size = 1 << 63;
        let expected =
            request_error("Invalid upload info: nar_size is larger than 9223372036854775807");

        for stored in [false, true] {
            if stored {
                server.upload("demo", &nar, STORE_PATH_HASH).await;
            }
            let (status, response) = put(&server, &info, &nar).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(response, expected, "{config:?}, stored: {stored}");
        }
    }
}
