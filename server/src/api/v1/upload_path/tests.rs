use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::http::{Method, StatusCode};
use futures::TryStreamExt;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder};

use super::upload_path_new_chunked;
use crate::database::entity::chunk::Entity as Chunk;
use crate::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::Entity as Object;
use crate::testing::{TestServer, body_string, fake_nar_info};
use attic::api::v1::upload_path::{ATTIC_NAR_INFO, UploadPathNarInfo};
use attic::chunking::chunk_stream;
use attic::hash::Hash;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// A change to otherwise valid upload info.
type Mutation = fn(&mut UploadPathNarInfo);

/// Uploads `nar` with `info` in the `X-Attic-Nar-Info` header using an admin
/// token, returning the status and body.
async fn put(server: &TestServer, info: &UploadPathNarInfo, nar: &[u8]) -> (StatusCode, String) {
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(info).unwrap())
    .body(Body::from(nar.to_vec()))
    .unwrap();
    let res = server.send(req).await;
    (res.status(), body_string(res).await)
}

#[tokio::test]
async fn test_rejects_upload_info_that_corrupts_narinfo() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    let cases: [(&str, Mutation); 10] = [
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
