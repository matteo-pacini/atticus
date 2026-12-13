use std::io;

use async_compression::tokio::bufread::{BrotliDecoder, BrotliEncoder, XzDecoder, ZstdDecoder};
use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, StatusCode};
use sea_orm::ActiveValue::Set;
use sea_orm::EntityTrait;
use serde_json::json;
use tokio::io::AsyncReadExt;

use crate::database::entity::Json as DbJson;
use crate::database::entity::chunk::Entity as Chunk;
use crate::database::entity::nar::Entity as Nar;
use crate::database::entity::object::Entity as Object;
use crate::narinfo::{Compression, NarInfo};
use crate::testing::{TestServer, body_bytes, body_json, body_string, fake_nar_info};
use attic::api::binary_cache::ATTIC_CACHE_VISIBILITY;
use attic::api::v1::cache_config::CacheConfig;
use attic::api::v1::upload_path::{ATTIC_NAR_INFO, UploadPathNarInfo};
use attic::hash::Hash;
use attic::signing::NixPublicKey;

const PRESENT: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";
const ABSENT: &str = "1n58xw4373jp0ljirf06d8077j15pc4j";

/// Returns 256 KiB of pseudo-random bytes, which the test server's chunking
/// configuration splits into many chunks.
fn multi_chunk_nar() -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..256 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Returns the narinfo and NAR URIs of `hash` in `cache`.
fn uris(cache: &str, hash: &str) -> [String; 2] {
    [
        format!("/{cache}/{hash}.narinfo"),
        format!("/{cache}/nar/{hash}.nar"),
    ]
}

/// A caller who may not pull from a private cache gets the same response
/// whether the path, or the cache itself, exists or not.
#[tokio::test]
async fn test_private_cache_hides_path_existence() {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.upload("private", &multi_chunk_nar(), PRESENT).await;
    let other_cache = server.token("other", |p| p.pull = true);
    let push_only = server.token("private", |p| p.push = true);

    for token in [None, Some(other_cache.as_str())] {
        let mut responses = Vec::new();
        for uri in uris("private", PRESENT)
            .into_iter()
            .chain(uris("private", ABSENT))
            .chain(uris("nonexistent", PRESENT))
        {
            let res = server.get(&uri, token).await;
            responses.push((uri, res.status(), body_string(res).await));
        }

        for (uri, status, body) in &responses {
            assert_eq!(*status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
            assert_eq!(body, &responses[0].2, "{uri}");
        }
    }

    // A caller who can discover the cache but not pull learns nothing more
    // than that: 403 for present and absent paths alike.
    for uri in uris("private", PRESENT)
        .into_iter()
        .chain(uris("private", ABSENT))
    {
        let res = server.get(&uri, Some(&push_only)).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn test_pull_permission_sees_present_and_absent_paths() {
    // Uncompressed, so that a NAR download returns the uploaded bytes.
    let server = TestServer::with_config("[compression]\ntype = \"none\"").await;
    server.create_cache("private", false).await;
    server.create_cache("public", true).await;
    let nar = multi_chunk_nar();
    server.upload("private", &nar, PRESENT).await;
    server.upload("public", &nar, PRESENT).await;
    for nar in Nar::find().all(server.db()).await.unwrap() {
        assert!(nar.num_chunks > 1, "{nar:?}");
    }
    let reader = server.token("private", |p| p.pull = true);

    for (cache, token) in [("private", Some(reader.as_str())), ("public", None)] {
        let public = cache == "public";
        for uri in uris(cache, PRESENT) {
            let res = server.get(&uri, token).await;
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            assert_eq!(visibility(&res), public.then_some("public"), "{uri}");
            if uri.ends_with(".nar") {
                assert!(body_bytes(res).await == nar, "{uri}");
            }
        }
        for uri in uris(cache, ABSENT) {
            let res = server.get(&uri, token).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
            // A 404 must not be marked public: proxies could cache it and
            // hide a path pushed later.
            assert_eq!(visibility(&res), None, "{uri}");
            assert!(body_string(res).await.contains("NoSuchObject"), "{uri}");
        }
    }
}

/// Returns the response's cache visibility header, if any.
fn visibility(res: &axum::http::Response<axum::body::Body>) -> Option<&str> {
    res.headers()
        .get(attic::api::binary_cache::ATTIC_CACHE_VISIBILITY)
        .map(|v| v.to_str().unwrap())
}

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

/// Decompresses `data` as served for `compression`, with a decoder that
/// accepts concatenated streams if `multiple_members` is set.
async fn decompress(compression: &str, data: &[u8], multiple_members: bool) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    match compression {
        "none" => out.extend_from_slice(data),
        "br" => {
            let mut decoder = BrotliDecoder::new(data);
            decoder.multiple_members(multiple_members);
            decoder.read_to_end(&mut out).await?;
        }
        "zstd" => {
            let mut decoder = ZstdDecoder::new(data);
            decoder.multiple_members(multiple_members);
            decoder.read_to_end(&mut out).await?;
        }
        "xz" => {
            let mut decoder = XzDecoder::new(data);
            decoder.multiple_members(multiple_members);
            decoder.read_to_end(&mut out).await?;
        }
        other => panic!("unknown compression {other}"),
    }
    Ok(out)
}

/// Uploads `nar` to a fresh server compressing with `config_type`, checks how
/// many chunks it was split into, and returns the served NAR body.
async fn serve_nar(config_type: &str, nar: &[u8], chunked: bool) -> (String, bytes::Bytes) {
    let server =
        TestServer::with_config(&format!("[compression]\ntype = \"{config_type}\"\n")).await;
    server.create_cache("demo", false).await;
    server.upload("demo", nar, PRESENT).await;

    let nar_row = Nar::find().one(server.db()).await.unwrap().unwrap();
    assert_eq!(
        nar_row.num_chunks > 1,
        chunked,
        "num_chunks = {}",
        nar_row.num_chunks
    );

    let token = server.token("demo", |p| p.pull = true);
    let res = server
        .get(&format!("/demo/nar/{PRESENT}.nar"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "application/x-nix-nar");
    (nar_row.compression, body_bytes(res).await)
}

/// Sends `PATCH /_api/v1/cache-config/{cache}` with `config`.
async fn configure(server: &TestServer, cache: &str, config: serde_json::Value) {
    let req = TestServer::req(
        Method::PATCH,
        &format!("/_api/v1/cache-config/{cache}"),
        Some(&server.admin_token()),
    )
    .header(CONTENT_TYPE, "application/json")
    .body(Body::from(config.to_string()))
    .unwrap();
    let res = server.send(req).await;
    assert_eq!(res.status(), StatusCode::OK, "{}", body_string(res).await);
}

/// Returns the public key that the cache configuration reports.
async fn public_key(server: &TestServer, cache: &str) -> NixPublicKey {
    let res = server
        .get(
            &format!("/_api/v1/cache-config/{cache}"),
            Some(&server.admin_token()),
        )
        .await;
    let config: CacheConfig = body_json(res).await;
    config.public_key.unwrap().parse().unwrap()
}

/// Uploads `nar` with `info` using an admin token, expecting 200.
async fn upload_with(server: &TestServer, info: &UploadPathNarInfo, nar: &[u8]) {
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(info).unwrap())
    .body(Body::from(nar.to_vec()))
    .unwrap();
    let res = server.send(req).await;
    assert_eq!(res.status(), StatusCode::OK, "{}", body_string(res).await);
}

#[tokio::test]
async fn test_nix_cache_info() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token("demo", |p| p.pull = true);

    let res = server.get("/demo/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "text/x-nix-cache-info");
    assert!(res.headers().get(ATTIC_CACHE_VISIBILITY).is_none());
    assert_eq!(
        body_string(res).await,
        "WantMassQuery: 1\nStoreDir: /nix/store\nPriority: 41\n"
    );

    configure(
        &server,
        "demo",
        json!({ "store_dir": "/tmp/store", "priority": -5 }),
    )
    .await;
    let res = server.get("/demo/nix-cache-info", Some(&token)).await;
    assert_eq!(
        body_string(res).await,
        "WantMassQuery: 1\nStoreDir: /tmp/store\nPriority: -5\n"
    );
}

#[tokio::test]
async fn test_nix_cache_info_permissions() {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.create_cache("public", true).await;

    let other_cache = server.token("other", |p| p.pull = true);
    let push_only = server.token("private", |p| p.push = true);
    let reader = server.token("private", |p| p.pull = true);
    let read_all = server.token("*", |p| p.pull = true);

    let cases = [
        ("/private/nix-cache-info", None, StatusCode::UNAUTHORIZED),
        (
            "/private/nix-cache-info",
            Some(&other_cache),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/private/nix-cache-info",
            Some(&push_only),
            StatusCode::FORBIDDEN,
        ),
        ("/private/nix-cache-info", Some(&reader), StatusCode::OK),
        (
            "/nonexistent/nix-cache-info",
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/nonexistent/nix-cache-info",
            Some(&read_all),
            StatusCode::NOT_FOUND,
        ),
        ("/public/nix-cache-info", None, StatusCode::OK),
    ];
    for (uri, token, expected) in cases {
        let res = server.get(uri, token.map(String::as_str)).await;
        assert_eq!(res.status(), expected, "{uri} with {token:?}");
    }

    let res = server.get("/public/nix-cache-info", None).await;
    assert_eq!(res.headers()[ATTIC_CACHE_VISIBILITY], "public");
}

#[tokio::test]
async fn test_narinfo_format_and_signature() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    let mut info = fake_nar_info("demo", &nar, PRESENT);
    info.references = vec![
        "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56".to_string(),
        format!("{PRESENT}-test"),
    ];
    info.deriver = Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv".to_string());
    info.ca =
        Some("fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy".to_string());
    upload_with(&server, &info, &nar).await;

    let res = server
        .get(
            &format!("/demo/{PRESENT}.narinfo"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "text/x-nix-narinfo");
    let narinfo = body_string(res).await;

    let sig = narinfo
        .lines()
        .find_map(|line| line.strip_prefix("Sig: "))
        .expect("no Sig line");
    let expected = format!(
        "StorePath: /nix/store/{PRESENT}-test\n\
         URL: nar/{PRESENT}.nar\n\
         Compression: zstd\n\
         NarHash: {nar_hash}\n\
         NarSize: {nar_size}\n\
         References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 {PRESENT}-test\n\
         Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv\n\
         Sig: {sig}\n\
         CA: fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy\n",
        nar_hash = Hash::sha256_from_bytes(&nar).to_typed_base16(),
        nar_size = nar.len(),
    );
    assert_eq!(narinfo, expected);

    let parsed = NarInfo::from_str(&narinfo).unwrap();
    public_key(&server, "demo")
        .await
        .verify(&parsed.fingerprint(), sig)
        .expect("signature does not verify with the cache's public key");
}

#[tokio::test]
async fn test_narinfo_signed_with_current_keypair() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;
    let old_key = public_key(&server, "demo").await;

    configure(&server, "demo", json!({ "keypair": "Generate" })).await;
    let new_key = public_key(&server, "demo").await;

    let res = server
        .get(
            &format!("/demo/{PRESENT}.narinfo"),
            Some(&server.admin_token()),
        )
        .await;
    let narinfo = NarInfo::from_str(&body_string(res).await).unwrap();
    let sig = narinfo.signature().unwrap();
    new_key.verify(&narinfo.fingerprint(), sig).unwrap();
    assert!(old_key.verify(&narinfo.fingerprint(), sig).is_err());
}

#[tokio::test]
async fn test_caches_are_isolated() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    server.upload("a", b"contents", PRESENT).await;
    let token = server.token("*", |p| p.pull = true);

    for uri in uris("b", PRESENT) {
        let res = server.get(&uri, Some(&token)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn test_unknown_paths_are_not_found() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;
    let token = server.token("demo", |p| p.pull = true);

    for uri in [
        "/demo/abc".to_string(),
        format!("/demo/{PRESENT}.ls"),
        format!("/demo/{PRESENT}.narinfo.extra"),
        format!("/demo/nar/{PRESENT}"),
        format!("/demo/nar/{PRESENT}.narinfo"),
    ] {
        let res = server.get(&uri, Some(&token)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn test_invalid_store_path_hash_is_client_error() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token("demo", |p| p.pull = true);

    for uri in [
        "/demo/!!!!.narinfo",
        "/demo/nar/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.nar",
    ] {
        let res = server.get(uri, Some(&token)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}

#[tokio::test]
async fn test_narinfo_head() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;

    let req = TestServer::req(
        Method::HEAD,
        &format!("/demo/{PRESENT}.narinfo"),
        Some(&server.admin_token()),
    )
    .body(Body::empty())
    .unwrap();
    let res = server.send(req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "text/x-nix-narinfo");
    assert!(body_bytes(res).await.is_empty());
}

#[tokio::test]
async fn test_soft_deleted_cache_is_gone() {
    let server = TestServer::with_config("soft-delete-caches = true\n").await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;
    let token = server.token("demo", |p| {
        p.pull = true;
        p.destroy_cache = true;
    });

    let req = TestServer::req(Method::DELETE, "/_api/v1/cache-config/demo", Some(&token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::OK);
    assert!(
        server
            .find_cache("demo")
            .await
            .unwrap()
            .deleted_at
            .is_some()
    );

    for uri in uris("demo", PRESENT) {
        assert_eq!(
            server.get(&uri, Some(&token)).await.status(),
            StatusCode::NOT_FOUND,
            "{uri}"
        );
        assert_eq!(
            server.get(&uri, None).await.status(),
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
}

#[tokio::test]
async fn test_single_chunk_nar_round_trip() {
    let nar = random_bytes(4096, 1);
    for config_type in ["none", "zstd", "xz", "brotli"] {
        let (compression, body) = serve_nar(config_type, &nar, false).await;
        let decoded = decompress(&compression, &body, false).await.unwrap();
        assert!(decoded == nar, "{config_type}: decoded NAR differs");
    }
}

#[tokio::test]
async fn test_multi_chunk_nar_round_trip() {
    let nar = random_bytes(256 * 1024, 2);
    for config_type in ["none", "zstd", "xz"] {
        let (compression, body) = serve_nar(config_type, &nar, true).await;
        let decoded = decompress(&compression, &body, true).await.unwrap();
        assert!(decoded == nar, "{config_type}: decoded NAR differs");
    }
}

/// Compresses `data` as one brotli stream, as the server compresses a chunk.
async fn brotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    BrotliEncoder::new(data)
        .read_to_end(&mut out)
        .await
        .unwrap();
    out
}

/// A multi-chunk brotli NAR stored by an earlier version, with every chunk a
/// separate brotli stream, is served uncompressed.
#[tokio::test]
async fn test_stored_multi_chunk_brotli_nar_is_served_decompressed() {
    let server = TestServer::with_config("[compression]\ntype = \"brotli\"\n").await;
    let nar = random_bytes(96 * 1024, 3);
    let parts: Vec<&[u8]> = nar.chunks(32 * 1024).collect();

    let cache = server.seed_cache("demo", |_| {}).await;
    let nar_row = server
        .seed_nar(|m| {
            m.compression = Set("br".to_string());
            m.nar_hash = Set(Hash::sha256_from_bytes(&nar).to_typed_base16());
            m.nar_size = Set(nar.len() as i64);
            m.num_chunks = Set(parts.len() as i32);
        })
        .await;
    for (seq, part) in parts.iter().enumerate() {
        let compressed = brotli(part).await;
        let remote_file = server
            .put_storage_file(&format!("part-{seq}.chunk"), &compressed)
            .await;
        let chunk = server
            .seed_chunk(|m| {
                m.compression = Set("br".to_string());
                m.chunk_hash = Set(Hash::sha256_from_bytes(part).to_typed_base16());
                m.chunk_size = Set(part.len() as i64);
                m.file_size = Set(Some(compressed.len() as i64));
                m.remote_file_id = Set(remote_file.remote_file_id());
                m.remote_file = Set(DbJson(remote_file));
            })
            .await;
        server
            .seed_chunkref(nar_row.id, seq as i32, Some(chunk.id))
            .await;
    }
    server
        .seed_object(cache.id, nar_row.id, PRESENT, |_| {})
        .await;
    let token = server.token("demo", |p| p.pull = true);

    let res = server
        .get(&format!("/demo/{PRESENT}.narinfo"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let narinfo = NarInfo::from_str(&body_string(res).await).unwrap();
    assert_eq!(narinfo.compression, Compression::None);
    assert_eq!(narinfo.nar_hash, Hash::sha256_from_bytes(&nar));
    assert_eq!(narinfo.nar_size, nar.len());
    cache
        .decrypt_keypair(None, false)
        .unwrap()
        .to_public_key()
        .verify(&narinfo.fingerprint(), narinfo.signature().unwrap())
        .expect("signature does not verify");

    let res = server
        .get(&format!("/demo/nar/{PRESENT}.nar"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "application/x-nix-nar");
    assert!(body_bytes(res).await.as_ref() == nar.as_slice());
}

/// New uploads are not chunked under brotli, so they stay one valid stream.
#[tokio::test]
async fn test_brotli_upload_is_one_stream() {
    let nar = random_bytes(256 * 1024, 4);
    let (compression, body) = serve_nar("brotli", &nar, false).await;
    assert_eq!(compression, "br");
    let decoded = decompress("br", &body, false).await.unwrap();
    assert!(
        decoded == nar,
        "decoded {} of {} bytes",
        decoded.len(),
        nar.len()
    );
}

#[tokio::test]
async fn test_download_records_access_time() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;
    let object = Object::find().one(server.db()).await.unwrap().unwrap();
    assert!(object.last_accessed_at.is_none());

    let res = server
        .get(
            &format!("/demo/nar/{PRESENT}.nar"),
            Some(&server.admin_token()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    let object = Object::find().one(server.db()).await.unwrap().unwrap();
    assert!(object.last_accessed_at.is_some());
}

#[tokio::test]
async fn test_nar_with_missing_chunk_is_unavailable() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    server.seed_chunkref(nar.id, 0, None).await;
    server.seed_object(cache.id, nar.id, PRESENT, |_| {}).await;
    let token = server.token("demo", |p| p.pull = true);

    let res = server
        .get(&format!("/demo/nar/{PRESENT}.nar"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_string(res).await.contains("IncompleteNar"));

    // The narinfo does not depend on the chunks.
    let res = server
        .get(&format!("/demo/{PRESENT}.narinfo"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_nar_with_missing_file_is_unavailable() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    let chunk = server.seed_chunk(|_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;
    server.seed_object(cache.id, nar.id, PRESENT, |_| {}).await;
    let token = server.token("demo", |p| p.pull = true);

    let res = server
        .get(&format!("/demo/nar/{PRESENT}.nar"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body_string(res).await,
        r#"{"code":503,"error":"IncompleteNar","message":"The requested NAR has missing chunks and needs to be repaired."}"#
    );
}

/// A chunk file that is shorter than recorded aborts the body of a 200, for a
/// single-chunk or a reassembled NAR, instead of ending it as if the NAR were
/// complete.
#[tokio::test]
async fn test_truncated_chunk_file_fails_the_download() {
    for (label, nar, chunked) in [
        ("single chunk", random_bytes(4096, 1), false),
        ("reassembled", multi_chunk_nar(), true),
    ] {
        let server = TestServer::with_config("[compression]\ntype = \"none\"\n").await;
        server.create_cache("demo", false).await;
        server.upload("demo", &nar, PRESENT).await;

        let chunks = Chunk::find().all(server.db()).await.unwrap();
        assert_eq!(chunks.len() > 1, chunked, "{label}");
        let name = server.storage_files().pop().unwrap();
        let path = server
            .storage_path()
            .join(&name[..1])
            .join(&name[..2])
            .join(&name);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(file.metadata().unwrap().len() / 2).unwrap();

        let res = server
            .get(
                &format!("/demo/nar/{PRESENT}.nar"),
                Some(&server.admin_token()),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK, "{label}");
        assert!(
            axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .is_err(),
            "{label}: a truncated NAR was served as a complete response"
        );
    }
}
