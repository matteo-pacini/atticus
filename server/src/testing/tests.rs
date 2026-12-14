use axum::body::Body;
use axum::http::{Method, StatusCode};
use futures::FutureExt;
use sea_orm::ActiveValue::Set;
use sea_orm::{ConnectionTrait, EntityTrait};

use super::{Signing, TestServer, TokenSpec};
use crate::access::SigningKey;
use crate::config::{CompressionType, JWTSigningConfig};
use crate::database::AtticDatabase;
use crate::database::entity::cache::Entity as Cache;
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

#[tokio::test]
async fn overlay_merges_into_base_config() {
    let server = TestServer::with_config(
        r#"
        allowed-hosts = ["example.com"]
        soft-delete-caches = true

        [chunking]
        nar-size-threshold = 1

        [compression]
        type = "xz"

        [jwt]
        token-bound-issuer = "issuer"
        "#,
    )
    .await;

    let config = server.config();
    assert_eq!(config.allowed_hosts, ["example.com"]);
    assert!(config.soft_delete_caches);
    // Keys absent from the overlay keep their base values.
    assert_eq!(config.chunking.nar_size_threshold, 1);
    assert_eq!(config.chunking.max_size, 16384);
    assert_eq!(config.compression.r#type, CompressionType::Xz);
    assert_eq!(config.jwt.token_bound_issuer.as_deref(), Some("issuer"));
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));
}

/// A mistyped key would otherwise be ignored and the test would silently run
/// with the default.
#[tokio::test]
#[should_panic(expected = "chunking.minimum-size")]
async fn overlay_rejects_unknown_keys() {
    TestServer::with_config("[chunking]\nminimum-size = 1").await;
}

#[tokio::test]
async fn default_token_carries_bound_claims() {
    let server = TestServer::with_config(
        r#"
        [jwt]
        token-bound-issuer = "issuer"
        token-bound-audiences = ["aud"]
        "#,
    )
    .await;
    server.create_cache("demo", false).await;

    let bound = server.token("demo", |p| p.pull = true);
    let res = server.get("/demo/nix-cache-info", Some(&bound)).await;
    assert_eq!(res.status(), StatusCode::OK);

    let unbound = server.token_with(TokenSpec::default().grant("demo", |p| p.pull = true));
    let res = server.get("/demo/nix-cache-info", Some(&unbound)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn signing_modes_accept_harness_tokens() {
    for signing in [
        Signing::Rs256,
        Signing::Rs256VerifyOnly,
        Signing::MlDsa44,
        Signing::MlDsa44VerifyOnly,
    ] {
        let server = TestServer::builder().signing(signing).build().await;
        server.create_cache("demo", false).await;
        let token = server.token("demo", |p| p.pull = true);
        let res = server.get("/demo/nix-cache-info", Some(&token)).await;
        assert_eq!(res.status(), StatusCode::OK, "{signing:?}");
    }
}

#[tokio::test]
async fn file_db_is_visible_to_new_connections() {
    let server = TestServer::builder().file_db().build().await;
    server.seed_cache("demo", |c| c.is_public = Set(true)).await;

    let db = super::connect_test_database(&server.config().database.url).await;
    let caches = Cache::find().all(&db).await.unwrap();
    assert_eq!(caches.len(), 1);
    assert!(caches[0].is_public);
}

#[tokio::test]
async fn requests_without_host_are_rejected() {
    let server = TestServer::new().await;
    let req = TestServer::req_raw(Method::GET, "/", None)
        .body(Body::empty())
        .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::BAD_REQUEST);
}

/// The seed defaults satisfy the schema and are found by the lookup that
/// serves narinfo and NAR requests.
#[tokio::test]
async fn seeded_rows_are_found_by_object_lookup() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server.seed_nar(|n| n.num_chunks = Set(2)).await;
    let chunk = server.seed_chunk(|_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;
    server.seed_chunkref(nar.id, 1, None).await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;

    let (object, found_cache, found_nar, chunks) = server
        .db()
        .find_object_and_chunks_by_store_path_hash(
            &CacheName::new("demo".to_string()).unwrap(),
            &StorePathHash::new(STORE_PATH_HASH.to_string()).unwrap(),
            true,
        )
        .await
        .unwrap();
    assert_eq!(object.nar_id, nar.id);
    assert_eq!(found_cache.id, cache.id);
    assert_eq!(found_nar.id, nar.id);
    assert_eq!(chunks, vec![Some(chunk), None]);
}

/// A query cancelled while the pool hands out its idle connection leaves the
/// in-memory database in place.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_query_keeps_the_in_memory_database() {
    let server = TestServer::new().await;
    server.seed_cache("demo", |_| {}).await;
    let pool = server.db().get_sqlite_connection_pool();

    // A single cancellation rarely lands during the ping in `acquire`, so
    // try many.
    for _ in 0..2000 {
        // Each attempt must find the connection idle in the pool.
        while pool.size() == 1 && pool.num_idle() != 1 {
            tokio::task::yield_now().await;
        }
        let _ = server.db().execute_unprepared("SELECT 1").now_or_never();
    }

    assert_eq!(Cache::find().all(server.db()).await.unwrap().len(), 1);
}
