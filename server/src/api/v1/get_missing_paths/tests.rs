use axum::body::Body;
use axum::http::{Method, Response, StatusCode};
use sea_orm::ActiveValue::Set;
use serde_json::{Value, json};

use crate::database::entity::nar::NarState;
use crate::testing::{TestServer, body_json};

const PRESENT: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";
const ABSENT_A: &str = "1n58xw4373jp0ljirf06d8077j15pc4j";
const ABSENT_B: &str = "2n58xw4373jp0ljirf06d8077j15pc4j";

async fn missing_paths(
    server: &TestServer,
    token: Option<&str>,
    cache: &str,
    hashes: &[&str],
) -> Response<Body> {
    let body = json!({ "cache": cache, "store_path_hashes": hashes });
    let req = TestServer::req(Method::POST, "/_api/v1/get-missing-paths", token)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    server.send(req).await
}

/// Returns the sorted `missing_paths`, asserting a 200.
async fn missing_sorted(server: &TestServer, cache: &str, hashes: &[&str]) -> Vec<String> {
    let token = server.token(cache, |p| p.push = true);
    let res = missing_paths(server, Some(&token), cache, hashes).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = body_json(res).await;
    let mut missing: Vec<String> = body["missing_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    missing.sort();
    missing
}

#[tokio::test]
async fn reports_requested_minus_present() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;

    assert_eq!(
        missing_sorted(&server, "demo", &[PRESENT, ABSENT_B, ABSENT_A, ABSENT_A]).await,
        [ABSENT_A, ABSENT_B]
    );
    assert!(missing_sorted(&server, "demo", &[PRESENT]).await.is_empty());
    assert!(missing_sorted(&server, "demo", &[]).await.is_empty());
}

/// Probing cache contents requires push permission.
#[tokio::test]
async fn requires_push_permission() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    let reader = server.token("demo", |p| p.pull = true);
    let res = missing_paths(&server, Some(&reader), "demo", &[PRESENT]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = missing_paths(&server, None, "demo", &[PRESENT]).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let pusher = server.token("*", |p| p.push = true);
    let res = missing_paths(&server, Some(&pusher), "missing", &[PRESENT]).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn presence_is_per_cache() {
    let server = TestServer::new().await;
    server.create_cache("a", false).await;
    server.create_cache("b", false).await;
    server.upload("a", b"contents", PRESENT).await;

    assert!(missing_sorted(&server, "a", &[PRESENT]).await.is_empty());
    assert_eq!(missing_sorted(&server, "b", &[PRESENT]).await, [PRESENT]);
}

/// The body is rejected by the JSON extractor before the handler runs.
#[tokio::test]
async fn invalid_store_path_hash_is_rejected() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token("demo", |p| p.push = true);

    let res = missing_paths(&server, Some(&token), "demo", &["not-a-hash"]).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// A path that cannot be substituted (its NAR is not valid, so narinfo is a
/// 404) must be reported as missing, or clients never upload it again.
#[tokio::test]
#[ignore = "get-missing-paths reports an object whose NAR is not Valid as present, while narinfo returns 404"]
async fn object_with_invalid_nar_is_missing() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server
        .seed_nar(|n| n.state = Set(NarState::PendingUpload))
        .await;
    server.seed_object(cache.id, nar.id, PRESENT, |_| {}).await;

    let token = server.admin_token();
    let res = server
        .get(&format!("/demo/{PRESENT}.narinfo"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    assert_eq!(missing_sorted(&server, "demo", &[PRESENT]).await, [PRESENT]);
}

/// More hashes than SQLite binds in one statement (32766), which still fit
/// in the default 2 MiB request body.
#[tokio::test]
async fn more_hashes_than_sqlite_variables() {
    const ALPHABET: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    const COUNT: usize = 33_000;

    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", PRESENT).await;

    // Distinct valid hashes: the index in Nix base32, padded to 32 digits.
    let absent: Vec<String> = (0..COUNT)
        .map(|mut i| {
            let mut hash = [b'0'; 32];
            for digit in hash.iter_mut().rev() {
                *digit = ALPHABET[i % 32];
                i /= 32;
            }
            String::from_utf8(hash.to_vec()).unwrap()
        })
        .collect();
    let mut hashes: Vec<&str> = absent.iter().map(String::as_str).collect();
    hashes.push(PRESENT);

    let missing = missing_sorted(&server, "demo", &hashes).await;
    assert_eq!(missing.len(), COUNT);
    assert!(!missing.iter().any(|h| h == PRESENT));
}
