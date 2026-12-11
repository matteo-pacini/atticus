use axum::body::Body;
use axum::http::{Method, StatusCode};

use crate::testing::{TestServer, body_bytes, body_string, fake_nar_info};
use attic::api::v1::upload_path::{ATTIC_NAR_INFO, UploadPathResultKind};

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// Create a cache, upload a path, then fetch it back as a Nix client would.
#[tokio::test]
async fn upload_then_substitute_round_trip() {
    let server = TestServer::with_config("[compression]\ntype = \"none\"\n").await;
    let token = server.token("demo", |p| p.pull = true);

    server.create_cache("demo", false).await;
    let nar = b"not a real NAR; the server only hashes it\n".repeat(20);
    let result = server.upload("demo", &nar, STORE_PATH_HASH).await;
    assert_eq!(result.kind, UploadPathResultKind::Uploaded);

    let res = server.get("/demo/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        body_string(res).await,
        "WantMassQuery: 1\nStoreDir: /nix/store\nPriority: 41\n"
    );

    let res = server
        .get(&format!("/demo/{STORE_PATH_HASH}.narinfo"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let narinfo = body_string(res).await;
    for line in [
        format!("StorePath: /nix/store/{STORE_PATH_HASH}-test"),
        format!("URL: nar/{STORE_PATH_HASH}.nar"),
        "Compression: none".to_string(),
        format!("NarSize: {}", nar.len()),
        "Sig: demo:".to_string(),
    ] {
        assert!(narinfo.contains(&line), "missing {line:?} in:\n{narinfo}");
    }

    let res = server
        .get(&format!("/demo/nar/{STORE_PATH_HASH}.nar"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_bytes(res).await.as_ref(), nar.as_slice());

    server.wait_holders_zero().await;
}

#[tokio::test]
async fn errors_map_to_status_codes() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();
    server.upload("demo", &nar, STORE_PATH_HASH).await;

    // Anonymous access to a private cache does not reveal that it exists.
    let res = server.get("/demo/nix-cache-info", None).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Neither does a token for another cache.
    let other = server.token("other", |p| p.pull = true);
    let res = server
        .get(&format!("/demo/{STORE_PATH_HASH}.narinfo"), Some(&other))
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // With pull permission, a missing object is a plain 404.
    let reader = server.token("demo", |p| p.pull = true);
    let res = server
        .get(
            "/demo/00000000000000000000000000000000.narinfo",
            Some(&reader),
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Pull-only cannot push.
    let info = serde_json::to_string(&fake_nar_info("demo", &nar, STORE_PATH_HASH)).unwrap();
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", Some(&reader))
        .header(ATTIC_NAR_INFO, info)
        .body(Body::from(nar.clone()))
        .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::FORBIDDEN);

    // Upload info whose NAR hash doesn't match the body.
    let info = fake_nar_info(
        "demo",
        b"other contents",
        "1n58xw4373jp0ljirf06d8077j15pc4j",
    );
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
    .body(Body::from(nar))
    .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::BAD_REQUEST);
}
