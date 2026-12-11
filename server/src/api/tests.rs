use axum::body::Body;
use axum::http::{Method, StatusCode};
use sea_orm::ActiveValue::Set;

use crate::database::entity::Json as DbJson;
use crate::testing::{TestServer, body_bytes, body_json, body_string, eventually, fake_nar_info};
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

#[tokio::test]
async fn unknown_route_is_json_not_found() {
    let server = TestServer::new().await;

    let res = server.get("/a/b/c/d", None).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = body_json(res).await;
    assert_eq!(body["code"], 404);
    assert_eq!(body["error"], "NotFound");
}

/// A known route with the wrong method gets axum's plain 405, not a JSON
/// error.
#[tokio::test]
async fn wrong_method_is_method_not_allowed() {
    let server = TestServer::new().await;
    let req = TestServer::req(Method::DELETE, "/_api/v1/upload-path", None)
        .body(Body::empty())
        .unwrap();

    let res = server.send(req).await;
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(body_bytes(res).await.is_empty());
}

#[tokio::test]
async fn root_serves_placeholder_page() {
    let server = TestServer::new().await;

    let res = server.get("/", None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let content_type = res.headers()["content-type"].to_str().unwrap();
    assert!(content_type.starts_with("text/html"), "{content_type}");
}

/// The real server loop serves HTTP on the given address and returns once
/// shutdown is requested.
#[tokio::test]
async fn api_server_serves_until_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    let server = TestServer::new().await;
    // The probe is dropped before the server binds, so another process could
    // take the port in between; unlikely enough for a test.
    let addr = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(crate::run_api_server(
        Some(addr),
        server.state().clone(),
        shutdown.clone(),
    ));

    eventually("the API server to accept connections", || async move {
        TcpStream::connect(addr).await.is_ok()
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    shutdown.cancel();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn sqlite_database_uses_wal() {
    use sea_orm::{ConnectionTrait, Statement};

    // In-memory databases always report `memory`, hence a database file.
    let server = TestServer::builder().file_db().build().await;
    let db = server.db();

    let row = db
        .query_one_raw(Statement::from_string(
            db.get_database_backend(),
            "PRAGMA journal_mode",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get_by_index::<String>(0).unwrap(), "wal");
}

/// A multi-chunk NAR is reassembled in order, and one whose first chunk is
/// gone from storage gets an error status instead of a 200 with a cut body.
#[tokio::test]
async fn nar_with_first_chunk_missing_from_storage_is_unavailable() {
    let server = TestServer::new().await;
    let token = server.token("demo", |p| p.pull = true);
    let cache = server.seed_cache("demo", |_| {}).await;
    let parts: [&[u8]; 3] = [b"first ", b"second ", b"third"];
    let nar = server
        .seed_nar(|n| n.num_chunks = Set(parts.len() as i32))
        .await;
    for (seq, contents) in parts.iter().enumerate() {
        let remote_file = server
            .put_storage_file(&format!("chunk{seq}"), contents)
            .await;
        let chunk = server
            .seed_chunk(|c| {
                c.remote_file_id = Set(remote_file.remote_file_id());
                c.remote_file = Set(DbJson(remote_file));
            })
            .await;
        server
            .seed_chunkref(nar.id, seq as i32, Some(chunk.id))
            .await;
    }
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;
    let uri = format!("/demo/nar/{STORE_PATH_HASH}.nar");

    let res = server.get(&uri, Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_bytes(res).await.as_ref(), parts.concat().as_slice());

    std::fs::remove_file(server.storage_path().join("c/ch/chunk0")).unwrap();

    let res = server.get(&uri, Some(&token)).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_string(res).await;
    assert!(body.contains("IncompleteNar"), "{body}");
    assert!(!body.contains("chunk0"), "{body}");
}
