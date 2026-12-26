use std::time::Duration;

use axum::http::Method;
use bytes::Bytes;
use futures::stream;

use super::*;
use crate::config::ServerTokenConfig;
use crate::testing::FakeServer;
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};
use attic::api::v1::upload_path::{UploadPathNarInfo, UploadPathResultKind};
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;
use attic_server::testing::{TestServer, fake_nar_info};

fn client(endpoint: &str) -> ApiClient {
    ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        ServerConfig {
            endpoint: endpoint.to_string(),
            token: None,
        },
    )
    .unwrap()
}

/// Requests go below the endpoint's path, whether or not it ends with `/`,
/// both for the configured endpoint and for one set later (e.g. the
/// server-provided API endpoint).
#[test]
fn test_endpoint_path_is_kept() {
    let cases = [
        (
            "https://cache.example",
            "https://cache.example/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/",
            "https://cache.example/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/prefix",
            "https://cache.example/prefix/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/prefix/",
            "https://cache.example/prefix/_api/v1/get-missing-paths",
        ),
    ];

    for (endpoint, expected) in cases {
        let configured = client(endpoint);

        let mut delegated = client("https://other.example/");
        delegated.set_endpoint(endpoint).unwrap();

        for api in [configured, delegated] {
            let url = api.endpoint.join("_api/v1/get-missing-paths").unwrap();
            assert_eq!(expected, url.as_str(), "{endpoint}");
        }
    }
}

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

fn client_with_token(endpoint: &str, token: Option<&str>) -> ApiClient {
    ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        ServerConfig {
            endpoint: endpoint.to_string(),
            token: token.map(|token| ServerTokenConfig::Raw {
                token: token.to_string(),
            }),
        },
    )
    .unwrap()
}

/// The client and the real server agree on the protocol.
#[tokio::test]
async fn round_trip_against_real_server() {
    let server = TestServer::new().await;
    let url = server.spawn_tcp().await;
    let api = client_with_token(&url, Some(&server.admin_token()));
    let cache = CacheName::new("demo".to_string()).unwrap();

    api.create_cache(
        &cache,
        CreateCacheRequest {
            keypair: KeypairConfig::Generate,
            is_public: false,
            store_dir: "/nix/store".to_string(),
            priority: 41,
            upstream_cache_key_names: vec![],
        },
    )
    .await
    .unwrap();

    let config = api.get_cache_config(&cache).await.unwrap();
    assert_eq!(config.priority, Some(41));
    assert_eq!(config.is_public, Some(false));
    assert_eq!(config.store_dir.as_deref(), Some("/nix/store"));

    let hash = StorePathHash::new(STORE_PATH_HASH.to_string()).unwrap();
    let missing = api
        .get_missing_paths(&cache, vec![hash.clone()])
        .await
        .unwrap();
    assert_eq!(missing.missing_paths, std::slice::from_ref(&hash));

    let nar = Bytes::from(b"nar bytes\n".repeat(100));
    // Header mode first, then the preamble mode for the same NAR, which the
    // server deduplicates.
    for (force_preamble, expected) in [
        (false, UploadPathResultKind::Uploaded),
        (true, UploadPathResultKind::Deduplicated),
    ] {
        let info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
        let body = stream::once(futures::future::ok::<_, std::io::Error>(nar.clone()));
        let result = api
            .upload_path(&info, body, force_preamble)
            .await
            .unwrap()
            .expect("the server returns an upload result");
        assert_eq!(result.kind, expected);
    }

    let missing = api.get_missing_paths(&cache, vec![hash]).await.unwrap();
    assert!(missing.missing_paths.is_empty());

    let err = client_with_token(&url, None)
        .get_cache_config(&cache)
        .await
        .unwrap_err();
    match err.downcast_ref::<ApiError>() {
        Some(ApiError::Structured(_, e)) => assert_eq!(e.code, 401, "{e}"),
        other => panic!("expected a structured 401, got {other:?}"),
    }
}

/// JSON error bodies become structured errors; anything else is kept verbatim.
/// Either way the token is sent as a bearer token.
#[tokio::test]
async fn error_bodies_from_fake() {
    let fake = FakeServer::start().await;
    let path = "/_api/v1/cache-config/demo";
    fake.respond_json(
        Method::GET,
        path,
        403,
        &serde_json::json!({
            "code": 403,
            "error": "AccessError",
            "message": "denied",
        }),
    );
    fake.respond(Method::GET, path, 502, "bad gateway");
    fake.respond_json(
        Method::GET,
        path,
        400,
        &serde_json::json!({ "detail": "x" }),
    );

    let api = client_with_token(fake.url(), Some("secret"));
    let cache = CacheName::new("demo".to_string()).unwrap();

    let err = api.get_cache_config(&cache).await.unwrap_err();
    match err.downcast_ref::<ApiError>() {
        Some(ApiError::Structured(_, e)) => assert_eq!(e.to_string(), "AccessError: denied"),
        other => panic!("expected a structured error, got {other:?}"),
    }

    let err = api.get_cache_config(&cache).await.unwrap_err();
    match err.downcast_ref::<ApiError>() {
        Some(ApiError::Unstructured(status, body)) => {
            assert_eq!(status.as_u16(), 502);
            assert_eq!(body, "bad gateway");
        }
        other => panic!("expected an unstructured error, got {other:?}"),
    }
    assert_eq!(err.to_string(), "HTTP 502 Bad Gateway: bad gateway");

    // JSON that is not shaped like a server error is not structured.
    let err = api.get_cache_config(&cache).await.unwrap_err();
    match err.downcast_ref::<ApiError>() {
        Some(ApiError::Unstructured(status, body)) => {
            assert_eq!(status.as_u16(), 400);
            assert_eq!(body, r#"{"detail":"x"}"#);
        }
        other => panic!("expected an unstructured error, got {other:?}"),
    }

    let requests = fake.requests();
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert_eq!(request.headers["authorization"], "bearer secret");
    }
}

fn demo() -> CacheName {
    CacheName::new("demo".to_string()).unwrap()
}

fn nar_stream(
    chunks: &[&'static [u8]],
) -> impl futures::TryStream<Ok = Bytes, Error = std::io::Error> + Send + Sync + 'static {
    stream::iter(
        chunks
            .iter()
            .map(|chunk| Ok(Bytes::from_static(chunk)))
            .collect::<Vec<_>>(),
    )
}

fn upload_info() -> UploadPathNarInfo {
    fake_nar_info("demo", b"nar", STORE_PATH_HASH)
}

/// A successful response is parsed, and every request carries the
/// User-Agent and, only when configured, the bearer token.
#[tokio::test]
async fn get_cache_config_parses_response_and_sends_headers() {
    let fake = FakeServer::start().await;
    let path = "/_api/v1/cache-config/demo";
    fake.respond_json(
        Method::GET,
        path,
        200,
        &serde_json::json!({
            "substituter_endpoint": "http://h/demo",
            "api_endpoint": "http://h/",
            "public_key": "demo:AAAA",
            "is_public": true,
            "store_dir": "/nix/store",
            "priority": 42,
            "upstream_cache_key_names": ["cache.nixos.org-1"],
        }),
    );

    let config = client_with_token(fake.url(), Some("tok"))
        .get_cache_config(&demo())
        .await
        .unwrap();
    assert_eq!(
        config.substituter_endpoint.as_deref(),
        Some("http://h/demo")
    );
    assert_eq!(config.api_endpoint.as_deref(), Some("http://h/"));
    assert_eq!(config.public_key.as_deref(), Some("demo:AAAA"));
    assert_eq!(config.is_public, Some(true));
    assert_eq!(config.store_dir.as_deref(), Some("/nix/store"));
    assert_eq!(config.priority, Some(42));
    assert_eq!(
        config.upstream_cache_key_names,
        Some(vec!["cache.nixos.org-1".to_string()])
    );

    client_with_token(fake.url(), None)
        .get_cache_config(&demo())
        .await
        .unwrap();

    let requests = fake.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.path, path);
        let user_agent = request.headers["user-agent"].to_str().unwrap();
        assert!(user_agent.starts_with("Atticus/"), "{user_agent}");
    }
    assert_eq!(requests[0].headers["authorization"], "bearer tok");
    assert!(!requests[1].headers.contains_key("authorization"));
}

/// A success status with a body that is not JSON is an error, not a panic.
#[tokio::test]
async fn get_cache_config_rejects_invalid_json() {
    let fake = FakeServer::start().await;
    fake.respond(Method::GET, "/_api/v1/cache-config/demo", 200, "{not json");

    let err = client_with_token(fake.url(), None)
        .get_cache_config(&demo())
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<ApiError>().is_none(), "{err:?}");
    assert!(err.downcast_ref::<reqwest::Error>().unwrap().is_decode());
}

/// Every endpoint is resolved below the path of the endpoint URL, with or
/// without a trailing slash.
#[tokio::test]
async fn endpoint_path_prefix_is_kept() {
    for prefix in ["prefix/", "prefix"] {
        let fake = FakeServer::start().await;
        let api = client_with_token(&format!("{}{prefix}", fake.url()), None);

        let _ = api.get_cache_config(&demo()).await;
        let _ = api.get_missing_paths(&demo(), vec![]).await;
        let _ = api
            .upload_path(&upload_info(), nar_stream(&[]), false)
            .await;

        let paths: Vec<_> = fake.requests().into_iter().map(|r| r.path).collect();
        assert_eq!(
            paths,
            [
                "/prefix/_api/v1/cache-config/demo",
                "/prefix/_api/v1/get-missing-paths",
                "/prefix/_api/v1/upload-path",
            ],
            "{prefix}"
        );
    }
}

/// Create, configure and destroy use POST, PATCH and DELETE with the
/// request serialized as JSON, and surface a server error.
#[tokio::test]
async fn cache_management_methods_and_bodies() {
    let fake = FakeServer::start().await;
    let path = "/_api/v1/cache-config/demo";
    let denied = serde_json::json!({ "code": 403, "error": "AccessError", "message": "no" });
    for method in [Method::POST, Method::PATCH, Method::DELETE] {
        fake.respond(method.clone(), path, 200, "");
        fake.respond_json(method, path, 403, &denied);
    }
    let api = client_with_token(fake.url(), None);
    let create = || CreateCacheRequest {
        keypair: KeypairConfig::Generate,
        is_public: true,
        store_dir: "/nix/store".to_string(),
        priority: 41,
        upstream_cache_key_names: vec!["up-1".to_string()],
    };
    let mut config = CacheConfig::blank();
    config.priority = Some(7);

    api.create_cache(&demo(), create()).await.unwrap();
    api.configure_cache(&demo(), &config).await.unwrap();
    api.destroy_cache(&demo()).await.unwrap();

    for err in [
        api.create_cache(&demo(), create()).await.unwrap_err(),
        api.configure_cache(&demo(), &config).await.unwrap_err(),
        api.destroy_cache(&demo()).await.unwrap_err(),
    ] {
        assert_eq!(err.to_string(), "AccessError: no");
    }

    let requests = fake.requests();
    let methods: Vec<_> = requests.iter().map(|r| r.method.clone()).collect();
    let once = [Method::POST, Method::PATCH, Method::DELETE];
    assert_eq!(methods, [once.clone(), once].concat());
    assert!(requests.iter().all(|r| r.path == path));

    let json = |body: &Bytes| serde_json::from_slice::<serde_json::Value>(body).unwrap();
    assert_eq!(
        json(&requests[0].body),
        serde_json::to_value(create()).unwrap()
    );
    assert_eq!(
        json(&requests[1].body),
        serde_json::json!({ "priority": 7 })
    );
    assert!(requests[2].body.is_empty());
}

#[tokio::test]
async fn get_missing_paths_request_and_response() {
    let fake = FakeServer::start().await;
    let other = "00000000000000000000000000000000";
    fake.respond_json(
        Method::POST,
        "/_api/v1/get-missing-paths",
        200,
        &serde_json::json!({ "missing_paths": [other] }),
    );

    let hashes = [STORE_PATH_HASH, other].map(|h| StorePathHash::new(h.to_string()).unwrap());
    let res = client_with_token(fake.url(), None)
        .get_missing_paths(&demo(), hashes.to_vec())
        .await
        .unwrap();
    assert_eq!(res.missing_paths, [hashes[1].clone()]);

    let requests = fake.requests();
    assert_eq!(requests[0].method, Method::POST);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&requests[0].body).unwrap(),
        serde_json::json!({ "cache": "demo", "store_path_hashes": [STORE_PATH_HASH, other] }),
    );
}

/// A small NAR info goes in a header and the body is the NAR alone; with
/// `force_preamble`, the body is the NAR info followed by the NAR.
#[tokio::test]
async fn upload_path_header_and_preamble_modes() {
    let fake = FakeServer::start().await;
    let api = client_with_token(fake.url(), None);
    let info_json = serde_json::to_string(&upload_info()).unwrap();

    for force_preamble in [false, true] {
        api.upload_path(
            &upload_info(),
            nar_stream(&[b"first ", b"second"]),
            force_preamble,
        )
        .await
        .unwrap_err();
    }

    let requests = fake.requests();
    let (header, preamble) = (&requests[0], &requests[1]);
    assert_eq!(header.method, Method::PUT);
    assert_eq!(header.path, "/_api/v1/upload-path");
    assert_eq!(header.headers["x-attic-nar-info"], info_json.as_str());
    assert!(
        !header
            .headers
            .contains_key("x-attic-nar-info-preamble-size")
    );
    assert_eq!(header.body, "first second");

    assert_eq!(
        preamble.headers["x-attic-nar-info-preamble-size"],
        info_json.len().to_string().as_str()
    );
    assert!(!preamble.headers.contains_key("x-attic-nar-info"));
    assert_eq!(preamble.body, format!("{info_json}first second"));
}

/// NAR info JSON of 4 KiB or more is sent as a preamble.
#[tokio::test]
async fn upload_path_preamble_threshold() {
    let fake = FakeServer::start().await;
    let api = client_with_token(fake.url(), None);

    for len in [4095, 4096] {
        let mut info = upload_info();
        info.sigs = vec![String::new()];
        let base = serde_json::to_string(&info).unwrap().len();
        info.sigs[0] = "s".repeat(len - base);
        assert_eq!(serde_json::to_string(&info).unwrap().len(), len);
        let _ = api.upload_path(&info, nar_stream(&[b"nar"]), false).await;
    }

    let requests = fake.requests();
    assert!(requests[0].headers.contains_key("x-attic-nar-info"));
    assert!(
        !requests[0]
            .headers
            .contains_key("x-attic-nar-info-preamble-size")
    );
    assert!(!requests[1].headers.contains_key("x-attic-nar-info"));
    assert_eq!(
        requests[1].headers["x-attic-nar-info-preamble-size"],
        "4096"
    );
}

/// A success with an upload result returns it; a success whose body is not
/// an upload result returns `None`.
#[tokio::test]
async fn upload_path_success_bodies() {
    let fake = FakeServer::start().await;
    let path = "/_api/v1/upload-path";
    fake.respond_json(
        Method::PUT,
        path,
        200,
        &serde_json::json!({ "kind": "Deduplicated", "file_size": 12, "frac_deduplicated": 0.5 }),
    );
    fake.respond(Method::PUT, path, 200, "");
    let api = client_with_token(fake.url(), None);

    let result = api
        .upload_path(&upload_info(), nar_stream(&[b"nar"]), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.kind, UploadPathResultKind::Deduplicated);
    assert_eq!(result.file_size, Some(12));
    assert_eq!(result.frac_deduplicated, Some(0.5));

    let result = api
        .upload_path(&upload_info(), nar_stream(&[b"nar"]), false)
        .await
        .unwrap();
    assert!(result.is_none());
}

/// A NAR stream that fails mid-body fails the upload, and a structured
/// rejection is returned as an error.
#[tokio::test]
async fn upload_path_failures() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::PUT,
        "/_api/v1/upload-path",
        400,
        &serde_json::json!({ "code": 400, "error": "RequestError", "message": "bad" }),
    );
    let api = client_with_token(fake.url(), None);

    let failing = stream::iter([
        Ok(Bytes::from_static(b"partial")),
        Err(std::io::Error::other("read failed")),
    ]);
    let info = upload_info();
    let upload = api.upload_path(&info, failing, false);
    tokio::time::timeout(Duration::from_secs(5), upload)
        .await
        .expect("the upload hangs")
        .unwrap_err();

    let err = api
        .upload_path(&upload_info(), nar_stream(&[b"nar"]), false)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "RequestError: bad");
}

/// A server error is not retried, and an unreachable server is an error.
#[tokio::test]
async fn no_retry_and_connection_refused() {
    let fake = FakeServer::start().await;
    fake.respond(Method::GET, "/_api/v1/cache-config/demo", 500, "boom");
    client_with_token(fake.url(), None)
        .get_cache_config(&demo())
        .await
        .unwrap_err();
    assert_eq!(fake.requests().len(), 1);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    let err = client_with_token(&closed, None)
        .get_cache_config(&demo())
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<reqwest::Error>().unwrap().is_connect());
}

/// An invalid endpoint is rejected; a valid one redirects later requests.
#[tokio::test]
async fn set_endpoint() {
    let (old, new) = (FakeServer::start().await, FakeServer::start().await);
    let mut api = client_with_token(old.url(), None);

    api.set_endpoint("not a url").unwrap_err();
    api.set_endpoint(new.url()).unwrap();
    let _ = api.get_cache_config(&demo()).await;

    assert!(old.requests().is_empty());
    assert_eq!(new.requests().len(), 1);
}

#[tokio::test]
async fn from_server_config_errors_and_token_file() {
    let config = |endpoint: &str, token| ServerConfig {
        endpoint: endpoint.to_string(),
        token,
    };
    ApiClient::from_server_config(&"demo".parse().unwrap(), config("not a url", None)).unwrap_err();

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing").to_str().unwrap().to_string();
    let err = ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        config(
            "http://localhost/",
            Some(ServerTokenConfig::File {
                token_file: missing.clone(),
            }),
        ),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains(&missing), "{err:#}");

    let fake = FakeServer::start().await;
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "from-file\n").unwrap();
    let api = ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        config(
            fake.url(),
            Some(ServerTokenConfig::File {
                token_file: token_file.to_str().unwrap().to_string(),
            }),
        ),
    )
    .unwrap();
    let _ = api.get_cache_config(&demo()).await;
    assert_eq!(
        fake.requests()[0].headers["authorization"],
        "bearer from-file"
    );
}

#[test]
fn test_debug_redacts_token() {
    let client = ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        ServerConfig {
            endpoint: "https://cache.example".to_string(),
            token: Some(ServerTokenConfig::Raw {
                token: "ApiT0kenHd6Qy".to_string(),
            }),
        },
    )
    .unwrap();

    let debug = format!("{client:?}");
    assert!(!debug.contains("ApiT0kenHd6Qy"), "{debug}");
    assert!(debug.contains("Sensitive"), "{debug}");
}

#[tokio::test]
async fn list_caches_against_real_server() {
    let server = TestServer::new().await;
    let url = server.spawn_tcp().await;
    let admin = client_with_token(&url, Some(&server.admin_token()));
    for (name, is_public) in [("public", true), ("private", false)] {
        let cache = CacheName::new(name.to_string()).unwrap();
        let request = CreateCacheRequest {
            keypair: KeypairConfig::Generate,
            is_public,
            store_dir: "/nix/store".to_string(),
            priority: 41,
            upstream_cache_key_names: vec![],
        };
        admin.create_cache(&cache, request).await.unwrap();
    }

    let anonymous = client_with_token(&url, None);
    assert_eq!(
        admin.list_caches().await.unwrap().caches,
        ["private", "public"]
    );
    assert_eq!(anonymous.list_caches().await.unwrap().caches, ["public"]);
}

/// A server without the list route answers it with its JSON NotFound error,
/// which becomes an error that names the missing feature. Any other 404, such
/// as a proxy's, is kept as it is.
#[tokio::test]
async fn list_caches_on_old_server() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        "/_api/v1/cache-config",
        404,
        &serde_json::json!({
            "code": 404,
            "error": "NotFound",
            "message": "The URL you requested was not found.",
        }),
    );
    fake.respond(Method::GET, "/_api/v1/cache-config", 404, "proxy: no route");

    let api = client(fake.url());
    let err = api.list_caches().await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "The server does not support listing caches; it may be older than this client"
    );

    let err = api.list_caches().await.unwrap_err();
    assert_eq!(err.to_string(), "HTTP 404 Not Found: proxy: no route");
}

/// Whitespace around a token, such as the newline at the end of a pasted
/// one, is not sent.
#[tokio::test]
async fn token_is_trimmed() {
    let fake = FakeServer::start().await;
    let path = "/_api/v1/cache-config/demo";
    fake.respond(Method::GET, path, 502, "bad gateway");

    let api = client_with_token(fake.url(), Some(" secret\r\n"));
    let cache = CacheName::new("demo".to_string()).unwrap();
    api.get_cache_config(&cache).await.unwrap_err();

    assert_eq!(fake.requests()[0].headers["authorization"], "bearer secret");
}

/// A token that cannot be sent in a header is an error that names the
/// server and does not include the token.
#[test]
fn invalid_token_is_an_error() {
    for token in ["sec\r\nret", "sec\nret", "sec\0ret"] {
        let err = ApiClient::from_server_config(
            &"demo".parse().unwrap(),
            ServerConfig {
                endpoint: "https://cache.example/".to_string(),
                token: Some(ServerTokenConfig::Raw {
                    token: token.to_string(),
                }),
            },
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert_eq!(
            "Invalid configuration for server \"demo\": The token contains a character that is not allowed in an HTTP header, such as a line break",
            message,
            "{token:?}"
        );
    }
}

#[test]
fn test_pin_endpoints() {
    let api = client("https://cache.example/prefix");
    let cache: CacheName = "demo".parse().unwrap();
    let pin: PinName = "keep".parse().unwrap();

    assert_eq!(
        "https://cache.example/prefix/_api/v1/pins/demo",
        api.pin_endpoint(&cache, None).unwrap().as_str()
    );
    assert_eq!(
        "https://cache.example/prefix/_api/v1/pins/demo/keep",
        api.pin_endpoint(&cache, Some(&pin)).unwrap().as_str()
    );
}

/// The fallback route of a server without pins answers with `NotFound`;
/// a server with pins answers a missing pin or cache with other errors.
#[test]
fn test_unknown_url_error() {
    let structured = |json: &str| {
        ApiError::Structured(StatusCode::NOT_FOUND, serde_json::from_str(json).unwrap())
    };

    let unknown = structured(
        r#"{"code":404,"error":"NotFound","message":"The URL you requested was not found."}"#,
    );
    assert!(unknown.is_unknown_url());

    for known in [
        structured(
            r#"{"code":404,"error":"NoSuchCache","message":"The requested cache does not exist."}"#,
        ),
        structured(r#"{"code":401,"error":"Unauthorized","message":"Unauthorized."}"#),
        ApiError::Unstructured(StatusCode::NOT_FOUND, "Not Found".to_string()),
    ] {
        assert!(!known.is_unknown_url(), "{known}");
    }
}
