use axum::http::Method;
use bytes::Bytes;
use futures::stream;

use super::*;
use crate::config::ServerTokenConfig;
use crate::testing::FakeServer;
use attic::api::v1::cache_config::{CreateCacheRequest, KeypairConfig};
use attic::api::v1::upload_path::UploadPathResultKind;
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;
use attic_server::testing::{TestServer, fake_nar_info};

fn client(endpoint: &str) -> ApiClient {
    ApiClient::from_server_config(ServerConfig {
        endpoint: endpoint.to_string(),
        token: None,
    })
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
    ApiClient::from_server_config(ServerConfig {
        endpoint: endpoint.to_string(),
        token: token.map(|token| ServerTokenConfig::Raw {
            token: token.to_string(),
        }),
    })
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
            .upload_path(info, body, force_preamble)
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
        Some(ApiError::Structured(e)) => assert_eq!(e.code, 401, "{e}"),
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

    let api = client_with_token(fake.url(), Some("secret"));
    let cache = CacheName::new("demo".to_string()).unwrap();

    let err = api.get_cache_config(&cache).await.unwrap_err();
    match err.downcast_ref::<ApiError>() {
        Some(ApiError::Structured(e)) => assert_eq!(e.to_string(), "AccessError: denied"),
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

    let requests = fake.requests();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(request.headers["authorization"], "bearer secret");
    }
}
