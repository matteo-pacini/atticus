use axum::body::Body;
use axum::http::{Method, Response, StatusCode};
use chrono::Utc;
use sea_orm::{EntityTrait, Set};
use serde_json::{Value, json};

use crate::database::entity::object::Entity as Object;
use crate::testing::{TestServer, body_json, body_string};
use attic::api::v1::cache_config::ListCachesResponse;
use attic::signing::NixKeypair;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

async fn request(
    server: &TestServer,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Response<Body> {
    let req = TestServer::req(method, uri, token);
    let req = match body {
        Some(body) => req
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string())),
        None => req.body(Body::empty()),
    };
    server.send(req.unwrap()).await
}

async fn create(server: &TestServer, name: &str, token: Option<&str>, body: Value) -> StatusCode {
    let uri = format!("/_api/v1/cache-config/{name}");
    request(server, Method::POST, &uri, token, Some(body))
        .await
        .status()
}

fn create_body(is_public: bool) -> Value {
    json!({
        "keypair": "Generate",
        "is_public": is_public,
        "store_dir": "/nix/store",
        "priority": 41,
        "upstream_cache_key_names": ["cache.nixos.org-1"],
    })
}

async fn configure(
    server: &TestServer,
    name: &str,
    token: Option<&str>,
    body: Value,
) -> Response<Body> {
    let uri = format!("/_api/v1/cache-config/{name}");
    request(server, Method::PATCH, &uri, token, Some(body)).await
}

async fn destroy(server: &TestServer, name: &str, token: Option<&str>) -> StatusCode {
    let uri = format!("/_api/v1/cache-config/{name}");
    request(server, Method::DELETE, &uri, token, None)
        .await
        .status()
}

/// Returns the cache config of `name`, asserting a 200.
async fn get_config(server: &TestServer, name: &str) -> Value {
    let uri = format!("/_api/v1/cache-config/{name}");
    let res = request(server, Method::GET, &uri, Some(&server.admin_token()), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    body_json(res).await
}

async fn get_config_status(server: &TestServer, name: &str, token: Option<&str>) -> StatusCode {
    let uri = format!("/_api/v1/cache-config/{name}");
    request(server, Method::GET, &uri, token, None)
        .await
        .status()
}

/// Asserts a JSON error response with the given status and error name.
async fn assert_error(res: Response<Body>, status: StatusCode, error: &str) -> Value {
    assert_eq!(res.status(), status);
    let body: Value = body_json(res).await;
    assert_eq!(body["error"], error, "{body}");
    body
}

#[tokio::test]
async fn create_then_get_config() {
    let server = TestServer::with_config(r#"api-endpoint = "https://api.test/""#).await;
    let creator = server.token("demo", |p| p.create_cache = true);
    assert_eq!(
        create(&server, "demo", Some(&creator), create_body(true)).await,
        StatusCode::OK
    );

    let reader = server.token("demo", |p| p.pull = true);
    let uri = "/_api/v1/cache-config/demo";
    let res = request(&server, Method::GET, uri, Some(&reader), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let config: Value = body_json(res).await;

    let object = config.as_object().unwrap();
    assert!(
        !object.contains_key("keypair"),
        "secret key leaked: {config}"
    );
    assert!(
        config["public_key"].as_str().unwrap().starts_with("demo:"),
        "{config}"
    );
    assert_eq!(config["is_public"], true);
    assert_eq!(config["store_dir"], "/nix/store");
    assert_eq!(config["priority"], 41);
    assert_eq!(
        config["upstream_cache_key_names"],
        json!(["cache.nixos.org-1"])
    );
    assert_eq!(config["retention_period"], "Global");
    assert_eq!(config["api_endpoint"], "https://api.test/");
    assert_eq!(config["substituter_endpoint"], "https://api.test/demo");
}

#[tokio::test]
async fn create_requires_create_permission() {
    let server = TestServer::new().await;

    assert_eq!(
        create(&server, "demo", None, create_body(false)).await,
        StatusCode::UNAUTHORIZED
    );
    let other = server.token("demo", |p| {
        p.pull = true;
        p.push = true;
        p.configure_cache = true;
    });
    assert_eq!(
        create(&server, "demo", Some(&other), create_body(false)).await,
        StatusCode::FORBIDDEN
    );
    assert!(server.find_cache("demo").await.is_none());
}

#[tokio::test]
async fn create_duplicate_is_rejected() {
    let server = TestServer::new().await;
    let token = server.admin_token();
    assert_eq!(
        create(&server, "demo", Some(&token), create_body(false)).await,
        StatusCode::OK
    );

    let uri = "/_api/v1/cache-config/demo";
    let res = request(
        &server,
        Method::POST,
        uri,
        Some(&token),
        Some(create_body(true)),
    )
    .await;
    assert_error(res, StatusCode::BAD_REQUEST, "CacheAlreadyExists").await;
    assert_eq!(get_config(&server, "demo").await["is_public"], false);
}

#[tokio::test]
async fn create_with_explicit_keypair() {
    let server = TestServer::new().await;
    let keypair = NixKeypair::generate("demo").unwrap();
    let mut body = create_body(false);
    body["keypair"] = json!({ "Keypair": keypair.export_keypair() });

    assert_eq!(
        create(&server, "demo", Some(&server.admin_token()), body).await,
        StatusCode::OK
    );
    assert_eq!(
        get_config(&server, "demo").await["public_key"],
        keypair.export_public_key()
    );
}

/// Soft-deleted caches keep their name reserved.
#[tokio::test]
async fn create_after_soft_delete_is_rejected() {
    let server = TestServer::with_config("soft-delete-caches = true").await;
    let token = server.admin_token();
    server.create_cache("demo", false).await;
    assert_eq!(destroy(&server, "demo", Some(&token)).await, StatusCode::OK);

    let uri = "/_api/v1/cache-config/demo";
    let res = request(
        &server,
        Method::POST,
        uri,
        Some(&token),
        Some(create_body(false)),
    )
    .await;
    assert_error(res, StatusCode::BAD_REQUEST, "CacheAlreadyExists").await;
}

#[tokio::test]
async fn configure_persists_each_field() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token("demo", |p| {
        p.pull = true;
        p.configure_cache = true;
    });
    let before = get_config(&server, "demo").await;

    let res = configure(
        &server,
        "demo",
        Some(&token),
        json!({
            "is_public": true,
            "store_dir": "/gnu/store",
            "priority": 10,
            "upstream_cache_key_names": ["a", "b"],
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let after = get_config(&server, "demo").await;
    assert_eq!(after["is_public"], true);
    assert_eq!(after["store_dir"], "/gnu/store");
    assert_eq!(after["priority"], 10);
    assert_eq!(after["upstream_cache_key_names"], json!(["a", "b"]));
    assert_eq!(after["public_key"], before["public_key"]);

    let res = configure(
        &server,
        "demo",
        Some(&token),
        json!({ "keypair": "Generate" }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let regenerated = get_config(&server, "demo").await;
    assert_ne!(regenerated["public_key"], before["public_key"]);
    assert!(
        regenerated["public_key"]
            .as_str()
            .unwrap()
            .starts_with("demo:")
    );
}

#[tokio::test]
async fn configure_without_modifiable_fields_is_rejected() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.admin_token();

    for body in [
        json!({}),
        json!({ "public_key": "demo:AAAA", "api_endpoint": "https://x.test/" }),
    ] {
        let res = configure(&server, "demo", Some(&token), body.clone()).await;
        let error = assert_error(res, StatusCode::BAD_REQUEST, "RequestError").await;
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("No modifiable fields"),
            "{body}: {error}"
        );
    }
}

/// Changing the retention period needs its own permission, and a denied
/// request changes nothing.
#[tokio::test]
async fn retention_period_requires_retention_permission() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let body = json!({ "priority": 1, "retention_period": { "Period": 3600 } });

    let configure_only = server.token("demo", |p| p.configure_cache = true);
    let res = configure(&server, "demo", Some(&configure_only), body.clone()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let retention_only = server.token("demo", |p| p.configure_cache_retention = true);
    let res = configure(&server, "demo", Some(&retention_only), body).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let config = get_config(&server, "demo").await;
    assert_eq!(config["priority"], 41);
    assert_eq!(config["retention_period"], "Global");
}

#[tokio::test]
async fn retention_period_values() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.admin_token();

    let res = configure(
        &server,
        "demo",
        Some(&token),
        json!({ "retention_period": { "Period": u32::MAX } }),
    )
    .await;
    let error = assert_error(res, StatusCode::BAD_REQUEST, "RequestError").await;
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("Invalid retention period"),
        "{error}"
    );

    for (period, expected) in [
        (json!({ "Period": 0 }), json!({ "Period": 0 })),
        (json!({ "Period": 86400 }), json!({ "Period": 86400 })),
        (json!("Global"), json!("Global")),
    ] {
        let res = configure(
            &server,
            "demo",
            Some(&token),
            json!({ "retention_period": period }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            get_config(&server, "demo").await["retention_period"],
            expected
        );
    }
}

#[tokio::test]
async fn configure_permission_errors() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let body = json!({ "priority": 1 });

    let res = configure(&server, "demo", None, body.clone()).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let reader = server.token("demo", |p| p.pull = true);
    let res = configure(&server, "demo", Some(&reader), body.clone()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let configurer = server.token("*", |p| p.configure_cache = true);
    let res = configure(&server, "missing", Some(&configurer), body).await;
    assert_error(res, StatusCode::NOT_FOUND, "NoSuchCache").await;
}

#[tokio::test]
async fn hard_destroy_removes_cache_and_objects() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", STORE_PATH_HASH).await;
    let token = server.admin_token();

    assert_eq!(destroy(&server, "demo", Some(&token)).await, StatusCode::OK);

    assert_eq!(
        get_config_status(&server, "demo", Some(&token)).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_config_status(&server, "demo", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(server.find_cache("demo").await.is_none());
    assert!(Object::find().all(server.db()).await.unwrap().is_empty());
}

#[tokio::test]
async fn soft_destroy_marks_cache_deleted() {
    let server = TestServer::with_config("soft-delete-caches = true").await;
    server.create_cache("demo", false).await;
    server.upload("demo", b"contents", STORE_PATH_HASH).await;
    let token = server.admin_token();

    assert_eq!(destroy(&server, "demo", Some(&token)).await, StatusCode::OK);

    let cache = server.find_cache("demo").await.expect("row is kept");
    assert!(cache.deleted_at.is_some());
    assert_eq!(
        destroy(&server, "demo", Some(&token)).await,
        StatusCode::NOT_FOUND
    );
    let res = server
        .get(&format!("/demo/{STORE_PATH_HASH}.narinfo"), Some(&token))
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn destroy_requires_destroy_permission() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    assert_eq!(
        destroy(&server, "demo", None).await,
        StatusCode::UNAUTHORIZED
    );
    let others = server.token("demo", |p| {
        p.pull = true;
        p.push = true;
        p.configure_cache = true;
    });
    assert_eq!(
        destroy(&server, "demo", Some(&others)).await,
        StatusCode::FORBIDDEN
    );
    assert!(server.find_cache("demo").await.is_some());
}

#[tokio::test]
async fn attic_cache_info_is_an_alias() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.admin_token();

    let alias = server.get("/demo/attic-cache-info", Some(&token)).await;
    assert_eq!(alias.status(), StatusCode::OK);
    let alias: Value = body_json(alias).await;
    assert_eq!(alias, get_config(&server, "demo").await);
}

/// Invalid cache names are rejected by the path extractor, before any
/// handler runs.
#[tokio::test]
async fn invalid_cache_name_is_rejected() {
    let server = TestServer::new().await;
    let token = server.admin_token();

    for name in ["-x".to_string(), "a".repeat(51)] {
        let uri = format!("/_api/v1/cache-config/{name}");
        let res = request(&server, Method::GET, &uri, Some(&token), None).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{name}");
        let body = body_string(res).await;
        assert!(
            serde_json::from_str::<Value>(&body).is_err(),
            "expected a plain-text rejection: {body}"
        );
    }
}

/// Public caches are discoverable, so anonymous writes are forbidden rather
/// than unauthorized.
#[tokio::test]
async fn public_cache_anonymous_access() {
    let server = TestServer::new().await;
    server.create_cache("demo", true).await;

    assert_eq!(
        get_config_status(&server, "demo", None).await,
        StatusCode::OK
    );
    let res = configure(&server, "demo", None, json!({ "priority": 1 })).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(destroy(&server, "demo", None).await, StatusCode::FORBIDDEN);
}

/// Returns the cache names listed for `token`, asserting a 200.
async fn list(server: &TestServer, token: Option<&str>) -> Vec<String> {
    let res = server.get("/_api/v1/cache-config", token).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: ListCachesResponse = body_json(res).await;
    body.caches
}

/// The list holds only the non-deleted caches the caller may discover, by
/// the same rule as the other cache endpoints.
#[tokio::test]
async fn list_shows_only_discoverable_caches() {
    let server = TestServer::new().await;
    server.create_cache("public", true).await;
    server.create_cache("team-a", false).await;
    server.create_cache("team-b", false).await;
    server.create_cache("private", false).await;
    for (name, is_public) in [("deleted-public", true), ("team-deleted", false)] {
        server
            .seed_cache(name, |c| {
                c.is_public = Set(is_public);
                c.deleted_at = Set(Some(Utc::now()));
            })
            .await;
    }

    let team_pull = server.token("team-*", |p| p.pull = true);
    let push_only = server.token("private", |p| p.push = true);
    let no_permission = server.token("*", |_| {});

    assert_eq!(list(&server, None).await, ["public"]);
    assert_eq!(list(&server, Some(&no_permission)).await, ["public"]);
    assert_eq!(
        list(&server, Some(&team_pull)).await,
        ["public", "team-a", "team-b"]
    );
    assert_eq!(list(&server, Some(&push_only)).await, ["private", "public"]);
    assert_eq!(
        list(&server, Some(&server.admin_token())).await,
        ["private", "public", "team-a", "team-b"]
    );
}

/// A store directory with a control character is refused when the cache is
/// created: `nix-cache-info` and every narinfo carry it, and the manifest
/// format has no way to encode a line break.
#[tokio::test]
async fn create_rejects_store_dir_with_control_character() {
    let server = TestServer::new().await;
    let mut body = create_body(true);
    body["store_dir"] = json!("/nix/store\nPriority: 1");

    let status = create(&server, "demo", Some(&server.admin_token()), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = get_config_status(&server, "demo", Some(&server.admin_token())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A store directory with a control character is refused when the cache is
/// reconfigured, and the cache keeps its store directory.
#[tokio::test]
async fn configure_rejects_store_dir_with_control_character() {
    let server = TestServer::new().await;
    server.create_cache("demo", true).await;
    let token = server.token("demo", |p| {
        p.pull = true;
        p.configure_cache = true;
    });
    let before = get_config(&server, "demo").await;

    let res = configure(
        &server,
        "demo",
        Some(&token),
        json!({ "store_dir": "/nix/store\r" }),
    )
    .await;
    assert_error(res, StatusCode::BAD_REQUEST, "RequestError").await;
    assert_eq!(
        get_config(&server, "demo").await["store_dir"],
        before["store_dir"]
    );
    let info = server.get("/demo/nix-cache-info", None).await.status();
    assert_eq!(info, StatusCode::OK);
}
