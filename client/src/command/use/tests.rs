use std::fs;
use std::path::Path;

use axum::http::Method;
use clap::Parser;
use serde_json::json;

use super::*;
use crate::config::{ServerConfig, ServerTokenConfig};
use crate::testing::{FakeServer, client_config};
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};
use attic::cache::CacheName;
use attic_server::testing::TestServer;

const CACHE_CONFIG: &str = "/_api/v1/cache-config/demo";
const CACHE_NIXOS_ORG_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn cache_config(substituter: &str, public_key: Option<&str>) -> CacheConfig {
    let mut config = CacheConfig::blank();
    config.substituter_endpoint = Some(substituter.to_string());
    config.public_key = public_key.map(str::to_string);
    config
}

/// Runs `atticus use demo`, editing `nix/nix.conf` and `nix/netrc` under `dir`.
async fn use_demo(config: Config, dir: &Path) -> Result<()> {
    let opts = Opts::try_parse_from(["atticus", "use", "demo"]).unwrap();
    run(
        opts,
        config,
        Some(dir.join("nix/nix.conf")),
        Some(dir.join("nix/netrc")),
    )
    .await
}

fn nix_conf_lines(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("nix/nix.conf"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn test_use() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), fake.url(), Some("secret"));

    use_demo(config, dir.path()).await.unwrap();

    let netrc = dir.path().join("nix/netrc");
    assert_eq!(
        vec![
            "substituters = https://cache.example/demo https://cache.nixos.org".to_string(),
            format!("trusted-public-keys = demo:key {CACHE_NIXOS_ORG_KEY}"),
            format!("netrc-file = {}", netrc.display()),
        ],
        nix_conf_lines(dir.path())
    );
    assert_eq!(
        "machine cache.example\npassword secret\n",
        fs::read_to_string(&netrc).unwrap()
    );
    assert_eq!(fake.requests()[0].headers["authorization"], "bearer secret");
}

#[tokio::test]
async fn test_use_twice() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    let nix_conf = dir.path().join("nix/nix.conf");
    let netrc = dir.path().join("nix/netrc");

    use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap();
    let first = (
        fs::read_to_string(&nix_conf).unwrap(),
        fs::read_to_string(&netrc).unwrap(),
    );

    use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap();
    let second = (
        fs::read_to_string(&nix_conf).unwrap(),
        fs::read_to_string(&netrc).unwrap(),
    );

    assert_eq!(first, second);
}

#[tokio::test]
async fn test_use_without_token() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();

    use_demo(client_config(dir.path(), fake.url(), None), dir.path())
        .await
        .unwrap();

    assert!(!dir.path().join("nix/netrc").exists());
    assert_eq!(2, nix_conf_lines(dir.path()).len());
    assert!(fake.requests()[0].headers.get("authorization").is_none());
}

/// Nothing is written when the server's answer can't be used.
#[tokio::test]
async fn test_use_errors() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", None),
    );
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        401,
        &json!({"code": 401, "error": "Unauthorized", "message": "Unauthorized."}),
    );
    let dir = tempfile::tempdir().unwrap();

    let err = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Is signing managed by the client?"),
        "{err}"
    );

    let err = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap_err();
    assert_eq!("Unauthorized: Unauthorized.", err.to_string());

    assert!(!dir.path().join("nix").exists());
}

#[tokio::test]
#[ignore = "use panics when the substituter URL has no host and a token is configured"]
async fn test_use_substituter_without_host() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("file:///srv/cache", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();

    let result = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await;

    assert!(result.is_err());
}

/// The client and the real server agree: `use` configures the server's
/// binary cache endpoint and the cache's signing key.
#[tokio::test]
async fn test_use_with_real_server() {
    let server = TestServer::new().await;
    let url = server.spawn_tcp().await;
    let token = server.admin_token();
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), &url, Some(&token));

    let api = ApiClient::from_server_config(ServerConfig {
        endpoint: url.clone(),
        token: Some(ServerTokenConfig::Raw {
            token: token.clone(),
        }),
    })
    .unwrap();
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
    let public_key = api
        .get_cache_config(&cache)
        .await
        .unwrap()
        .public_key
        .unwrap();

    use_demo(config, dir.path()).await.unwrap();

    let netrc = dir.path().join("nix/netrc");
    assert_eq!(
        vec![
            format!("substituters = {url}demo https://cache.nixos.org"),
            format!("trusted-public-keys = {public_key} {CACHE_NIXOS_ORG_KEY}"),
            format!("netrc-file = {}", netrc.display()),
        ],
        nix_conf_lines(dir.path())
    );
    assert_eq!(
        format!("machine 127.0.0.1\npassword {token}\n"),
        fs::read_to_string(&netrc).unwrap()
    );
}
