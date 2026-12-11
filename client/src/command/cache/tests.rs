use axum::http::Method;
use clap::Parser;
use serde_json::{Value, json};

use super::*;
use crate::testing::child::{is_child, run_child};
use crate::testing::{FakeServer, client_config};

const CACHE_CONFIG: &str = "/_api/v1/cache-config/demo";

fn patch(args: &[&str]) -> Result<CacheConfig> {
    let sub = Configure::try_parse_from([&["configure", "demo"], args].concat()).unwrap();
    build_patch(&sub)
}

/// Flags that don't mention retention leave the retention period alone, so a
/// token without the retention permission can still use them.
#[test]
fn test_patch_without_retention_flags() {
    let patch = patch(&["--public"]).unwrap();

    assert_eq!(Some(true), patch.is_public);
    assert!(patch.retention_period.is_none());
}

#[test]
fn test_patch_retention_period() {
    let patch = patch(&["--retention-period", "1d"]).unwrap();

    assert!(matches!(
        patch.retention_period,
        Some(RetentionPeriodConfig::Period(86400))
    ));
    assert!(patch.is_public.is_none());
}

#[test]
fn test_patch_reset_retention_period() {
    let patch = patch(&["--reset-retention-period"]).unwrap();

    assert!(matches!(
        patch.retention_period,
        Some(RetentionPeriodConfig::Global)
    ));
}

#[test]
fn test_patch_conflicting_flags() {
    let err = patch(&["--public", "--private"]).unwrap_err();
    assert_eq!(
        "`--public` and `--private` cannot be set at the same time.",
        err.to_string()
    );

    let err = patch(&["--retention-period", "1d", "--reset-retention-period"]).unwrap_err();
    assert_eq!(
        "`--retention-period` and `--reset-retention-period` cannot be set at the same time.",
        err.to_string()
    );
}

/// Runs `atticus cache <args>` against `fake`.
async fn cache(fake: &FakeServer, args: &[&str]) -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), fake.url(), Some("secret"));
    let opts = Opts::try_parse_from([&["atticus", "cache"], args].concat()).unwrap();
    run(opts, config).await
}

/// The JSON bodies of the requests `fake` received with `method`.
fn bodies(fake: &FakeServer, method: Method) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == method && r.path == CACHE_CONFIG)
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

#[tokio::test]
async fn test_create() {
    let fake = FakeServer::start().await;
    fake.respond(Method::POST, CACHE_CONFIG, 200, "");

    cache(&fake, &["create", "demo"]).await.unwrap();
    cache(
        &fake,
        &[
            "create",
            "demo",
            "--public",
            "--priority",
            "10",
            "--upstream-cache-key-name",
            "a-1",
            "--upstream-cache-key-name",
            "b-1",
        ],
    )
    .await
    .unwrap();

    assert_eq!(
        vec![
            json!({
                "keypair": "Generate",
                "is_public": false,
                "store_dir": "/nix/store",
                "priority": 41,
                "upstream_cache_key_names": ["cache.nixos.org-1"],
            }),
            json!({
                "keypair": "Generate",
                "is_public": true,
                "store_dir": "/nix/store",
                "priority": 10,
                "upstream_cache_key_names": ["a-1", "b-1"],
            }),
        ],
        bodies(&fake, Method::POST)
    );
}

/// The PATCH carries exactly the settings given on the command line.
#[tokio::test]
async fn test_configure() {
    let fake = FakeServer::start().await;
    fake.respond(Method::PATCH, CACHE_CONFIG, 200, "");

    cache(&fake, &["configure", "demo", "--public"])
        .await
        .unwrap();
    cache(
        &fake,
        &[
            "configure",
            "demo",
            "--retention-period",
            "1d",
            "--priority",
            "5",
            "--regenerate-keypair",
        ],
    )
    .await
    .unwrap();
    cache(&fake, &["configure", "demo", "--reset-retention-period"])
        .await
        .unwrap();

    assert_eq!(
        vec![
            json!({"is_public": true}),
            json!({"keypair": "Generate", "priority": 5, "retention_period": {"Period": 86400}}),
            json!({"retention_period": "Global"}),
        ],
        bodies(&fake, Method::PATCH)
    );
}

#[tokio::test]
async fn test_configure_conflicting_flags() {
    let fake = FakeServer::start().await;

    for args in [
        &["configure", "demo", "--public", "--private"][..],
        &[
            "configure",
            "demo",
            "--retention-period",
            "1d",
            "--reset-retention-period",
        ],
    ] {
        cache(&fake, args).await.unwrap_err();
    }

    assert!(fake.requests().is_empty());
}

#[tokio::test]
#[ignore = "a retention period longer than u32::MAX seconds is silently truncated"]
async fn test_configure_retention_period_too_long() {
    let fake = FakeServer::start().await;
    fake.respond(Method::PATCH, CACHE_CONFIG, 200, "");

    let result = cache(&fake, &["configure", "demo", "--retention-period", "200y"]).await;

    assert!(result.is_err());
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn test_destroy() {
    let fake = FakeServer::start().await;
    fake.respond(Method::DELETE, CACHE_CONFIG, 200, "");

    cache(&fake, &["destroy", "demo", "--no-confirm"])
        .await
        .unwrap();

    let requests = fake.requests();
    assert_eq!(1, requests.len());
    assert_eq!(Method::DELETE, requests[0].method);
    assert_eq!(requests[0].headers["authorization"], "bearer secret");
}

/// Runs in a re-executed copy of the test binary with a controlled
/// environment; does nothing in a normal test run.
#[tokio::test]
async fn child_destroy_without_terminal() {
    if !is_child("command::cache::tests::child_destroy_without_terminal") {
        return;
    }

    let fake = FakeServer::start().await;
    fake.respond(Method::DELETE, CACHE_CONFIG, 200, "");

    cache(&fake, &["destroy", "demo"]).await.unwrap_err();

    assert!(fake.requests().is_empty());
}

/// Without `--no-confirm`, destroying needs a typed confirmation; without a
/// terminal to ask on, nothing is destroyed.
#[test]
fn test_destroy_without_terminal() {
    run_child(
        "command::cache::tests::child_destroy_without_terminal",
        b"demo\n",
        |_| {},
    );
}

#[tokio::test]
async fn test_info() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        404,
        &json!({
            "code": 404,
            "error": "NoSuchCache",
            "message": "The requested cache does not exist.",
        }),
    );
    let mut config = CacheConfig::blank();
    config.retention_period = Some(RetentionPeriodConfig::Global);
    fake.respond_json(Method::GET, CACHE_CONFIG, 200, &config);

    let err = cache(&fake, &["info", "demo"]).await.unwrap_err();
    assert_eq!(
        "NoSuchCache: The requested cache does not exist.",
        err.to_string()
    );

    cache(&fake, &["info", "demo"]).await.unwrap();
}
