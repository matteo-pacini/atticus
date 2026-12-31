use std::collections::HashSet;

use axum::http::Method;
use serde_json::json;

use super::*;
use crate::config::{ServerConfig, ServerTokenConfig};
use crate::testing::child::{is_child, run_child};
use crate::testing::store::{with_store, with_store_blocking};
use crate::testing::{FakeServer, client_config};
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};
use attic::api::v1::get_missing_paths::GetMissingPathsResponse;
use attic::api::v1::upload_path::{
    ATTIC_NAR_INFO, UploadPathNarInfo, UploadPathResult, UploadPathResultKind,
};
use attic::nix_store::StorePathHash;
use attic::testing::test_nar::{NO_DEPS, TestNar, WITH_DEPS_A, WITH_DEPS_B, WITH_DEPS_C};
use attic_server::testing::TestServer;

const CACHE_CONFIG: &str = "/_api/v1/cache-config/demo";
const MISSING_PATHS: &str = "/_api/v1/get-missing-paths";
const UPLOAD_PATH: &str = "/_api/v1/upload-path";

fn hash_of(nar: &TestNar) -> StorePathHash {
    let base_name = nar.path().file_name().unwrap().to_str().unwrap();
    StorePathHash::new(base_name[..32].to_string()).unwrap()
}

fn closure_a() -> HashSet<StorePathHash> {
    [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]
        .into_iter()
        .map(hash_of)
        .collect()
}

/// Answers the cache configuration, delegating the API to `api_endpoint` if
/// given.
fn respond_cache_config(fake: &FakeServer, api_endpoint: Option<&str>) {
    let mut config = CacheConfig::blank();
    config.api_endpoint = api_endpoint.map(str::to_string);
    config.upstream_cache_key_names = Some(Vec::new());
    fake.respond_json(Method::GET, CACHE_CONFIG, 200, &config);
}

fn respond_missing(fake: &FakeServer, missing: &[&TestNar]) {
    fake.respond_json(
        Method::POST,
        MISSING_PATHS,
        200,
        &GetMissingPathsResponse {
            missing_paths: missing.iter().map(|nar| hash_of(nar)).collect(),
        },
    );
}

fn respond_uploaded(fake: &FakeServer) {
    fake.respond_json(
        Method::PUT,
        UPLOAD_PATH,
        200,
        &UploadPathResult {
            kind: UploadPathResultKind::Uploaded,
            file_size: None,
            frac_deduplicated: None,
        },
    );
}

/// The store path hashes uploaded to `fake`, in order.
fn uploads(fake: &FakeServer) -> Vec<StorePathHash> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == Method::PUT && r.path == UPLOAD_PATH)
        .map(|r| {
            let header = r.headers[ATTIC_NAR_INFO].to_str().unwrap();
            serde_json::from_str::<UploadPathNarInfo>(header)
                .unwrap()
                .store_path_hash
        })
        .collect()
}

/// Runs `atticus push <args>` with `config`.
async fn push(config: Config, args: &[&str]) -> Result<()> {
    let opts = Opts::try_parse_from([&["atticus", "push"], args].concat()).unwrap();
    run(opts, || Ok(config)).await
}

#[tokio::test]
async fn test_push() {
    with_store("command::push::tests::test_push", async {
        let fake = FakeServer::start().await;
        respond_cache_config(&fake, None);
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
        respond_uploaded(&fake);
        let dir = tempfile::tempdir().unwrap();

        push(
            client_config(dir.path(), fake.url(), Some("secret")),
            &["demo", WITH_DEPS_A.path().to_str().unwrap()],
        )
        .await
        .unwrap();

        let uploaded = uploads(&fake);
        assert_eq!(3, uploaded.len());
        assert_eq!(closure_a(), uploaded.into_iter().collect());
    })
    .await;
}

/// When the cache names another API endpoint, everything but the cache
/// configuration goes there.
#[tokio::test]
async fn test_push_delegated_api_endpoint() {
    with_store(
        "command::push::tests::test_push_delegated_api_endpoint",
        async {
            let fake = FakeServer::start().await;
            let delegate = FakeServer::start().await;
            respond_cache_config(&fake, Some(delegate.url()));
            respond_missing(&delegate, &[&NO_DEPS]);
            respond_uploaded(&delegate);
            let dir = tempfile::tempdir().unwrap();

            push(
                client_config(dir.path(), fake.url(), Some("secret")),
                &["demo", NO_DEPS.path().to_str().unwrap()],
            )
            .await
            .unwrap();

            let requests = fake.requests();
            assert_eq!(1, requests.len());
            assert_eq!(CACHE_CONFIG, requests[0].path);

            assert_eq!(vec![hash_of(&NO_DEPS)], uploads(&delegate));
            for request in delegate.requests() {
                assert_eq!(request.headers["authorization"], "bearer secret");
            }
        },
    )
    .await;
}

/// A failed upload fails the push, but the other paths are still uploaded.
#[tokio::test]
async fn test_push_failure() {
    with_store("command::push::tests::test_push_failure", async {
        let fake = FakeServer::start().await;
        respond_cache_config(&fake, None);
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
        fake.respond_json(
            Method::PUT,
            UPLOAD_PATH,
            500,
            &json!({"code": 500, "error": "InternalServerError", "message": "boom"}),
        );
        respond_uploaded(&fake);
        let dir = tempfile::tempdir().unwrap();

        let err = push(
            client_config(dir.path(), fake.url(), Some("secret")),
            &["demo", "-j", "1", WITH_DEPS_A.path().to_str().unwrap()],
        )
        .await
        .unwrap_err();

        assert_eq!("1 of 3 paths were not pushed", err.to_string());
        let uploaded = uploads(&fake);
        assert_eq!(3, uploaded.len());
        let cause = err.root_cause().to_string();
        assert!(
            cause.starts_with(&format!("/nix/store/{}-", uploaded[0]))
                && cause.ends_with(": InternalServerError: boom"),
            "{cause}"
        );
        assert_eq!(closure_a(), uploaded.into_iter().collect());
    })
    .await;
}

#[tokio::test]
async fn test_push_all_cached() {
    with_store("command::push::tests::test_push_all_cached", async {
        let fake = FakeServer::start().await;
        respond_cache_config(&fake, None);
        respond_missing(&fake, &[]);
        let dir = tempfile::tempdir().unwrap();

        push(
            client_config(dir.path(), fake.url(), None),
            &["demo", WITH_DEPS_A.path().to_str().unwrap()],
        )
        .await
        .unwrap();

        assert!(uploads(&fake).is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_push_arguments() {
    with_store("command::push::tests::test_push_arguments", async {
        let fake = FakeServer::start().await;
        respond_cache_config(&fake, None);
        let dir = tempfile::tempdir().unwrap();

        // Checked before the configuration is loaded.
        let opts = Opts::try_parse_from(["atticus", "push", "demo", "-j", "0"]).unwrap();
        let err = run(opts, || panic!("the configuration was loaded"))
            .await
            .unwrap_err();
        assert_eq!("The number of jobs cannot be 0", err.to_string());

        let err = push(
            client_config(dir.path(), fake.url(), None),
            &["demo", "--stdin", NO_DEPS.path().to_str().unwrap()],
        )
        .await
        .unwrap_err();
        assert_eq!(
            "No paths can be specified on the command line with --stdin",
            err.to_string()
        );

        // Nothing to push: only the cache is checked.
        push(client_config(dir.path(), fake.url(), None), &["demo"])
            .await
            .unwrap();
        assert!(fake.requests().iter().all(|r| r.path == CACHE_CONFIG));
    })
    .await;
}

#[tokio::test]
async fn test_push_path_outside_store() {
    with_store(
        "command::push::tests::test_push_path_outside_store",
        async {
            let fake = FakeServer::start().await;
            respond_cache_config(&fake, None);
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("file");
            std::fs::write(&file, b"").unwrap();

            let err = push(
                client_config(dir.path(), fake.url(), None),
                &["demo", file.to_str().unwrap()],
            )
            .await
            .unwrap_err();

            assert!(
                err.to_string().contains("Path is not in store directory"),
                "{err}"
            );
        },
    )
    .await;
}

/// With `--stdin`, a token that may not push is an error before any input is
/// read, and is not tried again.
#[tokio::test]
async fn test_push_stdin_checks_access_first() {
    with_store(
        "command::push::tests::test_push_stdin_checks_access_first",
        async {
            let fake = FakeServer::start().await;
            respond_cache_config(&fake, None);
            fake.respond(Method::POST, MISSING_PATHS, 401, "no");
            let dir = tempfile::tempdir().unwrap();

            let err = push(
                client_config(dir.path(), fake.url(), None),
                &["demo", "--stdin", "--tries", "5"],
            )
            .await
            .unwrap_err();

            assert!(format!("{err:#}").contains("HTTP 401"), "{err:#}");
            let requests = fake.requests();
            assert_eq!(2, requests.len(), "{requests:?}");
            assert_eq!(MISSING_PATHS, requests[1].path);
            let question: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
            assert_eq!(json!([]), question["store_path_hashes"]);
        },
    )
    .await;
}

/// Runs in a re-executed copy of the test binary with a controlled
/// environment; does nothing in a normal test run.
#[tokio::test]
async fn child_push_stdin() {
    with_store("command::push::tests::child_push_stdin", async {
        if !is_child("command::push::tests::child_push_stdin") {
            return;
        }
        let fake = FakeServer::start().await;
        respond_cache_config(&fake, None);
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C, &NO_DEPS]);
        respond_uploaded(&fake);
        let dir = tempfile::tempdir().unwrap();

        push(
            client_config(dir.path(), fake.url(), None),
            &["demo", "--stdin"],
        )
        .await
        .unwrap();

        let mut expected = closure_a();
        expected.insert(hash_of(&NO_DEPS));
        let uploaded = uploads(&fake);
        assert_eq!(4, uploaded.len());
        assert_eq!(expected, uploaded.into_iter().collect());
    })
    .await;
}

/// With `--stdin`, the paths are read line by line; blank lines are skipped.
#[test]
fn test_push_stdin() {
    let stdin = format!(
        "\n{}\n\n{}\n",
        WITH_DEPS_A.path().display(),
        NO_DEPS.path().display()
    );
    with_store_blocking(|| {
        run_child(
            "command::push::tests::child_push_stdin",
            stdin.as_bytes(),
            |_| {},
        )
    });
}

/// Runs in a re-executed copy of the test binary with a controlled
/// environment; does nothing in a normal test run.
#[tokio::test]
async fn child_push_stdin_invalid_path() {
    with_store(
        "command::push::tests::child_push_stdin_invalid_path",
        async {
            if !is_child("command::push::tests::child_push_stdin_invalid_path") {
                return;
            }

            let fake = FakeServer::start().await;
            respond_cache_config(&fake, None);
            respond_missing(&fake, &[]);
            let dir = tempfile::tempdir().unwrap();

            let err = push(
                client_config(dir.path(), fake.url(), None),
                &["demo", "--stdin"],
            )
            .await
            .unwrap_err();
            assert!(format!("{err:#}").contains("No such file"), "{err:#}");

            assert!(uploads(&fake).is_empty());
        },
    )
    .await;
}

#[test]
fn test_push_stdin_invalid_path() {
    with_store_blocking(|| {
        run_child(
            "command::push::tests::child_push_stdin_invalid_path",
            b"/nonexistent/attic-test-path\n",
            |_| {},
        )
    });
}

/// The client's push and the real server agree: after `atticus push`, nothing
/// in the closure is missing.
#[tokio::test]
async fn test_push_to_real_server() {
    with_store("command::push::tests::test_push_to_real_server", async {
        let server = TestServer::new().await;
        let url = server.spawn_tcp().await;
        let token = server.admin_token();
        let api = ApiClient::from_server_config(
            &"demo".parse().unwrap(),
            ServerConfig {
                endpoint: url.clone(),
                token: Some(ServerTokenConfig::Raw {
                    token: token.clone(),
                }),
            },
        )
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
        let dir = tempfile::tempdir().unwrap();

        push(
            client_config(dir.path(), &url, Some(&token)),
            &["demo", WITH_DEPS_A.path().to_str().unwrap()],
        )
        .await
        .unwrap();

        let missing = api
            .get_missing_paths(&cache, closure_a().into_iter().collect())
            .await
            .unwrap();
        assert!(missing.missing_paths.is_empty(), "{missing:?}");
    })
    .await;
}

/// The `[push]` table applies, and a long queue is cut short.
#[test]
fn test_push_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), "http://localhost/", None);

    let opts = Opts::try_parse_from(["atticus", "push", "demo"]).unwrap();
    let push_config = opts.command.as_push().unwrap().push_config(&config);
    assert_eq!(1, push_config.retry.tries);
    assert!(!push_config.wait_for_server);
}
