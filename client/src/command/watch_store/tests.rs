use axum::http::Method;

use super::*;
use crate::testing::store::with_store;
use crate::testing::{FakeServer, client_config};
use attic::api::v1::cache_config::CacheConfig;

/// A token that may not push is an error before the store is watched, and is
/// not tried again.
#[tokio::test]
async fn test_checks_access_first() {
    with_store(
        "command::watch_store::tests::test_checks_access_first",
        async {
            let fake = FakeServer::start().await;
            fake.respond_json(
                Method::GET,
                "/_api/v1/cache-config/demo",
                200,
                &CacheConfig::blank(),
            );
            fake.respond(Method::POST, "/_api/v1/get-missing-paths", 401, "no");
            let dir = tempfile::tempdir().unwrap();
            let config = client_config(dir.path(), fake.url(), None);

            let opts =
                Opts::try_parse_from(["atticus", "watch-store", "demo", "--tries", "5"]).unwrap();
            let err = run(opts, || Ok(config)).await.unwrap_err();

            assert!(format!("{err:#}").contains("HTTP 401"), "{err:#}");
            assert_eq!(2, fake.requests().len());
        },
    )
    .await;
}

#[test]
fn test_strip_lock_file() {
    let base = "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-foo";
    assert_eq!(
        Some(PathBuf::from(base)),
        strip_lock_file(Path::new(&format!("{base}.lock"))),
    );

    let ignored = [
        "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-foo.drv.lock",
        "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-source.lock",
        base,
    ];
    for path in ignored {
        assert_eq!(None, strip_lock_file(Path::new(path)), "path {path}");
    }
}

/// The `[push]` table applies, and every path gets all its tries.
#[test]
fn test_push_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), "http://localhost/", None);

    let opts = Opts::try_parse_from(["atticus", "watch-store", "demo"]).unwrap();
    let push_config = opts.command.as_watch_store().unwrap().push_config(&config);
    assert_eq!(1, push_config.retry.tries);
    assert!(!push_config.limit_tries);
}
