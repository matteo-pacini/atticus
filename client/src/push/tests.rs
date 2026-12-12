use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use futures::stream::{self, StreamExt};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget};
use serde_json::json;

use super::*;
use crate::api::ApiError;
use crate::config::{ServerConfig, ServerTokenConfig};
use crate::testing::store::with_store;
use crate::testing::{FakeServer, RecordedRequest};
use attic::api::v1::cache_config::{CreateCacheRequest, KeypairConfig};
use attic::api::v1::get_missing_paths::{GetMissingPathsRequest, GetMissingPathsResponse};
use attic::api::v1::upload_path::{ATTIC_NAR_INFO, ATTIC_NAR_INFO_PREAMBLE_SIZE};
use attic::error::AtticError;
use attic::hash::Hash;
use attic::testing::test_nar::{NO_DEPS, TestNar, WITH_DEPS_A, WITH_DEPS_B, WITH_DEPS_C};
use attic_server::testing::TestServer;

const CACHE: &str = "demo";
const MISSING_PATHS: &str = "/_api/v1/get-missing-paths";
const UPLOAD_PATH: &str = "/_api/v1/upload-path";

/// A store path of valid format that is never present in the store.
const ABSENT_PATH: &str = "/nix/store/00000000000000000000000000000000-attic-test-absent";

fn cache_name() -> CacheName {
    CacheName::new(CACHE.to_string()).unwrap()
}

fn api(endpoint: &str, token: Option<&str>) -> ApiClient {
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

fn hidden_progress() -> MultiProgress {
    MultiProgress::with_draw_target(ProgressDrawTarget::hidden())
}

/// Opens the local store. Call it only inside `with_store`, and drop the store
/// before the test returns.
fn store() -> Arc<NixStore> {
    Arc::new(NixStore::connect().expect("Failed to connect to the Nix store"))
}

fn path_of(store: &NixStore, nar: &TestNar) -> StorePath {
    store.parse_store_path(nar.path()).unwrap()
}

fn hash_of(nar: &TestNar) -> StorePathHash {
    let base_name = nar.path().file_name().unwrap().to_str().unwrap();
    StorePathHash::new(base_name[..32].to_string()).unwrap()
}

fn pusher(store: Arc<NixStore>, fake: &FakeServer, num_workers: usize) -> Pusher {
    Pusher::new(
        store.clone(),
        api(fake.url(), Some("secret")),
        cache_name(),
        CacheConfig::blank(),
        hidden_progress(),
        PushConfig {
            num_workers,
            force_preamble: false,
        },
    )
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

fn requests_to(fake: &FakeServer, method: Method, path: &str) -> Vec<RecordedRequest> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .collect()
}

/// The store path hashes the client asked about, per get-missing-paths request.
fn queried_hashes(fake: &FakeServer) -> Vec<HashSet<StorePathHash>> {
    requests_to(fake, Method::POST, MISSING_PATHS)
        .into_iter()
        .map(|r| {
            let req: GetMissingPathsRequest = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(CACHE, req.cache.as_str());
            req.store_path_hashes.into_iter().collect()
        })
        .collect()
}

/// The upload info sent in the `X-Attic-Nar-Info` header of an upload.
fn upload_info(request: &RecordedRequest) -> UploadPathNarInfo {
    let header = request.headers[ATTIC_NAR_INFO].to_str().unwrap();
    serde_json::from_str(header).unwrap()
}

fn uploaded_hashes(fake: &FakeServer) -> Vec<StorePathHash> {
    requests_to(fake, Method::PUT, UPLOAD_PATH)
        .iter()
        .map(|r| upload_info(r).store_path_hash)
        .collect()
}

async fn path_infos(store: &NixStore, nars: &[&TestNar]) -> Vec<ValidPathInfo> {
    let mut infos = Vec::new();
    for nar in nars {
        infos.push(store.query_path_info(path_of(store, nar)).await.unwrap());
    }
    infos
}

/// Polls `check` every 10 ms until it holds. Panics after 60 seconds.
///
/// The bound only matters when `check` never holds: on a loaded machine the
/// session worker can take seconds to plan against the store and stop, so a
/// tight bound fails tests that would pass.
async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !check() {
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn test_average_speed_below_one_millisecond() {
    assert_eq!(
        format!("{}/s", HumanBytes(20_000)),
        average_speed(10, Duration::from_micros(500))
    );
}

#[tokio::test]
async fn test_nar_stream_progress() {
    let items: Vec<AtticResult<Vec<u8>>> = vec![
        Ok(vec![1, 2, 3]),
        Err(AtticError::CxxError {
            exception: "boom".to_string(),
        }),
        Ok(vec![4]),
    ];
    let bar = ProgressBar::hidden();

    let out: Vec<_> = NarStreamProgress::new(stream::iter(items), bar.clone())
        .collect()
        .await;

    assert!(matches!(&out[0], Ok(v) if v == &[1, 2, 3]));
    assert!(matches!(&out[1], Err(AtticError::CxxError { exception }) if exception == "boom"));
    assert!(matches!(&out[2], Ok(v) if v == &[4]));
    assert_eq!(3, out.len());
    assert_eq!(4, bar.position());
}

#[test]
fn test_forget_known_paths() {
    let hash = |c: char| StorePathHash::new(c.to_string().repeat(32)).unwrap();
    let all = HashSet::from([hash('a'), hash('b'), hash('c')]);
    let in_flight = HashSet::from([hash('b'), hash('d')]);

    let mut known_paths = all.clone();
    forget_known_paths(&mut known_paths, &in_flight, 3);
    assert_eq!(all, known_paths);

    forget_known_paths(&mut known_paths, &in_flight, 2);
    assert_eq!(HashSet::from([hash('b')]), known_paths);
}

#[test]
fn test_is_signed_by_upstream() {
    let upstream = vec!["cache.nixos.org-1".to_string()];
    let sigs = |sigs: &[&str]| sigs.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    assert!(is_signed_by_upstream(
        &sigs(&["cache.nixos.org-1:AAAA"]),
        &upstream
    ));
    assert!(is_signed_by_upstream(
        &sigs(&["mine-1:BBBB", "cache.nixos.org-1:AAAA"]),
        &upstream
    ));

    // The key name must match exactly.
    assert!(!is_signed_by_upstream(
        &sigs(&["cache.nixos.org-10:AAAA"]),
        &upstream
    ));
    assert!(!is_signed_by_upstream(
        &sigs(&["cache.nixos.org"]),
        &upstream
    ));
    assert!(!is_signed_by_upstream(&sigs(&["mine-1:BBBB"]), &upstream));
    assert!(!is_signed_by_upstream(&sigs(&[]), &upstream));
    assert!(!is_signed_by_upstream(
        &sigs(&["cache.nixos.org-1:AAAA"]),
        &[]
    ));
}

#[tokio::test]
async fn test_plan_closure() {
    with_store("push::tests::test_plan_closure", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&WITH_DEPS_A]);

        let plan = pusher(store.clone(), &fake, 1)
            .plan(
                vec![path_of(&store, &WITH_DEPS_A)],
                false,
                false,
                false,
                false,
            )
            .await
            .unwrap();

        let closure: HashSet<_> = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]
            .into_iter()
            .map(hash_of)
            .collect();
        assert_eq!(vec![closure], queried_hashes(&fake));

        assert_eq!(
            HashSet::from([hash_of(&WITH_DEPS_A)]),
            plan.store_path_map.keys().cloned().collect()
        );
        assert_eq!(3, plan.num_all_paths);
        assert_eq!(2, plan.num_already_cached);
        assert_eq!(0, plan.num_upstream);
    })
    .await;
}

#[tokio::test]
async fn test_plan_no_closure() {
    with_store("push::tests::test_plan_no_closure", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&WITH_DEPS_A]);

        let plan = pusher(store.clone(), &fake, 1)
            .plan(
                vec![path_of(&store, &WITH_DEPS_A)],
                true,
                false,
                false,
                false,
            )
            .await
            .unwrap();

        assert_eq!(
            vec![HashSet::from([hash_of(&WITH_DEPS_A)])],
            queried_hashes(&fake)
        );
        assert_eq!(1, plan.num_all_paths);
        assert_eq!(1, plan.store_path_map.len());
    })
    .await;
}

#[tokio::test]
async fn test_plan_empty() {
    with_store("push::tests::test_plan_empty", async {
        let store = store();
        let fake = FakeServer::start().await;

        let plan = pusher(store.clone(), &fake, 1)
            .plan(Vec::new(), false, false, false, false)
            .await
            .unwrap();

        assert_eq!(0, plan.num_all_paths);
        assert!(plan.store_path_map.is_empty());
        assert!(fake.requests().is_empty());
    })
    .await;
}

/// Hashes the server reports as missing but that were not asked about are ignored.
#[tokio::test]
async fn test_plan_ignores_unrequested_missing_paths() {
    with_store(
        "push::tests::test_plan_ignores_unrequested_missing_paths",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&WITH_DEPS_A, &NO_DEPS]);

            let plan = pusher(store.clone(), &fake, 1)
                .plan(
                    vec![path_of(&store, &WITH_DEPS_A)],
                    true,
                    false,
                    false,
                    false,
                )
                .await
                .unwrap();

            assert_eq!(
                HashSet::from([hash_of(&WITH_DEPS_A)]),
                plan.store_path_map.keys().cloned().collect()
            );
        },
    )
    .await;
}

#[tokio::test]
async fn test_plan_server_error() {
    with_store("push::tests::test_plan_server_error", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond_json(
            Method::POST,
            MISSING_PATHS,
            401,
            &json!({"code": 401, "error": "Unauthorized", "message": "Unauthorized."}),
        );

        let err = pusher(store.clone(), &fake, 1)
            .plan(vec![path_of(&store, &NO_DEPS)], false, false, false, false)
            .await
            .unwrap_err();

        match err.downcast_ref::<ApiError>() {
            Some(ApiError::Structured(e)) => {
                assert_eq!("Unauthorized: Unauthorized.", e.to_string())
            }
            other => panic!("expected a structured error, got {other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn test_plan_absent_path() {
    with_store("push::tests::test_plan_absent_path", async {
        let store = store();
        let fake = FakeServer::start().await;
        let absent = store.parse_store_path(ABSENT_PATH).unwrap();

        for no_closure in [false, true] {
            let err = pusher(store.clone(), &fake, 1)
                .plan(vec![absent.clone()], no_closure, false, false, false)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref::<AtticError>(),
                    Some(AtticError::CxxError { .. })
                ),
                "{err:?}"
            );
        }

        assert!(fake.requests().is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_push() {
    with_store("push::tests::test_push", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_uploaded(&fake);

        let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];
        let infos = path_infos(&store, &nars).await;
        let references: HashMap<StorePathHash, Vec<String>> = infos
            .iter()
            .map(|info| {
                let refs = info
                    .references
                    .iter()
                    .map(|r| r.to_str().unwrap().to_string())
                    .collect();
                (info.path.to_hash(), refs)
            })
            .collect();

        let pusher = pusher(store.clone(), &fake, 2);
        for info in infos {
            pusher.queue(info).await.unwrap();
        }
        let results = pusher.wait().await;

        assert_eq!(3, results.uploaded);
        assert!(results.failed.is_empty(), "{:?}", results.failed);

        let uploads = requests_to(&fake, Method::PUT, UPLOAD_PATH);
        assert_eq!(3, uploads.len());
        for nar in nars {
            let hash = hash_of(nar);
            let upload = uploads
                .iter()
                .find(|r| upload_info(r).store_path_hash == hash)
                .unwrap_or_else(|| panic!("{hash} was not uploaded"));
            let info = upload_info(upload);

            assert_eq!(nar.nar(), upload.body.as_ref());
            assert!(upload.headers.get(ATTIC_NAR_INFO_PREAMBLE_SIZE).is_none());
            assert_eq!(upload.headers["authorization"], "bearer secret");
            assert_eq!(CACHE, info.cache.as_str());
            assert_eq!(nar.path().to_str().unwrap(), info.store_path);
            assert_eq!(Hash::sha256_from_bytes(nar.nar()), info.nar_hash);
            assert_eq!(nar.nar().len(), info.nar_size);
            assert_eq!(references[&hash], info.references);
        }
    })
    .await;
}

/// A failed upload fails only that path, and is attempted once.
#[tokio::test]
async fn test_push_failure_is_per_path() {
    with_store("push::tests::test_push_failure_is_per_path", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond_json(
            Method::PUT,
            UPLOAD_PATH,
            500,
            &json!({"code": 500, "error": "InternalServerError", "message": "boom"}),
        );
        respond_uploaded(&fake);

        let infos = path_infos(&store, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]).await;
        let pusher = pusher(store.clone(), &fake, 1);
        for info in infos {
            pusher.queue(info).await.unwrap();
        }
        let results = pusher.wait().await;

        let uploaded = uploaded_hashes(&fake);
        assert_eq!(3, uploaded.len());
        assert_eq!(3, uploaded.iter().collect::<HashSet<_>>().len());

        assert_eq!(2, results.uploaded);
        assert_eq!(1, results.failed.len(), "{:?}", results.failed);
        let (path, err) = results.failed.into_iter().next().unwrap();
        assert_eq!(uploaded[0], path.to_hash());
        assert!(err.to_string().contains("boom"), "{err}");
    })
    .await;
}

/// A path that fails and is then uploaded is not reported as failed.
#[tokio::test]
async fn test_push_success_clears_earlier_failure() {
    with_store(
        "push::tests::test_push_success_clears_earlier_failure",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            fake.respond(Method::PUT, UPLOAD_PATH, 500, "boom");
            respond_uploaded(&fake);

            let pusher = pusher(store.clone(), &fake, 1);
            for info in path_infos(&store, &[&NO_DEPS, &NO_DEPS]).await {
                pusher.queue(info).await.unwrap();
            }
            let results = pusher.wait().await;

            assert_eq!(2, uploaded_hashes(&fake).len());
            assert_eq!(1, results.uploaded);
            assert!(results.failed.is_empty(), "{:?}", results.failed);
        },
    )
    .await;
}

/// A path is in flight from when it is queued until its upload ends.
#[tokio::test]
async fn test_push_in_flight() {
    with_store("push::tests::test_push_in_flight", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_uploaded(&fake);
        fake.hold();

        let pusher = pusher(store.clone(), &fake, 1);
        for info in path_infos(&store, &[&NO_DEPS]).await {
            pusher.queue(info).await.unwrap();
        }
        fake.wait_in_flight(1).await;
        assert_eq!(
            HashSet::from([hash_of(&NO_DEPS)]),
            pusher.state.lock().await.in_flight
        );

        fake.release();
        eventually("the upload to end", || {
            pusher
                .state
                .try_lock()
                .is_ok_and(|s| s.in_flight.is_empty())
        })
        .await;
        pusher.wait().await.into_result().unwrap();
    })
    .await;
}

/// A path that cannot be queued is not left in flight.
#[tokio::test]
async fn test_push_queue_failure_is_not_in_flight() {
    with_store(
        "push::tests::test_push_queue_failure_is_not_in_flight",
        async {
            let store = store();
            let fake = FakeServer::start().await;

            // Without workers, nothing receives the jobs.
            let pusher = pusher(store.clone(), &fake, 0);
            for info in path_infos(&store, &[&NO_DEPS]).await {
                pusher.queue(info).await.unwrap_err();
            }

            assert!(pusher.state.lock().await.in_flight.is_empty());
        },
    )
    .await;
}

#[tokio::test]
async fn test_push_concurrency() {
    with_store("push::tests::test_push_concurrency", async {
        let store = store();

        for num_workers in [1, 2] {
            let fake = FakeServer::start().await;
            respond_uploaded(&fake);
            fake.hold();

            let infos = path_infos(&store, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]).await;
            let pusher = pusher(store.clone(), &fake, num_workers);
            for info in infos {
                pusher.queue(info).await.unwrap();
            }

            fake.wait_in_flight(num_workers).await;
            fake.release();
            let results = pusher.wait().await;

            assert_eq!(3, results.uploaded);
            assert_eq!(num_workers, fake.max_in_flight());
        }
    })
    .await;
}

#[tokio::test]
async fn test_push_nothing() {
    with_store("push::tests::test_push_nothing", async {
        let store = store();
        let fake = FakeServer::start().await;

        let results = pusher(store.clone(), &fake, 2).wait().await;

        assert_eq!(0, results.uploaded);
        assert!(results.failed.is_empty());
        assert!(fake.requests().is_empty());
    })
    .await;
}

/// Deduplicated uploads and success responses without a result body both count as pushed.
#[tokio::test]
async fn test_push_result_kinds() {
    with_store("push::tests::test_push_result_kinds", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond_json(
            Method::PUT,
            UPLOAD_PATH,
            200,
            &UploadPathResult {
                kind: UploadPathResultKind::Deduplicated,
                file_size: None,
                frac_deduplicated: None,
            },
        );
        fake.respond(Method::PUT, UPLOAD_PATH, 200, "");

        let infos = path_infos(&store, &[&WITH_DEPS_B, &WITH_DEPS_C]).await;
        let pusher = pusher(store.clone(), &fake, 1);
        for info in infos {
            pusher.queue(info).await.unwrap();
        }

        let results = pusher.wait().await;
        assert_eq!(2, results.uploaded);
        assert!(results.failed.is_empty(), "{:?}", results.failed);
        assert_eq!(2, uploaded_hashes(&fake).len());
    })
    .await;
}

#[tokio::test]
async fn test_push_force_preamble() {
    with_store("push::tests::test_push_force_preamble", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_uploaded(&fake);

        let pusher = Pusher::new(
            store.clone(),
            api(fake.url(), None),
            cache_name(),
            CacheConfig::blank(),
            hidden_progress(),
            PushConfig {
                num_workers: 1,
                force_preamble: true,
            },
        );
        let info = store
            .query_path_info(path_of(&store, &NO_DEPS))
            .await
            .unwrap();
        pusher.queue(info).await.unwrap();
        pusher.wait().await.into_result().unwrap();

        let uploads = requests_to(&fake, Method::PUT, UPLOAD_PATH);
        assert_eq!(1, uploads.len());
        let upload = &uploads[0];
        assert!(upload.headers.get(ATTIC_NAR_INFO).is_none());

        let preamble_size: usize = upload.headers[ATTIC_NAR_INFO_PREAMBLE_SIZE]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let (preamble, nar) = upload.body.split_at(preamble_size);
        let info: UploadPathNarInfo = serde_json::from_slice(preamble).unwrap();
        assert_eq!(hash_of(&NO_DEPS), info.store_path_hash);
        assert_eq!(NO_DEPS.nar(), nar);
    })
    .await;
}

fn session(store: Arc<NixStore>, fake: &FakeServer, no_closure: bool) -> PushSession {
    session_with(store, fake, no_closure, false)
}

fn session_with(
    store: Arc<NixStore>,
    fake: &FakeServer,
    no_closure: bool,
    keep_going: bool,
) -> PushSession {
    pusher(store.clone(), fake, 2).into_push_session(PushSessionConfig {
        no_closure,
        include_outputs: false,
        include_derivers: false,
        ignore_upstream_cache_filter: false,
        keep_going,
    })
}

#[tokio::test]
async fn test_session() {
    with_store("push::tests::test_session", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
        respond_uploaded(&fake);

        let session = session(store.clone(), &fake, false);
        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_A)])
            .unwrap();
        let results = session.wait().await.unwrap();

        assert_eq!(3, results.uploaded);
        assert!(results.failed.is_empty(), "{:?}", results.failed);
        let uploaded: HashSet<_> = uploaded_hashes(&fake).into_iter().collect();
        let closure: HashSet<_> = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]
            .into_iter()
            .map(hash_of)
            .collect();
        assert_eq!(closure, uploaded);
    })
    .await;
}

/// Paths queued in an earlier batch are neither planned nor uploaded again.
#[tokio::test]
async fn test_session_dedup_across_batches() {
    with_store("push::tests::test_session_dedup_across_batches", async {
        let store = store();
        let fake = FakeServer::start().await;
        // The server keeps reporting everything as missing.
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
        respond_uploaded(&fake);

        let session = session(store.clone(), &fake, false);

        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_B)])
            .unwrap();
        session.flush().unwrap();
        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_B)])
            .unwrap();
        session.flush().unwrap();
        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_A)])
            .unwrap();
        session.wait().await.unwrap();

        let uploaded = uploaded_hashes(&fake);
        assert_eq!(3, uploaded.len(), "{uploaded:?}");
        assert_eq!(3, uploaded.iter().collect::<HashSet<_>>().len());

        // B's batch asks about B and C; the repeated B is dropped before planning;
        // A's batch asks about its whole closure, but only A is uploaded.
        let queried = queried_hashes(&fake);
        assert_eq!(
            HashSet::from([hash_of(&WITH_DEPS_B), hash_of(&WITH_DEPS_C)]),
            queried[0]
        );
        assert_eq!(2, queried.len(), "{queried:?}");
    })
    .await;
}

#[tokio::test]
#[ignore = "a path whose upload failed is never retried within the same push session"]
async fn test_session_retries_failed_path() {
    with_store("push::tests::test_session_retries_failed_path", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::PUT, UPLOAD_PATH, 500, "boom");
        respond_uploaded(&fake);

        let session = session(store.clone(), &fake, true);
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        session.flush().unwrap();
        eventually("the first upload", || uploaded_hashes(&fake).len() == 1).await;

        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        let results = session.wait().await.unwrap();

        assert_eq!(2, uploaded_hashes(&fake).len());
        assert_eq!(1, results.uploaded);
        assert!(results.failed.is_empty(), "{:?}", results.failed);
    })
    .await;
}

#[tokio::test]
async fn test_session_reports_server_error() {
    with_store("push::tests::test_session_reports_server_error", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond_json(
            Method::POST,
            MISSING_PATHS,
            500,
            &json!({"code": 500, "error": "InternalServerError", "message": "boom"}),
        );

        let session = session(store.clone(), &fake, true);
        let failure = session.failure_receiver();
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        eventually("the session failure", || failure.borrow().is_some()).await;
        let message = failure.borrow().clone().unwrap();
        assert!(message.contains("boom"), "{message}");

        // Sending to the dead worker reports its error, without consuming it.
        let err = session
            .queue_many(vec![path_of(&store, &NO_DEPS)])
            .unwrap_err();
        assert!(format!("{err:#}").contains("boom"), "{err:#}");
        let err = session.flush().unwrap_err();
        assert!(format!("{err:#}").contains("boom"), "{err:#}");

        let err = session.wait().await.unwrap_err();
        assert!(format!("{err:#}").contains("boom"), "{err:#}");
    })
    .await;
}

/// With `keep_going`, a queued root that is not valid is skipped and the
/// rest of its batch is still pushed.
#[tokio::test]
async fn test_session_keep_going_skips_invalid_root() {
    with_store(
        "push::tests::test_session_keep_going_skips_invalid_root",
        async {
            let store = store();
            let absent = store.parse_store_path(ABSENT_PATH).unwrap();

            for no_closure in [false, true] {
                let fake = FakeServer::start().await;
                respond_missing(&fake, &[&NO_DEPS]);
                respond_uploaded(&fake);

                let session = session_with(store.clone(), &fake, no_closure, true);
                session
                    .queue_many(vec![absent.clone(), path_of(&store, &NO_DEPS)])
                    .unwrap();
                let results = session.wait().await.unwrap();

                assert_eq!(1, results.uploaded, "no_closure {no_closure}");
                assert!(results.failed.is_empty(), "{:?}", results.failed);
                assert_eq!(vec![hash_of(&NO_DEPS)], uploaded_hashes(&fake));
            }
        },
    )
    .await;
}

/// Without `keep_going`, a queued root that is not valid ends the session.
#[tokio::test]
async fn test_session_invalid_root_is_fatal() {
    with_store("push::tests::test_session_invalid_root_is_fatal", async {
        let store = store();
        let fake = FakeServer::start().await;

        let session = session(store.clone(), &fake, false);
        session
            .queue_many(vec![store.parse_store_path(ABSENT_PATH).unwrap()])
            .unwrap();
        let err = session.wait().await.unwrap_err();

        assert!(
            matches!(
                err.root_cause().downcast_ref::<AtticError>(),
                Some(AtticError::CxxError { .. })
            ),
            "{err:?}"
        );
        assert!(fake.requests().is_empty());
    })
    .await;
}

/// `keep_going` only skips invalid roots: a server error still ends the
/// session.
#[tokio::test]
async fn test_session_keep_going_server_error_is_fatal() {
    with_store(
        "push::tests::test_session_keep_going_server_error_is_fatal",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            fake.respond_json(
                Method::POST,
                MISSING_PATHS,
                500,
                &json!({"code": 500, "error": "InternalServerError", "message": "boom"}),
            );

            let session = session_with(store.clone(), &fake, true, true);
            let failure = session.failure_receiver();
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            eventually("the session failure", || failure.borrow().is_some()).await;

            let err = session.wait().await.unwrap_err();
            assert!(format!("{err:#}").contains("boom"), "{err:#}");
        },
    )
    .await;
}

#[tokio::test]
async fn test_session_nothing() {
    with_store("push::tests::test_session_nothing", async {
        let store = store();
        let fake = FakeServer::start().await;

        let results = session(store.clone(), &fake, false).wait().await.unwrap();

        assert_eq!(0, results.uploaded);
        assert!(results.failed.is_empty());
        assert!(fake.requests().is_empty());
    })
    .await;
}

/// The client's push and the real server agree: after a push, nothing in the
/// closure is missing and the narinfo is served.
#[tokio::test]
async fn test_push_to_real_server() {
    with_store("push::tests::test_push_to_real_server", async {
        let store = store();
        let server = TestServer::new().await;
        let url = server.spawn_tcp().await;
        let token = server.admin_token();
        let api = api(&url, Some(&token));
        let cache = cache_name();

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
        let cache_config = api.get_cache_config(&cache).await.unwrap();

        let pusher = Pusher::new(
            store.clone(),
            api.clone(),
            cache.clone(),
            cache_config,
            hidden_progress(),
            PushConfig {
                num_workers: 2,
                force_preamble: false,
            },
        );
        let plan = pusher
            .plan(
                vec![path_of(&store, &WITH_DEPS_A)],
                false,
                false,
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(3, plan.store_path_map.len());
        for (_, info) in plan.store_path_map {
            pusher.queue(info).await.unwrap();
        }
        pusher.wait().await.into_result().unwrap();

        let closure: Vec<_> = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]
            .into_iter()
            .map(hash_of)
            .collect();
        let missing = api.get_missing_paths(&cache, closure).await.unwrap();
        assert!(missing.missing_paths.is_empty(), "{missing:?}");

        let res = reqwest::Client::new()
            .get(format!("{url}{CACHE}/{}.narinfo", hash_of(&WITH_DEPS_A)))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(200, res.status().as_u16());
        let narinfo = res.text().await.unwrap();
        let nar_hash = Hash::sha256_from_bytes(WITH_DEPS_A.nar()).to_typed_base16();
        assert!(
            narinfo.contains(&format!("StorePath: {}\n", WITH_DEPS_A.path().display())),
            "{narinfo}"
        );
        assert!(
            narinfo.contains(&format!("NarHash: {nar_hash}\n")),
            "{narinfo}"
        );
        assert!(
            narinfo.contains(&format!("NarSize: {}\n", WITH_DEPS_A.nar().len())),
            "{narinfo}"
        );
        let reference = WITH_DEPS_B.path().file_name().unwrap().to_str().unwrap();
        assert!(
            narinfo.contains(&format!("References: {reference}\n")),
            "{narinfo}"
        );
    })
    .await;
}
