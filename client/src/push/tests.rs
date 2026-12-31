use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use futures::stream::{self, StreamExt};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget};
use serde_json::json;

use super::*;
use crate::api::ApiError;
use crate::config::{ServerConfig, ServerTokenConfig};
use crate::testing::child::{is_child, run_child};
use crate::testing::store::{with_store, with_store_blocking};
use crate::testing::{FakeServer, Fault, RecordedRequest};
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

/// The environment variable with the root of a child's scratch store.
const SCRATCH_ROOT: &str = "ATTICUS_TEST_SCRATCH_ROOT";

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

/// The configuration of a push that tries everything once.
fn push_config(num_workers: usize) -> PushConfig {
    PushConfig {
        num_workers,
        force_preamble: false,
        retry: RetryPolicy {
            tries: 1,
            first_wait: Duration::from_millis(1),
        },
        wait_for_server: false,
    }
}

fn pusher(store: Arc<NixStore>, fake: &FakeServer, num_workers: usize) -> Pusher {
    pusher_with(store, fake, push_config(num_workers))
}

/// A pusher that tries `tries` times, a few milliseconds apart.
fn retrying_pusher(
    store: Arc<NixStore>,
    fake: &FakeServer,
    num_workers: usize,
    tries: u32,
) -> Pusher {
    let mut config = push_config(num_workers);
    config.retry.tries = tries;
    pusher_with(store, fake, config)
}

fn pusher_with(store: Arc<NixStore>, fake: &FakeServer, config: PushConfig) -> Pusher {
    Pusher::new(
        store,
        api(fake.url(), Some("secret")),
        cache_name(),
        CacheConfig::blank(),
        hidden_progress(),
        config,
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

    let progress = NarStreamProgress::new(stream::iter(items), bar.clone());
    let failed = progress.failed.clone();
    let out: Vec<_> = progress.collect().await;

    assert!(matches!(&out[0], Ok(v) if v == &[1, 2, 3]));
    assert!(matches!(&out[1], Err(AtticError::CxxError { exception }) if exception == "boom"));
    assert!(matches!(&out[2], Ok(v) if v == &[4]));
    assert_eq!(3, out.len());
    assert_eq!(4, bar.position());
    assert!(failed.load(Ordering::Relaxed));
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
            Some(ApiError::Structured(_, e)) => {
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
        let (path, FailedUpload { error: err, .. }) = results.failed.into_iter().next().unwrap();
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
            pusher.uploader.state.lock().await.in_flight
        );

        fake.release();
        eventually("the upload to end", || {
            pusher
                .uploader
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

            assert!(pusher.uploader.state.lock().await.in_flight.is_empty());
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

        let pusher = pusher_with(
            store.clone(),
            &fake,
            PushConfig {
                force_preamble: true,
                ..push_config(1)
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
    session_of(pusher(store, fake, 2), no_closure, keep_going)
}

fn session_of(pusher: Pusher, no_closure: bool, keep_going: bool) -> PushSession {
    pusher.into_push_session(PushSessionConfig {
        no_closure,
        include_outputs: false,
        include_derivers: false,
        ignore_upstream_cache_filter: false,
        keep_going,
    })
}

const SHORT_WAIT: Duration = Duration::from_millis(1);

/// A wait that only a finishing session ends within a test.
const LONG_WAIT: Duration = Duration::from_secs(3600);

/// A session that waits for the server, which has already answered it once,
/// and its uploader.
fn waiting_session(
    store: &Arc<NixStore>,
    fake: &FakeServer,
    num_workers: usize,
    tries: u32,
    first_wait: Duration,
) -> (PushSession, Uploader) {
    let mut config = push_config(num_workers);
    config.retry = RetryPolicy { tries, first_wait };
    config.wait_for_server = true;
    let pusher = pusher_with(store.clone(), fake, config);
    let uploader = pusher.uploader.clone();
    uploader.state.try_lock().unwrap().contacted = true;
    let session = pusher.into_push_session(PushSessionConfig {
        no_closure: true,
        include_outputs: false,
        include_derivers: false,
        ignore_upstream_cache_filter: false,
        keep_going: true,
    });
    (session, uploader)
}

/// The error of a request that failed twice at `step`.
fn gave_up(step: Step) -> GaveUp {
    GaveUp {
        cause: "boom".to_string(),
        tries: 2,
        step,
        new_uploads: 0,
    }
}

/// Polls until `n` requests of `uploader` are waiting for their next try.
async fn wait_for_waits(uploader: &Uploader, n: usize) {
    // Only a waiting request listens for the end of the waits.
    eventually("the waits", || uploader.finishing.receiver_count() == n).await;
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

/// Paths of an earlier batch that are still uploading are not uploaded again.
#[tokio::test]
async fn test_session_dedup_across_batches() {
    with_store("push::tests::test_session_dedup_across_batches", async {
        let store = store();
        let fake = FakeServer::start().await;
        // The server keeps reporting everything as missing.
        respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
        respond_uploaded(&fake);
        fake.hold_route(Method::PUT, UPLOAD_PATH);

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
        session.flush().unwrap();
        eventually("the questions", || queried_hashes(&fake).len() == 3).await;
        fake.release();
        session.wait().await.unwrap();

        let uploaded = uploaded_hashes(&fake);
        assert_eq!(3, uploaded.len(), "{uploaded:?}");
        assert_eq!(3, uploaded.iter().collect::<HashSet<_>>().len());

        // B's batches ask about B and C. A's asks about its whole closure, but only
        // A is uploaded.
        let queried = queried_hashes(&fake);
        assert_eq!(
            HashSet::from([hash_of(&WITH_DEPS_B), hash_of(&WITH_DEPS_C)]),
            queried[0]
        );
        assert_eq!(3, queried.len(), "{queried:?}");
    })
    .await;
}

/// Queues `nar` as a batch of its own.
fn queue_batch(session: &PushSession, store: &NixStore, nar: &TestNar) {
    session.queue_many(vec![path_of(store, nar)]).unwrap();
    session.flush().unwrap();
}

/// Polls until `check` holds for the state of `uploader`.
async fn wait_for_state(uploader: &Uploader, what: &str, check: impl Fn(&PusherState) -> bool) {
    eventually(what, || uploader.state.try_lock().is_ok_and(|s| check(&s))).await;
}

/// A path that the server had and has since collected is uploaded again by a
/// later batch, both as a root and as a dependency of a new root.
#[tokio::test]
async fn test_session_uploads_collected_path_again() {
    with_store(
        "push::tests::test_session_uploads_collected_path_again",
        async {
            let store = store();

            for (root, missing) in [
                (&WITH_DEPS_C, vec![&WITH_DEPS_C]),
                (&WITH_DEPS_A, vec![&WITH_DEPS_A, &WITH_DEPS_C]),
            ] {
                let fake = FakeServer::start().await;
                respond_missing(&fake, &[&WITH_DEPS_B, &WITH_DEPS_C]);
                respond_missing(&fake, &missing);
                respond_uploaded(&fake);

                let pusher = pusher(store.clone(), &fake, 2);
                let uploader = pusher.uploader.clone();
                let session = session_of(pusher, false, false);
                queue_batch(&session, &store, &WITH_DEPS_B);
                wait_for_state(&uploader, "the first batch", |s| s.results.uploaded == 2).await;

                queue_batch(&session, &store, root);
                let results = session.wait().await.unwrap();

                let uploaded = uploaded_hashes(&fake);
                assert_eq!(2 + missing.len(), uploaded.len());
                assert_eq!(
                    missing.into_iter().map(hash_of).collect::<HashSet<_>>(),
                    uploaded[2..].iter().cloned().collect(),
                );
                assert_eq!(uploaded.len(), results.uploaded);
            }
        },
    )
    .await;
}

/// A root that is still uploading is not uploaded twice, but its closure is
/// checked for dependencies that the server has collected.
#[tokio::test]
async fn test_session_root_in_flight_with_collected_dependency() {
    with_store(
        "push::tests::test_session_root_in_flight_with_collected_dependency",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&WITH_DEPS_B]);
            respond_missing(&fake, &[&WITH_DEPS_B, &WITH_DEPS_C]);
            respond_uploaded(&fake);
            fake.hold_route(Method::PUT, UPLOAD_PATH);

            let session = session(store.clone(), &fake, false);
            queue_batch(&session, &store, &WITH_DEPS_B);
            eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;
            queue_batch(&session, &store, &WITH_DEPS_B);
            eventually("the dependency", || uploaded_hashes(&fake).len() == 2).await;
            fake.release();
            session.wait().await.unwrap();

            assert_eq!(
                vec![hash_of(&WITH_DEPS_B), hash_of(&WITH_DEPS_C)],
                uploaded_hashes(&fake)
            );
        },
    )
    .await;
}

/// A path whose upload ends while the server is being asked is not uploaded
/// again, even though the answer says that it is missing.
#[tokio::test]
async fn test_session_upload_ends_while_planning() {
    with_store(
        "push::tests::test_session_upload_ends_while_planning",
        async {
            let store = store();

            for works in [true, false] {
                let fake = FakeServer::start().await;
                respond_missing(&fake, &[&WITH_DEPS_C]);
                respond_missing(&fake, &[&WITH_DEPS_B, &WITH_DEPS_C]);
                if !works {
                    fake.respond(Method::PUT, UPLOAD_PATH, 400, "boom");
                }
                respond_uploaded(&fake);
                fake.hold_route(Method::PUT, UPLOAD_PATH);

                let pusher = pusher(store.clone(), &fake, 2);
                let uploader = pusher.uploader.clone();
                let session = session_of(pusher, false, false);
                queue_batch(&session, &store, &WITH_DEPS_C);
                eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;

                fake.hold();
                queue_batch(&session, &store, &WITH_DEPS_B);
                eventually("the question", || queried_hashes(&fake).len() == 2).await;
                fake.hold_route(Method::POST, MISSING_PATHS);
                wait_for_state(&uploader, "the end of the upload", |s| {
                    s.in_flight.is_empty()
                })
                .await;
                fake.release();
                let results = session.wait().await.unwrap();

                assert_eq!(
                    vec![hash_of(&WITH_DEPS_C), hash_of(&WITH_DEPS_B)],
                    uploaded_hashes(&fake)
                );
                assert_eq!(1 + usize::from(works), results.uploaded);
                assert_eq!(usize::from(!works), results.failed.len());
            }
        },
    )
    .await;
}

/// A path that failed for good is neither planned again as a root nor uploaded
/// again as a dependency.
#[tokio::test]
async fn test_session_failed_dependency() {
    with_store("push::tests::test_session_failed_dependency", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&WITH_DEPS_B, &WITH_DEPS_C]);
        fake.respond(Method::PUT, UPLOAD_PATH, 400, "boom");
        respond_uploaded(&fake);

        let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
        let uploader = pusher.uploader.clone();
        let session = session_of(pusher, false, false);
        queue_batch(&session, &store, &WITH_DEPS_C);
        wait_for_state(&uploader, "the failure", |s| s.results.failed.len() == 1).await;
        queue_batch(&session, &store, &WITH_DEPS_C);
        queue_batch(&session, &store, &WITH_DEPS_B);
        let results = session.wait().await.unwrap();

        assert_eq!(
            vec![hash_of(&WITH_DEPS_C), hash_of(&WITH_DEPS_B)],
            uploaded_hashes(&fake)
        );
        assert_eq!(1, results.uploaded);
        assert_eq!(1, results.failed.len());
        assert_eq!(2, queried_hashes(&fake).len());
    })
    .await;
}

/// A path that the server always reports missing is uploaded once per batch
/// that includes it, which costs one question.
#[tokio::test]
async fn test_session_path_always_missing() {
    with_store("push::tests::test_session_path_always_missing", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        respond_uploaded(&fake);

        let pusher = pusher(store.clone(), &fake, 1);
        let uploader = pusher.uploader.clone();
        let session = session_of(pusher, false, false);
        for batch in 1..=3 {
            queue_batch(&session, &store, &NO_DEPS);
            wait_for_state(&uploader, "the batch", |s| s.results.uploaded == batch).await;
            // Batches without paths.
            session.flush().unwrap();
            session.flush().unwrap();
        }
        session.wait().await.unwrap();

        assert_eq!(3, uploaded_hashes(&fake).len());
        assert_eq!(3, queried_hashes(&fake).len());
    })
    .await;
}

/// A path whose upload failed on all its tries is uploaded by a later batch that
/// includes it. One that failed for good is not, nor with retrying turned off.
#[tokio::test]
async fn test_session_retries_failed_path() {
    with_store("push::tests::test_session_retries_failed_path", async {
        let store = store();

        for (status, tries, uploads, retried) in [(500, 1, 1, 0), (500, 2, 2, 1), (400, 2, 1, 0)] {
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&NO_DEPS]);
            for _ in 0..uploads {
                fake.respond(Method::PUT, UPLOAD_PATH, status, "boom");
            }
            respond_uploaded(&fake);

            let (session, uploader) = waiting_session(&store, &fake, 1, tries, SHORT_WAIT);
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            eventually("the failure", || {
                let state = uploader.state.try_lock();
                state.is_ok_and(|s| s.results.failed.len() == 1)
            })
            .await;

            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            let results = session.wait().await.unwrap();

            assert_eq!(uploads + retried, uploaded_hashes(&fake).len());
            assert_eq!(retried, results.uploaded);
            assert_eq!(1 - retried, results.failed.len());
        }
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

/// A session that waits for the server still ends if the first question
/// fails.
#[tokio::test]
async fn test_session_first_contact_is_fatal() {
    with_store("push::tests::test_session_first_contact_is_fatal", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond_json(
            Method::POST,
            MISSING_PATHS,
            500,
            &json!({"code": 500, "error": "InternalServerError", "message": "boom"}),
        );

        let (session, uploader) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);
        uploader.state.lock().await.contacted = false;
        let failure = session.failure_receiver();
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        eventually("the session failure", || failure.borrow().is_some()).await;

        let err = session.wait().await.unwrap_err();
        assert!(format!("{err:#}").contains("boom"), "{err:#}");
        assert_eq!(1, fake.requests().len());
    })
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
            push_config(2),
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

/// Pushes `nars` with one worker and up to `tries` tries, in order.
async fn push_retrying(
    store: &Arc<NixStore>,
    fake: &FakeServer,
    tries: u32,
    nars: &[&TestNar],
) -> PushResults {
    let pusher = retrying_pusher(store.clone(), fake, 1, tries);
    for info in path_infos(store, nars).await {
        pusher.queue(info).await.unwrap();
    }
    pusher.wait().await
}

/// A temporary failure is retried after asking whether the path is still
/// missing, and the second upload is complete.
#[tokio::test]
async fn test_retry() {
    with_store("push::tests::test_retry", async {
        let store = store();

        for fault in [None, Some(Fault::DropRequest), Some(Fault::DropReply)] {
            for force_preamble in [false, true] {
                let fake = FakeServer::start().await;
                respond_missing(&fake, &[&WITH_DEPS_A]);
                match fault {
                    None => fake.respond(Method::PUT, UPLOAD_PATH, 503, "busy"),
                    Some(fault) => fake.fail(Method::PUT, UPLOAD_PATH, fault),
                }
                respond_uploaded(&fake);

                let mut config = push_config(1);
                config.force_preamble = force_preamble;
                config.retry.tries = 2;
                let pusher = pusher_with(store.clone(), &fake, config);
                for info in path_infos(&store, &[&WITH_DEPS_A]).await {
                    pusher.queue(info).await.unwrap();
                }
                let results = pusher.wait().await;

                let case = format!("{fault:?}, preamble {force_preamble}");
                assert_eq!(1, results.uploaded, "{case}");
                results.into_result().unwrap();
                assert_eq!(
                    vec![HashSet::from([hash_of(&WITH_DEPS_A)])],
                    queried_hashes(&fake),
                    "{case}"
                );

                let uploads = requests_to(&fake, Method::PUT, UPLOAD_PATH);
                assert_eq!(2, uploads.len(), "{case}");
                let retried = &uploads[1];
                let preamble = match retried.headers.get(ATTIC_NAR_INFO_PREAMBLE_SIZE) {
                    Some(size) => size.to_str().unwrap().parse().unwrap(),
                    None => 0,
                };
                assert_eq!(force_preamble, preamble > 0, "{case}");
                assert!(retried.body[preamble..] == *WITH_DEPS_A.nar(), "{case}");
            }
        }
    })
    .await;
}

/// When only the reply was lost, the NAR is not sent again.
#[tokio::test]
async fn test_retry_finds_path_on_server() {
    with_store("push::tests::test_retry_finds_path_on_server", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.fail(Method::PUT, UPLOAD_PATH, Fault::DropReply);
        respond_missing(&fake, &[]);

        let results = push_retrying(&store, &fake, 3, &[&NO_DEPS]).await;

        assert_eq!(1, results.uploaded);
        assert!(results.failed.is_empty(), "{:?}", results.failed);
        assert_eq!(1, uploaded_hashes(&fake).len());
    })
    .await;
}

/// A rejected upload is sent once, and its error is shown in full.
#[tokio::test]
async fn test_no_retry_of_permanent_error() {
    with_store("push::tests::test_no_retry_of_permanent_error", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::PUT, UPLOAD_PATH, 400, "bad hash");

        let results = push_retrying(&store, &fake, 3, &[&NO_DEPS]).await;

        assert_eq!(1, fake.requests().len());
        let err = results.into_result().unwrap_err();
        assert_eq!("1 of 1 paths were not pushed", err.to_string());
        assert_eq!(
            format!(
                "{}: HTTP 400 Bad Request: bad hash",
                NO_DEPS.path().display()
            ),
            err.root_cause().to_string()
        );
    })
    .await;
}

/// A path that can't be read fails at once, although the HTTP client reports
/// it like a network error.
#[tokio::test]
async fn test_no_retry_of_local_error() {
    with_store("push::tests::test_no_retry_of_local_error", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        respond_uploaded(&fake);

        let mut info = path_infos(&store, &[&NO_DEPS]).await.remove(0);
        info.path = store.parse_store_path(ABSENT_PATH).unwrap();
        let pusher = retrying_pusher(store.clone(), &fake, 1, 3);
        pusher.queue(info).await.unwrap();
        let mut results = pusher.wait().await;

        assert_eq!(1, results.failed.len());
        let (_, failure) = results.failed.drain().next().unwrap();
        assert!(!failure.error.is::<GaveUp>(), "{:?}", failure.error);
        assert!(failure.error.is::<reqwest::Error>(), "{:?}", failure.error);
        assert!(queried_hashes(&fake).is_empty());
    })
    .await;
}

/// When the question fails on the last try, paths not started are not tried.
#[tokio::test]
async fn test_stops_when_server_does_not_answer() {
    with_store(
        "push::tests::test_stops_when_server_does_not_answer",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            fake.respond(Method::PUT, UPLOAD_PATH, 502, "<html>a page</html>");
            fake.respond(Method::POST, MISSING_PATHS, 502, "<html>a page</html>");

            let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];
            let results = push_retrying(&store, &fake, 3, &nars).await;

            assert_eq!(1, uploaded_hashes(&fake).len());
            assert_eq!(2, queried_hashes(&fake).len());
            assert_eq!(1, results.failed.len());
            assert_eq!(2, results.not_tried);
            let err = results.into_result().unwrap_err();
            assert_eq!("3 of 3 paths were not pushed", err.to_string());
            assert_eq!(
                format!(
                    "{}: HTTP 502 Bad Gateway (gave up after 3 tries)",
                    WITH_DEPS_A.path().display()
                ),
                err.root_cause().to_string()
            );
        },
    )
    .await;
}

/// When the server answers but uploads fail, each further path gets one try,
/// until one is uploaded.
#[tokio::test]
async fn test_one_try_while_uploads_fail() {
    with_store("push::tests::test_one_try_while_uploads_fail", async {
        let store = store();
        let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C, &NO_DEPS];
        let hashes = nars.map(hash_of);
        let fake = FakeServer::start().await;
        respond_missing(&fake, &nars);
        // A fails twice, B once; C succeeds; NO_DEPS fails, then succeeds.
        for _ in 0..3 {
            fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");
        }
        respond_uploaded(&fake);
        fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");
        respond_uploaded(&fake);

        let results = push_retrying(&store, &fake, 2, &nars).await;

        let [a, b, c, d] = hashes;
        assert_eq!(
            vec![a.clone(), a, b, c, d.clone(), d],
            uploaded_hashes(&fake)
        );
        assert_eq!(2, results.uploaded);
        assert_eq!(2, results.failed.len());
        let err = results.into_result().unwrap_err();
        assert_eq!("2 of 4 paths were not pushed", err.to_string());
        // The earliest failure, of the path that had both tries.
        assert_eq!(
            format!(
                "{}: HTTP 500 Internal Server Error (gave up after 2 tries)",
                WITH_DEPS_A.path().display()
            ),
            err.root_cause().to_string()
        );
    })
    .await;
}

/// A NAR the server already had doesn't show that it can store new ones.
#[tokio::test]
async fn test_deduplicated_upload_keeps_one_try() {
    with_store(
        "push::tests::test_deduplicated_upload_keeps_one_try",
        async {
            let store = store();
            let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];
            let fake = FakeServer::start().await;
            respond_missing(&fake, &nars);
            // A fails twice, B is deduplicated, C fails.
            for _ in 0..2 {
                fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");
            }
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
            fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");

            let results = push_retrying(&store, &fake, 2, &nars).await;

            let [a, b, c] = nars.map(hash_of);
            assert_eq!(vec![a.clone(), a, b, c], uploaded_hashes(&fake));
            assert_eq!(1, results.uploaded);
            assert_eq!(2, results.failed.len());
        },
    )
    .await;
}

/// A path found on the server doesn't show that uploads work, so it doesn't
/// keep the push from stopping.
#[tokio::test]
async fn test_path_found_on_server_does_not_prevent_stop() {
    with_store(
        "push::tests::test_path_found_on_server_does_not_prevent_stop",
        async {
            let store = store();
            let nars = [&WITH_DEPS_B, &WITH_DEPS_C];
            let fake = FakeServer::start().await;
            fake.respond(Method::PUT, UPLOAD_PATH, 502, "a page");
            // One path is found, whichever asks first; the other is not, and
            // its next question fails.
            respond_missing(&fake, &[]);
            respond_missing(&fake, &nars);
            fake.respond(Method::POST, MISSING_PATHS, 502, "a page");

            let pusher = retrying_pusher(store.clone(), &fake, 2, 3);
            let state = pusher.uploader.state.clone();
            fake.hold_route(Method::POST, MISSING_PATHS);
            for info in path_infos(&store, &nars).await {
                pusher.queue(info).await.unwrap();
            }
            eventually("both questions", || queried_hashes(&fake).len() == 2).await;

            // The second upload of the missing path waits for the found one.
            fake.hold_route(Method::PUT, UPLOAD_PATH);
            eventually("the found path", || {
                state.try_lock().is_ok_and(|s| s.results.uploaded == 1)
            })
            .await;
            fake.release();

            let results = pusher.wait().await;
            assert_eq!(1, results.failed.len());
            assert!(state.lock().await.rules.stopped().is_some());
        },
    )
    .await;
}

/// Without a queue, a path that fails on all its tries costs the next one
/// nothing.
#[tokio::test]
async fn test_session_lone_failure_does_not_limit_next_path() {
    with_store(
        "push::tests::test_session_lone_failure_does_not_limit_next_path",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&WITH_DEPS_C, &NO_DEPS]);
            for _ in 0..3 {
                fake.respond(Method::PUT, UPLOAD_PATH, 500, "boom");
            }
            respond_uploaded(&fake);

            let pusher = retrying_pusher(store.clone(), &fake, 2, 2);
            let state = pusher.uploader.state.clone();
            let session = pusher.into_push_session(PushSessionConfig {
                no_closure: true,
                include_outputs: false,
                include_derivers: false,
                ignore_upstream_cache_filter: false,
                keep_going: false,
            });
            session
                .queue_many(vec![path_of(&store, &WITH_DEPS_C)])
                .unwrap();
            session.flush().unwrap();
            eventually("the first path to fail", || {
                state.try_lock().is_ok_and(|s| s.results.failed.len() == 1)
            })
            .await;

            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            let results = session.wait().await.unwrap();
            assert_eq!(1, results.uploaded);
            assert_eq!(1, results.failed.len());
        },
    )
    .await;
}

/// A path that fails on all its tries while another is uploaded changes
/// nothing for the rest.
#[tokio::test]
async fn test_one_bad_path_does_not_limit_the_others() {
    with_store(
        "push::tests::test_one_bad_path_does_not_limit_the_others",
        async {
            let store = store();

            for question_fails in [false, true] {
                let fake = FakeServer::start().await;
                if question_fails {
                    fake.respond(Method::POST, MISSING_PATHS, 500, "boom");
                }
                respond_missing(&fake, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]);
                fake.respond(Method::PUT, UPLOAD_PATH, 500, "bad path");
                respond_uploaded(&fake);
                if !question_fails {
                    fake.respond(Method::PUT, UPLOAD_PATH, 500, "bad path");
                }
                fake.respond(Method::PUT, UPLOAD_PATH, 500, "a blip");
                respond_uploaded(&fake);

                let pusher = retrying_pusher(store.clone(), &fake, 2, 2);
                let state = pusher.uploader.state.clone();
                let infos = path_infos(&store, &[&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C]).await;
                let [bad, good, late] = infos.try_into().unwrap();

                // The bad path waits for its question while the good one is
                // uploaded.
                fake.hold_route(Method::POST, MISSING_PATHS);
                pusher.queue(bad).await.unwrap();
                eventually("the question", || queried_hashes(&fake).len() == 1).await;
                pusher.queue(good).await.unwrap();
                eventually("the good path", || {
                    state.try_lock().is_ok_and(|s| s.results.uploaded == 1)
                })
                .await;
                fake.release();
                eventually("the bad path", || {
                    state.try_lock().is_ok_and(|s| s.results.failed.len() == 1)
                })
                .await;

                // The late path still gets its second try.
                pusher.queue(late).await.unwrap();
                let results = pusher.wait().await;
                assert_eq!(2, results.uploaded, "question fails: {question_fails}");
                assert_eq!(1, results.failed.len());
                assert_eq!(0, results.not_tried);
            }
        },
    )
    .await;
}

/// With one try, every path is sent once whatever happens to the others, and
/// the server is asked nothing in between.
#[tokio::test]
async fn test_single_try() {
    with_store("push::tests::test_single_try", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond(Method::PUT, UPLOAD_PATH, 502, "a page");

        let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];
        let results = push_retrying(&store, &fake, 1, &nars).await;

        assert_eq!(3, fake.requests().len());
        assert_eq!(3, results.failed.len());
        assert_eq!(0, results.not_tried);
        for failure in results.failed.values() {
            assert_eq!("HTTP 502 Bad Gateway: a page", failure.error.to_string());
        }
    })
    .await;
}

/// The first question is asked once. After it has succeeded, questions and
/// uploads are retried, also when the token is rejected.
#[tokio::test]
async fn test_first_contact() {
    with_store("push::tests::test_first_contact", async {
        let store = store();

        for status in [401, 503] {
            let fake = FakeServer::start().await;
            fake.respond(Method::POST, MISSING_PATHS, status, "no");
            respond_missing(&fake, &[&NO_DEPS]);
            fake.respond(Method::POST, MISSING_PATHS, status, "no");
            respond_missing(&fake, &[&NO_DEPS]);
            fake.respond(Method::PUT, UPLOAD_PATH, status, "no");
            respond_uploaded(&fake);

            let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
            let err = pusher.check_access().await.unwrap_err();
            assert!(format!("{err:#}").ends_with(": no"), "{err:#}");
            assert_eq!(1, fake.requests().len());

            pusher.check_access().await.unwrap();
            assert_eq!(2, fake.requests().len());

            let plan = pusher
                .plan(vec![path_of(&store, &NO_DEPS)], true, false, false, false)
                .await
                .unwrap();
            assert_eq!(4, fake.requests().len());

            for info in plan.store_path_map.into_values() {
                pusher.queue(info).await.unwrap();
            }
            pusher.wait().await.into_result().unwrap();
            assert_eq!(2, uploaded_hashes(&fake).len());
        }
    })
    .await;
}

/// A session whose uploads find the server gone ends with the cause.
#[tokio::test]
async fn test_session_ends_when_stopped() {
    with_store("push::tests::test_session_ends_when_stopped", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::POST, MISSING_PATHS, 502, "a page");
        fake.respond(Method::PUT, UPLOAD_PATH, 502, "a page");

        let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
        let state = pusher.uploader.state.clone();
        let session = pusher.into_push_session(PushSessionConfig {
            no_closure: true,
            include_outputs: false,
            include_derivers: false,
            ignore_upstream_cache_filter: false,
            keep_going: false,
        });
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        session.flush().unwrap();
        eventually("the stop", || {
            state.try_lock().is_ok_and(|s| s.rules.stopped().is_some())
        })
        .await;

        let _ = session.queue_many(vec![path_of(&store, &WITH_DEPS_C)]);
        let err = session.wait().await.unwrap_err();
        assert_eq!(
            "HTTP 502 Bad Gateway (gave up after 2 tries)",
            format!("{err:#}")
        );
        // The batch after the stop is not even planned.
        assert_eq!(2, queried_hashes(&fake).len());
    })
    .await;
}

/// A session that can't plan a batch lets its running uploads finish first.
#[tokio::test]
async fn test_session_finishes_uploads_before_failing() {
    with_store(
        "push::tests::test_session_finishes_uploads_before_failing",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&NO_DEPS]);
            fake.respond(Method::POST, MISSING_PATHS, 502, "a page");
            respond_uploaded(&fake);
            fake.hold_route(Method::PUT, UPLOAD_PATH);

            let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
            let state = pusher.uploader.state.clone();
            let session = pusher.into_push_session(PushSessionConfig {
                no_closure: true,
                include_outputs: false,
                include_derivers: false,
                ignore_upstream_cache_filter: false,
                keep_going: true,
            });
            let failure = session.failure_receiver();
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;

            session
                .queue_many(vec![path_of(&store, &WITH_DEPS_C)])
                .unwrap();
            session.flush().unwrap();
            eventually("the stop", || {
                state.try_lock().is_ok_and(|s| s.rules.stopped().is_some())
            })
            .await;
            assert!(failure.borrow().is_none());
            assert_eq!(1, state.lock().await.in_flight.len());

            fake.release();
            let err = session.wait().await.unwrap_err();
            assert!(
                format!("{err:#}").ends_with("HTTP 502 Bad Gateway (gave up after 2 tries)"),
                "{err:#}"
            );
            assert!(state.lock().await.in_flight.is_empty());
        },
    )
    .await;
}

/// Uploads wait for a server that is gone for longer than all the tries, and
/// each path is then uploaded once.
#[tokio::test]
async fn test_outage_during_upload() {
    with_store("push::tests::test_outage_during_upload", async {
        let store = store();
        let nars = [&WITH_DEPS_C, &NO_DEPS];
        let fake = FakeServer::start().await;
        respond_missing(&fake, &nars);
        for _ in 0..8 {
            fake.fail(Method::POST, MISSING_PATHS, Fault::DropRequest);
        }
        respond_missing(&fake, &nars);
        for _ in nars {
            fake.fail(Method::PUT, UPLOAD_PATH, Fault::DropReply);
        }
        respond_uploaded(&fake);

        let (session, _) = waiting_session(&store, &fake, 2, 2, SHORT_WAIT);
        fake.hold_route(Method::PUT, UPLOAD_PATH);
        session
            .queue_many(nars.map(|nar| path_of(&store, nar)).into())
            .unwrap();
        session.flush().unwrap();
        // Both first tries fail before the outage goes on.
        eventually("the uploads", || uploaded_hashes(&fake).len() == 2).await;
        fake.hold_route(Method::POST, MISSING_PATHS);
        eventually("the questions", || {
            requests_to(&fake, Method::POST, MISSING_PATHS).len() == 3
        })
        .await;
        fake.release();

        let results = session.wait().await.unwrap();
        assert_eq!(2, results.uploaded);
        results.into_result().unwrap();
        let uploads = uploaded_hashes(&fake);
        assert_eq!(4, uploads.len());
        assert_eq!(
            HashSet::from(nars.map(hash_of)),
            uploads[2..].iter().cloned().collect()
        );
    })
    .await;
}

/// Planning waits for the server too. Rejections in between don't end the
/// session as long as fewer than the number of tries follow each other.
#[tokio::test]
async fn test_outage_during_planning() {
    with_store("push::tests::test_outage_during_planning", async {
        let store = store();

        for outage in [
            [502, 502, 502, 502, 502, 502],
            [500, 500, 500, 500, 401, 403],
            [401, 401, 500, 401, 401, 500],
        ] {
            let fake = FakeServer::start().await;
            for status in outage {
                fake.respond(Method::POST, MISSING_PATHS, status, "down");
            }
            respond_missing(&fake, &[&NO_DEPS]);
            respond_uploaded(&fake);

            let (session, _) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            let results = session.wait().await.unwrap();

            assert_eq!(1, results.uploaded, "{outage:?}");
            results.into_result().unwrap();
            assert_eq!(7, queried_hashes(&fake).len(), "{outage:?}");
            assert_eq!(1, uploaded_hashes(&fake).len(), "{outage:?}");
        }
    })
    .await;
}

/// A session ends when the server rejects its token as many times in a row as
/// there are tries, while planning or uploading.
#[tokio::test]
async fn test_repeated_rejection_ends_session() {
    with_store("push::tests::test_repeated_rejection_ends_session", async {
        let store = store();

        for uploading in [false, true] {
            let fake = FakeServer::start().await;
            if uploading {
                respond_missing(&fake, &[&NO_DEPS]);
                fake.respond(Method::PUT, UPLOAD_PATH, 401, "no");
            }
            fake.respond(Method::POST, MISSING_PATHS, 500, "down");
            fake.respond(Method::POST, MISSING_PATHS, 401, "no");

            let (session, _) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);
            let failure = session.failure_receiver();
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            eventually("the session failure", || failure.borrow().is_some()).await;

            let err = format!("{:#}", session.wait().await.unwrap_err());
            // The 500 and the 401s. When uploading, there is also the plan's
            // question, which succeeds, and the upload, which fails.
            let count = usize::from(uploading) + 1 + 3;
            let cause = format!("HTTP 401 Unauthorized (gave up after {count} tries)");
            assert!(err.ends_with(&cause), "{err}");
            assert_eq!(count, queried_hashes(&fake).len());
        }
    })
    .await;
}

/// While the server answers but uploads fail, a waiting session gives each
/// path all its tries, and goes on.
#[tokio::test]
async fn test_waiting_session_survives_failed_uploads() {
    with_store(
        "push::tests::test_waiting_session_survives_failed_uploads",
        async {
            let store = store();
            let nars = [&WITH_DEPS_C, &NO_DEPS];
            let fake = FakeServer::start().await;
            respond_missing(&fake, &nars);
            // The first path fails twice, the second once.
            for _ in 0..3 {
                fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");
            }
            respond_uploaded(&fake);

            let (session, _) = waiting_session(&store, &fake, 1, 2, SHORT_WAIT);
            session
                .queue_many(nars.map(|nar| path_of(&store, nar)).into())
                .unwrap();
            let results = session.wait().await.unwrap();

            assert_eq!(1, results.uploaded);
            assert_eq!(1, results.failed.len());
            assert_eq!(4, uploaded_hashes(&fake).len());
        },
    )
    .await;
}

/// With one try, a session doesn't wait for the server.
#[tokio::test]
async fn test_waiting_session_single_try() {
    with_store("push::tests::test_waiting_session_single_try", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::POST, MISSING_PATHS, 502, "a page");
        fake.respond(Method::PUT, UPLOAD_PATH, 502, "a page");

        let (session, uploader) = waiting_session(&store, &fake, 1, 1, LONG_WAIT);
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        session.flush().unwrap();
        eventually("the failed upload", || {
            let state = uploader.state.try_lock();
            state.is_ok_and(|s| s.results.failed.len() == 1)
        })
        .await;
        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_C)])
            .unwrap();

        let err = session.finish().await.unwrap_err();
        assert!(err.root_cause().is::<ApiError>(), "{err:?}");
        assert_eq!(3, fake.requests().len());
    })
    .await;
}

/// With one try, finishing doesn't hold back a planning error for the uploads
/// that are running.
#[tokio::test]
async fn test_finish_single_try() {
    with_store("push::tests::test_finish_single_try", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::POST, MISSING_PATHS, 502, "a page");
        fake.hold_route(Method::PUT, UPLOAD_PATH);

        let (session, _) = waiting_session(&store, &fake, 1, 1, LONG_WAIT);
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        session.flush().unwrap();
        eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;
        session
            .queue_many(vec![path_of(&store, &WITH_DEPS_C)])
            .unwrap();

        session.finish().await.unwrap_err();
        assert_eq!(1, fake.in_flight());
    })
    .await;
}

/// The wait between questions keeps growing during an outage.
#[tokio::test]
async fn test_outage_waits_grow() {
    with_store("push::tests::test_outage_waits_grow", async {
        let store = store();
        let fake = FakeServer::start().await;
        let (_session, uploader) = waiting_session(&store, &fake, 1, 2, SHORT_WAIT);

        let start = Instant::now();
        let mut questions = 0;
        let ask = |_| {
            questions += 1;
            let answer = if questions > 8 {
                Ok(())
            } else {
                Err(FailedTry {
                    step: Step::Question,
                    temporary: true,
                    error: anyhow!("down"),
                })
            };
            async { answer }
        };
        uploader.retry("Asking", 2, ask).await.unwrap();

        // 1 + 2 + 4 + ... + 128
        assert!(start.elapsed() >= Duration::from_millis(255));
    })
    .await;
}

/// A failed upload ends a row of rejections, and questions that failed before
/// it don't count as tries of the upload.
#[tokio::test]
async fn test_outage_failed_upload_ends_rejections() {
    with_store(
        "push::tests::test_outage_failed_upload_ends_rejections",
        async {
            let store = store();

            for works in [true, false] {
                let fake = FakeServer::start().await;
                respond_missing(&fake, &[&NO_DEPS]);
                for _ in 0..2 {
                    fake.respond(Method::PUT, UPLOAD_PATH, 500, "boom");
                    fake.respond(Method::POST, MISSING_PATHS, 401, "no");
                    fake.respond(Method::POST, MISSING_PATHS, 401, "no");
                    respond_missing(&fake, &[&NO_DEPS]);
                }
                if works {
                    respond_uploaded(&fake);
                }

                let (session, _) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);
                session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
                let result = session.wait().await.unwrap().into_result();
                if works {
                    result.unwrap();
                } else {
                    assert_eq!(
                        format!(
                            "{}: HTTP 500 Internal Server Error (gave up after 3 tries)",
                            NO_DEPS.path().display()
                        ),
                        result.unwrap_err().root_cause().to_string()
                    );
                }
            }
        },
    )
    .await;
}

/// Repeated rejections stop a waiting session although uploads that were
/// accepted earlier finish in between.
#[tokio::test]
async fn test_repeated_rejection_despite_uploads() {
    with_store(
        "push::tests::test_repeated_rejection_despite_uploads",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            fake.respond(Method::POST, MISSING_PATHS, 401, "no");
            let (_session, uploader) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);

            let ask = |_| async {
                uploader.state.lock().await.rules.uploaded();
                uploader.ask(Vec::new()).await
            };
            let err = uploader.retry("Asking", 3, ask).await.unwrap_err();

            let mut state = uploader.state.lock().await;
            uploader.apply_stop_rules(&mut state, err.downcast_ref().unwrap(), 0);
            assert!(state.rules.stopped().is_some());
        },
    )
    .await;
}

/// A session stopped by a rejected plan doesn't wait for a server that goes
/// down while an upload is running.
#[tokio::test]
async fn test_stopped_session_does_not_wait_to_upload() {
    with_store(
        "push::tests::test_stopped_session_does_not_wait_to_upload",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&NO_DEPS]);
            for _ in 0..2 {
                fake.respond(Method::POST, MISSING_PATHS, 401, "no");
            }
            fake.respond(Method::POST, MISSING_PATHS, 502, "down");
            fake.respond(Method::PUT, UPLOAD_PATH, 502, "down");
            fake.hold_route(Method::PUT, UPLOAD_PATH);

            let (session, uploader) = waiting_session(&store, &fake, 1, 2, SHORT_WAIT);
            let failure = session.failure_receiver();
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;
            session
                .queue_many(vec![path_of(&store, &WITH_DEPS_C)])
                .unwrap();
            session.flush().unwrap();
            eventually("the stop", || {
                let state = uploader.state.try_lock();
                state.is_ok_and(|s| s.rules.stopped().is_some())
            })
            .await;

            fake.release();
            eventually("the session failure", || failure.borrow().is_some()).await;
            assert!(failure.borrow().as_ref().unwrap().contains("HTTP 401"));
        },
    )
    .await;
}

/// A session stopped by an upload doesn't wait to plan either.
#[tokio::test]
async fn test_stopped_session_does_not_wait_to_plan() {
    with_store(
        "push::tests::test_stopped_session_does_not_wait_to_plan",
        async {
            let store = store();
            let fake = FakeServer::start().await;
            fake.respond(Method::POST, MISSING_PATHS, 502, "down");

            let (session, uploader) = waiting_session(&store, &fake, 1, 2, LONG_WAIT);
            let failure = session.failure_receiver();
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            wait_for_waits(&uploader, 1).await;

            let mut state = uploader.state.lock().await;
            uploader.apply_stop_rules(&mut state, &gave_up(Step::Question), 0);
            drop(state);
            eventually("the session failure", || failure.borrow().is_some()).await;
        },
    )
    .await;
}

/// A path that failed and is then queued again, but not tried because the push
/// has stopped, counts once.
#[tokio::test]
async fn test_stops_counting_failed_path_once() {
    with_store("push::tests::test_stops_counting_failed_path_once", async {
        let store = store();
        let fake = FakeServer::start().await;
        respond_missing(&fake, &[&NO_DEPS]);
        fake.respond(Method::POST, MISSING_PATHS, 502, "down");
        fake.respond(Method::PUT, UPLOAD_PATH, 500, "boom");

        let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
        let state = pusher.uploader.state.clone();
        let mut infos = path_infos(&store, &[&NO_DEPS, &WITH_DEPS_C, &NO_DEPS]).await;
        pusher.queue(infos.remove(0)).await.unwrap();
        eventually("the first failure", || {
            state.try_lock().is_ok_and(|s| s.results.failed.len() == 1)
        })
        .await;

        // The second path stops the push while the first is queued again.
        fake.hold_route(Method::PUT, UPLOAD_PATH);
        for info in infos {
            pusher.queue(info).await.unwrap();
        }
        fake.release();
        let err = pusher.wait().await.into_result().unwrap_err();
        assert_eq!("2 of 2 paths were not pushed", err.to_string());
        assert_eq!(3, uploaded_hashes(&fake).len());
    })
    .await;
}

/// Finishing during a planning wait asks once more, and uploads what is
/// missing.
#[tokio::test]
async fn test_finish_while_planning() {
    with_store("push::tests::test_finish_while_planning", async {
        let store = store();
        let fake = FakeServer::start().await;
        fake.respond(Method::POST, MISSING_PATHS, 502, "down");
        respond_missing(&fake, &[&NO_DEPS]);
        respond_uploaded(&fake);

        let (session, uploader) = waiting_session(&store, &fake, 1, 2, LONG_WAIT);
        session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
        session.flush().unwrap();
        wait_for_waits(&uploader, 1).await;

        let results = session.finish().await.unwrap();
        assert_eq!(1, results.uploaded);
        results.into_result().unwrap();
        assert_eq!(2, queried_hashes(&fake).len());
    })
    .await;
}

/// When the last planning question fails, for whatever reason, running and
/// queued uploads are still done before the session ends.
#[tokio::test]
async fn test_finish_when_planning_fails() {
    with_store("push::tests::test_finish_when_planning_fails", async {
        let store = store();
        let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];

        for status in [502, 404] {
            let fake = FakeServer::start().await;
            respond_missing(&fake, &nars);
            fake.respond(Method::POST, MISSING_PATHS, 502, "down");
            fake.respond(Method::POST, MISSING_PATHS, status, "down");
            respond_uploaded(&fake);
            fake.hold_route(Method::PUT, UPLOAD_PATH);

            let (session, uploader) = waiting_session(&store, &fake, 1, 2, LONG_WAIT);
            session
                .queue_many(nars.map(|nar| path_of(&store, nar)).into())
                .unwrap();
            session.flush().unwrap();
            eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            wait_for_waits(&uploader, 1).await;

            let finish = tokio::spawn(session.finish());
            eventually("the last question", || queried_hashes(&fake).len() == 3).await;
            fake.release();

            let err = finish.await.unwrap().unwrap_err();
            assert!(format!("{err:#}").contains(&status.to_string()), "{err:#}");
            assert_eq!(
                HashSet::from(nars.map(hash_of)),
                uploaded_hashes(&fake).into_iter().collect(),
                "{status}"
            );
        }
    })
    .await;
}

/// Finishing during an upload wait asks once more and uploads the path if the
/// server is back. Queued paths get one try, also when it isn't.
#[tokio::test]
async fn test_finish_while_upload_waits() {
    with_store("push::tests::test_finish_while_upload_waits", async {
        let store = store();
        let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];

        for back in [true, false] {
            let fake = FakeServer::start().await;
            respond_missing(&fake, &nars);
            fake.respond(Method::PUT, UPLOAD_PATH, 502, "down");
            if back {
                respond_uploaded(&fake);
            } else {
                fake.respond(Method::POST, MISSING_PATHS, 502, "down");
            }

            let (session, uploader) = waiting_session(&store, &fake, 1, 3, LONG_WAIT);
            session
                .queue_many(nars.map(|nar| path_of(&store, nar)).into())
                .unwrap();
            session.flush().unwrap();
            wait_for_waits(&uploader, 1).await;

            let results = session.finish().await.unwrap();
            assert_eq!(2, queried_hashes(&fake).len());
            assert_eq!(0, results.not_tried);
            if back {
                assert_eq!(3, results.uploaded);
                assert_eq!(4, uploaded_hashes(&fake).len());
            } else {
                assert_eq!(3, results.failed.len());
                assert_eq!(3, uploaded_hashes(&fake).len());
            }
        }
    })
    .await;
}

/// An upload that is running when the session finishes ends normally, and is
/// not tried again if it fails.
#[tokio::test]
async fn test_finish_while_uploading() {
    with_store("push::tests::test_finish_while_uploading", async {
        let store = store();

        for works in [true, false] {
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&NO_DEPS]);
            if works {
                respond_uploaded(&fake);
            } else {
                fake.respond(Method::PUT, UPLOAD_PATH, 502, "down");
            }
            fake.hold_route(Method::PUT, UPLOAD_PATH);

            let (session, uploader) = waiting_session(&store, &fake, 1, 3, LONG_WAIT);
            session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
            session.flush().unwrap();
            eventually("the upload", || uploaded_hashes(&fake).len() == 1).await;

            let finish = tokio::spawn(session.finish());
            eventually("the signal", || uploader.is_finishing()).await;
            fake.release();

            let results = finish.await.unwrap().unwrap();
            assert_eq!(usize::from(works), results.uploaded);
            assert_eq!(usize::from(!works), results.failed.len());
            assert_eq!(1, uploaded_hashes(&fake).len());
        }
    })
    .await;
}

/// Runs in a re-executed copy of the test binary, so that its messages can be
/// read; does nothing in a normal test run.
#[tokio::test]
async fn child_messages() {
    if !is_child("push::tests::child_messages") {
        return;
    }
    let store = store();
    let nars = [&WITH_DEPS_A, &WITH_DEPS_B, &WITH_DEPS_C];

    // On the server after a lost reply.
    let fake = FakeServer::start().await;
    fake.respond(Method::PUT, UPLOAD_PATH, 502, "<html>a page</html>");
    respond_missing(&fake, &[]);
    push_retrying(&store, &fake, 2, &[&NO_DEPS]).await;

    // Uploads fail, then the server is gone.
    for question in [200, 503] {
        let fake = FakeServer::start().await;
        fake.respond(Method::PUT, UPLOAD_PATH, 500, "full");
        if question == 200 {
            respond_missing(&fake, &nars);
        } else {
            fake.respond(Method::POST, MISSING_PATHS, question, "down");
        }
        push_retrying(&store, &fake, 2, &nars).await;
    }

    // An outage during planning, then two during the upload.
    let fake = FakeServer::start().await;
    for status in [504, 504, 401, 504, 200, 429, 429, 200, 429, 429, 200] {
        if status == 200 {
            respond_missing(&fake, &[&NO_DEPS]);
        } else {
            fake.respond(Method::POST, MISSING_PATHS, status, "down");
        }
    }
    for _ in 0..2 {
        fake.respond(Method::PUT, UPLOAD_PATH, 502, "down");
    }
    respond_uploaded(&fake);
    let (session, _) = waiting_session(&store, &fake, 1, 3, SHORT_WAIT);
    session.queue_many(vec![path_of(&store, &NO_DEPS)]).unwrap();
    session.wait().await.unwrap().into_result().unwrap();
}

/// The messages reach standard error although it is not a terminal.
#[test]
fn test_messages() {
    let output = with_store_blocking(|| run_child("push::tests::child_messages", b"", |_| {}));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let name = |nar: &TestNar| {
        let name = nar.path().file_name().unwrap();
        name.to_str().unwrap().to_string()
    };

    let (a, b, d) = (name(&WITH_DEPS_A), name(&WITH_DEPS_B), name(&NO_DEPS));
    for line in [
        "⏳ Asking which paths are missing: HTTP 504 Gateway Timeout; waiting until the server answers".to_string(),
        "⏳ Asking which paths are missing: HTTP 401 Unauthorized; trying again in 0 s (try 1 of 3 failed)".to_string(),
        format!("⏳ {d}: HTTP 502 Bad Gateway; trying again in 0 s (try 1 of 2 failed)"),
        format!("⏳ {d}: HTTP 502 Bad Gateway; trying again in 0 s (try 1 of 3 failed)"),
        format!("⏳ {d}: HTTP 502 Bad Gateway; trying again in 0 s (try 2 of 3 failed)"),
        format!("✅ {d} (already on the server)"),
        format!("❌ {a}: HTTP 500 Internal Server Error (gave up after 2 tries)"),
        "⚠️ Uploads keep failing. The remaining paths get one try each.".to_string(),
        format!("❌ {b}: HTTP 500 Internal Server Error (gave up after 1 try)"),
        format!("❌ {a}: HTTP 503 Service Unavailable (gave up after 2 tries)"),
        "⚠️ Every try failed. Stopping; 2 paths were not tried.".to_string(),
    ] {
        let count = stderr.lines().filter(|l| *l == line).count();
        assert_eq!(1, count, "{line}\nin:\n{stderr}");
    }
    // Once per outage.
    let line = format!("⏳ {d}: HTTP 429 Too Many Requests; waiting until the server answers");
    assert_eq!(2, stderr.lines().filter(|l| *l == line).count(), "{stderr}");
}

/// Returns the NAR of a regular file that is not executable.
fn nar_of(contents: &[u8]) -> Vec<u8> {
    let mut nar = Vec::new();
    for part in [
        b"nix-archive-1",
        b"(".as_slice(),
        b"type",
        b"regular",
        b"contents",
        contents,
        b")",
    ] {
        nar.extend((part.len() as u64).to_le_bytes());
        nar.extend(part);
        nar.resize(nar.len().next_multiple_of(8), 0);
    }
    nar
}

/// Contents that change the file of `NO_DEPS`: its NAR keeps its size, gets
/// shorter and gets longer.
fn damages() -> [Vec<u8>; 3] {
    let len = NO_DEPS.nar().len() - nar_of(b"").len();
    [len, 0, len + 100_000].map(|len| vec![b'x'; len])
}

fn bad_request(fake: &FakeServer, message: &str) {
    fake.respond_json(
        Method::PUT,
        UPLOAD_PATH,
        400,
        &json!({"code": 400, "error": "RequestError", "message": message}),
    );
}

/// Pushes `NO_DEPS` as planned with its original hash and `nar_size`, with up
/// to two tries, and returns why it failed.
async fn fail_to_push(store: &Arc<NixStore>, fake: &FakeServer, nar_size: u64) -> anyhow::Error {
    let info = ValidPathInfo {
        path: path_of(store, &NO_DEPS),
        nar_size,
        nar_hash: Hash::sha256_from_bytes(NO_DEPS.nar()),
        references: vec![],
        sigs: vec![],
        ca: None,
    };
    let pusher = retrying_pusher(store.clone(), fake, 1, 2);
    pusher.queue(info).await.unwrap();
    pusher.wait().await.failed.drain().next().unwrap().1.error
}

/// Records the hash of `nar` and `nar_size` for `NO_DEPS` in the database of
/// the scratch store under `root`.
fn record(root: &str, nar: &[u8], nar_size: u64) {
    let mut child = Command::new("nix-store")
        .args(["--load-db", "--store", &format!("local?root={root}")])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // The path, hash and size, no deriver and no references.
    let registration = format!(
        "{}\n{}\n{nar_size}\n\n0\n",
        NO_DEPS.path().display(),
        Hash::sha256_from_bytes(nar).to_typed_base16()
    );
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(registration.as_bytes()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

/// Runs in a re-executed copy of the test binary whose Nix store is a scratch
/// store under `SCRATCH_ROOT`; does nothing in a normal test run.
#[tokio::test]
async fn child_changed_local_copy() {
    if !is_child("push::tests::child_changed_local_copy") {
        return;
    }
    let root = std::env::var(SCRATCH_ROOT).unwrap();
    let file = Path::new(&root).join(NO_DEPS.path().strip_prefix("/").unwrap());

    with_store("push::tests::child_changed_local_copy", async {
        let store = store();
        let nar_size = NO_DEPS.nar().len() as u64;
        let original = std::fs::read(&file).unwrap();
        assert!(nar_of(&original) == NO_DEPS.nar());
        let write = |contents: &[u8]| {
            std::fs::remove_file(&file).unwrap();
            std::fs::write(&file, contents).unwrap();
        };

        let server = TestServer::new().await;
        let real_api = api(&server.spawn_tcp().await, Some(&server.admin_token()));
        let request = CreateCacheRequest {
            keypair: KeypairConfig::Generate,
            is_public: false,
            store_dir: "/nix/store".to_string(),
            priority: 41,
            upstream_cache_key_names: vec![],
        };
        real_api.create_cache(&cache_name(), request).await.unwrap();

        for contents in damages() {
            write(&contents);
            let oversized = nar_of(&contents).len() as u64 > nar_size;

            for message in ["Bad NAR Hash or Size", "Bad chunk hash or size"] {
                let fake = FakeServer::start().await;
                bad_request(&fake, message);
                let error = fail_to_push(&store, &fake, nar_size).await;
                assert!(error.is::<LocalCopyChanged>(), "{error:?}");
                assert_eq!(1, fake.requests().len());
            }

            for status in [Some(502), Some(408), None] {
                let fake = FakeServer::start().await;
                match status {
                    Some(status) => fake.respond(Method::PUT, UPLOAD_PATH, status, "cut off"),
                    None => fake.fail(Method::PUT, UPLOAD_PATH, Fault::DropReply),
                }
                respond_missing(&fake, &[&NO_DEPS]);
                let error = fail_to_push(&store, &fake, nar_size).await;
                assert_eq!(oversized, error.is::<LocalCopyChanged>(), "{error:?}");
                assert_eq!(!oversized, error.is::<GaveUp>(), "{error:?}");
                let uploads = uploaded_hashes(&fake).len();
                assert_eq!(if oversized { 1 } else { 2 }, uploads);
            }

            let mut config = push_config(1);
            config.retry.tries = 2;
            let pusher = Pusher::new(
                store.clone(),
                real_api.clone(),
                cache_name(),
                CacheConfig::blank(),
                hidden_progress(),
                config,
            );
            for info in path_infos(&store, &[&NO_DEPS]).await {
                pusher.queue(info).await.unwrap();
            }
            let error = pusher.wait().await.into_result().unwrap_err();
            assert_eq!(
                format!(
                    "1 of 1 paths were not pushed\n\nCaused by:\n    {}: \
                     the local copy doesn't match the hash in the Nix database",
                    NO_DEPS.path().display()
                ),
                format!("{error:?}")
            );
        }

        // An unknown size.
        let fake = FakeServer::start().await;
        bad_request(&fake, "Bad NAR Hash or Size");
        record(&root, NO_DEPS.nar(), 0);
        let error = fail_to_push(&store, &fake, 0).await;
        assert!(error.is::<LocalCopyChanged>(), "{error:?}");

        // An intact copy.
        write(&original);
        let assert_server_error = |error: anyhow::Error| {
            assert!(error.is::<ApiError>(), "{error:?}");
            assert_eq!("RequestError: Bad NAR Hash or Size", error.to_string());
        };
        for nar_size in [0, nar_size] {
            record(&root, NO_DEPS.nar(), nar_size);
            assert_server_error(fail_to_push(&store, &fake, nar_size).await);
        }

        // An intact copy that was built again, with another hash, after the
        // push was planned and the store cached the old hash.
        path_infos(&store, &[&NO_DEPS]).await;
        let rebuilt = nar_of(b"rebuilt");
        write(b"rebuilt");
        record(&root, &rebuilt, rebuilt.len() as u64);
        assert_server_error(fail_to_push(&store, &fake, nar_size).await);

        // A copy that is gone after the upload.
        let fake = FakeServer::start().await;
        bad_request(&fake, "Bad NAR Hash or Size");
        fake.hold();
        let (error, ()) = tokio::join!(fail_to_push(&store, &fake, nar_size), async {
            eventually("the upload", || !fake.requests().is_empty()).await;
            std::fs::remove_file(&file).unwrap();
            fake.release();
        });
        assert!(error.is::<ApiError>(), "{error:?}");
    })
    .await;
}

/// A rejected path whose local copy has changed fails for good, with both
/// hashes and the repair command.
#[test]
fn test_changed_local_copy() {
    let dir = tempfile::tempdir().unwrap();
    // Nix refuses a store under a symlink, such as /var on macOS, where the
    // temporary directories are.
    let root = dir.path().canonicalize().unwrap();
    let output = run_child("push::tests::child_changed_local_copy", b"", |command| {
        command
            .env(SCRATCH_ROOT, &root)
            .env("NIX_REMOTE", format!("local?root={}", root.display()));
    });
    let stderr = String::from_utf8(output.stderr).unwrap();

    let path = NO_DEPS.path().display();
    let name = NO_DEPS.path().file_name().unwrap().display();
    let message = |expected_size: &str, contents: &[u8]| {
        let nar = nar_of(contents);
        format!(
            "❌ {name}: the local copy doesn't match the hash in the Nix database
     expected {}{expected_size}, found {} ({} bytes)
     Repair it, then push again: sudo nix-store --repair-path {path}\n",
            Hash::sha256_from_bytes(NO_DEPS.nar()).to_typed_base32(),
            Hash::sha256_from_bytes(&nar).to_typed_base32(),
            nar.len(),
        )
    };
    let size = format!(" ({} bytes)", NO_DEPS.nar().len());
    let [same, shorter, longer] = damages();
    for (count, message) in [
        (3, message(&size, &same)),
        (3, message(&size, &shorter)),
        (6, message(&size, &longer)),
        (1, message("", &longer)),
    ] {
        let found = stderr.matches(&message).count();
        assert_eq!(count, found, "{message}\nin:\n{stderr}");
    }
}

/// Runs in a re-executed copy of the test binary whose Nix store is a scratch
/// store under `SCRATCH_ROOT`; does nothing in a normal test run.
#[tokio::test]
async fn child_rebuilt_path() {
    if !is_child("push::tests::child_rebuilt_path") {
        return;
    }
    let root = std::env::var(SCRATCH_ROOT).unwrap();
    let file = Path::new(&root).join(NO_DEPS.path().strip_prefix("/").unwrap());

    with_store("push::tests::child_rebuilt_path", async {
        let store = store();

        for (failed_build, contents) in [(false, b"rebuilt".as_slice()), (true, b"built again")] {
            let fake = FakeServer::start().await;
            respond_missing(&fake, &[&NO_DEPS, &WITH_DEPS_C]);
            respond_uploaded(&fake);

            let pusher = retrying_pusher(store.clone(), &fake, 1, 2);
            let uploader = pusher.uploader.clone();
            let session = session_of(pusher, false, true);
            queue_batch(&session, &store, &NO_DEPS);
            wait_for_state(&uploader, "the first upload", |s| s.results.uploaded == 1).await;

            let status = Command::new("nix-store")
                .args(["--delete", "--store", &format!("local?root={root}")])
                .arg(NO_DEPS.path())
                .status()
                .unwrap();
            assert!(status.success() && !file.exists());

            if failed_build {
                // The upload of the other path shows that the batch is planned.
                let nars = [&NO_DEPS, &WITH_DEPS_C];
                session
                    .queue_many(nars.map(|nar| path_of(&store, nar)).into())
                    .unwrap();
                session.flush().unwrap();
                eventually("the other path", || {
                    uploaded_hashes(&fake).contains(&hash_of(&WITH_DEPS_C))
                })
                .await;
            }

            let nar = nar_of(contents);
            std::fs::write(&file, contents).unwrap();
            record(&root, &nar, nar.len() as u64);
            queue_batch(&session, &store, &NO_DEPS);
            let results = session.wait().await.unwrap();

            assert!(results.failed.is_empty(), "{:?}", results.failed);
            let uploads = requests_to(&fake, Method::PUT, UPLOAD_PATH);
            assert_eq!(if failed_build { 3 } else { 2 }, uploads.len());
            let info = upload_info(uploads.last().unwrap());
            assert_eq!(hash_of(&NO_DEPS), info.store_path_hash);
            assert_eq!(Hash::sha256_from_bytes(&nar), info.nar_hash);
            assert_eq!(nar.len(), info.nar_size);
        }
    })
    .await;
}

/// A path that was deleted locally and built again during a session that keeps
/// going is uploaded as it is now, also if a build of it failed in between.
#[test]
fn test_session_rebuilt_path() {
    let dir = tempfile::tempdir().unwrap();
    // Nix refuses a store under a symlink, such as /var on macOS, where the
    // temporary directories are.
    let root = dir.path().canonicalize().unwrap();
    run_child("push::tests::child_rebuilt_path", b"", |command| {
        command
            .env(SCRATCH_ROOT, &root)
            .env("NIX_REMOTE", format!("local?root={}", root.display()));
    });
}
