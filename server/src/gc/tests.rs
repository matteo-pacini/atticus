use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures::future::join_all;
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect,
};
use tokio_util::sync::CancellationToken;

use super::{
    PENDING_UPLOAD_TIMEOUT, delete_expired_objects, reap_deleted_chunks, run_garbage_collection,
    run_garbage_collection_once, run_prune_token_revocations, run_reap_orphan_chunks,
    run_reap_orphan_nars, run_reap_stale_pending_uploads, run_time_based_garbage_collection,
};
use crate::database::AtticDatabase;
use crate::database::entity::Json as DbJson;
use crate::database::entity::cache;
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref::Entity as ChunkRef;
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::{self, Entity as Object};
use crate::database::entity::token_revocation::{self, Entity as TokenRevocation};
use crate::database::entity::{pin, pin_object};
use crate::database::revocation::{self, Revocation};
use crate::narinfo::Compression;
use crate::storage::{HttpRemoteFile, RemoteFile};
use crate::testing::{TestServer, eventually};
use attic::hash::Hash;

const DAY: i32 = 86400;

/// Returns the store path hashes of all objects, sorted.
async fn object_hashes(server: &TestServer) -> Vec<String> {
    Object::find()
        .order_by_asc(object::Column::StorePathHash)
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.store_path_hash)
        .collect()
}

/// Returns the IDs of all NARs, sorted.
async fn nar_ids(server: &TestServer) -> Vec<i64> {
    Nar::find()
        .order_by_asc(nar::Column::Id)
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.id)
        .collect()
}

/// Returns the state of chunk `id`, or `None` if its row is gone.
async fn chunk_state(server: &TestServer, id: i64) -> Option<ChunkState> {
    Chunk::find_by_id(id)
        .select_only()
        .column(chunk::Column::State)
        .into_tuple()
        .one(server.db())
        .await
        .unwrap()
}

/// Seeds a cache with the given retention period, in seconds.
async fn seed_cache_with_retention(
    server: &TestServer,
    name: &str,
    retention: Option<i32>,
) -> cache::Model {
    server
        .seed_cache(name, |c| c.retention_period = Set(retention))
        .await
}

/// Seeds an object created `created` ago and last accessed `accessed` ago.
async fn seed_aged_object(
    server: &TestServer,
    cache: &cache::Model,
    nar: &nar::Model,
    store_path_hash: &str,
    created: ChronoDuration,
    accessed: Option<ChronoDuration>,
) {
    let now = Utc::now();
    server
        .seed_object(cache.id, nar.id, store_path_hash, |o| {
            o.created_at = Set(now - created);
            o.last_accessed_at = Set(accessed.map(|a| now - a));
        })
        .await;
}

/// Seeds a cache without its own retention period, holding one object per
/// `(store_path_hash, age)`, each created `age` ago and never accessed.
async fn seed_aged_objects(server: &TestServer, objects: &[(&str, ChronoDuration)]) {
    let cache = server.seed_cache("test", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    for (hash, age) in objects {
        seed_aged_object(server, &cache, &nar, hash, *age, None).await;
    }
}

/// Writes storage file `name` and seeds a chunk backed by it, then applies `f`
/// before insertion.
async fn seed_chunk_with_file(
    server: &TestServer,
    name: &str,
    f: impl FnOnce(&mut chunk::ActiveModel),
) -> chunk::Model {
    let remote_file = server.put_storage_file(name, b"chunk data").await;
    server
        .seed_chunk(|c| {
            c.remote_file_id = Set(remote_file.remote_file_id());
            c.remote_file = Set(DbJson(remote_file));
            f(c);
        })
        .await
}

/// Revokes the token with JWT ID `jti` that expires at `expires_at`.
async fn seed_jti_revocation(server: &TestServer, jti: &str, expires_at: DateTime<Utc>) {
    let revocation = Revocation::JwtId {
        jti: jti.to_string(),
        expires_at: Some(expires_at.timestamp()),
    };
    revocation::revoke(server.db(), &revocation, None, Utc::now())
        .await
        .unwrap();
}

/// Revokes every token of subject `sub` issued before `revoked_before`.
async fn seed_subject_revocation(server: &TestServer, sub: &str, revoked_before: DateTime<Utc>) {
    let revocation = Revocation::Subject {
        sub: sub.to_string(),
        revoked_before: revoked_before.timestamp(),
    };
    revocation::revoke(server.db(), &revocation, None, Utc::now())
        .await
        .unwrap();
}

/// Returns the targets of all token revocations, sorted.
async fn revocation_targets(server: &TestServer) -> Vec<String> {
    TokenRevocation::find()
        .order_by_asc(token_revocation::Column::Target)
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.target)
        .collect()
}

async fn run_full_pass(server: &TestServer) {
    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();
    run_reap_orphan_nars(server.state()).await.unwrap();
    run_reap_orphan_chunks(server.state()).await.unwrap();
}

#[tokio::test]
async fn retention_considers_creation_and_last_access() {
    let server = TestServer::new().await;
    let cache = seed_cache_with_retention(&server, "test", Some(DAY)).await;
    let nar = server.seed_nar(|_| {}).await;
    let (hour, two_days) = (ChronoDuration::hours(1), ChronoDuration::days(2));
    seed_aged_object(&server, &cache, &nar, "never-accessed", two_days, None).await;
    seed_aged_object(
        &server,
        &cache,
        &nar,
        "accessed-recently",
        two_days,
        Some(hour),
    )
    .await;
    seed_aged_object(&server, &cache, &nar, "created-recently", hour, None).await;
    seed_aged_object(
        &server,
        &cache,
        &nar,
        "accessed-long-ago",
        two_days,
        Some(two_days),
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(
        object_hashes(&server).await,
        ["accessed-recently", "created-recently"]
    );
}

#[tokio::test]
async fn zero_retention_disables_collection() {
    // No default and no per-cache period.
    let server = TestServer::new().await;
    let cache = seed_cache_with_retention(&server, "unset", None).await;
    let nar = server.seed_nar(|_| {}).await;
    let decade = ChronoDuration::days(3650);
    seed_aged_object(&server, &cache, &nar, "unset", decade, None).await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();
    assert_eq!(object_hashes(&server).await, ["unset"]);

    // A per-cache 0 overrides a non-zero default.
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "1day"
        "#,
    )
    .await;
    let cache = seed_cache_with_retention(&server, "explicit-zero", Some(0)).await;
    let nar = server.seed_nar(|_| {}).await;
    seed_aged_object(&server, &cache, &nar, "explicit-zero", decade, None).await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();
    assert_eq!(object_hashes(&server).await, ["explicit-zero"]);
}

#[tokio::test]
async fn default_retention_applies_only_to_caches_without_their_own() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "1day"
        "#,
    )
    .await;
    let default = seed_cache_with_retention(&server, "default", None).await;
    let long = seed_cache_with_retention(&server, "long", Some(30 * DAY)).await;
    let nar = server.seed_nar(|_| {}).await;
    let (hour, two_days) = (ChronoDuration::hours(1), ChronoDuration::days(2));
    seed_aged_object(&server, &default, &nar, "default-old", two_days, None).await;
    seed_aged_object(&server, &default, &nar, "default-young", hour, None).await;
    seed_aged_object(&server, &long, &nar, "long-old", two_days, None).await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["default-young", "long-old"]);
}

#[tokio::test]
async fn nar_shared_with_another_cache_survives_full_pass() {
    let server = TestServer::new().await;
    let expiring = seed_cache_with_retention(&server, "expiring", Some(DAY)).await;
    let keeping = seed_cache_with_retention(&server, "keeping", None).await;
    let nar = server.seed_nar(|_| {}).await;
    let chunk = seed_chunk_with_file(&server, "shared-chunk", |_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;
    let two_days = ChronoDuration::days(2);
    seed_aged_object(&server, &expiring, &nar, "expiring", two_days, None).await;
    seed_aged_object(&server, &keeping, &nar, "keeping", two_days, None).await;

    run_full_pass(&server).await;

    assert_eq!(object_hashes(&server).await, ["keeping"]);
    assert_eq!(nar_ids(&server).await, [nar.id]);
    assert_eq!(
        chunk_state(&server, chunk.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(server.storage_files(), ["shared-chunk"]);
}

#[tokio::test]
async fn retention_cutoff_is_exclusive() {
    let server = TestServer::new().await;
    let cache = seed_cache_with_retention(&server, "test", Some(DAY)).await;
    let nar = server.seed_nar(|_| {}).await;
    let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let cutoff = now - ChronoDuration::seconds(DAY.into());
    let second = ChronoDuration::seconds(1);
    let objects = [
        ("at-cutoff", cutoff, None),
        ("before-cutoff", cutoff - second, None),
        ("accessed-at-cutoff", cutoff - second, Some(cutoff)),
        (
            "accessed-before-cutoff",
            cutoff - second,
            Some(cutoff - second),
        ),
    ];
    for (hash, created, accessed) in objects {
        server
            .seed_object(cache.id, nar.id, hash, |o| {
                o.created_at = Set(created);
                o.last_accessed_at = Set(accessed);
            })
            .await;
    }

    run_time_based_garbage_collection(server.state(), now)
        .await
        .unwrap();

    assert_eq!(
        object_hashes(&server).await,
        ["accessed-at-cutoff", "at-cutoff"]
    );
}

#[tokio::test]
async fn default_retention_beyond_i32_seconds_keeps_young_objects() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "100years"
        "#,
    )
    .await;
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("old", ChronoDuration::days(365 * 90)),
            ("expired", ChronoDuration::days(365 * 101)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "old"]);
}

#[tokio::test]
async fn default_retention_of_2_pow_32_seconds_still_collects() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "4294967296s"
        "#,
    )
    .await;
    let period = ChronoDuration::seconds(1 << 32);
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("young", period - ChronoDuration::days(1)),
            ("expired", period + ChronoDuration::days(1)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "young"]);
}

#[tokio::test]
async fn default_retention_before_earliest_time_keeps_everything() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "1000000years"
        "#,
    )
    .await;
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("old", ChronoDuration::days(365 * 1000)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "old"]);
}

#[tokio::test]
async fn reap_orphan_nars_deletes_only_unreferenced_valid_unheld_nars() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("test", |_| {}).await;
    let orphan = server.seed_nar(|_| {}).await;
    let chunk = server.seed_chunk(|_| {}).await;
    server.seed_chunkref(orphan.id, 0, Some(chunk.id)).await;
    let held = server.seed_nar(|n| n.holders_count = Set(1)).await;
    let pending = server
        .seed_nar(|n| n.state = Set(NarState::PendingUpload))
        .await;
    let used = server.seed_nar(|_| {}).await;
    server.seed_object(cache.id, used.id, "used", |_| {}).await;

    run_reap_orphan_nars(server.state()).await.unwrap();

    assert_eq!(nar_ids(&server).await, [held.id, pending.id, used.id]);
    assert_eq!(ChunkRef::find().count(server.db()).await.unwrap(), 0);
    // The chunk itself is only reaped by the chunk pass.
    assert_eq!(
        chunk_state(&server, chunk.id).await,
        Some(ChunkState::Valid)
    );
}

#[tokio::test]
async fn shared_chunk_is_reaped_after_its_last_nar() {
    let server = TestServer::new().await;
    let nar1 = server.seed_nar(|_| {}).await;
    let nar2 = server.seed_nar(|_| {}).await;
    let chunk = seed_chunk_with_file(&server, "shared-chunk", |_| {}).await;
    server.seed_chunkref(nar1.id, 0, Some(chunk.id)).await;
    let nar2_ref = server.seed_chunkref(nar2.id, 0, Some(chunk.id)).await;
    // Keep nar2 alive for the first pass.
    let cache = server.seed_cache("test", |_| {}).await;
    let object = server
        .seed_object(cache.id, nar2.id, "keeper", |_| {})
        .await;

    run_reap_orphan_nars(server.state()).await.unwrap();
    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(nar_ids(&server).await, [nar2.id]);
    assert_eq!(
        chunk_state(&server, chunk.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(server.storage_files(), ["shared-chunk"]);

    Object::delete_by_id(object.id)
        .exec(server.db())
        .await
        .unwrap();
    run_reap_orphan_nars(server.state()).await.unwrap();
    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(nar_ids(&server).await, Vec::<i64>::new());
    assert!(
        ChunkRef::find_by_id(nar2_ref.id)
            .one(server.db())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(chunk_state(&server, chunk.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
}

#[tokio::test]
async fn reap_orphan_chunks_keeps_held_pending_and_referenced_chunks() {
    let server = TestServer::new().await;
    let held = seed_chunk_with_file(&server, "held", |c| c.holders_count = Set(1)).await;
    let pending = seed_chunk_with_file(&server, "pending", |c| {
        c.state = Set(ChunkState::PendingUpload)
    })
    .await;
    let referenced = seed_chunk_with_file(&server, "referenced", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(referenced.id)).await;

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(chunk_state(&server, held.id).await, Some(ChunkState::Valid));
    assert_eq!(
        chunk_state(&server, pending.id).await,
        Some(ChunkState::PendingUpload)
    );
    assert_eq!(
        chunk_state(&server, referenced.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(server.storage_files(), ["held", "pending", "referenced"]);
}

#[tokio::test]
async fn reap_orphan_chunks_revives_deleted_chunks_with_a_reference() {
    let server = TestServer::new().await;
    let deleted = |c: &mut chunk::ActiveModel| c.state = Set(ChunkState::Deleted);
    let referenced = seed_chunk_with_file(&server, "referenced", deleted).await;
    let unreferenced = seed_chunk_with_file(&server, "unreferenced", deleted).await;
    let nar = server.seed_nar(|_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(referenced.id)).await;

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(
        chunk_state(&server, referenced.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(chunk_state(&server, unreferenced.id).await, None);
    assert_eq!(server.storage_files(), ["referenced"]);
}

#[tokio::test]
async fn failed_chunk_file_deletion_does_not_block_other_chunks() {
    let server = TestServer::new().await;
    // A chunk whose file was never written: deleting it from storage fails.
    let missing = server.seed_chunk(|_| {}).await;
    let present = seed_chunk_with_file(&server, "present", |_| {}).await;

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(chunk_state(&server, present.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
    assert_ne!(
        chunk_state(&server, missing.id).await,
        Some(ChunkState::Valid)
    );
}

#[tokio::test]
async fn chunk_with_missing_file_is_removed() {
    let server = TestServer::new().await;
    let missing = server.seed_chunk(|_| {}).await;

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(chunk_state(&server, missing.id).await, None);
}

#[tokio::test]
async fn chunks_with_missing_files_do_not_starve_deletions() {
    let server = TestServer::new().await;
    // One SQLite batch worth of deleted chunks with no file.
    for _ in 0..500 {
        server
            .seed_chunk(|c| c.state = Set(ChunkState::Deleted))
            .await;
    }
    let orphan = seed_chunk_with_file(&server, "orphan", |_| {}).await;

    for _ in 0..2 {
        run_reap_orphan_chunks(server.state()).await.unwrap();
    }

    assert_eq!(chunk_state(&server, orphan.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
}

#[tokio::test]
async fn reap_orphan_chunks_reaps_more_than_one_batch_per_run() {
    let server = TestServer::new().await;
    // More than one SQLite batch of 500.
    for i in 0..501 {
        seed_chunk_with_file(&server, &format!("chunk-{i:03}"), |_| {}).await;
    }

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(Chunk::find().count(server.db()).await.unwrap(), 0);
    assert_eq!(server.storage_files(), Vec::<String>::new());
}

#[tokio::test]
async fn failing_chunks_do_not_stop_later_ones() {
    let server = TestServer::new().await;
    // One SQLite batch of Deleted chunks whose file the local backend can
    // never delete, ahead of a reapable orphan.
    for i in 0..500 {
        let remote_file = RemoteFile::Http(HttpRemoteFile {
            url: format!("https://example.com/{i}"),
        });
        server
            .seed_chunk(|c| {
                c.state = Set(ChunkState::Deleted);
                c.remote_file_id = Set(remote_file.remote_file_id());
                c.remote_file = Set(DbJson(remote_file));
            })
            .await;
    }
    let orphan = seed_chunk_with_file(&server, "orphan", |_| {}).await;

    run_reap_orphan_chunks(server.state()).await.unwrap();

    assert_eq!(chunk_state(&server, orphan.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
    let failing = Chunk::find()
        .filter(chunk::Column::State.eq(ChunkState::Deleted))
        .count(server.db())
        .await
        .unwrap();
    assert_eq!(
        failing, 500,
        "failed deletions stay Deleted for the next run"
    );
}

#[tokio::test]
async fn reaping_stops_after_the_batch_cap() {
    let server = TestServer::new().await;
    let mut ids = Vec::new();
    for _ in 0..10 {
        ids.push(
            server
                .seed_chunk(|c| c.state = Set(ChunkState::Deleted))
                .await
                .id,
        );
    }
    let storage = server.state().storage().await.unwrap();

    // Three batches of two: the six lowest IDs.
    let deleted = reap_deleted_chunks(server.db(), storage, 2, 3)
        .await
        .unwrap();
    assert_eq!(deleted, 6);
    let remaining: Vec<i64> = Chunk::find()
        .select_only()
        .column(chunk::Column::Id)
        .order_by_asc(chunk::Column::Id)
        .into_tuple()
        .all(server.db())
        .await
        .unwrap();
    assert_eq!(remaining, ids[6..]);

    let deleted = reap_deleted_chunks(server.db(), storage, 2, 3)
        .await
        .unwrap();
    assert_eq!(deleted, 4);
    assert_eq!(Chunk::find().count(server.db()).await.unwrap(), 0);
}

#[tokio::test]
async fn run_garbage_collection_returns_when_disabled_or_cancelled() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        interval = "0s"
        "#,
    )
    .await;
    // Interval 0 disables GC even though nothing ever cancels the token.
    tokio::time::timeout(
        Duration::from_secs(5),
        run_garbage_collection(server.state().clone(), CancellationToken::new()),
    )
    .await
    .expect("disabled GC must return immediately");

    let server = TestServer::builder()
        .config(
            r#"
            [garbage-collection]
            interval = "1h"
            "#,
        )
        .file_db()
        .build()
        .await;
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    tokio::time::timeout(
        Duration::from_secs(5),
        run_garbage_collection(server.state().clone(), cancelled),
    )
    .await
    .expect("GC with a cancelled token must return immediately");

    // Cancelled while sleeping between runs, after the first run.
    let nar = server.seed_nar(|_| {}).await;
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run_garbage_collection(
        server.state().clone(),
        shutdown.clone(),
    ));
    eventually("the first GC run to reap the orphan NAR", || async {
        Nar::find_by_id(nar.id)
            .one(server.db())
            .await
            .unwrap()
            .is_none()
    })
    .await;
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("GC must stop promptly when cancelled")
        .unwrap();
}

#[tokio::test]
async fn run_garbage_collection_once_runs_all_passes() {
    let server = TestServer::builder()
        .config(
            r#"
            [garbage-collection]
            default-retention-period = "1day"
            "#,
        )
        .file_db()
        .build()
        .await;
    let cache = server.seed_cache("test", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    let chunk = seed_chunk_with_file(&server, "chunk", |_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;
    let two_days = ChronoDuration::days(2);
    seed_aged_object(&server, &cache, &nar, "expired", two_days, None).await;
    seed_jti_revocation(&server, "expired", Utc::now() - two_days).await;

    run_garbage_collection_once(server.state()).await.unwrap();

    assert_eq!(object_hashes(&server).await, Vec::<String>::new());
    assert_eq!(nar_ids(&server).await, Vec::<i64>::new());
    assert_eq!(chunk_state(&server, chunk.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
    assert_eq!(revocation_targets(&server).await, Vec::<String>::new());
}

#[tokio::test]
async fn locked_nar_is_reaped_only_after_release() {
    let server = TestServer::new().await;
    let nar = server.seed_nar(|_| {}).await;
    let hash = Hash::from_typed(&nar.nar_hash).unwrap();

    let guard = server.db().find_and_lock_nar(&hash).await.unwrap().unwrap();
    run_reap_orphan_nars(server.state()).await.unwrap();
    assert_eq!(nar_ids(&server).await, [nar.id]);

    drop(guard);
    server.wait_holders_zero().await;
    run_reap_orphan_nars(server.state()).await.unwrap();
    assert_eq!(nar_ids(&server).await, Vec::<i64>::new());
}

#[tokio::test]
async fn locked_chunk_is_reaped_only_after_release() {
    let server = TestServer::new().await;
    let chunk = seed_chunk_with_file(&server, "chunk", |_| {}).await;
    let hash = Hash::from_typed(&chunk.chunk_hash).unwrap();

    let guard = server
        .db()
        .find_and_lock_chunk(&hash, Compression::None)
        .await
        .unwrap()
        .unwrap();
    run_reap_orphan_chunks(server.state()).await.unwrap();
    assert_eq!(
        chunk_state(&server, chunk.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(server.storage_files(), ["chunk"]);

    drop(guard);
    server.wait_holders_zero().await;
    run_reap_orphan_chunks(server.state()).await.unwrap();
    assert_eq!(chunk_state(&server, chunk.id).await, None);
    assert_eq!(server.storage_files(), Vec::<String>::new());
}

/// Starts an upload of a 1 MiB NAR whose body is `body`, and returns the
/// request's task.
///
/// The NAR info claims the whole NAR, so `body` must end early to fail it.
fn start_upload(
    server: &TestServer,
    body: axum::body::Body,
) -> tokio::task::JoinHandle<axum::http::StatusCode> {
    use axum::http::Method;
    use tower::ServiceExt;

    use crate::testing::fake_nar_info;
    use attic::api::v1::upload_path::ATTIC_NAR_INFO;

    let nar = attic::testing::get_fake_data(1024 * 1024);
    let info = fake_nar_info("demo", &nar, "3n58xw4373jp0ljirf06d8077j15pc4j");
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
    .body(body)
    .unwrap();
    let router = server.router();
    tokio::spawn(async move { router.oneshot(req).await.unwrap().status() })
}

/// Server configuration for a chunked [`start_upload`] in small chunks.
const SMALL_CHUNKS: &str = r#"
[compression]
type = "none"

[chunking]
nar-size-threshold = 1
min-size = 256
avg-size = 1024
max-size = 4096
"#;

/// Waits until the orphan passes have removed everything a failed upload left
/// behind: its NAR, chunkrefs, chunks and chunk files.
async fn assert_failed_upload_is_reaped(server: &TestServer) {
    eventually("the failed upload to be reaped", || async {
        run_reap_orphan_nars(server.state()).await.unwrap();
        run_reap_orphan_chunks(server.state()).await.unwrap();
        nar_ids(server).await.is_empty()
            && ChunkRef::find().count(server.db()).await.unwrap() == 0
            && Chunk::find().count(server.db()).await.unwrap() == 0
            && server.storage_files().is_empty()
    })
    .await;
}

#[tokio::test]
async fn chunked_upload_with_a_body_error_is_reaped() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;

    let nar = attic::testing::get_fake_data(1024 * 1024);
    let body = futures::stream::iter([
        Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])),
        Err(std::io::Error::other("connection reset")),
    ]);
    let status = start_upload(&server, axum::body::Body::from_stream(body))
        .await
        .unwrap();
    assert!(status.is_client_error(), "{status}");

    assert_failed_upload_is_reaped(&server).await;
}

#[tokio::test]
async fn cancelled_chunked_upload_is_reaped() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;

    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(1);
    let body = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let upload = start_upload(&server, axum::body::Body::from_stream(body));
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])))
        .await
        .unwrap();
    eventually("some chunks to be uploaded", || async {
        Chunk::find().count(server.db()).await.unwrap() > 100
    })
    .await;

    // The client disconnects with the body half sent.
    upload.abort();
    assert!(upload.await.unwrap_err().is_cancelled());
    drop(tx);

    assert_failed_upload_is_reaped(&server).await;
}

/// Objects of a soft-deleted cache can no longer be served, and retention GC is
/// the only thing that reclaims their space, so it still collects them.
#[tokio::test]
async fn retention_collects_objects_of_soft_deleted_caches() {
    let server = TestServer::new().await;
    let cache = server
        .seed_cache("deleted", |c| {
            c.retention_period = Set(Some(DAY));
            c.deleted_at = Set(Some(Utc::now()));
        })
        .await;
    let nar = server.seed_nar(|_| {}).await;
    let (hour, two_days) = (ChronoDuration::hours(1), ChronoDuration::days(2));
    seed_aged_object(&server, &cache, &nar, "expired", two_days, None).await;
    seed_aged_object(&server, &cache, &nar, "young", hour, None).await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["young"]);
}

#[tokio::test]
async fn gc_runs_alongside_api_writes_without_lock_conflicts() {
    let server = TestServer::builder()
        .config(
            r#"
            [garbage-collection]
            default-retention-period = "1day"
            "#,
        )
        .file_db()
        .build()
        .await;
    // Without a busy handler, any SQLite lock conflict surfaces as an error
    // instead of a wait.
    server
        .db()
        .execute_unprepared("PRAGMA busy_timeout = 0")
        .await
        .unwrap();

    let nar = server.seed_nar(|_| {}).await;
    for c in 0..20 {
        let cache = server.seed_cache(&format!("old{c}"), |_| {}).await;
        for o in 0..5 {
            let hash = format!("{c}x{o}");
            seed_aged_object(&server, &cache, &nar, &hash, ChronoDuration::days(2), None).await;
        }
    }

    // The same state as the API, as atticusd shares it in monolithic mode.
    let gc = run_garbage_collection_once(server.state());
    // create_cache panics unless the server answers 200.
    let creates = join_all((0..50).map(|i| {
        let server = &server;
        async move { server.create_cache(&format!("new{i}"), false).await }
    }));
    let (gc, _) = tokio::join!(gc, creates);
    gc.unwrap();
    assert_eq!(object_hashes(&server).await, Vec::<String>::new());
}

/// A valid store path hash made of one repeated character.
fn hash(c: char) -> String {
    c.to_string().repeat(32)
}

/// Adds a pin to a cache that keeps the objects with the hashes `kept`.
async fn add_pin(server: &TestServer, cache_id: i64, name: &str, kept: &[char]) -> i64 {
    let pin = pin::ActiveModel {
        cache_id: Set(cache_id),
        name: Set(name.to_string()),
        store_path_hash: Set(hash(kept[0])),
        store_path: Set(format!("/nix/store/{}-{}", hash(kept[0]), kept[0])),
        ..Default::default()
    }
    .insert(server.db())
    .await
    .unwrap();

    for c in kept {
        pin_object::ActiveModel {
            pin_id: Set(pin.id),
            cache_id: Set(cache_id),
            store_path_hash: Set(hash(*c)),
            ..Default::default()
        }
        .insert(server.db())
        .await
        .unwrap();
    }

    pin.id
}

/// Returns the hashes of the objects left in a cache, sorted.
async fn remaining(server: &TestServer, cache_id: i64) -> Vec<String> {
    Object::find()
        .filter(object::Column::CacheId.eq(cache_id))
        .order_by_asc(object::Column::StorePathHash)
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.store_path_hash)
        .collect()
}

/// Seeds caches `a` and `b`, both with a one-day retention period and sharing
/// one NAR. `a` holds objects `0` to `3` created two days ago and a fresh
/// object `4`, and a pin keeps `0`, `1` and `4`; `b` holds objects `0` and
/// `1` created two days ago. Returns `a`, `b`, the NAR and a cutoff one day
/// ago.
async fn seed_pin_fixture(
    server: &TestServer,
) -> (cache::Model, cache::Model, nar::Model, DateTime<Utc>) {
    let a = seed_cache_with_retention(server, "a", Some(DAY)).await;
    let b = seed_cache_with_retention(server, "b", Some(DAY)).await;
    let nar = server.seed_nar(|_| {}).await;
    let old = ChronoDuration::days(2);
    for (cache, c, created) in [
        (&a, '0', old),
        (&a, '1', old),
        (&a, '2', old),
        (&a, '3', old),
        (&a, '4', ChronoDuration::zero()),
        (&b, '0', old),
        (&b, '1', old),
    ] {
        seed_aged_object(server, cache, &nar, &hash(c), created, None).await;
    }
    add_pin(server, a.id, "keep", &['0', '1', '4']).await;

    (a, b, nar, Utc::now() - ChronoDuration::days(1))
}

#[tokio::test]
async fn pinned_objects_are_kept() {
    let server = TestServer::new().await;
    let (a, _, _, cutoff) = seed_pin_fixture(&server).await;

    // `4` is pinned but not expired, so it is not counted as kept by the pin.
    assert_eq!(
        delete_expired_objects(server.db(), a.id, cutoff)
            .await
            .unwrap(),
        (2, 2)
    );
    assert_eq!(
        remaining(&server, a.id).await,
        [hash('0'), hash('1'), hash('4')]
    );
}

#[tokio::test]
async fn pins_keep_objects_of_their_own_cache_only() {
    let server = TestServer::new().await;
    let (a, b, _, cutoff) = seed_pin_fixture(&server).await;

    assert_eq!(
        delete_expired_objects(server.db(), b.id, cutoff)
            .await
            .unwrap(),
        (2, 0)
    );
    assert!(remaining(&server, b.id).await.is_empty());
    assert_eq!(remaining(&server, a.id).await.len(), 5);
}

#[tokio::test]
async fn pins_of_a_soft_deleted_cache_keep_nothing() {
    let server = TestServer::new().await;
    let (a, _, _, cutoff) = seed_pin_fixture(&server).await;
    cache::ActiveModel {
        id: Set(a.id),
        deleted_at: Set(Some(Utc::now())),
        ..Default::default()
    }
    .update(server.db())
    .await
    .unwrap();

    assert_eq!(
        delete_expired_objects(server.db(), a.id, cutoff)
            .await
            .unwrap(),
        (4, 0)
    );
    assert_eq!(remaining(&server, a.id).await, [hash('4')]);
}

#[tokio::test]
async fn unpinned_objects_are_collected() {
    let server = TestServer::new().await;
    let (a, _, _, cutoff) = seed_pin_fixture(&server).await;
    pin::Entity::delete_many().exec(server.db()).await.unwrap();

    assert_eq!(
        delete_expired_objects(server.db(), a.id, cutoff)
            .await
            .unwrap(),
        (4, 0)
    );
    assert_eq!(remaining(&server, a.id).await, [hash('4')]);
}

#[tokio::test]
async fn objects_kept_by_two_pins_are_kept_while_either_remains() {
    let server = TestServer::new().await;
    let (a, _, _, cutoff) = seed_pin_fixture(&server).await;
    let second = add_pin(&server, a.id, "also", &['1', '2']).await;

    assert_eq!(
        delete_expired_objects(server.db(), a.id, cutoff)
            .await
            .unwrap(),
        (1, 3)
    );
    assert_eq!(
        remaining(&server, a.id).await,
        [hash('0'), hash('1'), hash('2'), hash('4')]
    );

    pin::Entity::delete_by_id(second)
        .exec(server.db())
        .await
        .unwrap();
    assert_eq!(
        delete_expired_objects(server.db(), a.id, cutoff)
            .await
            .unwrap(),
        (1, 2)
    );
    assert_eq!(
        remaining(&server, a.id).await,
        [hash('0'), hash('1'), hash('4')]
    );
}

/// A full pass keeps the pinned objects and the NAR behind them, and
/// collects the expired objects no pin keeps, in every cache.
#[tokio::test]
async fn full_pass_keeps_pinned_objects() {
    let server = TestServer::new().await;
    let (a, b, nar, _) = seed_pin_fixture(&server).await;

    run_full_pass(&server).await;

    assert_eq!(
        remaining(&server, a.id).await,
        [hash('0'), hash('1'), hash('4')]
    );
    assert!(remaining(&server, b.id).await.is_empty());
    assert_eq!(nar_ids(&server).await, [nar.id]);
}

#[tokio::test]
async fn prune_deletes_jti_revocations_a_day_after_expiry() {
    let server = TestServer::new().await;
    let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    seed_jti_revocation(&server, "expired-2d-ago", now - ChronoDuration::days(2)).await;
    seed_jti_revocation(&server, "expired-12h-ago", now - ChronoDuration::hours(12)).await;
    seed_jti_revocation(&server, "expires-tomorrow", now + ChronoDuration::days(1)).await;
    seed_subject_revocation(&server, "alice", now - ChronoDuration::days(30)).await;
    let version = revocation::load_version(server.db()).await.unwrap();

    run_prune_token_revocations(server.state(), now)
        .await
        .unwrap();

    assert_eq!(
        revocation_targets(&server).await,
        ["alice", "expired-12h-ago", "expires-tomorrow"]
    );
    assert_eq!(
        revocation::load_version(server.db()).await.unwrap(),
        version + 1
    );
}

#[tokio::test]
async fn prune_without_expired_revocations_keeps_the_version() {
    let server = TestServer::new().await;
    let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    seed_jti_revocation(&server, "expired-12h-ago", now - ChronoDuration::hours(12)).await;
    seed_subject_revocation(&server, "alice", now - ChronoDuration::days(30)).await;
    let version = revocation::load_version(server.db()).await.unwrap();

    run_prune_token_revocations(server.state(), now)
        .await
        .unwrap();

    assert_eq!(
        revocation_targets(&server).await,
        ["alice", "expired-12h-ago"]
    );
    assert_eq!(
        revocation::load_version(server.db()).await.unwrap(),
        version
    );
}

/// Returns the time `hours` hours ago.
fn hours_ago(hours: i64) -> DateTime<Utc> {
    Utc::now() - ChronoDuration::hours(hours)
}

/// Returns the state of NAR `id`, or `None` if its row is gone.
async fn nar_state(server: &TestServer, id: i64) -> Option<NarState> {
    Nar::find_by_id(id)
        .select_only()
        .column(nar::Column::State)
        .into_tuple()
        .one(server.db())
        .await
        .unwrap()
}

/// Seeds a pending NAR created at `created_at`, then applies `f` before
/// insertion.
async fn seed_pending_nar(
    server: &TestServer,
    created_at: DateTime<Utc>,
    f: impl FnOnce(&mut nar::ActiveModel),
) -> nar::Model {
    server
        .seed_nar(|n| {
            n.state = Set(NarState::PendingUpload);
            n.created_at = Set(created_at);
            f(n);
        })
        .await
}

/// Seeds a pending chunk backed by storage file `name`, created at
/// `created_at`, then applies `f` before insertion.
async fn seed_pending_chunk_with_file(
    server: &TestServer,
    name: &str,
    created_at: DateTime<Utc>,
    f: impl FnOnce(&mut chunk::ActiveModel),
) -> chunk::Model {
    seed_chunk_with_file(server, name, |c| {
        c.state = Set(ChunkState::PendingUpload);
        c.created_at = Set(created_at);
        f(c);
    })
    .await
}

#[tokio::test]
async fn stale_unheld_pending_nar_and_chunk_are_reaped() {
    let server = TestServer::new().await;
    let stale_nar = seed_pending_nar(&server, hours_ago(25), |_| {}).await;
    let stale_chunk = seed_pending_chunk_with_file(&server, "stale", hours_ago(25), |_| {}).await;
    // As old, but Valid and in use.
    let cache = server.seed_cache("test", |_| {}).await;
    let used_nar = server.seed_nar(|n| n.created_at = Set(hours_ago(25))).await;
    let used_chunk =
        seed_chunk_with_file(&server, "used", |c| c.created_at = Set(hours_ago(25))).await;
    server
        .seed_chunkref(used_nar.id, 0, Some(used_chunk.id))
        .await;
    server
        .seed_object(cache.id, used_nar.id, "used", |_| {})
        .await;

    run_garbage_collection_once(server.state()).await.unwrap();

    assert_eq!(nar_state(&server, stale_nar.id).await, None);
    assert_eq!(chunk_state(&server, stale_chunk.id).await, None);
    assert_eq!(nar_ids(&server).await, [used_nar.id]);
    assert_eq!(
        chunk_state(&server, used_chunk.id).await,
        Some(ChunkState::Valid)
    );
    assert_eq!(server.storage_files(), ["used"]);
}

#[tokio::test]
async fn pending_uploads_younger_than_the_timeout_are_kept() {
    let server = TestServer::new().await;
    let now = Utc::now();
    let at_cutoff = now - PENDING_UPLOAD_TIMEOUT;
    let young = now - ChronoDuration::hours(23);
    let young_nar = seed_pending_nar(&server, young, |_| {}).await;
    let cutoff_nar = seed_pending_nar(&server, at_cutoff, |_| {}).await;
    let young_chunk = seed_pending_chunk_with_file(&server, "young", young, |_| {}).await;
    let cutoff_chunk = seed_pending_chunk_with_file(&server, "cutoff", at_cutoff, |_| {}).await;

    run_reap_stale_pending_uploads(server.state(), now)
        .await
        .unwrap();
    run_reap_orphan_chunks(server.state()).await.unwrap();

    for nar in [young_nar, cutoff_nar] {
        assert_eq!(
            nar_state(&server, nar.id).await,
            Some(NarState::PendingUpload)
        );
    }
    for chunk in [young_chunk, cutoff_chunk] {
        assert_eq!(
            chunk_state(&server, chunk.id).await,
            Some(ChunkState::PendingUpload)
        );
    }
    assert_eq!(server.storage_files(), ["cutoff", "young"]);
}

#[tokio::test]
async fn held_pending_uploads_are_kept_however_old() {
    let server = TestServer::new().await;
    let nar = seed_pending_nar(&server, hours_ago(30 * 24), |n| n.holders_count = Set(1)).await;
    let chunk = seed_pending_chunk_with_file(&server, "held", hours_ago(30 * 24), |c| {
        c.holders_count = Set(1)
    })
    .await;

    run_garbage_collection_once(server.state()).await.unwrap();

    assert_eq!(
        nar_state(&server, nar.id).await,
        Some(NarState::PendingUpload)
    );
    assert_eq!(
        chunk_state(&server, chunk.id).await,
        Some(ChunkState::PendingUpload)
    );
    assert_eq!(server.storage_files(), ["held"]);
}

#[tokio::test]
async fn stale_pending_chunk_without_a_file_is_removed() {
    let server = TestServer::new().await;
    // The upload never wrote the file.
    let chunk = server
        .seed_chunk(|c| {
            c.state = Set(ChunkState::PendingUpload);
            c.created_at = Set(hours_ago(25));
        })
        .await;

    run_garbage_collection_once(server.state()).await.unwrap();

    assert_eq!(chunk_state(&server, chunk.id).await, None);
}

#[tokio::test]
async fn stale_pending_chunks_are_reaped_within_the_batch_cap() {
    let server = TestServer::new().await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        let chunk = server
            .seed_chunk(|c| {
                c.state = Set(ChunkState::PendingUpload);
                c.created_at = Set(hours_ago(25));
            })
            .await;
        ids.push(chunk.id);
    }

    run_reap_stale_pending_uploads(server.state(), Utc::now())
        .await
        .unwrap();
    for &id in &ids {
        assert_eq!(chunk_state(&server, id).await, Some(ChunkState::Deleted));
    }

    // One batch of two.
    let storage = server.state().storage().await.unwrap();
    let deleted = reap_deleted_chunks(server.db(), storage, 2, 1)
        .await
        .unwrap();
    assert_eq!(deleted, 2);
    for &id in &ids[..2] {
        assert_eq!(chunk_state(&server, id).await, None);
    }
    for &id in &ids[2..] {
        assert_eq!(chunk_state(&server, id).await, Some(ChunkState::Deleted));
    }
}

#[tokio::test]
async fn stale_pending_pass_ignores_other_states() {
    let server = TestServer::new().await;
    let mut nars = Vec::new();
    for state in [
        NarState::Valid,
        NarState::ConfirmedDeduplicated,
        NarState::Deleted,
    ] {
        let nar = server
            .seed_nar(|n| {
                n.state = Set(state.clone());
                n.created_at = Set(hours_ago(25));
            })
            .await;
        nars.push((nar.id, state));
    }
    let mut chunks = Vec::new();
    for state in [ChunkState::Valid, ChunkState::ConfirmedDeduplicated] {
        let chunk = server
            .seed_chunk(|c| {
                c.state = Set(state.clone());
                c.created_at = Set(hours_ago(25));
            })
            .await;
        chunks.push((chunk.id, state));
    }

    run_reap_stale_pending_uploads(server.state(), Utc::now())
        .await
        .unwrap();

    for (id, state) in nars {
        assert_eq!(nar_state(&server, id).await, Some(state));
    }
    for (id, state) in chunks {
        assert_eq!(chunk_state(&server, id).await, Some(state));
    }
}

/// Returns a request body that yields what is sent on the returned sender,
/// and ends when it is dropped.
fn channel_body() -> (
    axum::body::Body,
    tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(1);
    let body = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    (axum::body::Body::from_stream(body), tx)
}

/// Waits until a pending chunk exists, and returns its ID.
async fn wait_for_pending_chunk(server: &TestServer) -> i64 {
    let pending = || {
        Chunk::find()
            .filter(chunk::Column::State.eq(ChunkState::PendingUpload))
            .one(server.db())
    };
    eventually("a pending chunk to be inserted", || async {
        pending().await.unwrap().is_some()
    })
    .await;
    pending().await.unwrap().unwrap().id
}

/// Waits until a pending NAR exists, and returns its ID.
async fn wait_for_pending_nar(server: &TestServer) -> i64 {
    let pending = || {
        Nar::find()
            .filter(nar::Column::State.eq(NarState::PendingUpload))
            .one(server.db())
    };
    eventually("a pending NAR to be inserted", || async {
        pending().await.unwrap().is_some()
    })
    .await;
    pending().await.unwrap().unwrap().id
}

/// Waits until a failed upload has released its holds and removed its NAR,
/// and checks that it created no object or chunkref.
async fn wait_failed_upload_cleanup(server: &TestServer) {
    server.wait_holders_zero().await;
    eventually("the failed upload to remove its NAR", || async {
        nar_ids(server).await.is_empty()
    })
    .await;
    assert_eq!(Object::find().count(server.db()).await.unwrap(), 0);
    assert_eq!(ChunkRef::find().count(server.db()).await.unwrap(), 0);
}

#[tokio::test]
async fn unchunked_upload_fails_if_its_pending_chunk_is_reaped() {
    let server = TestServer::with_config(
        r#"
        [chunking]
        nar-size-threshold = 0
        "#,
    )
    .await;
    server.create_cache("demo", false).await;
    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (body, tx) = channel_body();
    let upload = start_upload(&server, body);
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])))
        .await
        .unwrap();
    let chunk_id = wait_for_pending_chunk(&server).await;

    run_reap_stale_pending_uploads(server.state(), Utc::now() + ChronoDuration::hours(25))
        .await
        .unwrap();
    assert_eq!(
        chunk_state(&server, chunk_id).await,
        Some(ChunkState::Deleted)
    );

    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[512 * 1024..])))
        .await
        .unwrap();
    drop(tx);
    let status = upload.await.unwrap();
    assert!(status.is_server_error(), "{status}");

    wait_failed_upload_cleanup(&server).await;
    assert_ne!(
        chunk_state(&server, chunk_id).await,
        Some(ChunkState::Valid)
    );
    run_reap_orphan_chunks(server.state()).await.unwrap();
    assert_eq!(Chunk::find().count(server.db()).await.unwrap(), 0);
    assert_eq!(server.storage_files(), Vec::<String>::new());
}

/// Checks the cleanup after the pending NAR is reaped mid-upload. The
/// conditional transition itself is covered by
/// `chunked_upload_fails_if_its_nar_is_no_longer_pending`.
#[tokio::test]
async fn chunked_upload_fails_if_its_pending_nar_is_reaped() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (body, tx) = channel_body();
    let upload = start_upload(&server, body);
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])))
        .await
        .unwrap();
    let nar_id = wait_for_pending_nar(&server).await;

    run_reap_stale_pending_uploads(server.state(), Utc::now() + ChronoDuration::hours(25))
        .await
        .unwrap();
    assert_eq!(nar_state(&server, nar_id).await, None);

    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[512 * 1024..])))
        .await
        .unwrap();
    drop(tx);
    let status = upload.await.unwrap();
    assert!(status.is_server_error(), "{status}");

    wait_failed_upload_cleanup(&server).await;
    assert_failed_upload_is_reaped(&server).await;
}

#[tokio::test]
async fn chunked_upload_fails_if_its_nar_is_no_longer_pending() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (body, tx) = channel_body();
    let upload = start_upload(&server, body);
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])))
        .await
        .unwrap();
    let nar_id = wait_for_pending_nar(&server).await;

    Nar::update_many()
        .col_expr(
            nar::Column::State,
            sea_orm::sea_query::Expr::value(NarState::Deleted),
        )
        .filter(nar::Column::Id.eq(nar_id))
        .exec(server.db())
        .await
        .unwrap();

    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[512 * 1024..])))
        .await
        .unwrap();
    drop(tx);
    let status = upload.await.unwrap();
    assert!(status.is_server_error(), "{status}");

    wait_failed_upload_cleanup(&server).await;
}

/// Returns a time at which the stale pass would reap a row created at
/// `inserted` but keeps one last refreshed at `refreshed`.
fn between_cutoffs(inserted: DateTime<Utc>, refreshed: DateTime<Utc>) -> DateTime<Utc> {
    assert!(refreshed > inserted);
    inserted + (refreshed - inserted) / 2 + PENDING_UPLOAD_TIMEOUT
}

#[tokio::test]
async fn live_unchunked_upload_refreshes_its_pending_chunk() {
    let server = TestServer::with_config(
        r#"
        [chunking]
        nar-size-threshold = 0
        "#,
    )
    .await;
    server.create_cache("demo", false).await;
    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (body, tx) = channel_body();
    let upload = start_upload(&server, body);
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..512 * 1024])))
        .await
        .unwrap();
    let chunk_id = wait_for_pending_chunk(&server).await;
    let inserted = server.chunk_created_at(chunk_id).await;

    eventually("the heartbeat to refresh the pending chunk", || async {
        server.chunk_created_at(chunk_id).await > inserted
    })
    .await;
    let refreshed = server.chunk_created_at(chunk_id).await;
    run_reap_stale_pending_uploads(server.state(), between_cutoffs(inserted, refreshed))
        .await
        .unwrap();
    assert_eq!(
        chunk_state(&server, chunk_id).await,
        Some(ChunkState::PendingUpload)
    );

    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[512 * 1024..])))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(upload.await.unwrap(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn live_chunked_upload_refreshes_its_pending_nar() {
    let server = TestServer::with_config(SMALL_CHUNKS).await;
    server.create_cache("demo", false).await;
    let nar = attic::testing::get_fake_data(1024 * 1024);
    let (body, tx) = channel_body();
    let upload = start_upload(&server, body);
    // Less than `max-size`, which the chunker reads before it cuts a chunk: the
    // pass below would also reap a pending chunk inserted before its cutoff.
    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[..1024])))
        .await
        .unwrap();
    let nar_id = wait_for_pending_nar(&server).await;
    let inserted = server.nar_created_at(nar_id).await;

    eventually("the heartbeat to refresh the pending NAR", || async {
        server.nar_created_at(nar_id).await > inserted
    })
    .await;
    let refreshed = server.nar_created_at(nar_id).await;
    run_reap_stale_pending_uploads(server.state(), between_cutoffs(inserted, refreshed))
        .await
        .unwrap();
    assert_eq!(
        nar_state(&server, nar_id).await,
        Some(NarState::PendingUpload)
    );

    tx.send(Ok(bytes::Bytes::copy_from_slice(&nar[1024..])))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(upload.await.unwrap(), axum::http::StatusCode::OK);
}
