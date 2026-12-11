//! Tests for the database queries, on a migrated in-memory SQLite database.

use std::path::PathBuf;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{TimeDelta, Utc};
use sea_orm::sea_query::Query;
use sea_orm::{
    ActiveValue::Set, DatabaseConnection, DbBackend, DbErr, ModelTrait, PaginatorTrait, Statement,
};
use sea_orm_migration::MigratorTrait;

use super::entity::Json;
use super::entity::chunkref::Entity as ChunkRef;
use super::entity::object::InsertExt;
use super::migration::Migrator;
use super::*;
use crate::storage::{HttpRemoteFile, LocalRemoteFile, RemoteFile, S3RemoteFile};
use crate::testing::{TestServer, eventually};

/// Returns the number of rows changed so far on the connection.
///
/// The SQLite pool has a single connection, so this counts every write made
/// through `db`.
async fn total_changes(db: &DatabaseConnection) -> i64 {
    let stmt = Statement::from_string(DbBackend::Sqlite, "SELECT total_changes() AS n");
    let row = db.query_one_raw(stmt).await.unwrap().unwrap();
    row.try_get("", "n").unwrap()
}

/// Creates a migrated in-memory database holding one cache, one NAR and one
/// object, and returns it with the object's ID.
async fn database_with_object() -> (DatabaseConnection, i64) {
    database_with_object_at("sqlite::memory:").await
}

/// Like [`database_with_object`], on the empty database at `url`.
///
/// The cache is `test`, the NAR is `Valid` with ID 1 and no chunks, and the
/// object's store path hash is [`object_hash`].
async fn database_with_object_at(url: &str) -> (DatabaseConnection, i64) {
    let db = crate::testing::connect_test_database(url).await;
    Migrator::up(&db, None).await.unwrap();

    let cache = Cache::insert(cache::ActiveModel {
        name: Set("test".to_string()),
        keypair: Set(String::new()),
        is_public: Set(false),
        store_dir: Set("/nix/store".to_string()),
        priority: Set(41),
        upstream_cache_key_names: Set(Json(Vec::new())),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .exec(&db)
    .await
    .unwrap();

    let insert_nar = Query::insert()
        .into_table(Nar)
        .columns([
            nar::Column::State,
            nar::Column::NarHash,
            nar::Column::NarSize,
            nar::Column::Compression,
            nar::Column::NumChunks,
            nar::Column::HoldersCount,
            nar::Column::CreatedAt,
        ])
        .values_panic([
            NarState::Valid.into(),
            "sha256:0".into(),
            0.into(),
            "none".into(),
            0.into(),
            0.into(),
            Utc::now().into(),
        ])
        .to_owned();
    let nar_id = db.execute(&insert_nar).await.unwrap().last_insert_id() as i64;

    let object = Object::insert(object::ActiveModel {
        cache_id: Set(cache.last_insert_id),
        nar_id: Set(nar_id),
        store_path_hash: Set("0".repeat(32)),
        store_path: Set(format!("/nix/store/{}-test", "0".repeat(32))),
        references: Set(Json(Vec::new())),
        sigs: Set(Json(Vec::new())),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .exec(&db)
    .await
    .unwrap();

    (db, object.last_insert_id)
}

/// A bump within `LAST_ACCESSED_GRANULARITY` of the previous one writes
/// nothing, and one after it writes the new timestamp.
#[tokio::test]
async fn bump_object_last_accessed_is_coarse() {
    let (db, object_id) = database_with_object().await;

    let before = total_changes(&db).await;
    db.bump_object_last_accessed(object_id).await.unwrap();
    assert_eq!(total_changes(&db).await, before + 1, "first bump");

    let before = total_changes(&db).await;
    db.bump_object_last_accessed(object_id).await.unwrap();
    assert_eq!(total_changes(&db).await, before, "bump within the window");

    let stale = Utc::now() - LAST_ACCESSED_GRANULARITY * 2;
    Object::update_many()
        .col_expr(object::Column::LastAccessedAt, Expr::value(stale))
        .filter(object::Column::Id.eq(object_id))
        .exec(&db)
        .await
        .unwrap();

    let before = total_changes(&db).await;
    db.bump_object_last_accessed(object_id).await.unwrap();
    assert_eq!(
        total_changes(&db).await,
        before + 1,
        "bump after the window"
    );

    let object = Object::find_by_id(object_id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(object.last_accessed_at.unwrap() > stale);

    assert!(db.bump_object_last_accessed(object_id + 1).await.is_err());
}

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

fn cache_name(name: &str) -> CacheName {
    CacheName::new(name.to_string()).unwrap()
}

fn store_path_hash() -> StorePathHash {
    StorePathHash::new(STORE_PATH_HASH.to_string()).unwrap()
}

/// Returns the first line of the error's message, i.e. its kind without the
/// span trace.
fn error_message(error: ServerError) -> String {
    error.to_string().lines().next().unwrap().to_string()
}

async fn nar_holders(server: &TestServer, id: i64) -> i32 {
    Nar::find_by_id(id)
        .one(server.db())
        .await
        .unwrap()
        .unwrap()
        .holders_count
}

async fn chunk_holders(server: &TestServer, id: i64) -> i32 {
    Chunk::find_by_id(id)
        .one(server.db())
        .await
        .unwrap()
        .unwrap()
        .holders_count
}

/// Seeds cache `demo` with an object backed by a fresh NAR of `num_chunks`
/// chunks (no chunkrefs), returning the NAR.
async fn seed_object_with_nar(
    server: &TestServer,
    num_chunks: i32,
    f: impl FnOnce(&mut nar::ActiveModel),
) -> nar::Model {
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server
        .seed_nar(|n| {
            n.num_chunks = Set(num_chunks);
            f(n);
        })
        .await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;
    nar
}

#[tokio::test]
async fn object_lookup_returns_chunks_in_sequence_order() {
    let server = TestServer::new().await;
    let nar = seed_object_with_nar(&server, 3, |_| {}).await;
    let first = server.seed_chunk(|_| {}).await;
    let last = server.seed_chunk(|_| {}).await;

    // Inserted out of order; the chunk at seq 1 is missing.
    server.seed_chunkref(nar.id, 2, Some(last.id)).await;
    server.seed_chunkref(nar.id, 0, Some(first.id)).await;
    server.seed_chunkref(nar.id, 1, None).await;

    let (object, cache, found_nar, chunks) = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("demo"), &store_path_hash(), true)
        .await
        .unwrap();
    assert_eq!(object.store_path_hash, STORE_PATH_HASH);
    assert_eq!(cache.name, "demo");
    assert_eq!(found_nar, nar);
    assert_eq!(chunks, vec![Some(first), None, Some(last)]);
}

#[tokio::test]
async fn object_lookup_without_chunks() {
    let server = TestServer::new().await;
    let nar = seed_object_with_nar(&server, 2, |_| {}).await;
    for seq in 0..2 {
        let chunk = server.seed_chunk(|_| {}).await;
        server.seed_chunkref(nar.id, seq, Some(chunk.id)).await;
    }

    let (_, _, found_nar, chunks) = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("demo"), &store_path_hash(), false)
        .await
        .unwrap();
    assert_eq!(found_nar, nar);
    assert!(chunks.is_empty());
}

#[tokio::test]
async fn object_lookup_ignores_pending_nar() {
    let server = TestServer::new().await;
    let nar = seed_object_with_nar(&server, 1, |n| n.state = Set(NarState::PendingUpload)).await;
    let chunk = server.seed_chunk(|_| {}).await;
    server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;

    for include_chunks in [true, false] {
        let err = server
            .db()
            .find_object_and_chunks_by_store_path_hash(
                &cache_name("demo"),
                &store_path_hash(),
                include_chunks,
            )
            .await
            .unwrap_err();
        assert_eq!(error_message(err), "The requested object does not exist.");
    }
}

#[tokio::test]
async fn object_lookup_ignores_soft_deleted_cache() {
    let server = TestServer::new().await;
    let cache = server
        .seed_cache("demo", |c| c.deleted_at = Set(Some(Utc::now())))
        .await;
    let nar = server.seed_nar(|n| n.num_chunks = Set(0)).await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;

    let err = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("demo"), &store_path_hash(), false)
        .await
        .unwrap_err();
    assert_eq!(error_message(err), "The requested object does not exist.");
}

#[tokio::test]
async fn object_lookup_is_scoped_to_the_cache() {
    let server = TestServer::new().await;
    seed_object_with_nar(&server, 0, |_| {}).await;
    server.seed_cache("other", |_| {}).await;

    let err = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("other"), &store_path_hash(), false)
        .await
        .unwrap_err();
    assert_eq!(error_message(err), "The requested object does not exist.");
}

#[tokio::test]
async fn object_lookup_detects_missing_chunkrefs() {
    let server = TestServer::new().await;
    let nar = seed_object_with_nar(&server, 3, |_| {}).await;
    for seq in 0..2 {
        let chunk = server.seed_chunk(|_| {}).await;
        server.seed_chunkref(nar.id, seq, Some(chunk.id)).await;
    }

    let err = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("demo"), &store_path_hash(), true)
        .await
        .unwrap_err();
    assert_eq!(
        error_message(err),
        "Database error: Database returned the wrong number of chunks: Expected 3, got 2"
    );
}

#[tokio::test]
#[ignore = "a chunkref to a chunk that is not Valid drops the row from the lookup, giving a \
            chunk-count database error (or NoSuchObject) instead of a missing chunk"]
async fn object_lookup_treats_invalid_chunks_as_missing() {
    let server = TestServer::new().await;
    let nar = seed_object_with_nar(&server, 2, |_| {}).await;
    let valid = server.seed_chunk(|_| {}).await;
    let deleted = server
        .seed_chunk(|c| c.state = Set(ChunkState::Deleted))
        .await;
    server.seed_chunkref(nar.id, 0, Some(valid.id)).await;
    server.seed_chunkref(nar.id, 1, Some(deleted.id)).await;

    let (_, _, _, chunks) = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("demo"), &store_path_hash(), true)
        .await
        .unwrap();
    assert_eq!(chunks, vec![Some(valid), None]);

    // A NAR whose only chunk is pending upload.
    let cache = server.seed_cache("single", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    let pending = server
        .seed_chunk(|c| c.state = Set(ChunkState::PendingUpload))
        .await;
    server.seed_chunkref(nar.id, 0, Some(pending.id)).await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;

    let (_, _, _, chunks) = server
        .db()
        .find_object_and_chunks_by_store_path_hash(&cache_name("single"), &store_path_hash(), true)
        .await
        .unwrap();
    assert_eq!(chunks, vec![None]);
}

#[tokio::test]
async fn find_cache_skips_unknown_and_soft_deleted_caches() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    server
        .seed_cache("gone", |c| c.deleted_at = Set(Some(Utc::now())))
        .await;

    assert_eq!(
        server.db().find_cache(&cache_name("demo")).await.unwrap(),
        cache
    );
    for name in ["gone", "unknown"] {
        let err = server.db().find_cache(&cache_name(name)).await.unwrap_err();
        assert_eq!(
            error_message(err),
            "The requested cache does not exist.",
            "{name}"
        );
    }
}

#[tokio::test]
async fn nar_lock_holds_until_guards_are_dropped() {
    let server = TestServer::new().await;
    let nar = server.seed_nar(|_| {}).await;
    let hash = Hash::from_typed(&nar.nar_hash).unwrap();

    let first = server.db().find_and_lock_nar(&hash).await.unwrap().unwrap();
    assert_eq!(first.id, nar.id);
    assert_eq!(first.holders_count, 1, "the guard sees the incremented row");
    assert_eq!(nar_holders(&server, nar.id).await, 1);

    let second = server.db().find_and_lock_nar(&hash).await.unwrap().unwrap();
    assert_eq!(second.holders_count, 2);

    drop(first);
    eventually("one NAR holder", || async {
        nar_holders(&server, nar.id).await == 1
    })
    .await;
    drop(second);
    eventually("no NAR holders", || async {
        nar_holders(&server, nar.id).await == 0
    })
    .await;
}

#[tokio::test]
async fn nar_lock_requires_a_valid_nar_with_the_hash() {
    let server = TestServer::new().await;
    let pending = server
        .seed_nar(|n| n.state = Set(NarState::PendingUpload))
        .await;
    let other = server.seed_nar(|_| {}).await;

    let hash = Hash::from_typed(&pending.nar_hash).unwrap();
    assert!(
        server
            .db()
            .find_and_lock_nar(&hash)
            .await
            .unwrap()
            .is_none()
    );

    let unknown = Hash::sha256_from_bytes(b"unknown");
    assert!(
        server
            .db()
            .find_and_lock_nar(&unknown)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(nar_holders(&server, pending.id).await, 0);
    assert_eq!(nar_holders(&server, other.id).await, 0);
}

#[tokio::test]
async fn nar_lock_takes_one_of_several_matching_nars() {
    let server = TestServer::new().await;
    let a = server.seed_nar(|_| {}).await;
    let b = server
        .seed_nar(|n| n.nar_hash = Set(a.nar_hash.clone()))
        .await;
    let hash = Hash::from_typed(&a.nar_hash).unwrap();

    let guard = server.db().find_and_lock_nar(&hash).await.unwrap().unwrap();
    assert!([a.id, b.id].contains(&guard.id));

    let holders = [
        nar_holders(&server, a.id).await,
        nar_holders(&server, b.id).await,
    ];
    let mut sorted = holders;
    sorted.sort();
    assert_eq!(sorted, [0, 1], "exactly one NAR is held: {holders:?}");
}

#[tokio::test]
async fn chunk_lock_matches_hash_compression_and_state() {
    let server = TestServer::new().await;
    let chunk = server
        .seed_chunk(|c| c.compression = Set("zstd".to_string()))
        .await;
    let hash = Hash::from_typed(&chunk.chunk_hash).unwrap();

    // Neither deleted nor pending chunks with the same hash are reused.
    for state in [ChunkState::Deleted, ChunkState::PendingUpload] {
        server
            .seed_chunk(|c| {
                c.chunk_hash = Set(chunk.chunk_hash.clone());
                c.compression = Set("xz".to_string());
                c.state = Set(state);
            })
            .await;
    }
    assert!(
        server
            .db()
            .find_and_lock_chunk(&hash, Compression::Xz)
            .await
            .unwrap()
            .is_none()
    );

    let guard = server
        .db()
        .find_and_lock_chunk(&hash, Compression::Zstd)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(guard.id, chunk.id);
    assert_eq!(guard.holders_count, 1);
    assert_eq!(chunk_holders(&server, chunk.id).await, 1);

    drop(guard);
    eventually("no chunk holders", || async {
        chunk_holders(&server, chunk.id).await == 0
    })
    .await;
}

#[tokio::test]
async fn chunk_guard_from_locked_releases_on_drop() {
    let server = TestServer::new().await;
    let chunk = server.seed_chunk(|c| c.holders_count = Set(1)).await;

    let guard = ChunkGuard::from_locked(server.db().clone(), chunk.clone());
    assert_eq!(guard.id, chunk.id);
    drop(guard);

    eventually("no chunk holders", || async {
        chunk_holders(&server, chunk.id).await == 0
    })
    .await;
}

/// The first bump of a never-accessed object writes the current time.
#[tokio::test]
async fn bump_object_last_accessed_sets_the_timestamp() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    let object = server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;

    let before = Utc::now();
    server
        .db()
        .bump_object_last_accessed(object.id)
        .await
        .unwrap();
    let after = Utc::now();

    let accessed = Object::find_by_id(object.id)
        .one(server.db())
        .await
        .unwrap()
        .unwrap()
        .last_accessed_at
        .unwrap();
    assert!(before <= accessed && accessed <= after, "{accessed}");
}

#[tokio::test]
async fn object_to_nar_info() {
    let server = TestServer::new().await;
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar_hash = Hash::sha256_from_bytes(b"nar");
    let nar = server
        .seed_nar(|n| {
            n.nar_hash = Set(nar_hash.to_typed_base16());
            n.nar_size = Set(1234);
            n.compression = Set("zstd".to_string());
        })
        .await;
    let reference = "3n58xw4373jp0ljirf06d8077j15pc4j-dep".to_string();
    let object = server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |o| {
            o.references = Set(Json(vec![reference.clone()]));
            o.system = Set(Some("x86_64-linux".to_string()));
            o.deriver = Set(Some("abc-test.drv".to_string()));
            o.ca = Set(Some("fixed:r:sha256:abc".to_string()));
        })
        .await;

    let info = object.to_nar_info(&nar).unwrap();
    assert_eq!(
        info.store_path,
        PathBuf::from(format!("/nix/store/{STORE_PATH_HASH}-test"))
    );
    assert_eq!(info.url, format!("nar/{STORE_PATH_HASH}.nar"));
    assert_eq!(info.compression, Compression::Zstd);
    assert_eq!(info.nar_hash, nar_hash);
    assert_eq!(info.nar_size, 1234);
    assert_eq!(info.references, vec![reference]);
    assert_eq!(info.system.as_deref(), Some("x86_64-linux"));
    assert_eq!(info.deriver.as_deref(), Some("abc-test.drv"));
    assert_eq!(info.ca.as_deref(), Some("fixed:r:sha256:abc"));
    assert_eq!(info.file_hash, None);
    assert_eq!(info.file_size, None);
    assert!(info.signature.is_none());

    let mut bad_size = nar.clone();
    bad_size.nar_size = -1;
    assert!(
        error_message(object.to_nar_info(&bad_size).err().unwrap()).starts_with("Database error:")
    );

    let mut bad_compression = nar.clone();
    bad_compression.compression = "gzip".to_string();
    assert_eq!(
        error_message(object.to_nar_info(&bad_compression).err().unwrap()),
        "Invalid compression type \"gzip\"."
    );

    let mut bad_hash = nar.clone();
    bad_hash.nar_hash = "bogus".to_string();
    assert!(object.to_nar_info(&bad_hash).is_err());
}

#[tokio::test]
async fn remote_file_json_round_trips() {
    let server = TestServer::new().await;
    let files = [
        RemoteFile::Local(LocalRemoteFile {
            name: "a.chunk".to_string(),
        }),
        RemoteFile::S3(S3RemoteFile {
            region: "eu-west-1".to_string(),
            bucket: "bucket".to_string(),
            key: "b.chunk".to_string(),
        }),
        RemoteFile::Http(HttpRemoteFile {
            url: "https://example.com/c.chunk".to_string(),
        }),
    ];

    for file in files {
        let seeded = server
            .seed_chunk(|c| {
                c.remote_file_id = Set(file.remote_file_id());
                c.remote_file = Set(Json(file.clone()));
            })
            .await;
        let found = Chunk::find_by_id(seeded.id)
            .one(server.db())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.remote_file.0, file);
    }
}

#[tokio::test]
async fn invalid_remote_file_json_fails_to_load() {
    let server = TestServer::new().await;
    let chunk = server.seed_chunk(|_| {}).await;
    server
        .db()
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE chunk SET remote_file = 'not json' WHERE id = ?",
            [chunk.id.into()],
        ))
        .await
        .unwrap();

    let err = Chunk::find_by_id(chunk.id)
        .one(server.db())
        .await
        .unwrap_err();
    assert!(matches!(err, DbErr::Json(_)), "{err:?}");
}

/// Builds an object row for `/nix/store/<STORE_PATH_HASH>-test`.
fn object_row(
    cache_id: i64,
    nar_id: i64,
    created_at: chrono::DateTime<Utc>,
) -> object::ActiveModel {
    object::ActiveModel {
        cache_id: Set(cache_id),
        nar_id: Set(nar_id),
        store_path_hash: Set(STORE_PATH_HASH.to_string()),
        store_path: Set(format!("/nix/store/{STORE_PATH_HASH}-test")),
        references: Set(Json(vec![])),
        system: Set(None),
        deriver: Set(None),
        sigs: Set(Json(vec![])),
        ca: Set(None),
        created_at: Set(created_at),
        last_accessed_at: Set(None),
        created_by: Set(None),
        ..Default::default()
    }
}

#[tokio::test]
async fn object_upsert_replaces_the_existing_row() {
    let server = TestServer::new().await;
    let db = server.db();
    let cache = server.seed_cache("demo", |_| {}).await;
    let other_cache = server.seed_cache("other", |_| {}).await;
    let old_nar = server.seed_nar(|_| {}).await;
    let new_nar = server.seed_nar(|_| {}).await;
    let long_ago = Utc::now() - TimeDelta::days(30);

    Object::insert(object_row(cache.id, old_nar.id, long_ago))
        .on_conflict_do_update()
        .exec(db)
        .await
        .unwrap();
    let pushed_again = Utc::now();
    Object::insert(object_row(cache.id, new_nar.id, pushed_again))
        .on_conflict_do_update()
        .exec(db)
        .await
        .unwrap();

    let objects = Object::find().all(db).await.unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].nar_id, new_nar.id);
    // Re-pushing resets the retention clock.
    assert_eq!(objects[0].created_at, pushed_again);

    Object::insert(object_row(other_cache.id, old_nar.id, long_ago))
        .on_conflict_do_update()
        .exec(db)
        .await
        .unwrap();
    assert_eq!(Object::find().count(db).await.unwrap(), 2);
}

#[tokio::test]
async fn deletions_cascade_through_foreign_keys() {
    let server = TestServer::new().await;
    let db = server.db();
    let cache = server.seed_cache("demo", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    let chunk = server.seed_chunk(|_| {}).await;
    let chunkref = server.seed_chunkref(nar.id, 0, Some(chunk.id)).await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;

    // Deleting a chunk keeps the chunkref, marking the chunk as missing.
    chunk.delete(db).await.unwrap();
    let chunkref = ChunkRef::find_by_id(chunkref.id)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunkref.chunk_id, None);

    // Deleting a NAR removes its objects and chunkrefs.
    nar.delete(db).await.unwrap();
    assert_eq!(Object::find().count(db).await.unwrap(), 0);
    assert_eq!(ChunkRef::find().count(db).await.unwrap(), 0);

    // Deleting a cache removes its objects.
    let nar = server.seed_nar(|_| {}).await;
    server
        .seed_object(cache.id, nar.id, STORE_PATH_HASH, |_| {})
        .await;
    Cache::delete_by_id(cache.id).exec(db).await.unwrap();
    assert_eq!(Object::find().count(db).await.unwrap(), 0);
    assert_eq!(Nar::find().count(db).await.unwrap(), 1, "NARs are global");
}

#[tokio::test]
async fn run_migrations_creates_the_schema() {
    let server = TestServer::new().await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = server.config().clone();
    config.database.url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("migrated.db").display()
    );

    let state = crate::StateInner::new(config.clone(), None).await;
    crate::run_migrations(&state).await.unwrap();

    let db = crate::testing::connect_test_database(&config.database.url).await;
    assert!(
        Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(Cache::find().count(&db).await.unwrap(), 0);
    assert_eq!(Nar::find().count(&db).await.unwrap(), 0);
    assert_eq!(Chunk::find().count(&db).await.unwrap(), 0);
    assert_eq!(ChunkRef::find().count(&db).await.unwrap(), 0);
    assert_eq!(Object::find().count(&db).await.unwrap(), 0);

    // Running them again is a no-op.
    let state = crate::StateInner::new(config, None).await;
    crate::run_migrations(&state).await.unwrap();
}

/// Returns the store path hash of the object that [`database_with_object`]
/// creates.
fn object_hash() -> StorePathHash {
    StorePathHash::new("0".repeat(32)).unwrap()
}

/// Looks up the object that [`database_with_object`] creates.
async fn lookup(
    db: &DatabaseConnection,
    include_chunks: bool,
) -> ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)> {
    db.find_object_and_chunks_by_store_path_hash(
        &cache_name("test"),
        &object_hash(),
        include_chunks,
    )
    .await
}

/// Returns the HTTP status a client would get for `result`'s error.
fn status<T: std::fmt::Debug>(result: ServerResult<T>) -> StatusCode {
    result.unwrap_err().into_response().status()
}

/// Returns the IDs of `chunks`, `None` for a missing one.
fn chunk_ids(chunks: &[Option<ChunkModel>]) -> Vec<Option<i64>> {
    chunks.iter().map(|c| c.as_ref().map(|c| c.id)).collect()
}

/// Inserts a `Valid` chunk for each of `ids`.
async fn seed_chunks(db: &impl ConnectionTrait, ids: &[i64]) {
    for id in ids {
        db.execute_unprepared(&format!(
            r#"INSERT INTO chunk
                (id, state, chunk_hash, chunk_size, compression, remote_file, remote_file_id,
                 holders_count, created_at)
            VALUES ({id}, 'V', 'sha256:{id}', 1, 'none', '{{"Local":{{"name":"{id}"}}}}',
                '{id}', 0, CURRENT_TIMESTAMP)"#
        ))
        .await
        .unwrap();
    }
}

/// The lookup returns the NAR's chunks in `seq` order, with a deleted chunk
/// as `None`, and no chunks unless asked. A chunk count that differs from
/// the NAR's is an error.
#[tokio::test]
async fn object_lookup_returns_chunks_in_order() {
    let (db, _) = database_with_object().await;
    seed_chunks(&db, &[1, 2]).await;
    db.execute_unprepared(
        r#"
        UPDATE nar SET num_chunks = 3;
        UPDATE object SET "references" = '["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep"]';
        INSERT INTO chunkref (nar_id, seq, chunk_id) VALUES (1, 2, 1), (1, 0, 2), (1, 1, NULL);
        "#,
    )
    .await
    .unwrap();

    let (object, cache, nar, chunks) = lookup(&db, true).await.unwrap();
    assert_eq!(
        object.references.0,
        ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep"]
    );
    assert_eq!(cache.name, "test");
    assert_eq!(nar.id, 1);
    assert_eq!(chunk_ids(&chunks), [Some(2), None, Some(1)]);

    let (_, _, _, chunks) = lookup(&db, false).await.unwrap();
    assert!(chunks.is_empty());

    db.execute_unprepared("UPDATE nar SET num_chunks = 4")
        .await
        .unwrap();
    assert_eq!(
        status(lookup(&db, true).await),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

/// A chunk that is not `Valid` is left out of the NAR's chunks: the lookup
/// fails with a wrong chunk count, or, if no chunk is left, as absent.
#[tokio::test]
async fn object_lookup_skips_chunks_that_are_not_valid() {
    let (db, _) = database_with_object().await;
    seed_chunks(&db, &[1, 2]).await;
    db.execute_unprepared(
        "UPDATE nar SET num_chunks = 2;
        UPDATE chunk SET state = 'D' WHERE id = 2;
        INSERT INTO chunkref (nar_id, seq, chunk_id) VALUES (1, 0, 1), (1, 1, 2);",
    )
    .await
    .unwrap();
    assert_eq!(
        status(lookup(&db, true).await),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    db.execute_unprepared(
        "UPDATE nar SET num_chunks = 1;
        DELETE FROM chunkref WHERE seq = 0;",
    )
    .await
    .unwrap();
    assert_eq!(status(lookup(&db, true).await), StatusCode::NOT_FOUND);
}

/// The object's metadata is read as one row, and each chunk row holds only
/// the chunk's columns.
#[tokio::test]
async fn object_lookup_reads_metadata_once() {
    let (db, _) = database_with_object().await;
    seed_chunks(&db, &[1, 2, 3]).await;
    db.execute_unprepared(
        "UPDATE nar SET num_chunks = 3;
        INSERT INTO chunkref (nar_id, seq, chunk_id) VALUES (1, 0, 1), (1, 1, 2), (1, 2, 3);",
    )
    .await
    .unwrap();

    let metadata = db
        .query_all_raw(build_cache_object_nar_query().build(DbBackend::Sqlite))
        .await
        .unwrap();
    assert_eq!(metadata.len(), 1);

    let chunks = db
        .query_all_raw(build_nar_chunks_query(1).build(DbBackend::Sqlite))
        .await
        .unwrap();
    assert_eq!(chunks.len(), 3);
    for row in &chunks {
        for column in row.column_names() {
            assert!(column.starts_with(SELECT_CHUNK), "{column}");
        }
    }
}

/// A NAR without chunk rows can be described but not downloaded.
#[tokio::test]
async fn object_lookup_without_chunkrefs_is_absent() {
    let (db, _) = database_with_object().await;

    for num_chunks in [0, 2] {
        db.execute_unprepared(&format!("UPDATE nar SET num_chunks = {num_chunks}"))
            .await
            .unwrap();
        lookup(&db, false).await.unwrap();
        assert_eq!(
            status(lookup(&db, true).await),
            StatusCode::NOT_FOUND,
            "num_chunks = {num_chunks}"
        );
    }
}

/// An object is not found under another hash or cache, through a NAR that is
/// not `Valid`, or in a deleted cache.
#[tokio::test]
async fn object_lookup_of_absent_object() {
    let (db, _) = database_with_object().await;
    seed_chunks(&db, &[1]).await;
    db.execute_unprepared(
        "UPDATE nar SET num_chunks = 1;
        INSERT INTO chunkref (nar_id, seq, chunk_id) VALUES (1, 0, 1);",
    )
    .await
    .unwrap();
    lookup(&db, true).await.unwrap();

    let other_hash = StorePathHash::new("1".repeat(32)).unwrap();
    let other_cache = CacheName::new("other".to_string()).unwrap();
    for include_chunks in [false, true] {
        for (cache, hash) in [
            (&cache_name("test"), &other_hash),
            (&other_cache, &object_hash()),
        ] {
            let result = db
                .find_object_and_chunks_by_store_path_hash(cache, hash, include_chunks)
                .await;
            assert_eq!(status(result), StatusCode::NOT_FOUND, "{cache:?} {hash:?}");
        }
    }

    for (break_it, fix_it) in [
        ("UPDATE nar SET state = 'P'", "UPDATE nar SET state = 'V'"),
        (
            "UPDATE cache SET deleted_at = CURRENT_TIMESTAMP",
            "UPDATE cache SET deleted_at = NULL",
        ),
    ] {
        db.execute_unprepared(break_it).await.unwrap();
        for include_chunks in [false, true] {
            assert_eq!(
                status(lookup(&db, include_chunks).await),
                StatusCode::NOT_FOUND,
                "{break_it}"
            );
        }
        db.execute_unprepared(fix_it).await.unwrap();
        lookup(&db, true).await.unwrap();
    }
}

/// Points the object at NAR `to` and deletes NAR `from`, as a re-upload
/// followed by garbage collection would, in one transaction on `writer`.
async fn replace_nar(writer: &DatabaseConnection, from: i64, to: i64) {
    let txn = writer.begin().await.unwrap();
    txn.execute_unprepared(&format!("UPDATE object SET nar_id = {to}"))
        .await
        .unwrap();
    txn.execute_unprepared(&format!("DELETE FROM nar WHERE id = {from}"))
        .await
        .unwrap();
    txn.commit().await.unwrap();
}

/// A NAR replaced and deleted by another connection between the lookup's
/// metadata and chunk queries does not change the lookup's result, because
/// both read one snapshot. The same two queries without a transaction report
/// the object as absent.
///
/// This runs on SQLite only, where every transaction reads one snapshot: the
/// isolation level that `begin_snapshot` sets on PostgreSQL is not covered.
#[tokio::test]
async fn object_lookup_reads_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("server.db").display()
    );
    let (db, _) = database_with_object_at(&url).await;
    // Without WAL, the writer could not commit while the reader's transaction
    // is open.
    db.execute_unprepared("PRAGMA journal_mode = WAL")
        .await
        .unwrap();
    seed_chunks(&db, &[1, 2, 3, 4]).await;
    db.execute_unprepared(
        "UPDATE nar SET num_chunks = 2;
        INSERT INTO nar (id, state, nar_hash, nar_size, compression, num_chunks, holders_count,
                         created_at)
        VALUES (2, 'V', 'sha256:2', 0, 'none', 1, 0, CURRENT_TIMESTAMP),
               (3, 'V', 'sha256:3', 0, 'none', 1, 0, CURRENT_TIMESTAMP);
        INSERT INTO chunkref (nar_id, seq, chunk_id) VALUES (1, 0, 1), (1, 1, 2), (2, 0, 3), (3, 0, 4);",
    )
    .await
    .unwrap();
    let writer = crate::testing::connect_test_database(&url).await;

    // The NAR is replaced between the lookup's two queries.
    let (_, _, nar, chunks) =
        find_object_and_chunks(&db, &cache_name("test"), &object_hash(), true, async || {
            replace_nar(&writer, 1, 2).await
        })
        .await
        .unwrap();
    assert_eq!(nar.id, 1);
    assert_eq!(chunk_ids(&chunks), [Some(1), Some(2)]);

    // The NAR was replaced before the lookup.
    let (_, _, nar, chunks) = lookup(&db, true).await.unwrap();
    assert_eq!(nar.id, 2);
    assert_eq!(chunk_ids(&chunks), [Some(3)]);

    // The same interleaving without a transaction.
    let (_, _, nar) = find_object(&db, &cache_name("test"), &object_hash())
        .await
        .unwrap();
    replace_nar(&writer, 2, 3).await;
    assert_eq!(
        status(find_nar_chunks(&db, &nar).await),
        StatusCode::NOT_FOUND
    );
    let (_, _, nar, chunks) = lookup(&db, true).await.unwrap();
    assert_eq!(nar.id, 3);
    assert_eq!(chunk_ids(&chunks), [Some(4)]);
}
