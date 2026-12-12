//! Tests for the schema that the migrations produce.
//!
//! Each test runs on a fresh in-memory SQLite database. The upgrade tests stop
//! partway through the migrations to seed rows in an older schema; the others
//! run every migration. No `ANALYZE` runs, so the query plans checked here are
//! the ones SQLite picks without statistics, as on a deployment that has never
//! been analyzed.

use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::query::QueryTrait;
use sea_orm::sea_query::{Expr, LockBehavior, LockType, Query, Value};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, ExprTrait, Statement};

use super::{Migrator, MigratorTrait};
use crate::database::AtticDatabase;
use crate::database::entity::Json as DbJson;
use crate::database::entity::cache::{self, Entity as Cache};
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::database::entity::issued_token::{self, Entity as IssuedToken};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::{self, Entity as Object};
use crate::database::entity::pin::{self, Entity as Pin};
use crate::database::entity::pin_object::{self, Entity as PinObject};
use crate::database::entity::token_revocation::{self, Entity as TokenRevocation, RevocationScope};
use crate::database::entity::token_revocation_state::{self, Entity as TokenRevocationState};
use crate::narinfo::Compression;
use crate::storage::{LocalRemoteFile, RemoteFile};
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;

const HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Connects to a fresh in-memory SQLite database and runs all migrations.
async fn migrated_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    <Migrator as MigratorTrait>::up(&db, None).await.unwrap();
    db
}

/// Returns the names of the indexes on `table`.
async fn index_names(db: &DatabaseConnection, table: &str) -> Vec<String> {
    let stmt = Statement::from_sql_and_values(
        db.get_database_backend(),
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?",
        [table.into()],
    );
    db.query_all_raw(stmt)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
}

/// Returns the `detail` column of `EXPLAIN QUERY PLAN` for `stmt`.
async fn query_plan(db: &DatabaseConnection, stmt: Statement) -> Vec<String> {
    let explain = Statement {
        sql: format!("EXPLAIN QUERY PLAN {}", stmt.sql),
        ..stmt
    };
    db.query_all_raw(explain)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "detail").unwrap())
        .collect()
}

/// Mirrors the statement that `AtticDatabase::find_and_lock_chunk` runs.
fn find_and_lock_chunk_stmt(db: &DatabaseConnection) -> Statement {
    let one = Value::Unsigned(Some(1));
    let matched_ids = Query::select()
        .from(Chunk)
        .and_where(chunk::Column::ChunkHash.eq(HASH))
        .and_where(chunk::Column::State.eq(ChunkState::Valid))
        .and_where(chunk::Column::Compression.eq(Compression::Zstd.as_str()))
        .expr(Expr::col(chunk::Column::Id))
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .limit(1)
        .to_owned();
    let incr_holders = Query::update()
        .table(Chunk)
        .values([(
            chunk::Column::HoldersCount,
            Expr::col(chunk::Column::HoldersCount).add(one),
        )])
        .and_where(chunk::Column::Id.in_subquery(matched_ids))
        .returning_all()
        .to_owned();
    db.get_database_backend().build(&incr_holders)
}

/// Mirrors the statement that `AtticDatabase::find_and_lock_nar` runs.
fn find_and_lock_nar_stmt(db: &DatabaseConnection) -> Statement {
    let one = Value::Unsigned(Some(1));
    let matched_ids = Query::select()
        .from(Nar)
        .and_where(nar::Column::NarHash.eq(HASH))
        .and_where(nar::Column::State.eq(NarState::Valid))
        .expr(Expr::col(nar::Column::Id))
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .limit(1)
        .to_owned();
    let incr_holders = Query::update()
        .table(Nar)
        .values([(
            nar::Column::HoldersCount,
            Expr::col(nar::Column::HoldersCount).add(one),
        )])
        .and_where(nar::Column::Id.in_subquery(matched_ids))
        .returning_all()
        .to_owned();
    db.get_database_backend().build(&incr_holders)
}

/// Mirrors the orphan NAR deletion in the garbage collector.
fn reap_orphan_nars_stmt(db: &DatabaseConnection) -> Statement {
    let orphan_nar_ids = Query::select()
        .from(Nar)
        .expr(nar::Column::Id.into_expr())
        .left_join(
            Object,
            object::Column::NarId
                .into_expr()
                .eq(nar::Column::Id.into_expr()),
        )
        .and_where(object::Column::Id.is_null())
        .and_where(nar::Column::State.eq(NarState::Valid))
        .and_where(nar::Column::HoldersCount.eq(0))
        .lock_with_tables_behavior(LockType::Update, [Nar], LockBehavior::SkipLocked)
        .to_owned();
    Nar::delete_many()
        .filter(nar::Column::Id.in_subquery(orphan_nar_ids))
        .build(db.get_database_backend())
}

/// Drops and recreates the `(state, holders_count)` indexes, so that they are
/// the newest indexes on `chunk` and `nar`.
///
/// With no statistics, SQLite prefers the newer of two equally costed
/// indexes, so this gives the competing indexes their best chance.
async fn recreate_state_holders_indexes(db: &DatabaseConnection) {
    db.execute_unprepared(
        r#"
        DROP INDEX "idx-chunk-state-holders";
        CREATE INDEX "idx-chunk-state-holders" ON "chunk" ("state", "holders_count");
        DROP INDEX "idx-nar-state-holders";
        CREATE INDEX "idx-nar-state-holders" ON "nar" ("state", "holders_count");
        "#,
    )
    .await
    .unwrap();
}

/// Asserts that the chunk lookup searches the hash/state index on every
/// equality term and never touches the state/holders index.
async fn assert_chunk_lookup_plan(db: &DatabaseConnection) {
    let plan = query_plan(db, find_and_lock_chunk_stmt(db)).await;
    assert!(
        plan.iter().any(|line| line.contains(
            "INDEX idx-chunk-chunk-hash-state-compression (chunk_hash=? AND state=? AND compression=?)"
        )),
        "chunk lookup plan: {plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|line| line.contains("idx-chunk-state-holders")),
        "chunk lookup plan: {plan:?}"
    );
}

/// Asserts that the NAR lookup searches the hash/state index on every
/// equality term and never touches the state/holders index.
async fn assert_nar_lookup_plan(db: &DatabaseConnection) {
    let plan = query_plan(db, find_and_lock_nar_stmt(db)).await;
    assert!(
        plan.iter()
            .any(|line| line.contains("INDEX idx-nar-nar-hash-state (nar_hash=? AND state=?)")),
        "nar lookup plan: {plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|line| line.contains("idx-nar-state-holders")),
        "nar lookup plan: {plan:?}"
    );
}

#[tokio::test]
async fn lookup_indexes_exist() {
    let db = migrated_db().await;

    let expected = [
        ("chunk", "idx-chunk-chunk-hash-state-compression"),
        ("nar", "idx-nar-nar-hash"),
        ("nar", "idx-nar-nar-hash-state"),
        ("object", "idx-object-nar-id"),
        ("token_revocation", "idx-token-revocation-scope-target"),
        ("token_revocation", "idx-token-revocation-expires-at"),
        ("issued_token", "idx-issued-token-sub"),
        ("issued_token", "idx-issued-token-expires-at"),
        ("pin", "idx-pin-cache-name"),
        ("pin_object", "idx-pin-object-pin"),
        ("pin_object", "idx-pin-object-cache-hash"),
    ];
    let mut missing = Vec::new();
    for (table, name) in expected {
        if !index_names(&db, table).await.iter().any(|n| n == name) {
            missing.push(name);
        }
    }
    assert!(missing.is_empty(), "missing indexes: {missing:?}");
}

#[tokio::test]
async fn chunk_lookup_uses_hash_state_index() {
    let db = migrated_db().await;
    assert_chunk_lookup_plan(&db).await;
}

#[tokio::test]
async fn nar_lookup_uses_hash_state_index() {
    let db = migrated_db().await;
    assert_nar_lookup_plan(&db).await;
}

#[tokio::test]
async fn chunk_lookup_uses_hash_state_index_when_state_holders_index_is_newest() {
    let db = migrated_db().await;
    recreate_state_holders_indexes(&db).await;
    assert_chunk_lookup_plan(&db).await;
}

#[tokio::test]
async fn nar_lookup_uses_hash_state_index_when_state_holders_index_is_newest() {
    let db = migrated_db().await;
    recreate_state_holders_indexes(&db).await;
    assert_nar_lookup_plan(&db).await;
}

#[tokio::test]
async fn orphan_nar_reap_uses_object_nar_id_index() {
    let db = migrated_db().await;

    let plan = query_plan(&db, reap_orphan_nars_stmt(&db)).await;
    assert!(
        plan.iter()
            .any(|line| line.contains("INDEX idx-object-nar-id (nar_id=?)")),
        "orphan NAR plan: {plan:?}"
    );
    assert!(
        !plan.iter().any(|line| line.starts_with("SCAN object")),
        "orphan NAR plan: {plan:?}"
    );
}

/// Number of migrations up to and including
/// `m20230112_000003_add_nar_num_chunks`, the last schema where NARs reference
/// their remote file directly.
const PRE_CHUNK_MIGRATIONS: u32 = 9;

/// Number of migrations up to and including
/// `m20230112_000006_add_nar_completeness_hint`, the last schema with chunk
/// recovery columns.
const PRE_2026_MIGRATIONS: u32 = 12;

/// Store path hashes of the legacy objects, one per NAR.
const LEGACY_STORE_PATH_HASHES: [&str; 3] = [
    "3n58xw4373jp0ljirf06d8077j15pc4j",
    "00000000000000000000000000000000",
    "11111111111111111111111111111111",
];

/// Connects to a fresh in-memory SQLite database and runs the first `steps`
/// migrations.
async fn db_at(steps: u32) -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    <Migrator as MigratorTrait>::up(&db, Some(steps))
        .await
        .unwrap();
    db
}

async fn exec(db: &DatabaseConnection, sql: &str) {
    db.execute_unprepared(sql).await.unwrap();
}

async fn applied_names(db: &DatabaseConnection) -> Vec<String> {
    <Migrator as MigratorTrait>::get_applied_migrations(db)
        .await
        .unwrap()
        .iter()
        .map(|m| m.name().to_string())
        .collect()
}

async fn column_names(db: &DatabaseConnection, table: &str) -> Vec<String> {
    let stmt = Statement::from_string(
        db.get_database_backend(),
        format!("SELECT name FROM pragma_table_info('{table}')"),
    );
    db.query_all_raw(stmt)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
}

fn legacy_nar_hash(i: usize) -> String {
    format!("sha256:{}", format!("{i:x}").repeat(64))
}

fn legacy_remote_file(i: usize) -> RemoteFile {
    RemoteFile::Local(LocalRemoteFile {
        name: format!("legacy-{i}.nar"),
    })
}

async fn lookup(
    db: &DatabaseConnection,
    cache: &str,
    store_path_hash: &str,
) -> (object::Model, nar::Model, Vec<Option<chunk::Model>>) {
    let (object, _, nar, chunks) = db
        .find_object_and_chunks_by_store_path_hash(
            &CacheName::new(cache.to_string()).unwrap(),
            &StorePathHash::new(store_path_hash.to_string()).unwrap(),
            true,
        )
        .await
        .unwrap();
    (object, nar, chunks)
}

/// Builds a database at the pre-chunk schema holding cache `legacy` with three
/// whole-file NARs (IDs 1 to 3) and one object each, then runs the remaining
/// migrations.
async fn upgraded_legacy_db() -> DatabaseConnection {
    let db = db_at(PRE_CHUNK_MIGRATIONS).await;
    exec(
        &db,
        "INSERT INTO cache (name, keypair, is_public, store_dir, priority, \
         upstream_cache_key_names, created_at) \
         VALUES ('legacy', 'keypair', 1, '/nix/store', 41, '[]', '2023-01-01T00:00:00+00:00')",
    )
    .await;

    let compressions = ["zstd", "xz", "none"];
    for (i, compression) in compressions.iter().enumerate() {
        let remote_file = serde_json::to_string(&legacy_remote_file(i)).unwrap();
        let remote_file_id = legacy_remote_file(i).remote_file_id();
        exec(
            &db,
            &format!(
                "INSERT INTO nar (state, nar_hash, nar_size, file_hash, file_size, compression, \
                 remote_file, remote_file_id, holders_count, created_at) \
                 VALUES ('V', '{nar_hash}', {nar_size}, 'sha256:{file_hash}', {file_size}, \
                 '{compression}', '{remote_file}', '{remote_file_id}', 0, \
                 '2023-01-0{day}T00:00:00+00:00')",
                nar_hash = legacy_nar_hash(i),
                nar_size = 1000 + i,
                file_hash = "f".repeat(63) + &i.to_string(),
                file_size = 500 + i,
                day = i + 1,
            ),
        )
        .await;
        exec(
            &db,
            &format!(
                "INSERT INTO object (cache_id, nar_id, store_path_hash, store_path, \"references\", \
                 sigs, created_at) \
                 VALUES (1, {nar_id}, '{hash}', '/nix/store/{hash}-legacy', '[]', '[]', \
                 '2023-01-01T00:00:00+00:00')",
                nar_id = i + 1,
                hash = LEGACY_STORE_PATH_HASHES[i],
            ),
        )
        .await;
    }

    <Migrator as MigratorTrait>::up(&db, None).await.unwrap();
    db
}

#[tokio::test]
async fn migrations_on_empty_database_match_the_entities() {
    let db = migrated_db().await;
    assert_eq!(
        applied_names(&db).await.len(),
        <Migrator as MigratorTrait>::migrations().len()
    );
    assert!(
        <Migrator as MigratorTrait>::get_pending_migrations(&db)
            .await
            .unwrap()
            .is_empty()
    );

    // Every entity can write and read back a full row.
    let cache = cache::ActiveModel {
        name: Set("demo".to_string()),
        keypair: Set("keypair".to_string()),
        is_public: Set(true),
        store_dir: Set("/nix/store".to_string()),
        priority: Set(41),
        upstream_cache_key_names: Set(DbJson(vec!["upstream".to_string()])),
        created_at: Set(Utc::now()),
        deleted_at: Set(None),
        retention_period: Set(Some(3600)),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let nar = nar::ActiveModel {
        state: Set(NarState::Valid),
        nar_hash: Set(legacy_nar_hash(0)),
        nar_size: Set(1000),
        compression: Set("zstd".to_string()),
        num_chunks: Set(1),
        holders_count: Set(0),
        created_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let chunk = chunk::ActiveModel {
        state: Set(ChunkState::Valid),
        chunk_hash: Set(legacy_nar_hash(1)),
        chunk_size: Set(1000),
        file_hash: Set(Some(legacy_nar_hash(2))),
        file_size: Set(Some(500)),
        compression: Set("zstd".to_string()),
        remote_file_id: Set(legacy_remote_file(0).remote_file_id()),
        remote_file: Set(DbJson(legacy_remote_file(0))),
        holders_count: Set(0),
        created_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let chunkref = chunkref::ActiveModel {
        nar_id: Set(nar.id),
        seq: Set(0),
        chunk_id: Set(Some(chunk.id)),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let object = object::ActiveModel {
        cache_id: Set(cache.id),
        nar_id: Set(nar.id),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[0].to_string()),
        store_path: Set(format!("/nix/store/{}-demo", LEGACY_STORE_PATH_HASHES[0])),
        references: Set(DbJson(vec!["dep".to_string()])),
        system: Set(Some("x86_64-linux".to_string())),
        deriver: Set(Some("demo.drv".to_string())),
        sigs: Set(DbJson(vec!["sig".to_string()])),
        ca: Set(Some("ca".to_string())),
        created_at: Set(Utc::now()),
        last_accessed_at: Set(Some(Utc::now())),
        created_by: Set(Some("tester".to_string())),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let revocation = token_revocation::ActiveModel {
        scope: Set(RevocationScope::Subject),
        target: Set("tester".to_string()),
        revoked_before: Set(Some(1_796_904_000)),
        expires_at: Set(Some(1_796_990_400)),
        revoked_at: Set(Utc::now()),
        reason: Set(Some("reason".to_string())),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let pin = pin::ActiveModel {
        cache_id: Set(cache.id),
        name: Set("keep".to_string()),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[0].to_string()),
        store_path: Set(format!("/nix/store/{}-demo", LEGACY_STORE_PATH_HASHES[0])),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let pin_object = pin_object::ActiveModel {
        pin_id: Set(pin.id),
        cache_id: Set(cache.id),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[0].to_string()),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();

    assert_eq!(Cache::find().all(&db).await.unwrap(), vec![cache]);
    assert_eq!(Nar::find().all(&db).await.unwrap(), vec![nar]);
    assert_eq!(Chunk::find().all(&db).await.unwrap(), vec![chunk]);
    assert_eq!(ChunkRef::find().all(&db).await.unwrap(), vec![chunkref]);
    assert_eq!(Object::find().all(&db).await.unwrap(), vec![object]);
    let issued = issued_token::ActiveModel {
        jti: Set("0b6f4c1e-1111-4222-8333-944455556666".to_string()),
        sub: Set("tester".to_string()),
        permissions: Set(DbJson(
            serde_json::json!({ "dev-*": { "r": 1, "w": 1 }, "prod": { "r": 1 } }),
        )),
        issuer: Set(Some("issuer".to_string())),
        audiences: Set(DbJson(vec!["a".to_string(), "b".to_string()])),
        issued_at: Set(1_796_904_000),
        not_before: Set(1_796_904_000),
        expires_at: Set(1_796_990_400),
        created_at: Set(Utc::now()),
        note: Set(Some("note".to_string())),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();

    assert_eq!(
        TokenRevocation::find().all(&db).await.unwrap(),
        vec![revocation]
    );
    assert_eq!(IssuedToken::find().all(&db).await.unwrap(), vec![issued]);
    assert_eq!(Pin::find().all(&db).await.unwrap(), vec![pin]);
    assert_eq!(PinObject::find().all(&db).await.unwrap(), vec![pin_object]);
}

/// Inserts a cache, and a pin `name` in it that keeps one object.
async fn insert_pin(db: &DatabaseConnection, cache: &str, name: &str) -> pin::Model {
    let cache_id = match Cache::find()
        .filter(cache::Column::Name.eq(cache))
        .one(db)
        .await
        .unwrap()
    {
        Some(cache) => cache.id,
        None => {
            cache::ActiveModel {
                name: Set(cache.to_string()),
                keypair: Set("keypair".to_string()),
                is_public: Set(false),
                store_dir: Set("/nix/store".to_string()),
                priority: Set(41),
                upstream_cache_key_names: Set(DbJson(Vec::new())),
                created_at: Set(Utc::now()),
                ..Default::default()
            }
            .insert(db)
            .await
            .unwrap()
            .id
        }
    };

    let pin = pin::ActiveModel {
        cache_id: Set(cache_id),
        name: Set(name.to_string()),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[0].to_string()),
        store_path: Set(format!("/nix/store/{}-demo", LEGACY_STORE_PATH_HASHES[0])),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    pin_object::ActiveModel {
        pin_id: Set(pin.id),
        cache_id: Set(cache_id),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[0].to_string()),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    pin
}

#[tokio::test]
async fn pin_names_are_unique_per_cache() {
    let db = migrated_db().await;
    insert_pin(&db, "a", "keep").await;
    insert_pin(&db, "a", "other").await;
    insert_pin(&db, "b", "keep").await;

    let duplicate = pin::ActiveModel {
        cache_id: Set(1),
        name: Set("keep".to_string()),
        store_path_hash: Set(LEGACY_STORE_PATH_HASHES[1].to_string()),
        store_path: Set(format!("/nix/store/{}-demo", LEGACY_STORE_PATH_HASHES[1])),
        ..Default::default()
    }
    .insert(&db)
    .await;
    assert!(duplicate.is_err());
    assert_eq!(Pin::find().count(&db).await.unwrap(), 3);
}

#[tokio::test]
async fn pins_go_with_their_cache_and_pin_objects_with_their_pin() {
    let db = migrated_db().await;
    let keep = insert_pin(&db, "a", "keep").await;
    insert_pin(&db, "a", "other").await;
    insert_pin(&db, "b", "keep").await;

    Pin::delete_by_id(keep.id).exec(&db).await.unwrap();
    assert_eq!(Pin::find().count(&db).await.unwrap(), 2);
    assert_eq!(PinObject::find().count(&db).await.unwrap(), 2);

    Cache::delete_many()
        .filter(cache::Column::Name.eq("a"))
        .exec(&db)
        .await
        .unwrap();
    let pins = Pin::find().all(&db).await.unwrap();
    assert_eq!(pins.len(), 1);
    let objects = PinObject::find().all(&db).await.unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].pin_id, pins[0].id);
}

#[tokio::test]
async fn token_revocation_state_has_exactly_one_row() {
    let db = migrated_db().await;
    assert_eq!(
        TokenRevocationState::find().all(&db).await.unwrap(),
        vec![token_revocation_state::Model { id: 1, version: 0 }]
    );

    for id in [1, 2] {
        let insert = token_revocation_state::ActiveModel {
            id: Set(id),
            version: Set(0),
        }
        .insert(&db)
        .await;
        assert!(insert.is_err(), "inserted a state row with ID {id}");
    }
    assert_eq!(TokenRevocationState::find().count(&db).await.unwrap(), 1);
}

#[tokio::test]
async fn token_revocation_scope_and_target_are_unique() {
    let db = migrated_db().await;
    let row = |scope, target: &str| token_revocation::ActiveModel {
        scope: Set(scope),
        target: Set(target.to_string()),
        revoked_before: Set(Some(1_796_904_000)),
        expires_at: Set(None),
        revoked_at: Set(Utc::now()),
        reason: Set(None),
        ..Default::default()
    };

    row(RevocationScope::All, "").insert(&db).await.unwrap();
    row(RevocationScope::Subject, "alice")
        .insert(&db)
        .await
        .unwrap();
    row(RevocationScope::JwtId, "alice")
        .insert(&db)
        .await
        .unwrap();
    assert!(row(RevocationScope::All, "").insert(&db).await.is_err());
    assert!(
        row(RevocationScope::Subject, "alice")
            .insert(&db)
            .await
            .is_err()
    );
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 3);
}

/// An `issued_token` row with JWT ID `jti`.
fn issued_token_row(jti: &str) -> issued_token::ActiveModel {
    issued_token::ActiveModel {
        jti: Set(jti.to_string()),
        sub: Set("alice".to_string()),
        permissions: Set(DbJson(serde_json::json!({}))),
        issuer: Set(None),
        audiences: Set(DbJson(Vec::new())),
        issued_at: Set(1_796_904_000),
        not_before: Set(1_796_904_000),
        expires_at: Set(1_796_990_400),
        created_at: Set(Utc::now()),
        note: Set(None),
        ..Default::default()
    }
}

#[tokio::test]
async fn issued_token_jti_is_unique() {
    let db = migrated_db().await;

    issued_token_row("jti-1").insert(&db).await.unwrap();
    issued_token_row("jti-2").insert(&db).await.unwrap();
    assert!(issued_token_row("jti-1").insert(&db).await.is_err());
    assert_eq!(IssuedToken::find().count(&db).await.unwrap(), 2);
}

#[tokio::test]
async fn issued_token_lookups_use_their_indexes() {
    let db = migrated_db().await;
    let backend = db.get_database_backend();
    let cases = [
        (
            IssuedToken::find()
                .filter(issued_token::Column::Sub.eq("alice"))
                .build(backend),
            "USING INDEX idx-issued-token-sub (sub=?)",
        ),
        (
            IssuedToken::find()
                .filter(issued_token::Column::ExpiresAt.gt(1_796_904_000))
                .build(backend),
            "USING INDEX idx-issued-token-expires-at (expires_at>?)",
        ),
        // Mirrors `registry::find_by_jti_prefix` on SQLite.
        (
            IssuedToken::find()
                .filter(issued_token::Column::Jti.gte("0b6f4c1e"))
                .filter(issued_token::Column::Jti.lt("0b6f4c1e~"))
                .build(backend),
            "USING INDEX sqlite_autoindex_issued_token_1 (jti>? AND jti<?)",
        ),
    ];

    for (stmt, expected) in cases {
        let plan = query_plan(&db, stmt).await;
        assert!(
            plan.iter().any(|line| line.contains(expected)),
            "expected {expected:?} in plan: {plan:?}"
        );
    }
}

#[tokio::test]
async fn rerunning_migrations_is_a_no_op() {
    let db = migrated_db().await;
    exec(
        &db,
        "INSERT INTO cache (name, keypair, is_public, store_dir, priority, \
         upstream_cache_key_names, created_at) \
         VALUES ('demo', 'keypair', 1, '/nix/store', 41, '[]', '2023-01-01T00:00:00+00:00')",
    )
    .await;
    let applied = applied_names(&db).await;

    <Migrator as MigratorTrait>::up(&db, None).await.unwrap();

    assert_eq!(applied_names(&db).await, applied);
    assert_eq!(Cache::find().count(&db).await.unwrap(), 1);
}

#[tokio::test]
async fn whole_file_nars_are_migrated_to_chunks() {
    let db = upgraded_legacy_db().await;

    assert_eq!(Object::find().count(&db).await.unwrap(), 3);
    assert_eq!(Nar::find().count(&db).await.unwrap(), 3);
    assert_eq!(Chunk::find().count(&db).await.unwrap(), 3);
    assert_eq!(ChunkRef::find().count(&db).await.unwrap(), 3);

    let compressions = ["zstd", "xz", "none"];
    for (i, store_path_hash) in LEGACY_STORE_PATH_HASHES.iter().enumerate() {
        let (object, nar, chunks) = lookup(&db, "legacy", store_path_hash).await;
        assert_eq!(object.nar_id, i as i64 + 1);
        assert_eq!(nar.nar_hash, legacy_nar_hash(i));
        assert_eq!(nar.num_chunks, 1);

        // Each NAR's single chunk carries that NAR's own file and hashes.
        let [Some(chunk)] = chunks.as_slice() else {
            panic!("NAR {i} has chunks {chunks:?}");
        };
        assert_eq!(chunk.chunk_hash, legacy_nar_hash(i));
        assert_eq!(chunk.chunk_size, 1000 + i as i64);
        assert_eq!(
            chunk.file_hash.as_deref(),
            Some(format!("sha256:{}{i}", "f".repeat(63)).as_str())
        );
        assert_eq!(chunk.file_size, Some(500 + i as i64));
        assert_eq!(chunk.compression, compressions[i]);
        assert_eq!(chunk.remote_file.0, legacy_remote_file(i));
        assert_eq!(chunk.remote_file_id, legacy_remote_file(i).remote_file_id());
        assert_eq!(chunk.created_at, nar.created_at);
        assert_eq!(chunk.holders_count, 0);
    }

    for column in ["file_hash", "file_size", "remote_file", "remote_file_id"] {
        assert!(
            !column_names(&db, "nar").await.iter().any(|c| c == column),
            "nar.{column} was not dropped"
        );
    }
}

#[tokio::test]
async fn nar_table_rebuild_keeps_foreign_keys_intact() {
    let db = upgraded_legacy_db().await;

    let violations = db
        .query_all_raw(Statement::from_string(
            db.get_database_backend(),
            "PRAGMA foreign_key_check",
        ))
        .await
        .unwrap();
    assert!(violations.is_empty(), "{} violations", violations.len());

    let enabled = db
        .query_one_raw(Statement::from_string(
            db.get_database_backend(),
            "PRAGMA foreign_keys",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(enabled.try_get_by_index::<i32>(0).unwrap(), 1);

    // The object and chunkref foreign keys still point at the rebuilt table.
    Nar::delete_by_id(1).exec(&db).await.unwrap();
    assert_eq!(Object::find().count(&db).await.unwrap(), 2);
    assert_eq!(ChunkRef::find().count(&db).await.unwrap(), 2);

    let (_, nar, chunks) = lookup(&db, "legacy", LEGACY_STORE_PATH_HASHES[1]).await;
    let chunk_id = chunks[0].as_ref().unwrap().id;
    Chunk::delete_by_id(chunk_id).exec(&db).await.unwrap();
    let chunkref = ChunkRef::find()
        .filter(chunkref::Column::NarId.eq(nar.id))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunkref.chunk_id, None);
}

#[tokio::test]
async fn chunk_recovery_columns_are_dropped_with_data_kept() {
    let db = db_at(PRE_2026_MIGRATIONS).await;
    let remote_file = serde_json::to_string(&legacy_remote_file(0)).unwrap();
    let remote_file_id = legacy_remote_file(0).remote_file_id();
    exec(
        &db,
        &format!(
            "INSERT INTO cache (name, keypair, is_public, store_dir, priority, \
             upstream_cache_key_names, created_at) \
             VALUES ('legacy', 'keypair', 1, '/nix/store', 41, '[]', '2025-01-01T00:00:00+00:00');
             INSERT INTO nar (state, nar_hash, nar_size, compression, num_chunks, holders_count, \
             created_at, completeness_hint) \
             VALUES ('V', '{nar_hash}', 2000, 'zstd', 2, 0, '2025-01-01T00:00:00+00:00', 1);
             INSERT INTO chunk (state, chunk_hash, chunk_size, compression, remote_file, \
             remote_file_id, holders_count, created_at) \
             VALUES ('V', '{chunk_hash}', 1000, 'zstd', '{remote_file}', '{remote_file_id}', 0, \
             '2025-01-01T00:00:00+00:00');
             INSERT INTO chunkref (nar_id, seq, chunk_id, chunk_hash, compression) \
             VALUES (1, 0, 1, '{chunk_hash}', 'zstd'), (1, 1, NULL, '{missing_hash}', 'zstd');
             INSERT INTO object (cache_id, nar_id, store_path_hash, store_path, \"references\", \
             sigs, created_at) \
             VALUES (1, 1, '{hash}', '/nix/store/{hash}-legacy', '[]', '[]', \
             '2025-01-01T00:00:00+00:00');",
            nar_hash = legacy_nar_hash(0),
            chunk_hash = legacy_nar_hash(1),
            missing_hash = legacy_nar_hash(2),
            hash = LEGACY_STORE_PATH_HASHES[0],
        ),
    )
    .await;

    <Migrator as MigratorTrait>::up(&db, None).await.unwrap();

    let chunkref_columns = column_names(&db, "chunkref").await;
    assert!(!chunkref_columns.iter().any(|c| c == "chunk_hash"));
    assert!(!chunkref_columns.iter().any(|c| c == "compression"));
    assert!(
        !column_names(&db, "nar")
            .await
            .iter()
            .any(|c| c == "completeness_hint")
    );

    let (_, nar, chunks) = lookup(&db, "legacy", LEGACY_STORE_PATH_HASHES[0]).await;
    assert_eq!(nar.nar_hash, legacy_nar_hash(0));
    assert_eq!(nar.num_chunks, 2);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].as_ref().unwrap().chunk_hash, legacy_nar_hash(1));
    assert!(chunks[1].is_none());
}

#[tokio::test]
async fn down_rolls_back_until_the_first_irreversible_migration() {
    let db = migrated_db().await;
    let all = applied_names(&db).await;
    exec(
        &db,
        "INSERT INTO cache (name, keypair, is_public, store_dir, priority, \
         upstream_cache_key_names, created_at) \
         VALUES ('demo', 'keypair', 1, '/nix/store', 41, '[]', '2023-01-01T00:00:00+00:00')",
    )
    .await;

    // The migrations after the last irreversible one are reversible.
    <Migrator as MigratorTrait>::down(&db, Some(6))
        .await
        .unwrap();
    assert_eq!(applied_names(&db).await, all[..all.len() - 6]);
    assert!(index_names(&db, "issued_token").await.is_empty());
    for table in ["pin", "pin_object"] {
        assert!(
            column_names(&db, table).await.is_empty(),
            "{table} was not dropped"
        );
    }
    assert!(
        !index_names(&db, "token_revocation")
            .await
            .iter()
            .any(|n| n == "idx-token-revocation-scope-target")
    );
    assert!(
        !index_names(&db, "object")
            .await
            .iter()
            .any(|n| n == "idx-object-nar-id")
    );
    <Migrator as MigratorTrait>::up(&db, None).await.unwrap();
    assert_eq!(applied_names(&db).await, all);

    // Rolling back everything stops with an error at the column drops of
    // m20260624_000001_remove_chunk_recovery, which cannot be undone, and
    // leaves that migration and everything before it applied.
    assert!(<Migrator as MigratorTrait>::down(&db, None).await.is_err());
    let applied = applied_names(&db).await;
    assert_eq!(
        applied.last().map(String::as_str),
        Some("m20260624_000001_remove_chunk_recovery")
    );
    assert_eq!(applied, all[..applied.len()]);
    assert_eq!(Cache::find().count(&db).await.unwrap(), 1);
}
