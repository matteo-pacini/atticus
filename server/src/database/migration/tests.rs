//! Tests for the schema that the migrations produce.
//!
//! Each test runs every migration on a fresh in-memory SQLite database. No
//! `ANALYZE` runs, so the query plans checked here are the ones SQLite picks
//! without statistics, as on a deployment that has never been analyzed.

use sea_orm::entity::prelude::*;
use sea_orm::query::QueryTrait;
use sea_orm::sea_query::{Expr, LockBehavior, LockType, Query, Value};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, ExprTrait, Statement};

use super::{Migrator, MigratorTrait};
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::{self, Entity as Object};
use crate::narinfo::Compression;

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
