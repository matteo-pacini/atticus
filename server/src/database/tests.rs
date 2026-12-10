//! Tests for the database queries, on a migrated in-memory SQLite database.

use chrono::Utc;
use sea_orm::sea_query::Query;
use sea_orm::{ActiveValue::Set, Database, DatabaseConnection, DbBackend, Statement};
use sea_orm_migration::MigratorTrait;

use super::entity::Json;
use super::migration::Migrator;
use super::*;

/// Returns the number of rows changed so far on the connection.
///
/// The SQLite pool has a single connection, so this counts every write made
/// through `db`.
async fn total_changes(db: &DatabaseConnection) -> i64 {
    let stmt = Statement::from_string(DbBackend::Sqlite, "SELECT total_changes() AS n");
    let row = db.query_one_raw(stmt).await.unwrap().unwrap();
    row.try_get("", "n").unwrap()
}

/// Creates a migrated database holding one cache, one NAR and one object, and
/// returns it with the object's ID.
async fn database_with_object() -> (DatabaseConnection, i64) {
    let db = Database::connect("sqlite::memory:").await.unwrap();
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
