//! Tests for the server entry points.

use sea_orm::{EntityTrait, PaginatorTrait};

use super::*;
use crate::database::entity::cache::Entity as Cache;

#[tokio::test]
async fn run_migrations_keeps_the_shared_connection_open() {
    let mut config: Config = toml::from_str(
        r#"
        [database]
        url = "sqlite::memory:"

        [storage]
        type = "local"
        path = "/placeholder"

        [chunking]
        nar-size-threshold = 65536
        min-size = 16384
        avg-size = 65536
        max-size = 262144

        [jwt.signing]
        token-hs256-secret-base64 = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
        "#,
    )
    .unwrap();
    config.database.acquire_timeout = crate::testing::TEST_DATABASE_ACQUIRE_TIMEOUT;
    let state = StateInner::new(config, None).await;

    run_migrations(&state).await.unwrap();

    // The garbage collector and the API server go on to use this connection,
    // and an in-memory database exists only as long as it is open.
    let db = state.database().await.unwrap();
    assert_eq!(Cache::find().count(db).await.unwrap(), 0);
}

/// The migrations need a single-connection SQLite pool.
///
/// sea-orm runs SQLite migrations without a transaction, so each statement
/// may take a different pooled connection. With more than one,
/// `m20230112_000005_drop_old_nar_columns` drops `nar` on one connection and
/// renames `nar_new` to `nar` on another whose cached schema still lists
/// `nar`, and the rename fails with "there is already another table or index
/// with this name: nar". Its `PRAGMA foreign_keys = OFF` would also reach only
/// one connection. The pool is shared with the garbage collector and the API
/// server, so a larger pool needs migrations on a connection of their own.
#[tokio::test]
async fn run_migrations_on_a_file_database_uses_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut config: Config = toml::from_str(&format!(
        r#"
        [database]
        url = "sqlite://{}?mode=rwc"

        [storage]
        type = "local"
        path = "/placeholder"

        [chunking]
        nar-size-threshold = 65536
        min-size = 16384
        avg-size = 65536
        max-size = 262144

        [jwt.signing]
        token-hs256-secret-base64 = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
        "#,
        dir.path().join("server.db").display()
    ))
    .unwrap();
    config.database.acquire_timeout = crate::testing::TEST_DATABASE_ACQUIRE_TIMEOUT;
    let state = StateInner::new(config, None).await;

    run_migrations(&state).await.unwrap();

    let db = state.database().await.unwrap();
    let pool = db.get_sqlite_connection_pool();
    assert_eq!(pool.options().get_max_connections(), 1);
    let journal_mode: String = sea_orm::sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(journal_mode, "wal");
    assert_eq!(Cache::find().count(db).await.unwrap(), 0);
}

#[tokio::test]
async fn sqlite_pragmas_apply_to_every_pooled_connection() {
    let dir = std::env::temp_dir().join(format!(
        "atticd-sqlite-pragmas-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut config: DatabaseConfig = toml::from_str(&format!(
        r#"url = "sqlite://{}/server.db?mode=rwc""#,
        dir.display(),
    ))
    .unwrap();
    config.acquire_timeout = crate::testing::TEST_DATABASE_ACQUIRE_TIMEOUT;
    let db = connect_database(&config).await.unwrap();
    let pool = db.get_sqlite_connection_pool();

    // The pool holds a single connection: close it so that the next acquire
    // opens a new one, as after an idle timeout or max lifetime.
    pool.acquire().await.unwrap().close().await.unwrap();
    let mut conn = pool.acquire().await.unwrap();

    let synchronous: i64 = sea_orm::sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let temp_store: i64 = sea_orm::sqlx::query_scalar("PRAGMA temp_store")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let journal_mode: String = sea_orm::sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut *conn)
        .await
        .unwrap();

    drop(conn);
    db.close().await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    assert_eq!(synchronous, 1, "synchronous is not NORMAL");
    assert_eq!(temp_store, 2, "temp_store is not MEMORY");
    assert_eq!(journal_mode, "wal");
}
