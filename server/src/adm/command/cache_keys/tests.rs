//! Tests for `atticusadm cache-keys`.

use sea_orm::ActiveValue::Set;
use sea_orm::{ConnectOptions, Database, EntityTrait};
use sea_orm_migration::{MigratorTrait, seaql_migrations};

use super::*;
use crate::command::SchemaError;
use attic_server::config::DatabaseConfig;
use attic_server::database::migration::Migrator;
use attic_server::testing::{TEST_DATABASE_ACQUIRE_TIMEOUT, TEST_DATABASE_BUSY_TIMEOUT};

/// Returns a URL for a new SQLite database file in `dir`, with the first `steps`
/// migrations applied, or all of them.
async fn migrated(dir: &tempfile::TempDir, steps: Option<u32>) -> String {
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("server.db").display()
    );
    let mut config: DatabaseConfig = toml::from_str(&format!("url = {url:?}")).unwrap();
    config.acquire_timeout = TEST_DATABASE_ACQUIRE_TIMEOUT;
    // Through atticusd's connection (WAL): on the rollback journal of
    // admin::connect every migration fsyncs, which takes minutes.
    let db = attic_server::connect_database(&config).await.unwrap();
    Migrator::up(&db, steps).await.unwrap();
    db.close().await.unwrap();
    url
}

#[tokio::test]
async fn connect_accepts_a_migrated_database() {
    let dir = tempfile::tempdir().unwrap();
    let url = migrated(&dir, None).await;

    connect(&url).await.unwrap();
}

#[tokio::test]
async fn connect_rejects_pending_migrations() {
    let dir = tempfile::tempdir().unwrap();
    let all = Migrator::migrations().len() as u32;
    let url = migrated(&dir, Some(all - 1)).await;

    let error = connect(&url).await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(SchemaError::PendingMigrations)),
        "{error}"
    );
}

#[tokio::test]
async fn connect_rejects_migrations_it_does_not_know() {
    let dir = tempfile::tempdir().unwrap();
    let url = migrated(&dir, None).await;
    let mut options = ConnectOptions::new(&url);
    options
        .acquire_timeout(TEST_DATABASE_ACQUIRE_TIMEOUT)
        .map_sqlx_sqlite_opts(|opts| opts.busy_timeout(TEST_DATABASE_BUSY_TIMEOUT));
    let db = Database::connect(options).await.unwrap();
    seaql_migrations::Entity::insert(seaql_migrations::ActiveModel {
        version: Set("m20991231_000001_from_the_future".to_string()),
        applied_at: Set(0),
    })
    .exec(&db)
    .await
    .unwrap();

    let error = connect(&url).await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(SchemaError::UnknownMigrations(names)) if names == "m20991231_000001_from_the_future"),
        "{error}"
    );
}
