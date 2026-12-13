//! Tests for the database access shared by the subcommands.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous};
use sea_orm::{
    ActiveValue::Set, ConnectionTrait, Database, EntityTrait, SqlxSqliteConnector, TransactionTrait,
};

use super::*;
use attic_server::database::revocation::Revocation;
use attic_server::testing::{TEST_DATABASE_ACQUIRE_TIMEOUT, TEST_DATABASE_BUSY_TIMEOUT};

/// 2026-12-10T12:00:00Z.
pub(super) const T0: i64 = 1_796_904_000;

pub(super) fn at(secs: i64, nanos: u32) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, nanos).unwrap()
}

pub(super) async fn migrated_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

async fn has_migrations_table(db: &DatabaseConnection) -> bool {
    db.query_one_raw(sea_orm::Statement::from_string(
        db.get_database_backend(),
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'seaql_migrations'",
    ))
    .await
    .unwrap()
    .is_some()
}

#[tokio::test]
async fn schema_check_accepts_a_migrated_database() {
    let db = migrated_db().await;
    check_schema(&db).await.unwrap();
}

#[tokio::test]
async fn schema_check_rejects_an_uninitialised_database_without_changing_it() {
    let db = Database::connect("sqlite::memory:").await.unwrap();

    let error = check_schema(&db).await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(SchemaError::NotInitialised)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .starts_with("database not initialised (wrong database.url?)"),
        "{error}"
    );
    assert!(!has_migrations_table(&db).await);
}

#[tokio::test]
async fn schema_check_rejects_pending_migrations() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let all = Migrator::migrations().len() as u32;
    Migrator::up(&db, Some(all - 1)).await.unwrap();

    let error = check_schema(&db).await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(SchemaError::PendingMigrations)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("run `atticusd --mode db-migrations`"),
        "{error}"
    );
    assert_eq!(
        Migrator::get_pending_migrations(&db).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn schema_check_rejects_migrations_it_does_not_know() {
    let db = migrated_db().await;
    seaql_migrations::Entity::insert(seaql_migrations::ActiveModel {
        version: Set("m20991231_000001_from_the_future".to_string()),
        applied_at: Set(T0),
    })
    .exec(&db)
    .await
    .unwrap();

    let error = check_schema(&db).await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(SchemaError::UnknownMigrations(names)) if names == "m20991231_000001_from_the_future"),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .starts_with("this atticusadm is older than the database"),
        "{error}"
    );
}

/// A SQLite database file, deleted on drop.
pub(super) struct TempDb(PathBuf);

impl TempDb {
    pub(super) fn new() -> Self {
        let nanos = Utc::now().timestamp_nanos_opt().unwrap();
        Self(
            std::env::temp_dir().join(format!("atticusadm-test-{}-{nanos}.db", std::process::id())),
        )
    }

    pub(super) fn url(&self) -> String {
        format!("sqlite://{}?mode=rwc", self.0.display())
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Opens a one-connection pool on `file` that does not fsync, with
/// [`TEST_DATABASE_ACQUIRE_TIMEOUT`].
pub(super) async fn sqlite_connection(file: &TempDb, busy_timeout: Duration) -> DatabaseConnection {
    let options = SqliteConnectOptions::from_str(&file.url())
        .unwrap()
        .synchronous(SqliteSynchronous::Off)
        .busy_timeout(busy_timeout);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(TEST_DATABASE_ACQUIRE_TIMEOUT)
        .connect_with(options)
        .await
        .unwrap();
    SqlxSqliteConnector::from_sqlx_sqlite_pool(pool)
}

#[tokio::test]
async fn a_busy_sqlite_database_gets_a_retry_message() {
    let file = TempDb::new();
    // Without fsync, migrating the file takes milliseconds instead of seconds.
    let holder = sqlite_connection(&file, TEST_DATABASE_BUSY_TIMEOUT).await;
    Migrator::up(&holder, None).await.unwrap();

    // A second connection that fails at once instead of waiting for the lock.
    let writer = sqlite_connection(&file, Duration::ZERO).await;

    let txn = holder.begin().await.unwrap();
    txn.execute_unprepared("UPDATE token_revocation_state SET version = version")
        .await
        .unwrap();

    let error = revocation::revoke(
        &writer,
        &Revocation::All { revoked_before: T0 },
        None,
        at(T0, 0),
    )
    .await
    .unwrap_err();
    assert!(is_sqlite_busy(&error), "{error}");
    assert_eq!(
        database_error(error).to_string(),
        "database busy (another writer, e.g. a push or GC), retry"
    );

    txn.rollback().await.unwrap();
}

#[tokio::test]
async fn schema_check_reports_a_busy_database_as_busy() {
    let file = TempDb::new();
    let holder = sqlite_connection(&file, TEST_DATABASE_BUSY_TIMEOUT).await;
    Migrator::up(&holder, None).await.unwrap();
    let reader = sqlite_connection(&file, Duration::ZERO).await;

    // Keeps the lock taken by the next write until the connection closes, so
    // that even reads by other connections fail.
    holder
        .execute_unprepared("PRAGMA locking_mode = EXCLUSIVE")
        .await
        .unwrap();
    holder
        .execute_unprepared("UPDATE token_revocation_state SET version = version")
        .await
        .unwrap();

    let error = check_schema(&reader).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "database busy (another writer, e.g. a push or GC), retry"
    );
}

#[tokio::test]
async fn schema_check_passes_other_errors_through() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    db.execute_unprepared("CREATE TABLE seaql_migrations (name TEXT)")
        .await
        .unwrap();

    let error = check_schema(&db).await.unwrap_err();
    assert!(error.downcast_ref::<SchemaError>().is_none(), "{error}");
    assert!(error.to_string().contains("no such column"), "{error}");
}

#[tokio::test]
async fn other_database_errors_are_passed_through() {
    let db = Database::connect("sqlite::memory:").await.unwrap();

    let error = revocation::load_version(&db).await.unwrap_err();
    assert!(!is_sqlite_busy(&error));
    assert!(
        database_error(error)
            .to_string()
            .contains("no such table: token_revocation_state")
    );
}
