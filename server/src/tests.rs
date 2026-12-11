//! Tests for the server entry points.

use super::*;

#[tokio::test]
async fn run_migrations_closes_its_connection() {
    let dir = std::env::temp_dir().join(format!(
        "atticd-run-migrations-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let config: Config = toml::from_str(&format!(
        r#"
        [database]
        url = "sqlite://{d}/server.db?mode=rwc"

        [storage]
        type = "local"
        path = "{d}/storage"

        [chunking]
        nar-size-threshold = 65536
        min-size = 16384
        avg-size = 65536
        max-size = 262144

        [jwt.signing]
        token-hs256-secret-base64 = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
        "#,
        d = dir.display(),
    ))
    .unwrap();

    run_migrations(config).await.unwrap();

    // SQLite deletes the WAL file when the last connection to the database closes.
    let wal_exists = dir.join("server.db-wal").exists();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        !wal_exists,
        "run_migrations returned while its database connection was still open"
    );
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

    let config: DatabaseConfig = toml::from_str(&format!(
        r#"url = "sqlite://{}/server.db?mode=rwc""#,
        dir.display(),
    ))
    .unwrap();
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
