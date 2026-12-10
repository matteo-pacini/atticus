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
