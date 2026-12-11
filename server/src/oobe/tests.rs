use std::os::unix::fs::PermissionsExt;

use super::*;

#[tokio::test]
async fn test_write_config_mode() {
    // The mode can only be narrowed by the umask, which this test does not set.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.toml");

    write_config(&path, "listen = \"[::]:8080\"\n")
        .await
        .unwrap();

    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "listen = \"[::]:8080\"\n"
    );
}

#[tokio::test]
async fn test_write_config_existing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.toml");
    std::fs::write(&path, "old").unwrap();

    write_config(&path, "new").await.unwrap_err();

    assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
}
