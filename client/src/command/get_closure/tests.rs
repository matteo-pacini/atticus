use std::path::Path;

use clap::Parser;

use super::*;
use crate::testing::store::with_store;
use attic::testing::test_nar::WITH_DEPS_A;

async fn get_closure(path: &Path) -> Result<()> {
    let opts = Opts::try_parse_from(["atticus", "get-closure", path.to_str().unwrap()]).unwrap();
    run(opts).await
}

#[tokio::test]
async fn test_get_closure() {
    with_store("command::get_closure::tests::test_get_closure", async {
        get_closure(WITH_DEPS_A.path()).await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let err = get_closure(&file).await.unwrap_err();
        assert!(
            err.to_string().contains("Path is not in store directory"),
            "{err}"
        );
    })
    .await;
}
