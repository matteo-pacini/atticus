//! Access to the local Nix store for tests.
//!
//! Tests that use the store run one at a time, after the test NARs have been
//! imported, and fail by name if they hang.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use attic::testing::test_nar::{NO_DEPS, TestNar, WITH_DEPS_A, WITH_DEPS_B, WITH_DEPS_C};

/// Serialises the tests that use the local Nix store.
///
/// Code under test may open its own store. With Nix 2.31 and later, a second
/// store opened in a process releases the SQLite locks of the first
/// (NixOS/nix#13826), and a concurrent writer can then corrupt the first one's
/// database mapping. Keeping one store open at a time avoids that, so a test
/// must not keep a store open after it returns.
static STORE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Time limit for tests that use the Nix store.
const STORE_TEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs the test body `test` as the only test using the local Nix store, after
/// importing the test NARs. Panics with the test's `name` if it doesn't finish
/// in time, so that a hang fails that test instead of the whole run.
pub async fn with_store<T>(name: &str, test: impl Future<Output = T>) -> T {
    let _store = STORE_LOCK.lock().await;

    tokio::time::timeout(STORE_TEST_TIMEOUT, async {
        tokio::task::spawn_blocking(import_test_nars).await.unwrap();
        test.await
    })
    .await
    .unwrap_or_else(|_| panic!("{name} did not finish within {STORE_TEST_TIMEOUT:?}"))
}

/// Runs `test`, which uses the local Nix store from another process (such as
/// a re-executed child), as the only test using the store, after importing the
/// test NARs. Call it outside an async runtime.
#[allow(
    dead_code,
    reason = "only tests that re-execute the test binary need it"
)]
pub fn with_store_blocking<T>(test: impl FnOnce() -> T) -> T {
    let _store = STORE_LOCK.blocking_lock();
    import_test_nars();
    test()
}

/// Imports the test NARs into the local Nix store, once per process.
///
/// `nix-store --import` runs through std::process, so waiting for it doesn't
/// depend on a tokio runtime noticing that the child exited.
fn import_test_nars() {
    static IMPORTED: OnceLock<()> = OnceLock::new();

    IMPORTED.get_or_init(|| {
        // Dependencies first: an import fails if a reference is missing.
        for nar in [WITH_DEPS_C, WITH_DEPS_B, WITH_DEPS_A, NO_DEPS] {
            import_test_nar(&nar);
        }
    });
}

fn import_test_nar(nar: &TestNar) {
    let mut child = Command::new("nix-store")
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Could not run nix-store --import");
    child.stdin.take().unwrap().write_all(nar.export()).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(
        output.status.success(),
        "nix-store --import of {} failed: {}",
        nar.path().display(),
        output.status
    );
    assert_eq!(
        nar.path().to_str().unwrap(),
        String::from_utf8_lossy(&output.stdout).trim_end()
    );
}
