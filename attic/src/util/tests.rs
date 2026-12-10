use super::*;

use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::timeout;

#[tokio::test]
async fn test_finally_runs_on_drop() {
    let (tx, rx) = oneshot::channel();
    let cleanup = Finally::new(async move {
        tx.send(()).unwrap();
    });

    drop(cleanup);

    timeout(Duration::from_secs(10), rx)
        .await
        .expect("Cleanup future did not run")
        .expect("Cleanup future was dropped without running");
}

#[tokio::test]
async fn test_finally_cancel() {
    let (tx, mut rx) = oneshot::channel();
    let cleanup = Finally::new(async move {
        tx.send(()).unwrap();
    });

    cleanup.cancel();

    // A task spawned on drop would be queued ahead of this one.
    tokio::spawn(async {}).await.unwrap();

    assert!(rx.try_recv().is_err());
}
