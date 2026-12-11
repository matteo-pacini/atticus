use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use super::*;

const CHUNKS: usize = CHANNEL_CAPACITY * 4;
const CHUNK_SIZE: usize = 1024;

struct Writer {
    /// Chunks the channel accepted.
    sent: Arc<AtomicUsize>,
    /// Whether EOF was accepted; `false` once a send fails.
    result: oneshot::Receiver<bool>,
}

/// Sends `CHUNKS` chunks, chunk `i` filled with the byte `i`, then EOF, like the C++
/// dump.
///
/// It runs on a plain thread, not `spawn_blocking`, so a writer left blocked by a bug
/// cannot hang the runtime's shutdown.
fn spawn_writer(mut sender: Box<AsyncWriteSender>) -> Writer {
    let sent = Arc::new(AtomicUsize::new(0));
    let (done, result) = oneshot::channel();
    let accepted = sent.clone();
    std::thread::spawn(move || {
        for i in 0..CHUNKS {
            if sender.send(&[i as u8; CHUNK_SIZE]).is_err() {
                let _ = done.send(false);
                return;
            }
            accepted.fetch_add(1, Ordering::SeqCst);
        }
        let _ = done.send(sender.eof().is_ok());
    });
    Writer { sent, result }
}

/// Waits until the writer has filled the channel, then checks that it stays blocked
/// while nothing reads.
async fn wait_until_writer_blocks(writer: &mut Writer) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while writer.sent.load(Ordering::SeqCst) < CHANNEL_CAPACITY {
        assert!(
            Instant::now() < deadline,
            "the writer never filled the channel"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Without a bound the writer would finish well within this delay. A slow runner can
    // only make it look blocked for longer, so these checks cannot fail spuriously.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        writer.result.try_recv().is_err(),
        "the writer must block once the channel is full"
    );
    assert!(writer.sent.load(Ordering::SeqCst) <= CHANNEL_CAPACITY);
}

#[tokio::test]
async fn test_writer_waits_for_reader() {
    let (mut adapter, sender) = AsyncWriteAdapter::new();
    let mut writer = spawn_writer(sender);
    wait_until_writer_blocks(&mut writer).await;

    let (chunks, eof_accepted) = tokio::time::timeout(Duration::from_secs(30), async {
        let mut chunks = Vec::new();
        while let Some(chunk) = adapter.next().await {
            chunks.push(chunk.unwrap());
        }
        (chunks, writer.result.await.unwrap())
    })
    .await
    .expect("the writer must resume and finish once the reader drains the channel");

    assert!(eof_accepted);
    assert!(adapter.eof);
    assert_eq!(chunks.len(), CHUNKS);
    for (i, chunk) in chunks.iter().enumerate() {
        assert_eq!(chunk, &[i as u8; CHUNK_SIZE]);
    }
}

#[tokio::test]
async fn test_writer_stops_when_reader_is_dropped() {
    let (adapter, sender) = AsyncWriteAdapter::new();
    let mut writer = spawn_writer(sender);
    wait_until_writer_blocks(&mut writer).await;

    drop(adapter);
    let eof_accepted = tokio::time::timeout(Duration::from_secs(30), writer.result)
        .await
        .expect("a blocked writer must stop once the reader is dropped")
        .unwrap();
    assert!(!eof_accepted);
    assert!(writer.sent.load(Ordering::SeqCst) < CHUNKS);
}
