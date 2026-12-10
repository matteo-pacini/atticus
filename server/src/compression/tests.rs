use super::*;

use async_compression::tokio::bufread::{ZstdDecoder, ZstdEncoder};
use tokio::io::{AsyncReadExt, BufReader};

async fn read_all(stream: &mut CompressionStream) -> Vec<u8> {
    let mut out = Vec::new();
    stream.stream().read_to_end(&mut out).await.unwrap();
    out
}

fn sha256(data: &[u8]) -> DigestOutput<Sha256> {
    Sha256::digest(data)
}

fn sample() -> Vec<u8> {
    b"nix-archive-1\0"
        .iter()
        .copied()
        .chain((0..50_000u32).flat_map(|i| (i % 7).to_le_bytes()))
        .collect()
}

#[tokio::test]
async fn identity_hashes_match_input() {
    let data = sample();
    let mut stream = CompressionStream::new(
        BufReader::new(std::io::Cursor::new(data.clone())),
        Box::new(|s| Box::new(s)),
    );
    assert!(stream.nar_hash_and_size().is_none());
    assert!(stream.file_hash_and_size().is_none());

    let out = read_all(&mut stream).await;

    assert_eq!(out, data);
    let expected = (sha256(&data), data.len());
    assert_eq!(stream.nar_hash_and_size(), Some(&expected));
    assert_eq!(stream.file_hash_and_size(), Some(&expected));
}

#[tokio::test]
async fn hashes_are_unset_before_eof() {
    let data = sample();
    let mut stream = CompressionStream::new(
        BufReader::new(std::io::Cursor::new(data)),
        Box::new(|s| Box::new(s)),
    );

    let mut partial = [0u8; 16];
    stream.stream().read_exact(&mut partial).await.unwrap();

    assert!(stream.nar_hash_and_size().is_none());
    assert!(stream.file_hash_and_size().is_none());
}

#[tokio::test]
async fn zstd_hashes_input_and_output_separately() {
    let data = sample();
    let mut stream = CompressionStream::new(
        BufReader::new(std::io::Cursor::new(data.clone())),
        Box::new(|s| Box::new(ZstdEncoder::new(s))),
    );

    let compressed = read_all(&mut stream).await;

    assert!(compressed.len() < data.len());
    assert_eq!(
        stream.nar_hash_and_size(),
        Some(&(sha256(&data), data.len()))
    );
    assert_eq!(
        stream.file_hash_and_size(),
        Some(&(sha256(&compressed), compressed.len()))
    );

    let mut decompressed = Vec::new();
    ZstdDecoder::new(compressed.as_slice())
        .read_to_end(&mut decompressed)
        .await
        .unwrap();
    assert_eq!(decompressed, data);
}

#[tokio::test]
async fn empty_input() {
    let mut stream = CompressionStream::new(
        BufReader::new(std::io::Cursor::new(Vec::new())),
        Box::new(|s| Box::new(s)),
    );

    let out = read_all(&mut stream).await;

    assert!(out.is_empty());
    let expected = (sha256(b""), 0);
    assert_eq!(stream.nar_hash_and_size(), Some(&expected));
    assert_eq!(stream.file_hash_and_size(), Some(&expected));
}
