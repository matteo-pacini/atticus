//! Nix Binary Cache server.
//!
//! This module implements the Nix Binary Cache API.
//!
//! The implementation is based on the specifications at <https://github.com/fzakaria/nix-http-binary-cache-api-spec>.

use std::collections::VecDeque;
use std::io::{Error as IoError, ErrorKind as IoErrorKind};
use std::path::PathBuf;
use std::sync::Arc;

use async_compression::tokio::bufread::BrotliDecoder;
use axum::http;
use axum::{
    Router,
    body::Body,
    extract::{Extension, Path},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use bytes::Bytes;
use futures::future::Either;
use futures::stream::BoxStream;
use futures::{StreamExt as _, TryStreamExt as _};
use sea_orm::DatabaseConnection;
use serde::Serialize;
use tokio::io::AsyncRead;
use tokio_util::io::{ReaderStream, StreamReader};
use tracing::instrument;

use crate::database::AtticDatabase;
use crate::database::entity::cache::CacheModel;
use crate::database::entity::chunk::ChunkModel;
use crate::database::entity::nar::NarModel;
use crate::error::{ErrorKind, ServerResult};
use crate::narinfo::{Compression, NarInfo};
use crate::nix_manifest;
use crate::storage::{Download, StorageBackend, StorageBackendImpl};
use crate::{RequestState, State};
use attic::cache::CacheName;
use attic::io::merge_chunks;
use attic::mime;
use attic::nix_store::StorePathHash;

#[cfg(test)]
mod tests;

/// Nix cache information.
///
/// An example of a correct response is as follows:
///
/// ```text
/// StoreDir: /nix/store
/// WantMassQuery: 1
/// Priority: 40
/// ```
#[derive(Debug, Clone, Serialize)]
struct NixCacheInfo {
    /// Whether this binary cache supports bulk queries.
    #[serde(rename = "WantMassQuery")]
    want_mass_query: bool,

    /// The Nix store path this binary cache uses.
    #[serde(rename = "StoreDir")]
    store_dir: PathBuf,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    #[serde(rename = "Priority")]
    priority: i32,
}

impl IntoResponse for NixCacheInfo {
    fn into_response(self) -> Response {
        match nix_manifest::to_string(&self) {
            Ok(body) => Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", mime::NIX_CACHE_INFO)
                .body(body)
                .unwrap()
                .into_response(),
            Err(e) => e.into_response(),
        }
    }
}

/// Gets information on a cache.
#[instrument(skip_all, fields(cache_name))]
async fn get_nix_cache_info(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<NixCacheInfo> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    req_state.set_public_cache(cache.is_public);

    let info = NixCacheInfo {
        want_mass_query: true,
        store_dir: cache.store_dir.into(),
        priority: cache.priority,
    };

    Ok(info)
}

/// Requires pull permission on a cache.
///
/// This runs before any object lookup, so that a client that may not pull
/// gets the same error whether or not the cache or the object exists.
async fn authorize_pull(
    req_state: &RequestState,
    database: &DatabaseConnection,
    cache_name: &CacheName,
) -> ServerResult<CacheModel> {
    let cache = req_state
        .auth
        .auth_cache(database, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    Ok(cache)
}

/// Returns whether a NAR is served decompressed instead of as stored.
///
/// The chunks of a NAR are compressed independently and served concatenated.
/// zstd and xz allow concatenated streams, but brotli does not, so a stored
/// multi-chunk brotli NAR is decompressed chunk by chunk and served as
/// `Compression: none`.
fn serves_decompressed(nar: &NarModel) -> bool {
    nar.num_chunks > 1 && nar.compression == Compression::Brotli.as_str()
}

/// Gets various information on a store path hash.
///
/// `/:cache/:path`, which may be one of
/// - GET `/:cache/{storePathHash}.narinfo`
/// - HEAD `/:cache/{storePathHash}.narinfo`
/// - GET `/:cache/{storePathHash}.ls` (not implemented)
#[instrument(skip_all, fields(cache_name, path))]
#[axum_macros::debug_handler]
async fn get_store_path_info(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> ServerResult<NarInfo> {
    let components: Vec<&str> = path.splitn(2, '.').collect();

    if components.len() != 2 {
        return Err(ErrorKind::NotFound.into());
    }

    // TODO: Other endpoints
    if components[1] != "narinfo" {
        return Err(ErrorKind::NotFound.into());
    }

    let store_path_hash = StorePathHash::new(components[0].to_string())?;

    tracing::debug!(
        "Received request for {}.narinfo in {:?}",
        store_path_hash.as_str(),
        cache_name
    );

    let database = state.database().await?;
    let cache = authorize_pull(&req_state, database, &cache_name).await?;

    let (object, _, nar, _) = database
        .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, false)
        .await?;

    req_state.set_public_cache(cache.is_public);

    let mut narinfo = object.to_nar_info(&nar)?;
    if serves_decompressed(&nar) {
        narinfo.compression = Compression::None;
    }

    if narinfo.signature().is_none() {
        let keypair = cache.decrypt_keypair(state.keyring(), state.require_encrypted())?;
        narinfo.sign(&keypair);
    }

    Ok(narinfo)
}

/// Gets a NAR.
///
/// - GET `:cache/nar/{storePathHash}.nar`
///
/// Here we use the store path hash not the NAR hash or file hash
/// for better logging. In reality, the files are deduplicated by
/// content-addressing.
#[instrument(skip_all, fields(cache_name, path))]
async fn get_nar(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> ServerResult<Response> {
    let components: Vec<&str> = path.splitn(2, '.').collect();

    if components.len() != 2 {
        return Err(ErrorKind::NotFound.into());
    }

    if components[1] != "nar" {
        return Err(ErrorKind::NotFound.into());
    }

    let store_path_hash = StorePathHash::new(components[0].to_string())?;

    tracing::debug!(
        "Received request for {}.nar in {:?}",
        store_path_hash.as_str(),
        cache_name
    );

    let database = state.database().await?;
    let cache = authorize_pull(&req_state, database, &cache_name).await?;

    let (object, _, nar, chunks) = database
        .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, true)
        .await?;

    req_state.set_public_cache(cache.is_public);

    // TODO: Fully kill chunk recovery
    if chunks.iter().any(Option::is_none) {
        // at least one of the chunks is missing :(
        return Err(ErrorKind::IncompleteNar.into());
    }

    database.bump_object_last_accessed(object.id).await?;

    if chunks.len() == 1 {
        // single chunk
        let chunk = chunks[0].as_ref().unwrap();
        let remote_file = &chunk.remote_file.0;
        let storage = state.storage().await?;
        match storage.download_file_db(remote_file, false).await? {
            Download::Url(url) => Ok(Redirect::temporary(&url).into_response()),
            Download::AsyncRead(stream) => {
                let stream = read_chunk_file(stream, chunk.file_size).map_err(|e| {
                    tracing::error!(%e, "Stream error");
                    e
                });
                let body = Body::from_stream(stream);

                Ok((
                    [(
                        http::header::CONTENT_TYPE,
                        http::HeaderValue::from_static(mime::NAR),
                    )],
                    body,
                )
                    .into_response())
            }
        }
    } else {
        // reassemble NAR
        fn io_error<E: std::error::Error + Send + Sync + 'static>(e: E) -> IoError {
            IoError::other(e)
        }

        let decompress = serves_decompressed(&nar);
        let streamer = move |chunk: Either<(Download, Option<i64>), ChunkModel>,
                             storage: Arc<StorageBackendImpl>| async move {
            let (download, file_size) = match chunk {
                Either::Left(first) => first,
                Either::Right(chunk) => (
                    storage
                        .download_file_db(&chunk.remote_file.0, true)
                        .await
                        .map_err(io_error)?,
                    chunk.file_size,
                ),
            };
            match download {
                Download::Url(_) => Err(IoError::other("URLs not supported for NAR reassembly")),
                Download::AsyncRead(stream) => {
                    let stream = read_chunk_file(stream, file_size);
                    let stream: BoxStream<_> = if decompress {
                        Box::pin(ReaderStream::new(BrotliDecoder::new(StreamReader::new(
                            stream,
                        ))))
                    } else {
                        stream
                    };
                    Ok(stream)
                }
            }
        };

        let mut chunks = chunks.into_iter().map(Option::unwrap);
        let storage = state.storage().await?.clone();

        // Opened before the status is sent: once the 200 is out, a failure can
        // only truncate the body. A missing later chunk still aborts mid-stream.
        let first = chunks.next().unwrap();
        let first_download = storage.download_file_db(&first.remote_file.0, true).await?;
        let chunks: VecDeque<_> = std::iter::once(Either::Left((first_download, first.file_size)))
            .chain(chunks.map(Either::Right))
            .collect();

        // TODO: Make num_prefetch configurable
        // The ideal size depends on the average chunk size
        let merged = merge_chunks(chunks, streamer, storage, 2).map_err(|e| {
            tracing::error!(%e, "Stream error");
            e
        });
        let body = Body::from_stream(merged);

        Ok((
            [(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static(mime::NAR),
            )],
            body,
        )
            .into_response())
    }
}

/// Streams a chunk file as stored, failing with an IO error if it ends
/// before `file_size` bytes.
///
/// Once the response status is sent, the only way to signal a short chunk
/// file is to abort the body, so it isn't mistaken for a complete NAR.
fn read_chunk_file(
    file: impl AsyncRead + Send + Unpin + 'static,
    file_size: Option<i64>,
) -> BoxStream<'static, Result<Bytes, IoError>> {
    let mut stream = ReaderStream::new(file);
    async_stream::try_stream! {
        let mut read: u64 = 0;
        while let Some(bytes) = stream.next().await {
            let bytes = bytes?;
            read += bytes.len() as u64;
            yield bytes;
        }
        if let Some(expected) = file_size.and_then(|size| u64::try_from(size).ok())
            && read < expected
        {
            Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                format!("Chunk file ended after {read} of {expected} bytes"),
            ))?;
        }
    }
    .boxed()
}

pub fn get_router() -> Router {
    Router::new()
        .route("/{cache}/nix-cache-info", get(get_nix_cache_info))
        .route("/{cache}/{path}", get(get_store_path_info))
        .route("/{cache}/nar/{path}", get(get_nar))
}
