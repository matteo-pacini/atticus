use std::io;

use std::io::Cursor;
use std::marker::Unpin;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::anyhow;
use async_compression::Level as CompressionLevel;
use async_compression::tokio::bufread::{BrotliEncoder, XzEncoder, ZstdEncoder};
use axum::{
    body::Body,
    extract::{Extension, Json},
    http::HeaderMap,
};
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use displaydoc::Display;
use futures::future::join_all;
use futures::{Stream, StreamExt};
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::Expr;
use sea_orm::{QuerySelect, TransactionTrait};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncReadExt};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, spawn};
use tokio::time;
use tokio_util::io::StreamReader;
use tracing::instrument;
use uuid::Uuid;

use crate::access::Error as AccessError;
use crate::compression::{CompressionStream, CompressorFn};
use crate::config::CompressionType;
use crate::error::{ErrorKind, ServerError, ServerResult};
use crate::narinfo::Compression;
use crate::storage::StorageBackend;
use crate::{RequestState, State};
use attic::api::v1::upload_path::{
    ATTIC_NAR_INFO, ATTIC_NAR_INFO_PREAMBLE_SIZE, UploadPathNarInfo, UploadPathResult,
    UploadPathResultKind,
};
use attic::chunking::chunk_stream;
use attic::hash::Hash;
use attic::io::{HashReader, read_chunk_async};
use attic::util::Finally;

use crate::database::entity::Json as DbJson;
use crate::database::entity::cache;
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::{self, Entity as Object, InsertExt};
use crate::database::{AtticDatabase, ChunkGuard, ChunkGuards, NarGuard};

#[cfg(test)]
mod tests;

/// Number of chunks to upload to the storage backend at once.
///
/// TODO: Make this configurable
const CONCURRENT_CHUNK_UPLOADS: usize = 10;

/// The maximum number of chunkrefs in one insert statement.
///
/// Each row binds 3 variables, and SQLite before 3.32 binds at most 999 in a
/// statement.
const CHUNKREF_BATCH_SIZE: usize = 300;

/// How often a live upload refreshes the `created_at` of its pending rows.
///
/// Garbage collection deletes pending rows older than
/// [`crate::gc::PENDING_UPLOAD_TIMEOUT`], so this must stay well below it.
const PENDING_UPLOAD_HEARTBEAT: Duration = Duration::from_secs(60 * 60);

/// The heartbeat interval of live uploads: [`PENDING_UPLOAD_HEARTBEAT`], or a
/// fraction of a second in unit tests, so that a test can watch a live upload
/// refresh its rows.
#[cfg(not(test))]
const HEARTBEAT_INTERVAL: Duration = PENDING_UPLOAD_HEARTBEAT;
#[cfg(test)]
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(100);

/// A `PendingUpload` row of a live upload.
#[derive(Clone, Copy, Debug)]
enum PendingRow {
    /// The `nar` row with this ID.
    Nar(i64),

    /// The `chunk` row with this ID.
    Chunk(i64),
}

/// A task that is aborted when this is dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Data of a chunk.
enum ChunkData {
    /// Some bytes in memory.
    Bytes(Bytes),

    /// A stream with a user-claimed hash and size that are potentially incorrect.
    Stream(Box<dyn AsyncBufRead + Send + Unpin + 'static>, Hash, usize),
}

/// Result of a chunk upload.
struct UploadChunkResult {
    guard: ChunkGuard,
    deduplicated: bool,
}

/// Why the NAR of an upload was rejected.
///
/// Displays as the message for the client.
#[derive(Debug, Display)]
enum BadNar {
    /// Bad NAR Hash or Size: the upload ended after {received_size} of the declared {declared_size} bytes
    TooShort {
        declared_hash: String,
        declared_size: usize,
        received_hash: String,
        received_size: usize,
    },

    /// Bad NAR Hash or Size: the first {received_size} bytes received have hash {received_hash}, not the declared {declared_hash}
    WrongHash {
        declared_hash: String,
        declared_size: usize,
        received_hash: String,
        received_size: usize,
    },

    /// Bad NAR Hash or Size
    NarRowSize { nar_id: i64 },

    /// Bad NAR Hash or Size
    ChunkRowSize { chunk_id: i64 },
}

impl std::error::Error for BadNar {}

trait UploadPathNarInfoExt {
    fn to_active_model(&self) -> object::ActiveModel;
}

/// Uploads a new object to the cache.
///
/// When clients request to upload an object, we first try to increment
/// the `holders_count` of one `nar` row with same NAR hash. If rows were
/// updated, it means the NAR exists in the global cache and we can deduplicate
/// after confirming the NAR hash ("Deduplicate" case). Otherwise, we perform
/// a new upload to the storage backend ("New NAR" case).
#[instrument(skip_all)]
#[axum_macros::debug_handler]
pub(crate) async fn upload_path(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<Json<UploadPathResult>> {
    // In preamble mode the upload info, and with it the cache name, is in the
    // body, so the per-cache check below cannot run before the body is read.
    // Refuse clients that may not push to any cache before reading anything.
    match req_state.auth.token.get() {
        None => return Err(ErrorKind::Unauthorized.into()),
        Some(token) if !token.grants_push_anywhere() => {
            return Err(AccessError::PermissionDenied.into());
        }
        Some(_) => {}
    }

    let interrupted = Arc::new(AtomicBool::new(false));
    let stream = body.into_data_stream().map({
        let interrupted = interrupted.clone();
        move |r| {
            r.map_err(|e| {
                interrupted.store(true, Ordering::Relaxed);
                io::Error::other(e.to_string())
            })
        }
    });

    // Where the body broke off decides which error the upload fails with, and
    // storage backends wrap it in their own.
    upload_path_from_stream(state, req_state, headers, StreamReader::new(stream))
        .await
        .map_err(|e| {
            if interrupted.load(Ordering::Relaxed) {
                ErrorKind::UploadInterrupted.into()
            } else {
                e
            }
        })
}

/// Uploads the object in `stream`, the body of a request with `headers`.
async fn upload_path_from_stream(
    state: State,
    req_state: RequestState,
    headers: HeaderMap,
    mut stream: impl AsyncBufRead + Send + Unpin + 'static,
) -> ServerResult<Json<UploadPathResult>> {
    let upload_info: UploadPathNarInfo = {
        if let Some(preamble_size_bytes) = headers.get(ATTIC_NAR_INFO_PREAMBLE_SIZE) {
            // Read from the beginning of the PUT body
            let preamble_size: usize = preamble_size_bytes
                .to_str()
                .map_err(|_| {
                    ErrorKind::RequestError(anyhow!(
                        "{} has invalid encoding",
                        ATTIC_NAR_INFO_PREAMBLE_SIZE
                    ))
                })?
                .parse()
                .map_err(|_| {
                    ErrorKind::RequestError(anyhow!(
                        "{} must be a valid unsigned integer",
                        ATTIC_NAR_INFO_PREAMBLE_SIZE
                    ))
                })?;

            if preamble_size > state.config.max_nar_info_size {
                return Err(ErrorKind::RequestError(anyhow!("Upload info is too large")).into());
            }

            let buf = BytesMut::with_capacity(preamble_size);
            let preamble = read_chunk_async(&mut stream, buf)
                .await
                .map_err(|e| ErrorKind::RequestError(e.into()))?;

            if preamble.len() != preamble_size {
                return Err(ErrorKind::RequestError(anyhow!(
                    "Upload info doesn't match specified size"
                ))
                .into());
            }

            serde_json::from_slice(&preamble).map_err(ServerError::request_error)?
        } else if let Some(nar_info_bytes) = headers.get(ATTIC_NAR_INFO) {
            // Read from X-Attic-Nar-Info header
            if nar_info_bytes.len() > state.config.max_nar_info_size {
                return Err(ErrorKind::RequestError(anyhow!("Upload info is too large")).into());
            }

            serde_json::from_slice(nar_info_bytes.as_bytes()).map_err(ServerError::request_error)?
        } else {
            return Err(ErrorKind::RequestError(anyhow!("{} must be set", ATTIC_NAR_INFO)).into());
        }
    };
    let cache_name = &upload_info.cache;

    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;

    validate_upload_info(&upload_info, &cache.store_dir)?;

    let username = req_state.auth.username().map(str::to_string);

    let log_rejection = {
        let cache_name = cache.name.clone();
        let store_path_hash = upload_info.store_path_hash.clone();
        let sub = username.clone();
        move |error: &ServerError| {
            log_bad_nar(error, &cache_name, store_path_hash.as_str(), sub.as_deref());
        }
    };

    // Try to acquire a lock on an existing NAR
    if let Some(existing_nar) = database.find_and_lock_nar(&upload_info.nar_hash).await? {
        // Deduplicate?
        // TODO: Fully kill chunk recovery (no more missing chunks)
        let missing_chunk = ChunkRef::find()
            .filter(chunkref::Column::NarId.eq(existing_nar.id))
            .filter(chunkref::Column::ChunkId.is_null())
            .limit(1)
            .one(database)
            .await
            .map_err(ServerError::database_error)?;

        if missing_chunk.is_none() {
            // Can actually be deduplicated
            return upload_path_dedup(
                username,
                cache,
                upload_info,
                stream,
                database,
                &state,
                existing_nar,
            )
            .await
            .inspect_err(log_rejection);
        }
    }

    upload_path_new(username, cache, upload_info, stream, database, &state)
        .await
        .inspect_err(log_rejection)
}

/// Logs `error` if it is a [`BadNar`].
///
/// This is an error, not a warning, because the default log filter hides
/// warnings.
fn log_bad_nar(error: &ServerError, cache: &str, store_path_hash: &str, sub: Option<&str>) {
    let ErrorKind::RequestError(error) = error.kind() else {
        return;
    };

    match error.downcast_ref() {
        Some(
            BadNar::TooShort {
                declared_hash,
                declared_size,
                received_hash,
                received_size,
            }
            | BadNar::WrongHash {
                declared_hash,
                declared_size,
                received_hash,
                received_size,
            },
        ) => tracing::error!(
            cache,
            store_path_hash,
            sub,
            declared = format!("{declared_hash} ({declared_size} bytes)"),
            received = format!("{received_hash} ({received_size} bytes)"),
            "Rejected upload: bad NAR hash or size"
        ),
        Some(BadNar::NarRowSize { nar_id }) => tracing::error!(
            cache,
            store_path_hash,
            sub,
            nar_id,
            "Rejected upload: bad NAR hash or size"
        ),
        Some(BadNar::ChunkRowSize { chunk_id }) => tracing::error!(
            cache,
            store_path_hash,
            sub,
            chunk_id,
            "Rejected upload: bad NAR hash or size"
        ),
        None => {}
    }
}

/// Checks the hash and size of the received data against the declared ones.
///
/// The caller must read at most `declared_size` bytes.
fn check_received(
    declared_hash: &Hash,
    declared_size: usize,
    received_hash: &Hash,
    received_size: usize,
) -> Result<(), BadNar> {
    if received_size < declared_size {
        Err(BadNar::TooShort {
            declared_hash: declared_hash.to_typed_base32(),
            declared_size,
            received_hash: received_hash.to_typed_base32(),
            received_size,
        })
    } else if received_hash != declared_hash {
        Err(BadNar::WrongHash {
            declared_hash: declared_hash.to_typed_base32(),
            declared_size,
            received_hash: received_hash.to_typed_base32(),
            received_size,
        })
    } else {
        Ok(())
    }
}

/// Rejects upload info that cannot be served as a well-formed narinfo, or
/// whose NAR size does not fit in the database.
///
/// The narinfo format is line-based and `References` is space-delimited, so
/// control characters in any served field, or whitespace in a reference,
/// would add or split fields. The store path must be `<store_dir>/<hash>-…`,
/// in the cache's `store_dir`, with the hash matching `store_path_hash`.
fn validate_upload_info(info: &UploadPathNarInfo, store_dir: &str) -> ServerResult<()> {
    let invalid = |reason: String| -> ServerError {
        ErrorKind::RequestError(anyhow!("Invalid upload info: {}", reason)).into()
    };

    for (field, value) in [
        ("store_path", Some(&info.store_path)),
        ("deriver", info.deriver.as_ref()),
        ("ca", info.ca.as_ref()),
        ("system", info.system.as_ref()),
    ] {
        if value.is_some_and(|v| v.chars().any(char::is_control)) {
            return Err(invalid(format!("{field} contains a control character")));
        }
    }

    if info
        .references
        .iter()
        .any(|r| r.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(invalid(
            "references must not contain whitespace or control characters".to_string(),
        ));
    }

    let store_path = Path::new(&info.store_path);
    let in_store_dir = store_path.parent() == Some(Path::new(store_dir));
    let hash_matches = store_path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(info.store_path_hash.as_str()))
        .is_some_and(|rest| rest.starts_with('-'));
    if !in_store_dir || !hash_matches {
        return Err(invalid(format!(
            "store_path {:?} is not a path in {} with hash {}",
            info.store_path,
            store_dir,
            info.store_path_hash.as_str()
        )));
    }

    if i64::try_from(info.nar_size).is_err() {
        return Err(invalid(format!("nar_size is larger than {}", i64::MAX)));
    }

    Ok(())
}

/// Uploads a path when there is already a matching NAR in the global cache.
async fn upload_path_dedup(
    username: Option<String>,
    cache: cache::Model,
    upload_info: UploadPathNarInfo,
    stream: impl AsyncBufRead + Unpin,
    database: &DatabaseConnection,
    state: &State,
    existing_nar: NarGuard,
) -> ServerResult<Json<UploadPathResult>> {
    if state.config.require_proof_of_possession {
        let stream = stream.take(upload_info.nar_size as u64);
        let (mut stream, nar_compute) = HashReader::new(stream, Sha256::new());
        tokio::io::copy(&mut stream, &mut tokio::io::sink())
            .await
            .map_err(ServerError::request_error)?;

        // FIXME: errors
        let (nar_hash, nar_size) = nar_compute.get().unwrap();
        let nar_hash = Hash::Sha256((&nar_hash[..]).try_into().unwrap());

        // Confirm that the NAR Hash and Size are correct
        check_received(
            &upload_info.nar_hash,
            upload_info.nar_size,
            &nar_hash,
            *nar_size,
        )
        .map_err(ServerError::request_error)?;
        if *nar_size != existing_nar.nar_size as usize {
            return Err(ServerError::request_error(BadNar::NarRowSize {
                nar_id: existing_nar.id,
            }));
        }
    }

    // Finally...

    // Create a mapping granting the local cache access to the NAR
    Object::insert({
        let mut new_object = upload_info.to_active_model();
        new_object.cache_id = Set(cache.id);
        new_object.nar_id = Set(existing_nar.id);
        new_object.created_at = Set(Utc::now());
        new_object.created_by = Set(username);
        new_object
    })
    .on_conflict_do_update()
    .exec(database)
    .await
    .map_err(ServerError::database_error)?;

    // Ensure it's not unlocked earlier
    drop(existing_nar);

    Ok(Json(UploadPathResult {
        kind: UploadPathResultKind::Deduplicated,
        file_size: None, // TODO: Sum the chunks
        frac_deduplicated: None,
    }))
}

/// Uploads a path when there is no matching NAR in the global cache.
///
/// It's okay if some other client races to upload the same NAR before
/// us. The `nar` table can hold duplicate NARs which can be deduplicated
/// in a background process.
async fn upload_path_new(
    username: Option<String>,
    cache: cache::Model,
    upload_info: UploadPathNarInfo,
    stream: impl AsyncBufRead + Send + Unpin + 'static,
    database: &DatabaseConnection,
    state: &State,
) -> ServerResult<Json<UploadPathResult>> {
    let nar_size_threshold = state.config.chunking.nar_size_threshold;

    // Chunks are compressed independently and served concatenated, which is
    // not a valid stream for brotli, so brotli NARs are never chunked.
    if nar_size_threshold == 0
        || upload_info.nar_size < nar_size_threshold
        || state.config.compression.r#type == CompressionType::Brotli
    {
        upload_path_new_unchunked(username, cache, upload_info, stream, database, state).await
    } else {
        upload_path_new_chunked(username, cache, upload_info, stream, database, state).await
    }
}

/// Uploads a path when there is no matching NAR in the global cache (chunked).
async fn upload_path_new_chunked(
    username: Option<String>,
    cache: cache::Model,
    upload_info: UploadPathNarInfo,
    stream: impl AsyncBufRead + Send + Unpin + 'static,
    database: &DatabaseConnection,
    state: &State,
) -> ServerResult<Json<UploadPathResult>> {
    let chunking_config = &state.config.chunking;
    let compression_config = &state.config.compression;
    let compression_type = compression_config.r#type;
    let compression_level = compression_config.level();
    let compression: Compression = compression_type.into();

    let nar_size_db = i64::try_from(upload_info.nar_size).map_err(ServerError::request_error)?;

    // Create a pending NAR entry
    let nar_id = {
        let model = nar::ActiveModel {
            state: Set(NarState::PendingUpload),
            compression: Set(compression.to_string()),

            nar_hash: Set(upload_info.nar_hash.to_typed_base16()),
            nar_size: Set(nar_size_db),

            num_chunks: Set(0),

            created_at: Set(Utc::now()),
            ..Default::default()
        };

        let insertion = Nar::insert(model)
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        insertion.last_insert_id
    };

    let cleanup = Finally::new({
        let database = database.clone();
        let nar_model = nar::ActiveModel {
            id: Set(nar_id),
            ..Default::default()
        };

        async move {
            tracing::warn!("Error occurred - Cleaning up NAR entry");

            if let Err(e) = Nar::delete(nar_model).exec(&database).await {
                tracing::warn!("Failed to unregister failed NAR: {}", e);
            }
        }
    });
    let _heartbeat = spawn_heartbeat(database.clone(), PendingRow::Nar(nar_id));

    let stream = stream.take(upload_info.nar_size as u64);
    let (stream, nar_compute) = HashReader::new(stream, Sha256::new());
    let mut chunks = chunk_stream(
        stream,
        chunking_config.min_size,
        chunking_config.avg_size,
        chunking_config.max_size,
    );

    let upload_chunk_limit = Arc::new(Semaphore::new(CONCURRENT_CHUNK_UPLOADS));
    let mut futures = Vec::new();

    while let Some(bytes) = chunks.next().await {
        let bytes = bytes.map_err(ServerError::request_error)?;
        let data = ChunkData::Bytes(bytes);

        // Wait for a permit before spawning
        //
        // We want to block the receive process as well, otherwise it stays ahead and
        // consumes too much memory
        let permit = upload_chunk_limit.clone().acquire_owned().await.unwrap();
        futures.push({
            let database = database.clone();
            let state = state.clone();
            let require_proof_of_possession = state.config.require_proof_of_possession;

            spawn(async move {
                let chunk = upload_chunk(
                    data,
                    compression_type,
                    compression_level,
                    database,
                    state,
                    require_proof_of_possession,
                )
                .await;

                drop(permit);
                chunk
            })
        });
    }

    // Confirm that the NAR Hash and Size are correct
    // FIXME: errors
    let (nar_hash, nar_size) = nar_compute.get().unwrap();
    let nar_hash = Hash::Sha256((&nar_hash[..]).try_into().unwrap());

    check_received(
        &upload_info.nar_hash,
        upload_info.nar_size,
        &nar_hash,
        *nar_size,
    )
    .map_err(ServerError::request_error)?;

    // Wait for all uploads to complete
    let chunks: Vec<UploadChunkResult> = join_all(futures)
        .await
        .into_iter()
        .map(|join_result| {
            join_result
                .map_err(ServerError::storage_error)
                .and_then(|result| result)
        })
        .collect::<ServerResult<Vec<_>>>()?;

    let (file_size, deduplicated_size) =
        chunks
            .iter()
            .fold((0, 0), |(file_size, deduplicated_size), c| {
                (
                    file_size + c.guard.file_size.unwrap() as usize,
                    if c.deduplicated {
                        deduplicated_size + c.guard.chunk_size as usize
                    } else {
                        deduplicated_size
                    },
                )
            });
    let chunks: ChunkGuards = chunks.into_iter().map(|c| c.guard).collect();

    // Finally...
    let txn = database
        .begin()
        .await
        .map_err(ServerError::database_error)?;

    // Set num_chunks and mark the NAR as Valid, unless garbage collection
    // has taken it
    Nar::update(nar::ActiveModel {
        id: Set(nar_id),
        state: Set(NarState::Valid),
        num_chunks: Set(chunks.ids().len() as i32),
        ..Default::default()
    })
    .validate()
    .map_err(ServerError::database_error)?
    .filter(nar::Column::State.eq(NarState::PendingUpload))
    .exec(&txn)
    .await
    .map_err(ServerError::database_error)?;

    // Create mappings from the NAR to its chunks
    for (batch_idx, batch) in chunks.ids().chunks(CHUNKREF_BATCH_SIZE).enumerate() {
        let first_seq = batch_idx * CHUNKREF_BATCH_SIZE;
        ChunkRef::insert_many(batch.iter().enumerate().map(|(i, &chunk_id)| {
            chunkref::ActiveModel {
                nar_id: Set(nar_id),
                seq: Set((first_seq + i) as i32),
                chunk_id: Set(Some(chunk_id)),
                ..Default::default()
            }
        }))
        .exec_without_returning(&txn)
        .await
        .map_err(ServerError::database_error)?;
    }

    // Create a mapping granting the local cache access to the NAR
    Object::insert({
        let mut new_object = upload_info.to_active_model();
        new_object.cache_id = Set(cache.id);
        new_object.nar_id = Set(nar_id);
        new_object.created_at = Set(Utc::now());
        new_object.created_by = Set(username);
        new_object
    })
    .on_conflict_do_update()
    .exec(&txn)
    .await
    .map_err(ServerError::database_error)?;

    txn.commit().await.map_err(ServerError::database_error)?;

    cleanup.cancel();

    // Release the holds only after the commit: until then, nothing else keeps
    // garbage collection from deleting the chunks
    drop(chunks);

    Ok(Json(UploadPathResult {
        kind: UploadPathResultKind::Uploaded,
        file_size: Some(file_size),

        // Currently, frac_deduplicated is computed from size before compression
        frac_deduplicated: Some(deduplicated_size as f64 / *nar_size as f64),
    }))
}

/// Uploads a path when there is no matching NAR in the global cache (unchunked).
///
/// We upload the entire NAR as a single chunk.
async fn upload_path_new_unchunked(
    username: Option<String>,
    cache: cache::Model,
    upload_info: UploadPathNarInfo,
    stream: impl AsyncBufRead + Send + Unpin + 'static,
    database: &DatabaseConnection,
    state: &State,
) -> ServerResult<Json<UploadPathResult>> {
    let compression_config = &state.config.compression;
    let compression_type = compression_config.r#type;
    let compression: Compression = compression_type.into();

    // Upload the entire NAR as a single chunk
    let stream = stream.take(upload_info.nar_size as u64);
    let data = ChunkData::Stream(
        Box::new(stream),
        upload_info.nar_hash.clone(),
        upload_info.nar_size,
    );
    let chunk = upload_chunk(
        data,
        compression_type,
        compression_config.level(),
        database.clone(),
        state.clone(),
        state.config.require_proof_of_possession,
    )
    .await?;
    let file_size = chunk.guard.file_size.unwrap() as usize;

    // Finally...
    let txn = database
        .begin()
        .await
        .map_err(ServerError::database_error)?;

    // Create a NAR entry
    let nar_id = {
        let model = nar::ActiveModel {
            state: Set(NarState::Valid),
            compression: Set(compression.to_string()),

            nar_hash: Set(upload_info.nar_hash.to_typed_base16()),
            nar_size: Set(chunk.guard.chunk_size),

            num_chunks: Set(1),

            created_at: Set(Utc::now()),
            ..Default::default()
        };

        let insertion = Nar::insert(model)
            .exec(&txn)
            .await
            .map_err(ServerError::database_error)?;

        insertion.last_insert_id
    };

    // Create a mapping from the NAR to the chunk
    ChunkRef::insert(chunkref::ActiveModel {
        nar_id: Set(nar_id),
        seq: Set(0),
        chunk_id: Set(Some(chunk.guard.id)),
        ..Default::default()
    })
    .exec(&txn)
    .await
    .map_err(ServerError::database_error)?;

    // Create a mapping granting the local cache access to the NAR
    Object::insert({
        let mut new_object = upload_info.to_active_model();
        new_object.cache_id = Set(cache.id);
        new_object.nar_id = Set(nar_id);
        new_object.created_at = Set(Utc::now());
        new_object.created_by = Set(username);
        new_object
    })
    .on_conflict_do_update()
    .exec(&txn)
    .await
    .map_err(ServerError::database_error)?;

    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(Json(UploadPathResult {
        kind: UploadPathResultKind::Uploaded,
        file_size: Some(file_size),
        frac_deduplicated: None,
    }))
}

/// Uploads a chunk with the desired compression.
///
/// This will automatically perform deduplication if the chunk exists.
async fn upload_chunk(
    data: ChunkData,
    compression_type: CompressionType,
    compression_level: CompressionLevel,
    database: DatabaseConnection,
    state: State,
    require_proof_of_possession: bool,
) -> ServerResult<UploadChunkResult> {
    let compression: Compression = compression_type.into();

    let given_chunk_hash = data.hash();
    let given_chunk_size = data.size();

    if let Some(existing_chunk) = database
        .find_and_lock_chunk(&given_chunk_hash, compression)
        .await?
    {
        // There's an existing chunk matching the hash
        if require_proof_of_possession && !data.is_hash_trusted() {
            let stream = data.into_async_buf_read();

            let (mut stream, nar_compute) = HashReader::new(stream, Sha256::new());
            tokio::io::copy(&mut stream, &mut tokio::io::sink())
                .await
                .map_err(ServerError::request_error)?;

            // FIXME: errors
            let (nar_hash, nar_size) = nar_compute.get().unwrap();
            let nar_hash = Hash::Sha256((&nar_hash[..]).try_into().unwrap());

            // Confirm that the NAR Hash and Size are correct
            check_received(&given_chunk_hash, given_chunk_size, &nar_hash, *nar_size)
                .map_err(ServerError::request_error)?;
            if *nar_size != existing_chunk.chunk_size as usize {
                return Err(ServerError::request_error(BadNar::ChunkRowSize {
                    chunk_id: existing_chunk.id,
                }));
            }
        }

        return Ok(UploadChunkResult {
            guard: existing_chunk,
            deduplicated: true,
        });
    }

    let key = format!("{}.chunk", Uuid::new_v4());

    let backend = state.storage().await?;
    let remote_file = backend.make_db_reference(key.clone()).await?;
    let remote_file_id = remote_file.remote_file_id();

    let chunk_size_db = i64::try_from(given_chunk_size).map_err(ServerError::request_error)?;

    let chunk_id = {
        let model = chunk::ActiveModel {
            state: Set(ChunkState::PendingUpload),
            compression: Set(compression.to_string()),

            // Untrusted data - To be confirmed later
            chunk_hash: Set(given_chunk_hash.to_typed_base16()),
            chunk_size: Set(chunk_size_db),

            remote_file: Set(DbJson(remote_file)),
            remote_file_id: Set(remote_file_id),

            created_at: Set(Utc::now()),
            ..Default::default()
        };

        let insertion = Chunk::insert(model)
            .exec(&database)
            .await
            .map_err(ServerError::database_error)?;

        insertion.last_insert_id
    };

    let cleanup = Finally::new({
        let database = database.clone();
        let chunk_model = chunk::ActiveModel {
            id: Set(chunk_id),
            ..Default::default()
        };
        let backend = backend.clone();
        let key = key.clone();

        async move {
            tracing::warn!("Error occurred - Cleaning up uploaded file and chunk entry");

            if let Err(e) = backend.delete_file(key).await {
                tracing::warn!("Failed to clean up failed upload: {}", e);
            }

            if let Err(e) = Chunk::delete(chunk_model).exec(&database).await {
                tracing::warn!("Failed to unregister failed chunk: {}", e);
            }
        }
    });
    let _heartbeat = spawn_heartbeat(database.clone(), PendingRow::Chunk(chunk_id));

    // Compress and stream to the storage backend
    let compressor = get_compressor_fn(compression_type, compression_level);
    let mut stream = CompressionStream::new(data.into_async_buf_read(), compressor);

    backend
        .upload_file(key, stream.stream())
        .await
        .map_err(ServerError::storage_error)?;

    // Confirm that the chunk hash is correct
    let (chunk_hash, chunk_size) = stream.nar_hash_and_size().unwrap();
    let (file_hash, file_size) = stream.file_hash_and_size().unwrap();

    let chunk_hash = Hash::Sha256((&chunk_hash[..]).try_into().unwrap());
    let file_hash = Hash::Sha256((&file_hash[..]).try_into().unwrap());

    check_received(
        &given_chunk_hash,
        given_chunk_size,
        &chunk_hash,
        *chunk_size,
    )
    .map_err(ServerError::request_error)?;

    // Finally...

    // Update the file hash and size, and set the chunk to valid, unless
    // garbage collection has taken it
    let file_size_db = i64::try_from(*file_size).map_err(ServerError::request_error)?;
    let chunk = Chunk::update(chunk::ActiveModel {
        id: Set(chunk_id),
        state: Set(ChunkState::Valid),
        file_hash: Set(Some(file_hash.to_typed_base16())),
        file_size: Set(Some(file_size_db)),
        holders_count: Set(1),
        ..Default::default()
    })
    .validate()
    .map_err(ServerError::database_error)?
    .filter(chunk::Column::State.eq(ChunkState::PendingUpload))
    .exec(&database)
    .await
    .map_err(ServerError::database_error)?;

    cleanup.cancel();

    let guard = ChunkGuard::from_locked(database.clone(), chunk);

    Ok(UploadChunkResult {
        guard,
        deduplicated: false,
    })
}

/// Refreshes the `created_at` of `row` every [`HEARTBEAT_INTERVAL`] while it
/// is pending, until the returned value is dropped.
fn spawn_heartbeat(database: DatabaseConnection, row: PendingRow) -> AbortOnDrop {
    let start = time::Instant::now() + HEARTBEAT_INTERVAL;
    let interval = time::interval_at(start, HEARTBEAT_INTERVAL);
    let ticks = futures::stream::unfold(interval, |mut interval| async move {
        interval.tick().await;
        Some(((), interval))
    });
    AbortOnDrop(spawn(refresh_pending_row(database, row, ticks)))
}

/// Sets the `created_at` of `row` to the current time on every item of
/// `ticks`, if the row is still pending, until `ticks` ends.
///
/// A failed refresh is logged and the next tick tries again.
async fn refresh_pending_row(
    database: DatabaseConnection,
    row: PendingRow,
    ticks: impl Stream<Item = ()>,
) {
    let mut ticks = std::pin::pin!(ticks);
    while ticks.next().await.is_some() {
        let now = Utc::now();
        let result = match row {
            PendingRow::Nar(id) => {
                Nar::update_many()
                    .col_expr(nar::Column::CreatedAt, Expr::value(now))
                    .filter(nar::Column::Id.eq(id))
                    .filter(nar::Column::State.eq(NarState::PendingUpload))
                    .exec(&database)
                    .await
            }
            PendingRow::Chunk(id) => {
                Chunk::update_many()
                    .col_expr(chunk::Column::CreatedAt, Expr::value(now))
                    .filter(chunk::Column::Id.eq(id))
                    .filter(chunk::Column::State.eq(ChunkState::PendingUpload))
                    .exec(&database)
                    .await
            }
        };

        if let Err(e) = result {
            tracing::warn!("Failed to refresh pending upload {:?}: {}", row, e);
        }
    }
}

/// Returns a compressor function that takes some stream as input.
fn get_compressor_fn<C: AsyncBufRead + Unpin + Send + 'static>(
    ctype: CompressionType,
    level: CompressionLevel,
) -> CompressorFn<C> {
    match ctype {
        CompressionType::None => Box::new(|c| Box::new(c)),
        CompressionType::Brotli => {
            Box::new(move |s| Box::new(BrotliEncoder::with_quality(s, level)))
        }
        CompressionType::Zstd => Box::new(move |s| Box::new(ZstdEncoder::with_quality(s, level))),
        CompressionType::Xz => Box::new(move |s| Box::new(XzEncoder::with_quality(s, level))),
    }
}

impl ChunkData {
    /// Returns the potentially-incorrect hash of the chunk.
    fn hash(&self) -> Hash {
        match self {
            Self::Bytes(bytes) => {
                let mut hasher = Sha256::new();
                hasher.update(bytes);
                let hash = hasher.finalize();
                Hash::Sha256((&hash[..]).try_into().unwrap())
            }
            Self::Stream(_, hash, _) => hash.clone(),
        }
    }

    /// Returns the potentially-incorrect size of the chunk.
    fn size(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Stream(_, _, size) => *size,
        }
    }

    /// Returns whether the hash is trusted.
    fn is_hash_trusted(&self) -> bool {
        matches!(self, ChunkData::Bytes(_))
    }

    /// Turns the data into an AsyncBufRead.
    fn into_async_buf_read(self) -> Box<dyn AsyncBufRead + Unpin + Send> {
        match self {
            Self::Bytes(bytes) => Box::new(Cursor::new(bytes)),
            Self::Stream(stream, _, _) => stream,
        }
    }
}

impl UploadPathNarInfoExt for UploadPathNarInfo {
    fn to_active_model(&self) -> object::ActiveModel {
        object::ActiveModel {
            store_path_hash: Set(self.store_path_hash.to_string()),
            store_path: Set(self.store_path.clone()),
            references: Set(DbJson(self.references.clone())),
            system: Set(self.system.clone()),
            deriver: Set(self.deriver.clone()),
            sigs: Set(DbJson(self.sigs.clone())),
            ca: Set(self.ca.clone()),
            ..Default::default()
        }
    }
}
