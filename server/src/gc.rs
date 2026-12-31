//! Garbage collection.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures::future::join_all;
use sea_orm::entity::prelude::*;
use sea_orm::query::{QueryOrder, QuerySelect};
use sea_orm::sea_query::{Expr, LockBehavior, LockType, Query};
use sea_orm::{
    Condition, ConnectionTrait, DatabaseConnection, ExprTrait, FromQueryResult, TransactionTrait,
};
use tokio::sync::Semaphore;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::instrument;

use super::State;
use crate::database::entity::cache::{self, Entity as Cache};
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object::{self, Entity as Object};
use crate::database::entity::pin_object::{self, Entity as PinObject};
use crate::database::revocation;
use crate::storage::{StorageBackend, StorageBackendImpl};

/// The most batches of Deleted chunks one garbage collection run reaps.
///
/// This bounds a run on a huge backlog (500,000 chunks on SQLite); the
/// rest is reaped by the next run.
const MAX_ORPHAN_CHUNK_BATCHES_PER_RUN: usize = 1000;

/// How long a `PendingUpload` NAR or chunk may go without a sign of life
/// before garbage collection deletes it.
///
/// A live upload refreshes the `created_at` of its pending rows far more often
/// than this, so only uploads that ended without cleaning up, such as when
/// the server crashed, are collected.
pub(crate) const PENDING_UPLOAD_TIMEOUT: ChronoDuration = ChronoDuration::hours(24);

#[derive(Debug, FromQueryResult)]
struct CacheIdAndRetentionPeriod {
    id: i64,
    name: String,
    retention_period: Option<i32>,
}

/// Runs garbage collection on `state` periodically until shutdown is requested.
pub async fn run_garbage_collection(state: State, shutdown: CancellationToken) {
    let interval = state.config.garbage_collection.interval;

    if interval == Duration::ZERO {
        // disabled
        return;
    }

    while !shutdown.is_cancelled() {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Garbage collector received shutdown signal");
                break;
            }
            result = run_garbage_collection_once(&state) => {
                // We don't stop even if it errors
                if let Err(e) = result {
                    tracing::warn!("Garbage collection failed: {}", e);
                }
            }
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Garbage collector received shutdown signal");
                break;
            }
            _ = time::sleep(interval) => {}
        }
    }
}

/// Runs garbage collection on `state` once.
#[instrument(skip_all)]
pub async fn run_garbage_collection_once(state: &State) -> Result<()> {
    tracing::info!("Running garbage collection...");

    let now = Utc::now();
    run_time_based_garbage_collection(state, now).await?;
    run_reap_orphan_nars(state).await?;
    run_reap_stale_pending_uploads(state, now).await?;
    run_reap_orphan_chunks(state).await?;
    run_prune_token_revocations(state, now).await?;

    Ok(())
}

#[instrument(skip_all)]
async fn run_time_based_garbage_collection(state: &State, now: DateTime<Utc>) -> Result<()> {
    let db = state.database().await?;

    // The default is applied here rather than in SQL: it does not fit the
    // column's 32-bit integer type in general.
    let default_retention_period =
        ChronoDuration::from_std(state.config.garbage_collection.default_retention_period)
            .unwrap_or(ChronoDuration::MAX);

    let caches = Cache::find()
        .select_only()
        .column(cache::Column::Id)
        .column(cache::Column::Name)
        .column(cache::Column::RetentionPeriod)
        .into_model::<CacheIdAndRetentionPeriod>()
        .all(db)
        .await?;

    // A zero (or negative) period disables collection for the cache. A cutoff
    // before the earliest representable time means nothing is old enough.
    let caches: Vec<_> = caches
        .into_iter()
        .filter_map(|cache| {
            let period = cache
                .retention_period
                .map_or(default_retention_period, |secs| {
                    ChronoDuration::seconds(secs.into())
                });
            if period <= ChronoDuration::zero() {
                return None;
            }
            let cutoff = now.checked_sub_signed(period)?;
            Some((cache, cutoff))
        })
        .collect();

    tracing::info!(
        "Found {} caches subject to time-based garbage collection",
        caches.len()
    );

    let mut objects_deleted = 0;

    for (cache, cutoff) in caches {
        let (deleted, pinned) = delete_expired_objects(db, cache.id, cutoff).await?;

        if pinned > 0 {
            tracing::info!(
                "Not deleting {} pinned objects from {} (ID {})",
                pinned,
                cache.name,
                cache.id
            );
        }
        tracing::info!(
            "Deleted {} objects from {} (ID {})",
            deleted,
            cache.name,
            cache.id
        );
        objects_deleted += deleted;
    }

    tracing::info!("Deleted {} objects in total", objects_deleted);

    Ok(())
}

/// Deletes the objects of cache `cache_id` that were neither created nor
/// accessed since `cutoff`, except those that a pin keeps.
///
/// Pins of a soft-deleted cache keep nothing. Returns the number of objects
/// deleted and the number kept by pins.
async fn delete_expired_objects(
    db: &DatabaseConnection,
    cache_id: i64,
    cutoff: DateTime<Utc>,
) -> Result<(u64, u64)> {
    let expired = Condition::all()
        .add(object::Column::CacheId.eq(cache_id))
        .add(object::Column::CreatedAt.lt(cutoff))
        .add(
            object::Column::LastAccessedAt
                .is_null()
                .or(object::Column::LastAccessedAt.lt(cutoff)),
        );

    let pinned_hashes = Query::select()
        .from(PinObject)
        .column((PinObject, pin_object::Column::StorePathHash))
        .inner_join(
            Cache,
            Expr::col((Cache, cache::Column::Id)).equals((PinObject, pin_object::Column::CacheId)),
        )
        .and_where(Expr::col((PinObject, pin_object::Column::CacheId)).eq(cache_id))
        .and_where(Expr::col((Cache, cache::Column::DeletedAt)).is_null())
        .to_owned();

    let pinned = Object::find()
        .filter(expired.clone())
        .filter(object::Column::StorePathHash.in_subquery(pinned_hashes.clone()))
        .count(db)
        .await?;

    let deletion = Object::delete_many()
        .filter(expired)
        .filter(object::Column::StorePathHash.not_in_subquery(pinned_hashes))
        .exec(db)
        .await?;

    Ok((deletion.rows_affected, pinned))
}

#[instrument(skip_all)]
async fn run_reap_orphan_nars(state: &State) -> Result<()> {
    let db = state.database().await?;

    // find all orphan NARs...
    let orphan_nar_ids = Query::select()
        .from(Nar)
        .expr(nar::Column::Id.into_expr())
        .left_join(
            Object,
            object::Column::NarId
                .into_expr()
                .eq(nar::Column::Id.into_expr()),
        )
        .and_where(object::Column::Id.is_null())
        .and_where(nar::Column::State.eq(NarState::Valid))
        .and_where(nar::Column::HoldersCount.eq(0))
        .lock_with_tables_behavior(LockType::Update, [Nar], LockBehavior::SkipLocked)
        .to_owned();

    // ... and simply delete them
    let deletion = Nar::delete_many()
        .filter(nar::Column::Id.in_subquery(orphan_nar_ids))
        .exec(db)
        .await?;

    tracing::info!("Deleted {} orphan NARs", deletion.rows_affected,);

    Ok(())
}

/// Deletes the unheld `PendingUpload` NARs and marks the unheld
/// `PendingUpload` chunks Deleted that have shown no sign of life for
/// [`PENDING_UPLOAD_TIMEOUT`] before `now`.
///
/// A pending NAR has no storage object and no chunkrefs, so only its row is
/// deleted. The chunks' files and rows are deleted by the orphan chunk pass.
#[instrument(skip_all)]
pub(crate) async fn run_reap_stale_pending_uploads(
    state: &State,
    now: DateTime<Utc>,
) -> Result<()> {
    let db = state.database().await?;
    let Some(cutoff) = now.checked_sub_signed(PENDING_UPLOAD_TIMEOUT) else {
        return Ok(());
    };

    let stale_nar_ids = Query::select()
        .from(Nar)
        .expr(nar::Column::Id.into_expr())
        .and_where(nar::Column::State.eq(NarState::PendingUpload))
        .and_where(nar::Column::HoldersCount.eq(0))
        .and_where(nar::Column::CreatedAt.lt(cutoff))
        .lock_with_tables_behavior(LockType::Update, [Nar], LockBehavior::SkipLocked)
        .to_owned();

    let deletion = Nar::delete_many()
        .filter(nar::Column::Id.in_subquery(stale_nar_ids))
        .exec(db)
        .await?;

    tracing::info!("Deleted {} stale pending NARs", deletion.rows_affected);

    let stale_chunk_ids = Query::select()
        .from(Chunk)
        .expr(chunk::Column::Id.into_expr())
        .and_where(chunk::Column::State.eq(ChunkState::PendingUpload))
        .and_where(chunk::Column::HoldersCount.eq(0))
        .and_where(chunk::Column::CreatedAt.lt(cutoff))
        .lock_with_tables_behavior(LockType::Update, [Chunk], LockBehavior::SkipLocked)
        .to_owned();

    // The upload only makes a chunk Valid while it is still pending, so a
    // chunk marked Deleted here is never revived.
    let transition = Query::update()
        .table(Chunk)
        .value(chunk::Column::State, ChunkState::Deleted)
        .and_where(chunk::Column::Id.in_subquery(stale_chunk_ids))
        .to_owned();
    let result = db.execute(&transition).await?;

    tracing::info!(
        "Marked {} stale pending chunks for deletion",
        result.rows_affected()
    );

    Ok(())
}

#[instrument(skip_all)]
async fn run_reap_orphan_chunks(state: &State) -> Result<()> {
    let db = state.database().await?;
    let storage = state.storage().await?;

    let database_backend = db.get_database_backend();
    let orphan_chunk_limit = match database_backend {
        // Arbitrarily chosen sensible value since there's no good default to choose from for MySQL
        sea_orm::DatabaseBackend::MySql => 1000,
        // Panic limit set by sqlx for postgresql: https://github.com/launchbadge/sqlx/issues/671#issuecomment-687043510
        sea_orm::DatabaseBackend::Postgres => u64::from(u16::MAX),
        // Default statement limit imposed by sqlite: https://www.sqlite.org/limits.html#max_variable_number
        sea_orm::DatabaseBackend::Sqlite => 500,
        _ => {
            return Err(anyhow!(
                "Unsupported database backend: {database_backend:?}"
            ));
        }
    };

    // find all orphan chunks...
    let orphan_chunk_ids = Query::select()
        .from(Chunk)
        .expr(chunk::Column::Id.into_expr())
        .left_join(
            ChunkRef,
            chunkref::Column::ChunkId
                .into_expr()
                .eq(chunk::Column::Id.into_expr()),
        )
        .and_where(chunkref::Column::Id.is_null())
        .and_where(chunk::Column::State.eq(ChunkState::Valid))
        .and_where(chunk::Column::HoldersCount.eq(0))
        .lock_with_tables_behavior(LockType::Update, [Chunk], LockBehavior::SkipLocked)
        .to_owned();

    // ... and transition their state to Deleted
    //
    // Deleted chunks are essentially invisible from our normal queries
    let transition_statement = {
        let change_state = Query::update()
            .table(Chunk)
            .value(chunk::Column::State, ChunkState::Deleted)
            .and_where(chunk::Column::Id.in_subquery(orphan_chunk_ids))
            .to_owned();
        db.get_database_backend().build(&change_state)
    };

    // On PostgreSQL, the statement above can mark a chunk that a push has just
    // reused: it sees chunkrefs as of its start, but chunk rows as of when it
    // locks them, so it misses a chunkref that was committed in between. The
    // next statement sees it: until its chunkrefs are committed, a push keeps
    // the chunk from being marked, by its hold or by the foreign key lock of
    // the new chunkref, and a marked chunk can't be held again.
    let revive_referenced = Query::update()
        .table(Chunk)
        .value(chunk::Column::State, ChunkState::Valid)
        .and_where(chunk::Column::State.eq(ChunkState::Deleted))
        .and_where(Expr::exists(
            Query::select()
                .expr(Expr::val(1))
                .from(ChunkRef)
                .and_where(
                    chunkref::Column::ChunkId
                        .into_expr()
                        .eq(chunk::Column::Id.into_expr()),
                )
                .to_owned(),
        ))
        .to_owned();

    // Both must commit together: another server collecting garbage deletes the
    // file of any chunk that it sees as Deleted.
    let txn = db.begin().await?;
    txn.execute_raw(transition_statement).await?;
    txn.execute(&revive_referenced).await?;
    txn.commit().await?;

    let deleted = reap_deleted_chunks(
        db,
        storage,
        orphan_chunk_limit,
        MAX_ORPHAN_CHUNK_BATCHES_PER_RUN,
    )
    .await?;

    tracing::info!("Deleted {} orphan chunks", deleted);

    Ok(())
}

/// Deletes Deleted chunks from storage and then from the database, in
/// batches of `batch_size` in order of ID, until none are left or
/// `max_batches` batches have been processed. Returns the number of rows
/// deleted.
///
/// A chunk whose file cannot be deleted stays Deleted and is retried on
/// the next call. The cursor moves past it, so it never holds up the
/// chunks after it.
async fn reap_deleted_chunks(
    db: &DatabaseConnection,
    storage: &StorageBackendImpl,
    batch_size: u64,
    max_batches: usize,
) -> Result<u64> {
    let delete_limit = Arc::new(Semaphore::new(20)); // TODO: Make this configurable
    let mut after_id = i64::MIN;
    let mut deleted = 0;

    for _ in 0..max_batches {
        let orphan_chunks: Vec<chunk::Model> = Chunk::find()
            .filter(chunk::Column::State.eq(ChunkState::Deleted))
            .filter(chunk::Column::Id.gt(after_id))
            .order_by_asc(chunk::Column::Id)
            .limit(batch_size)
            .all(db)
            .await?;

        let Some(last_chunk) = orphan_chunks.last() else {
            break;
        };
        after_id = last_chunk.id;

        // Delete the chunks from remote storage
        let futures: Vec<_> = orphan_chunks
            .into_iter()
            .map(|chunk| {
                let delete_limit = delete_limit.clone();
                async move {
                    let permit = delete_limit.acquire().await?;
                    match storage.delete_file_db(&chunk.remote_file.0).await {
                        // Already gone: the row can be removed all the same.
                        Err(e) if e.is_storage_not_found() => {}
                        result => result?,
                    }
                    drop(permit);
                    Result::<_, anyhow::Error>::Ok(chunk.id)
                }
            })
            .collect();

        // Deletions can result in spurious failures, tolerate them
        //
        // Chunks that failed to be deleted from the remote storage will
        // stay in Deleted state until the next run.
        let deleted_chunk_ids: Vec<_> = join_all(futures)
            .await
            .into_iter()
            .filter(|r| {
                if let Err(e) = r {
                    tracing::warn!("Deletion failed: {}", e);
                }

                r.is_ok()
            })
            .map(|r| r.unwrap())
            .collect();

        // Finally, delete them from the database
        let deletion = Chunk::delete_many()
            .filter(chunk::Column::Id.is_in(deleted_chunk_ids))
            .exec(db)
            .await?;
        deleted += deletion.rows_affected;

        // A large backlog can take many batches; let other tasks run.
        tokio::task::yield_now().await;
    }

    Ok(deleted)
}

/// Deletes the token revocations that expired more than
/// [`revocation::PRUNE_MARGIN_SECS`] before `now`.
///
/// Revocations without an expiry, which include every revocation by subject
/// and of all tokens, are kept.
#[instrument(skip_all)]
async fn run_prune_token_revocations(state: &State, now: DateTime<Utc>) -> Result<()> {
    let db = state.database().await?;
    let deleted = revocation::prune_expired(db, now.timestamp()).await?;

    tracing::info!("Pruned {} expired token revocations", deleted);

    Ok(())
}

#[cfg(test)]
mod tests;
