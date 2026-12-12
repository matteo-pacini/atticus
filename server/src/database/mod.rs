pub mod entity;
pub mod migration;
pub mod postgres_tls;
pub mod registry;
pub mod revocation;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::future::Future;
use std::ops::Deref;

use anyhow::anyhow;
use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::entity::Iterable as EnumIterable;
use sea_orm::entity::prelude::*;
use sea_orm::query::{JoinType, QueryOrder, QuerySelect, QueryTrait};
use sea_orm::sea_query::{Expr, LockBehavior, LockType, Query, Value};
use sea_orm::{
    AccessMode, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, ExprTrait,
    FromQueryResult, IsolationLevel, TransactionTrait,
};
use tokio::task;

use crate::error::{ErrorKind, ServerError, ServerResult};
use crate::narinfo::Compression;
use attic::cache::CacheName;
use attic::hash::Hash;
use attic::nix_store::StorePathHash;
use entity::cache::{self, CacheModel, Entity as Cache};
use entity::chunk::{self, ChunkModel, ChunkState, Entity as Chunk};
use entity::chunkref;
use entity::nar::{self, Entity as Nar, NarModel, NarState};
use entity::object::{self, Entity as Object, ObjectModel};

const SELECT_OBJECT: &str = "O_";
const SELECT_CACHE: &str = "C_";
const SELECT_NAR: &str = "N_";
const SELECT_CHUNK: &str = "CH_";

/// The minimum interval between two writes of an object's `last_accessed_at`.
///
/// Without it, every download of a popular object is a database write. On
/// SQLite, that write rate makes the WAL reach its auto-checkpoint threshold
/// often, and each checkpoint stalls all requests on the single connection.
/// The timestamp only feeds time-based garbage collection, whose retention
/// periods are measured in days, so this loss of precision is harmless.
const LAST_ACCESSED_GRANULARITY: ChronoDuration = ChronoDuration::seconds(60);

/// The maximum number of chunk IDs in one holder release statement.
///
/// SQLite before 3.32 binds at most 999 variables in a statement.
const CHUNK_RELEASE_BATCH_SIZE: usize = 500;

/// How many times a holder release statement is tried when no connection
/// can be acquired.
const CHUNK_RELEASE_ATTEMPTS: usize = 3;

pub trait AtticDatabase: Send + Sync {
    /// Retrieves an object in a binary cache by its store path hash, returning all its
    /// chunks.
    fn find_object_and_chunks_by_store_path_hash(
        &self,
        cache: &CacheName,
        store_path_hash: &StorePathHash,
        include_chunks: bool,
    ) -> impl Future<
        Output = ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)>,
    > + Send;

    /// Retrieves a binary cache.
    fn find_cache(
        &self,
        cache: &CacheName,
    ) -> impl Future<Output = ServerResult<CacheModel>> + Send;

    /// Retrieves the name and visibility (`is_public`) of every cache that is
    /// not deleted, in no particular order.
    ///
    /// Nothing else is loaded, in particular not the caches' signing keys.
    fn list_caches(&self) -> impl Future<Output = ServerResult<Vec<(String, bool)>>> + Send;

    /// Retrieves and locks a valid NAR matching a NAR Hash.
    fn find_and_lock_nar(
        &self,
        nar_hash: &Hash,
    ) -> impl Future<Output = ServerResult<Option<NarGuard>>> + Send;

    /// Retrieves and locks a valid chunk matching a chunk Hash.
    fn find_and_lock_chunk(
        &self,
        chunk_hash: &Hash,
        compression: Compression,
    ) -> impl Future<Output = ServerResult<Option<ChunkGuard>>> + Send;

    /// Bumps the last accessed timestamp of an object.
    fn bump_object_last_accessed(
        &self,
        object_id: i64,
    ) -> impl Future<Output = ServerResult<()>> + Send;
}

pub struct NarGuard {
    database: DatabaseConnection,
    nar: NarModel,
}

/// A hold on a chunk, which keeps garbage collection from deleting it.
///
/// Dropping the guard releases the hold in a background task.
pub struct ChunkGuard {
    /// `None` once the hold has been handed to a [`ChunkGuards`].
    database: Option<DatabaseConnection>,
    chunk: ChunkModel,
}

/// Holds on many chunks, released together when dropped.
///
/// Dropping it releases every hold in a background task with one statement
/// per batch of chunks, where dropping each [`ChunkGuard`] would issue one
/// statement per chunk.
pub struct ChunkGuards {
    database: Option<DatabaseConnection>,
    /// The held chunk IDs, once per hold.
    ids: Vec<i64>,
}

fn prefix_column<E: EntityTrait, S: QuerySelect>(mut select: S, prefix: &str) -> S {
    for col in <E::Column as EnumIterable>::iter() {
        let alias = format!("{}{}", prefix, Iden::to_string(&col));
        select = select.column_as(col, alias);
    }
    select
}

pub fn build_cache_object_nar_query() -> Select<Object> {
    /*
        Build something like:

        select * from object
        inner join cache
             on object.cache_id = cache.id
        inner join nar
             on object.nar_id = nar.id
        where
            object.store_path_hash = 'fiwsv60kgwrfvib2nf9dkq9q8bk1h7qh' and
            nar.state = 'V' and
            cache.name = 'zhaofeng' and
            cache.deleted_at is null

        and then, for .nar requests, the chunks with `build_nar_chunks_query`:

        -- chunkrefs must exist but chunks may not exist

        select chunk.* from chunkref
        left join chunk
            on chunkref.chunk_id = chunk.id
        where
            chunkref.nar_id = 42 and
            (chunk.state = 'V' or chunk.state is null)
        order by chunkref.seq

        The lookup returns (ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)
        where the number of elements in the Vec must be equal to `nar.num_chunks`.

        If any element in the chunk `Vec` is `None`, it means the chunk is missing
        for some reason (e.g., corrupted) and the full NAR cannot be reconstructed.
        In such cases, .nar requests will return HTTP 503.

        The chunks are not joined into the first query: every row of such a join
        repeats all object, cache and NAR columns, including the object's
        references and the cache's keypair. For a NAR with 50,000 chunks and a
        few hundred references, that is over 1 GB of memory per request. Both
        queries run in one transaction that reads a single snapshot (see
        `begin_snapshot`), so they cannot disagree.
    */
    let mut query = Object::find()
        .select_only()
        .join(JoinType::InnerJoin, object::Relation::Cache.def())
        .join(JoinType::InnerJoin, object::Relation::Nar.def());

    query = prefix_column::<object::Entity, _>(query, SELECT_OBJECT);
    query = prefix_column::<cache::Entity, _>(query, SELECT_CACHE);
    query = prefix_column::<nar::Entity, _>(query, SELECT_NAR);

    query
}

/// Builds the query for the chunks of NAR `nar_id`, one row per `chunkref`
/// in `seq` order, with only the chunk's columns.
///
/// A `chunkref` whose chunk was deleted gives a row of NULLs. One whose chunk
/// is in a state other than `Valid` gives no row.
fn build_nar_chunks_query(nar_id: i64) -> Select<chunkref::Entity> {
    let query = chunkref::Entity::find()
        .select_only()
        .join(JoinType::LeftJoin, chunkref::Relation::Chunk.def())
        .filter(chunkref::Column::NarId.eq(nar_id))
        .filter(
            chunk::Column::State
                .eq(ChunkState::Valid)
                .or(chunk::Column::State.is_null()),
        )
        .order_by_asc(chunkref::Column::Seq);

    prefix_column::<chunk::Entity, _>(query, SELECT_CHUNK)
}

/// Begins a read-only transaction in which every statement reads the same
/// snapshot of the database.
async fn begin_snapshot(db: &DatabaseConnection) -> ServerResult<DatabaseTransaction> {
    // PostgreSQL's default, READ COMMITTED, takes a new snapshot for every
    // statement. REPEATABLE READ only raises serialization failures on writes
    // and row locks, so a read-only transaction never needs a retry. SQLite
    // transactions are always serializable, and sea-orm warns if an isolation
    // level is given.
    let (isolation_level, access_mode) = match db.get_database_backend() {
        DbBackend::Postgres => (
            Some(IsolationLevel::RepeatableRead),
            Some(AccessMode::ReadOnly),
        ),
        _ => (None, None),
    };

    db.begin_with_config(isolation_level, access_mode)
        .await
        .map_err(ServerError::database_error)
}

/// Retrieves a valid object in a live binary cache by its store path hash,
/// with its cache and NAR.
async fn find_object(
    conn: &impl ConnectionTrait,
    cache: &CacheName,
    store_path_hash: &StorePathHash,
) -> ServerResult<(ObjectModel, CacheModel, NarModel)> {
    let stmt = build_cache_object_nar_query()
        .filter(cache::Column::Name.eq(cache.as_str()))
        .filter(cache::Column::DeletedAt.is_null())
        .filter(object::Column::StorePathHash.eq(store_path_hash.as_str()))
        .filter(nar::Column::State.eq(NarState::Valid))
        .build(conn.get_database_backend());
    let row = conn
        .query_one_raw(stmt)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchObject)?;

    let object = object::Model::from_query_result(&row, SELECT_OBJECT)
        .map_err(ServerError::database_error)?;
    let cache =
        cache::Model::from_query_result(&row, SELECT_CACHE).map_err(ServerError::database_error)?;
    let nar =
        nar::Model::from_query_result(&row, SELECT_NAR).map_err(ServerError::database_error)?;

    Ok((object, cache, nar))
}

/// Retrieves the chunks of `nar` in order, with `None` for a missing chunk.
///
/// Fails with `NoSuchObject` if the NAR has no chunks to return, and with a
/// database error if their number differs from `nar.num_chunks`.
async fn find_nar_chunks(
    conn: &impl ConnectionTrait,
    nar: &NarModel,
) -> ServerResult<Vec<Option<ChunkModel>>> {
    let stmt = build_nar_chunks_query(nar.id).build(conn.get_database_backend());
    let results = conn
        .query_all_raw(stmt)
        .await
        .map_err(ServerError::database_error)?;

    if results.is_empty() {
        return Err(ErrorKind::NoSuchObject.into());
    }

    if results.len() != nar.num_chunks as usize {
        // Something went terribly wrong: there are a wrong number of `chunkref`
        // rows, or one of them refers to a chunk that is not `Valid`.
        return Err(ErrorKind::DatabaseError(anyhow!(
            "Database returned the wrong number of chunks: Expected {}, got {}",
            nar.num_chunks,
            results.len()
        ))
        .into());
    }

    let mut chunks = Vec::with_capacity(results.len());
    for chunk in &results {
        chunks.push({
            let chunk_id: Option<i64> = chunk
                .try_get(SELECT_CHUNK, chunk::Column::Id.as_str())
                .map_err(ServerError::database_error)?;

            if chunk_id.is_some() {
                Some(
                    chunk::Model::from_query_result(chunk, SELECT_CHUNK)
                        .map_err(ServerError::database_error)?,
                )
            } else {
                None
            }
        });
    }

    Ok(chunks)
}

/// Implements [`AtticDatabase::find_object_and_chunks_by_store_path_hash`].
///
/// With `include_chunks`, runs `between_queries` after the object's query and
/// before its chunks' query.
async fn find_object_and_chunks(
    db: &DatabaseConnection,
    cache: &CacheName,
    store_path_hash: &StorePathHash,
    include_chunks: bool,
    between_queries: impl AsyncFnOnce(),
) -> ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)> {
    if !include_chunks {
        let (object, cache, nar) = find_object(db, cache, store_path_hash).await?;
        return Ok((object, cache, nar, Vec::new()));
    }

    let txn = begin_snapshot(db).await?;
    let (object, cache, nar) = find_object(&txn, cache, store_path_hash).await?;
    between_queries().await;
    let chunks = find_nar_chunks(&txn, &nar).await?;
    txn.commit().await.map_err(ServerError::database_error)?;

    Ok((object, cache, nar, chunks))
}

impl AtticDatabase for DatabaseConnection {
    async fn find_object_and_chunks_by_store_path_hash(
        &self,
        cache: &CacheName,
        store_path_hash: &StorePathHash,
        include_chunks: bool,
    ) -> ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)> {
        find_object_and_chunks(self, cache, store_path_hash, include_chunks, async || {}).await
    }

    async fn find_cache(&self, cache: &CacheName) -> ServerResult<CacheModel> {
        Cache::find()
            .filter(cache::Column::Name.eq(cache.as_str()))
            .filter(cache::Column::DeletedAt.is_null())
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .ok_or_else(|| ErrorKind::NoSuchCache.into())
    }

    async fn list_caches(&self) -> ServerResult<Vec<(String, bool)>> {
        Cache::find()
            .select_only()
            .columns([cache::Column::Name, cache::Column::IsPublic])
            .filter(cache::Column::DeletedAt.is_null())
            .into_tuple()
            .all(self)
            .await
            .map_err(ServerError::database_error)
    }

    async fn find_and_lock_nar(&self, nar_hash: &Hash) -> ServerResult<Option<NarGuard>> {
        let one = Value::Unsigned(Some(1));
        let matched_ids = Query::select()
            .from(Nar)
            .and_where(nar::Column::NarHash.eq(nar_hash.to_typed_base16()))
            .and_where(nar::Column::State.eq(NarState::Valid))
            .expr(Expr::col(nar::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1)
            .to_owned();
        let incr_holders = Query::update()
            .table(Nar)
            .values([(
                nar::Column::HoldersCount,
                Expr::col(nar::Column::HoldersCount).add(one),
            )])
            .and_where(nar::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = nar::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|nar| NarGuard {
                database: self.clone(),
                nar,
            });

        Ok(guard)
    }

    // FIXME: Repetition
    async fn find_and_lock_chunk(
        &self,
        chunk_hash: &Hash,
        compression: Compression,
    ) -> ServerResult<Option<ChunkGuard>> {
        let one = Value::Unsigned(Some(1));
        let matched_ids = Query::select()
            .from(Chunk)
            .and_where(chunk::Column::ChunkHash.eq(chunk_hash.to_typed_base16()))
            .and_where(chunk::Column::State.eq(ChunkState::Valid))
            .and_where(chunk::Column::Compression.eq(compression.as_str()))
            .expr(Expr::col(chunk::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1)
            .to_owned();
        let incr_holders = Query::update()
            .table(Chunk)
            .values([(
                chunk::Column::HoldersCount,
                Expr::col(chunk::Column::HoldersCount).add(one),
            )])
            .and_where(chunk::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = chunk::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|chunk| ChunkGuard {
                database: Some(self.clone()),
                chunk,
            });

        Ok(guard)
    }

    async fn bump_object_last_accessed(&self, object_id: i64) -> ServerResult<()> {
        let now = Utc::now();
        let stale_before = now - LAST_ACCESSED_GRANULARITY;

        let update = Object::update_many()
            .col_expr(object::Column::LastAccessedAt, Expr::value(now))
            .filter(object::Column::Id.eq(object_id))
            .filter(
                object::Column::LastAccessedAt
                    .is_null()
                    .or(object::Column::LastAccessedAt.lt(stale_before)),
            )
            .exec(self)
            .await
            .map_err(ServerError::database_error)?;

        // No row updated means either a recent bump or a missing object, and
        // only the latter is an error.
        if update.rows_affected == 0
            && Object::find_by_id(object_id)
                .one(self)
                .await
                .map_err(ServerError::database_error)?
                .is_none()
        {
            return Err(ServerError::database_error(DbErr::RecordNotUpdated));
        }

        Ok(())
    }
}

impl Deref for NarGuard {
    type Target = NarModel;

    fn deref(&self) -> &Self::Target {
        &self.nar
    }
}

impl Drop for NarGuard {
    fn drop(&mut self) {
        let database = self.database.clone();
        let nar_id = self.nar.id;

        task::spawn(async move {
            tracing::debug!("Unlocking NAR");

            let one = Value::Unsigned(Some(1));
            let decr_holders = Query::update()
                .table(Nar)
                .values([(
                    nar::Column::HoldersCount,
                    Expr::col(nar::Column::HoldersCount).sub(one),
                )])
                .and_where(nar::Column::Id.eq(nar_id))
                .to_owned();
            let stmt = database.get_database_backend().build(&decr_holders);

            if let Err(e) = database.execute_raw(stmt).await {
                tracing::warn!("Failed to decrement holders count: {}", e);
            }
        });
    }
}

impl ChunkGuard {
    pub fn from_locked(database: DatabaseConnection, chunk: ChunkModel) -> Self {
        Self {
            database: Some(database),
            chunk,
        }
    }
}

impl Deref for ChunkGuard {
    type Target = ChunkModel;

    fn deref(&self) -> &Self::Target {
        &self.chunk
    }
}

impl Drop for ChunkGuard {
    fn drop(&mut self) {
        if let Some(database) = self.database.take() {
            task::spawn(release_chunks(database, vec![self.chunk.id]));
        }
    }
}

impl ChunkGuards {
    /// Returns the held chunk IDs, in the order the guards were collected.
    pub fn ids(&self) -> &[i64] {
        &self.ids
    }
}

impl FromIterator<ChunkGuard> for ChunkGuards {
    fn from_iter<I: IntoIterator<Item = ChunkGuard>>(guards: I) -> Self {
        let mut database = None;
        let mut ids = Vec::new();
        for mut guard in guards {
            database = guard.database.take().or(database);
            ids.push(guard.chunk.id);
        }
        Self { database, ids }
    }
}

impl Drop for ChunkGuards {
    fn drop(&mut self) {
        if let Some(database) = self.database.take() {
            task::spawn(release_chunks(database, std::mem::take(&mut self.ids)));
        }
    }
}

/// Releases one hold on each chunk in `ids`, per occurrence.
///
/// A failed release is only logged: the chunk then stays held and is never
/// garbage collected.
async fn release_chunks(database: DatabaseConnection, ids: Vec<i64>) {
    tracing::debug!("Unlocking {} chunks", ids.len());

    // `id IN (...)` matches a row once, so chunks held several times are
    // released in a statement of their own for each hold count.
    let mut holds: BTreeMap<i64, u32> = BTreeMap::new();
    for id in ids {
        *holds.entry(id).or_default() += 1;
    }
    let mut ids_by_holds: BTreeMap<u32, Vec<i64>> = BTreeMap::new();
    for (id, count) in holds {
        ids_by_holds.entry(count).or_default().push(id);
    }

    for (count, ids) in ids_by_holds {
        for batch in ids.chunks(CHUNK_RELEASE_BATCH_SIZE) {
            let decr_holders = Query::update()
                .table(Chunk)
                .values([(
                    chunk::Column::HoldersCount,
                    Expr::col(chunk::Column::HoldersCount).sub(Value::Unsigned(Some(count))),
                )])
                .and_where(chunk::Column::Id.is_in(batch.iter().copied()))
                .to_owned();
            let stmt = database.get_database_backend().build(&decr_holders);

            for attempt in 1..=CHUNK_RELEASE_ATTEMPTS {
                match database.execute_raw(stmt.clone()).await {
                    Ok(_) => break,
                    // The statement never ran, so retrying cannot release a
                    // hold twice. Other errors may come after a commit.
                    Err(DbErr::ConnectionAcquire(_)) if attempt < CHUNK_RELEASE_ATTEMPTS => {}
                    Err(e) => {
                        tracing::warn!(
                            "Failed to decrement holders count of {} chunks: {}",
                            batch.len(),
                            e
                        );
                        break;
                    }
                }
            }
        }
    }
}
