//! Pins: named roots that keep a store path and its closure in a cache.
//!
//! A pin keeps the objects in the closure of its store path, as far as they
//! are in the cache when the path is pinned, from time-based garbage
//! collection. Pinning the same path again records the closure afresh.
//!
//! Listing, reading and creating pins need the `push` permission: a pin list
//! reveals the contents of the cache. Unpinning needs `delete`; re-pointing
//! a pin to another path needs `delete` as well as `push`, since both let the
//! old path be collected.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;

use axum::extract::{Extension, Json, Path};
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QuerySelect,
    TransactionTrait,
};
use tracing::instrument;

use crate::access::CachePermission;
use crate::database::entity::Json as DbJson;
use crate::database::entity::cache::CacheModel;
use crate::database::entity::object::{self, Entity as Object};
use crate::database::entity::pin::{self, Entity as Pin};
use crate::database::entity::pin_object::{self, Entity as PinObject};
use crate::error::{ErrorKind, ServerError, ServerResult};
use crate::{RequestState, State};
use attic::cache::CacheName;
use attic::nix_store::StorePath;
use attic::pin::PinName;

#[cfg(test)]
mod tests;

/// Number of store path hashes looked up, or rows inserted, per statement.
const BATCH_SIZE: usize = 1000;

/// Whether `pin_path` created a pin or replaced one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PinOutcome {
    /// The pin did not exist.
    Created,

    /// The pin existed and now points at the requested path.
    Updated,
}

/// Lists the pins of a cache, as a map from name to store path.
#[instrument(skip_all, fields(cache_name))]
pub(crate) async fn list_pins(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<BTreeMap<String, String>>> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;

    let pins = Pin::find()
        .select_only()
        .column(pin::Column::Name)
        .column(pin::Column::StorePath)
        .filter(pin::Column::CacheId.eq(cache.id))
        .into_tuple::<(String, String)>()
        .all(database)
        .await
        .map_err(ServerError::database_error)?;

    Ok(Json(pins.into_iter().collect()))
}

/// Returns the store path of a pin.
#[instrument(skip_all, fields(cache_name, pin_name))]
pub(crate) async fn get_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, pin_name)): Path<(CacheName, PinName)>,
) -> ServerResult<Json<String>> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;

    Ok(Json(find_pin(database, cache.id, &pin_name).await?))
}

/// Pins a store path, given as a JSON string, under a name.
#[instrument(skip_all, fields(cache_name, pin_name))]
pub(crate) async fn create_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, pin_name)): Path<(CacheName, PinName)>,
    Json(store_path): Json<String>,
) -> ServerResult<()> {
    let database = state.database().await?;
    let (cache, permission) = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok((cache, permission.clone()))
        })
        .await?;

    let outcome = pin_path(database, &cache, &pin_name, &store_path, &permission).await?;
    match outcome {
        PinOutcome::Created => tracing::info!("Created pin {pin_name} to {store_path}"),
        PinOutcome::Updated => tracing::info!("Updated pin {pin_name} to {store_path}"),
    }

    Ok(())
}

/// Removes a pin. Removing a pin that does not exist succeeds.
#[instrument(skip_all, fields(cache_name, pin_name))]
pub(crate) async fn delete_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, pin_name)): Path<(CacheName, PinName)>,
) -> ServerResult<()> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;

    unpin(database, cache.id, &pin_name).await
}

/// Points the pin `name` of `cache` at `store_path` and records the closure
/// that it keeps.
///
/// `store_path` must be the full store path of an object in the cache. The
/// caller has checked the `push` permission; re-pointing an existing pin to
/// another path also needs `delete`.
pub(crate) async fn pin_path(
    database: &DatabaseConnection,
    cache: &CacheModel,
    name: &PinName,
    store_path: &str,
    permission: &CachePermission,
) -> ServerResult<PinOutcome> {
    let store_dir = FsPath::new(&cache.store_dir);
    let parsed = StorePath::parse_store_path(store_dir, FsPath::new(store_path))
        .map_err(ServerError::request_error)?;
    let store_path_hash = parsed.to_hash();

    let object = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .filter(object::Column::StorePathHash.eq(store_path_hash.as_str()))
        .one(database)
        .await
        .map_err(ServerError::database_error)?;
    if object.is_none_or(|object| object.store_path != store_path) {
        return Err(ErrorKind::NoSuchObject.into());
    }

    let txn = database
        .begin()
        .await
        .map_err(ServerError::database_error)?;

    let existing = Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .filter(pin::Column::Name.eq(name.as_str()))
        .lock_exclusive()
        .one(&txn)
        .await
        .map_err(ServerError::database_error)?;

    let (pin_id, outcome) = if let Some(existing) = existing {
        if existing.store_path != store_path {
            permission.require_delete()?;
        }

        Pin::update(pin::ActiveModel {
            id: Set(existing.id),
            store_path_hash: Set(store_path_hash.to_string()),
            store_path: Set(store_path.to_string()),
            ..Default::default()
        })
        .exec(&txn)
        .await
        .map_err(ServerError::database_error)?;

        PinObject::delete_many()
            .filter(pin_object::Column::PinId.eq(existing.id))
            .exec(&txn)
            .await
            .map_err(ServerError::database_error)?;

        (existing.id, PinOutcome::Updated)
    } else {
        // A concurrent request may create the same pin first. Doing nothing
        // then, rather than updating, keeps re-pointing behind `delete`.
        let inserted = Pin::insert(pin::ActiveModel {
            cache_id: Set(cache.id),
            name: Set(name.to_string()),
            store_path_hash: Set(store_path_hash.to_string()),
            store_path: Set(store_path.to_string()),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::columns([pin::Column::CacheId, pin::Column::Name])
                .do_nothing()
                .to_owned(),
        )
        .exec(&txn)
        .await;

        match inserted {
            Ok(inserted) => (inserted.last_insert_id, PinOutcome::Created),
            Err(DbErr::RecordNotInserted) => {
                return Err(ErrorKind::RequestError(anyhow::anyhow!(
                    "Pin \"{name}\" was created concurrently; retry"
                ))
                .into());
            }
            Err(e) => return Err(ServerError::database_error(e)),
        }
    };

    let closure = closure_in_cache(&txn, cache.id, store_dir, store_path_hash.as_str())
        .await
        .map_err(ServerError::database_error)?;

    // Garbage collection may have deleted the object since it was looked up.
    // Returning drops the transaction, which rolls the pin back.
    if !closure.contains(store_path_hash.as_str()) {
        return Err(ErrorKind::NoSuchObject.into());
    }

    mark_accessed(&txn, cache.id, &closure).await?;

    let rows: Vec<_> = closure
        .into_iter()
        .map(|hash| pin_object::ActiveModel {
            pin_id: Set(pin_id),
            cache_id: Set(cache.id),
            store_path_hash: Set(hash),
            ..Default::default()
        })
        .collect();
    for batch in rows.chunks(BATCH_SIZE) {
        PinObject::insert_many(batch.to_vec())
            .exec_without_returning(&txn)
            .await
            .map_err(ServerError::database_error)?;
    }

    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(outcome)
}

/// Sets `last_accessed_at` of the objects of cache `cache_id` whose hashes are
/// in `closure` to now.
///
/// Fails with a request error that asks the client to retry if any of them
/// no longer exists.
pub(crate) async fn mark_accessed<C: ConnectionTrait>(
    db: &C,
    cache_id: i64,
    closure: &BTreeSet<String>,
) -> ServerResult<()> {
    let now = Utc::now();
    let hashes: Vec<_> = closure.iter().cloned().collect();

    // Writing the rows, not only reading them, closes a race with garbage
    // collection on PostgreSQL: a concurrent DELETE waits for this
    // transaction, then re-checks its condition and keeps the rows; or, if
    // it deleted them first, the count falls short. The two can also
    // deadlock; PostgreSQL then aborts one of them, and an aborted pin
    // returns a database error rather than the retry error.
    let mut updated = 0;
    for batch in hashes.chunks(BATCH_SIZE) {
        updated += Object::update_many()
            .col_expr(object::Column::LastAccessedAt, Expr::value(now))
            .filter(object::Column::CacheId.eq(cache_id))
            .filter(object::Column::StorePathHash.is_in(batch.iter().cloned()))
            .exec(db)
            .await
            .map_err(ServerError::database_error)?
            .rows_affected;
    }

    if updated < hashes.len() as u64 {
        return Err(ErrorKind::RequestError(anyhow::anyhow!(
            "Objects in the closure were deleted while pinning; retry"
        ))
        .into());
    }

    Ok(())
}

/// Returns the store path of the pin `name` of the cache with ID `cache_id`.
pub(crate) async fn find_pin(
    database: &DatabaseConnection,
    cache_id: i64,
    name: &PinName,
) -> ServerResult<String> {
    let pin = Pin::find()
        .filter(pin::Column::CacheId.eq(cache_id))
        .filter(pin::Column::Name.eq(name.as_str()))
        .one(database)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchPin)?;

    Ok(pin.store_path)
}

/// Removes the pin `name` of the cache with ID `cache_id`, if it exists.
pub(crate) async fn unpin(
    database: &DatabaseConnection,
    cache_id: i64,
    name: &PinName,
) -> ServerResult<()> {
    // The `pin_object` rows go with the pin through the foreign key.
    Pin::delete_many()
        .filter(pin::Column::CacheId.eq(cache_id))
        .filter(pin::Column::Name.eq(name.as_str()))
        .exec(database)
        .await
        .map_err(ServerError::database_error)?;

    Ok(())
}

/// Returns the store path hashes of the objects of cache `cache_id` that are
/// reachable from the object with hash `root` through `references`, `root`
/// included.
///
/// References to paths that are not in the cache are skipped, and so is
/// everything reachable only through them.
pub(crate) async fn closure_in_cache<C: ConnectionTrait>(
    db: &C,
    cache_id: i64,
    store_dir: &FsPath,
    root: &str,
) -> Result<BTreeSet<String>, DbErr> {
    let mut seen = BTreeSet::from([root.to_string()]);
    let mut present = BTreeSet::new();
    let mut frontier = vec![root.to_string()];

    while !frontier.is_empty() {
        let mut next = Vec::new();

        for batch in frontier.chunks(BATCH_SIZE) {
            let objects = Object::find()
                .select_only()
                .column(object::Column::StorePathHash)
                .column(object::Column::References)
                .filter(object::Column::CacheId.eq(cache_id))
                .filter(object::Column::StorePathHash.is_in(batch.iter().cloned()))
                .into_tuple::<(String, DbJson<Vec<String>>)>()
                .all(db)
                .await?;

            for (hash, DbJson(references)) in objects {
                present.insert(hash);

                // References are base names, as clients send them, but they
                // are not validated on upload.
                for reference in references {
                    let Ok(path) =
                        StorePath::parse_store_path(store_dir, &store_dir.join(&reference))
                    else {
                        tracing::debug!("Skipping invalid reference {reference:?}");
                        continue;
                    };
                    let hash = path.to_hash().to_string();
                    if seen.insert(hash.clone()) {
                        next.push(hash);
                    }
                }
            }
        }

        frontier = next;
    }

    Ok(present)
}
