//! The subcommands, and the database access they share.

pub mod cache_keys;
pub mod generate_jwt_key;
pub mod list_revocations;
pub mod list_tokens;
pub mod make_token;
pub mod revoke_token;
pub mod show_jwt_public_key;
pub mod unrevoke_token;

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use anyhow::anyhow;
use displaydoc::Display;
use sea_orm::sqlx::error::DatabaseError;
use sea_orm::{DatabaseConnection, DbErr, EntityTrait, RuntimeErr, SqlxSqliteError};
use sea_orm_migration::{MigratorTrait, seaql_migrations};

use attic_server::config::DatabaseConfig;
use attic_server::connect_database;
use attic_server::database::entity::token_revocation::{Model, RevocationScope};
use attic_server::database::migration::Migrator;
use attic_server::database::revocation;
use attic_server::error::{ErrorKind, ServerError};

/// The primary SQLite result code for a database locked by another connection.
const SQLITE_BUSY: i32 = 5;

/// The PostgreSQL error code `undefined_table`.
const POSTGRES_UNDEFINED_TABLE: &str = "42P01";

/// Printed on stderr after a change to the revocation list.
const PROPAGATION_NOTE: &str = "Running servers apply this change within about 10 seconds.";

/// A database whose schema atticusadm cannot use.
#[derive(Debug, Display)]
pub enum SchemaError {
    /// database not initialised (wrong database.url?): it has no seaql_migrations table
    NotInitialised,

    /// this atticusadm is older than the database, which has migrations it does not know: {0}. Use the atticusadm that comes with the running server.
    UnknownMigrations(String),

    /// the database schema is out of date: run `atticusd --mode db-migrations` or start the server once
    PendingMigrations,
}

impl std::error::Error for SchemaError {}

/// Connects to the database and checks that its schema is current.
///
/// The schema is never migrated: that could move it past what running servers
/// know.
pub async fn open_database(config: &DatabaseConfig) -> anyhow::Result<DatabaseConnection> {
    let db = connect_database(config).await.map_err(database_error)?;
    check_schema(&db).await?;
    Ok(db)
}

/// Checks that every migration atticusadm knows is applied, and no other.
///
/// Fails with a [`SchemaError`] if not, or with another error if the check
/// itself fails.
async fn check_schema(db: &DatabaseConnection) -> anyhow::Result<()> {
    // Read directly, not through `Migrator::get_pending_migrations`, which
    // creates `seaql_migrations` in a database that lacks it.
    let applied: HashSet<String> = seaql_migrations::Entity::find()
        .all(db)
        .await
        .map_err(|error| {
            if is_missing_table(&error) {
                SchemaError::NotInitialised.into()
            } else {
                database_error(ServerError::database_error(error))
            }
        })?
        .into_iter()
        .map(|migration| migration.version)
        .collect();
    let known: HashSet<String> = Migrator::migrations()
        .iter()
        .map(|migration| migration.name().to_string())
        .collect();

    let mut unknown: Vec<&str> = applied.difference(&known).map(String::as_str).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(SchemaError::UnknownMigrations(unknown.join(", ")).into());
    }
    if !known.is_subset(&applied) {
        return Err(SchemaError::PendingMigrations.into());
    }

    Ok(())
}

/// Returns the stored revocation with `scope` and `target`, if any.
async fn find_revocation(
    db: &DatabaseConnection,
    scope: RevocationScope,
    target: &str,
) -> anyhow::Result<Option<Model>> {
    Ok(revocation::load_snapshot(db)
        .await
        .map_err(database_error)?
        .revocations
        .into_iter()
        .find(|row| row.scope == scope && row.target == target))
}

/// Converts a database error into an error for the operator.
///
/// A busy SQLite database gets a message saying that retrying is safe.
pub fn database_error(error: ServerError) -> anyhow::Error {
    if is_sqlite_busy(&error) {
        anyhow!("database busy (another writer, e.g. a push or GC), retry")
    } else {
        error.into()
    }
}

fn is_sqlite_busy(error: &ServerError) -> bool {
    let ErrorKind::DatabaseError(error) = error.kind() else {
        return false;
    };

    // The code is SQLite's extended result code, whose low byte is the primary
    // result code.
    error
        .downcast_ref::<DbErr>()
        .and_then(backend_error)
        .and_then(|error| error.try_downcast_ref::<SqlxSqliteError>())
        .and_then(|error| error.code())
        .and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| code & 0xff == SQLITE_BUSY)
}

/// Returns whether a query failed because a table does not exist.
fn is_missing_table(error: &DbErr) -> bool {
    let Some(error) = backend_error(error) else {
        return false;
    };

    if error.try_downcast_ref::<SqlxSqliteError>().is_some() {
        // SQLite reports a missing table only through the generic SQLITE_ERROR
        // code, so the message is the only way to tell.
        error.message().starts_with("no such table:")
    } else {
        error.code().as_deref() == Some(POSTGRES_UNDEFINED_TABLE)
    }
}

/// Returns the error the database backend reported, if any.
fn backend_error(error: &DbErr) -> Option<&dyn DatabaseError> {
    let (DbErr::Conn(RuntimeErr::SqlxError(error))
    | DbErr::Exec(RuntimeErr::SqlxError(error))
    | DbErr::Query(RuntimeErr::SqlxError(error))) = error
    else {
        return None;
    };
    error.as_database_error()
}
