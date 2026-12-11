//! Reporting the state of stored cache keypairs, and converting them between
//! plaintext and envelopes.
//!
//! The conversions work one row at a time. Each update is a compare-and-swap
//! on the old value, so a run can be interrupted, resumed and repeated, and
//! can run while servers use the database. Every new value is opened and
//! compared with the original keypair before it is written, and the row is
//! read back and opened again afterwards.
//!
//! An `UPDATE` does not remove the old value from the database files. On
//! SQLite, [`connect`] enables `secure_delete` and [`scrub`] vacuums the
//! database. On PostgreSQL the old values stay in dead tuples, the WAL,
//! archives and replicas, which this module cannot reach.

use std::collections::BTreeMap;
use std::future::Future;

use displaydoc::Display;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr,
    EntityTrait, QueryFilter, QueryOrder, Statement,
};
use zeroize::Zeroizing;

use super::{CacheKeyring, Error as KeyringError, StoredKeypair, classify};
use crate::database::entity::cache::{self, Entity as Cache};

#[cfg(test)]
mod tests;

/// How many times a row is attempted when it changes concurrently.
const MAX_ATTEMPTS: usize = 2;

/// An error that stops a status report or a conversion.
#[derive(Debug, Display)]
pub enum Error {
    /// Database error: {0}
    Database(DbErr),

    /// No current cache key encryption key is configured, so keypairs cannot be encrypted.
    NoCurrentKey,

    /// A current cache key encryption key is configured, so keypairs cannot be decrypted for good.
    CurrentKeyConfigured,

    /// SQLite did not enable secure_delete on the connection.
    SecureDeleteUnavailable,
}

impl std::error::Error for Error {}

impl From<DbErr> for Error {
    fn from(error: DbErr) -> Self {
        Self::Database(error)
    }
}

/// The role of a key encryption key in a keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KekRole {
    /// The current key, which seals and opens.
    Current,

    /// A previous key, which only opens.
    Previous,

    /// A key the keyring does not have.
    Unknown,
}

/// The form of a stored keypair, as counted by [`status`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Form {
    /// A plaintext keypair.
    Plaintext,

    /// A v1 envelope.
    Envelope {
        /// The key id.
        kid: String,

        /// The role of the key in the keyring.
        role: KekRole,
    },

    /// An envelope of an unsupported version.
    UnsupportedVersion {
        /// The version string, truncated.
        version: String,
    },

    /// Neither a plaintext keypair nor a well-formed envelope.
    Corrupt,
}

/// Numbers of live and soft-deleted caches.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// Caches that are not deleted.
    pub live: usize,

    /// Soft-deleted caches, which still hold their keypairs.
    pub deleted: usize,
}

/// A cache whose keypair could not be opened or converted.
#[derive(Debug)]
pub struct RowFailure {
    /// Name of the cache.
    pub cache: String,

    /// Whether the cache is soft-deleted.
    pub deleted: bool,

    /// What went wrong.
    pub error: RowError,
}

/// Why one cache's keypair could not be opened or converted.
#[derive(Debug, Display)]
pub enum RowError {
    /// {0}
    Keyring(KeyringError),

    /// The converted keypair does not open to the original keypair.
    Mismatch,

    /// The row does not read back as it was written.
    ReadBack,
}

/// The state of every stored keypair.
#[derive(Debug, Default)]
pub struct Status {
    /// Numbers of caches by the form of their keypair.
    pub counts: BTreeMap<Form, Count>,

    /// Caches whose keypair does not open with the keyring.
    pub failures: Vec<RowFailure>,
}

impl Status {
    /// Returns the number of live caches with a plaintext keypair.
    pub fn live_plaintext(&self) -> usize {
        self.counts.get(&Form::Plaintext).map_or(0, |c| c.live)
    }
}

/// A conversion of stored keypairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conversion {
    /// Seal plaintext keypairs under the current key.
    Encrypt,

    /// Re-seal envelopes whose key is not the current key.
    Rewrap,

    /// Turn envelopes into plaintext keypairs.
    Decrypt,
}

/// What a conversion did with one cache.
#[derive(Debug)]
pub enum RowOutcome {
    /// The keypair was converted, or would be in a dry run.
    Converted,

    /// The keypair was already in the target form.
    Unchanged,

    /// The keypair is in a form this conversion does not touch.
    Left,

    /// The cache was deleted during the conversion.
    Gone,

    /// The row kept changing concurrently, and was left as it is.
    Conflict,

    /// The keypair could not be converted.
    Failed(RowError),
}

/// What a conversion did with one cache.
#[derive(Debug)]
pub struct RowResult {
    /// Name of the cache.
    pub cache: String,

    /// Whether the cache is soft-deleted.
    pub deleted: bool,

    /// The outcome.
    pub outcome: RowOutcome,
}

/// The result of a conversion.
#[derive(Debug, Default)]
pub struct Report {
    /// One entry per cache, in id order.
    pub rows: Vec<RowResult>,
}

impl Report {
    /// Returns the number of caches whose outcome satisfies `predicate`.
    pub fn count(&self, predicate: impl Fn(&RowOutcome) -> bool) -> usize {
        self.rows
            .iter()
            .filter(|row| predicate(&row.outcome))
            .count()
    }
}

/// What [`scrub`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scrub {
    /// SQLite: vacuumed the database.
    Vacuumed {
        /// Whether other connections kept the WAL from being truncated.
        wal_busy: bool,
    },

    /// SQLite: vacuuming was skipped.
    Skipped {
        /// Whether other connections kept the WAL from being truncated.
        wal_busy: bool,
    },

    /// PostgreSQL: nothing can be done from a connection.
    NotSqlite,
}

/// Connects to the database for a conversion.
///
/// On SQLite every connection of the pool has `secure_delete` enabled, so
/// an `UPDATE` overwrites the old value instead of leaving it in free space.
pub async fn connect(url: &str) -> Result<DatabaseConnection, Error> {
    let mut options = ConnectOptions::new(url);
    // Set in the connect options, the pragma applies to every connection the
    // pool opens, including one that replaces a closed connection. Running
    // it as a statement would set it on whichever connection ran it.
    options.map_sqlx_sqlite_opts(|opts| opts.pragma("secure_delete", "ON"));
    let db = Database::connect(options).await?;

    if db.get_database_backend() == DbBackend::Sqlite {
        let stmt = Statement::from_string(DbBackend::Sqlite, "PRAGMA secure_delete");
        let enabled: i32 = db
            .query_one_raw(stmt)
            .await?
            .ok_or(Error::SecureDeleteUnavailable)?
            .try_get("", "secure_delete")?;
        if enabled != 1 {
            return Err(Error::SecureDeleteUnavailable);
        }
    }

    Ok(db)
}

/// Removes old values of rewritten rows from the SQLite database files.
///
/// With `vacuum`, the database is rebuilt, which drops free pages, including
/// those freed before `secure_delete` was enabled. In WAL mode, the WAL is
/// then truncated. Does nothing on other databases.
pub async fn scrub(db: &DatabaseConnection, vacuum: bool) -> Result<Scrub, Error> {
    if db.get_database_backend() != DbBackend::Sqlite {
        return Ok(Scrub::NotSqlite);
    }

    if vacuum {
        db.execute_unprepared("VACUUM").await?;
    }

    let stmt = Statement::from_string(DbBackend::Sqlite, "PRAGMA wal_checkpoint(TRUNCATE)");
    let wal_busy = match db.query_one_raw(stmt).await? {
        Some(row) => row.try_get::<i32>("", "busy")? != 0,
        None => false,
    };

    Ok(if vacuum {
        Scrub::Vacuumed { wal_busy }
    } else {
        Scrub::Skipped { wal_busy }
    })
}

/// Reports the form of every stored keypair, including those of
/// soft-deleted caches, and tries to open each one.
pub async fn status(
    db: &DatabaseConnection,
    keyring: Option<&CacheKeyring>,
) -> Result<Status, Error> {
    let rows = Cache::find()
        .order_by_asc(cache::Column::Id)
        .all(db)
        .await?;

    let mut status = Status::default();
    for row in rows {
        let deleted = row.deleted_at.is_some();
        let form = match classify(&row.keypair) {
            StoredKeypair::Plaintext => Form::Plaintext,
            StoredKeypair::Envelope { kid } => Form::Envelope {
                kid: kid.to_string(),
                role: role(keyring, kid),
            },
            StoredKeypair::UnsupportedVersion { version } => Form::UnsupportedVersion {
                version: version.to_string(),
            },
            StoredKeypair::Corrupt => Form::Corrupt,
        };

        let count = status.counts.entry(form).or_default();
        if deleted {
            count.deleted += 1;
        } else {
            count.live += 1;
        }

        if let Err(error) = CacheKeyring::open_stored(keyring, &row.name, &row.keypair) {
            status.failures.push(RowFailure {
                cache: row.name,
                deleted,
                error: RowError::Keyring(error),
            });
        }
    }

    Ok(status)
}

/// Converts the stored keypairs of all caches, soft-deleted ones included.
///
/// `on_row` is called as each cache is done. With `dry_run`, every new value
/// is computed and verified, but nothing is written.
///
/// [`Conversion::Encrypt`] and [`Conversion::Rewrap`] need a current key.
/// [`Conversion::Decrypt`] refuses to run with one, because servers with a
/// current key keep writing envelopes.
pub async fn convert(
    db: &DatabaseConnection,
    keyring: &CacheKeyring,
    conversion: Conversion,
    dry_run: bool,
    on_row: impl FnMut(&RowResult),
) -> Result<Report, Error> {
    convert_with_hook(db, keyring, conversion, dry_run, on_row, |_| async {}).await
}

/// [`convert`], calling `before_update` with the row id just before each
/// compare-and-swap.
async fn convert_with_hook<F, Fut>(
    db: &DatabaseConnection,
    keyring: &CacheKeyring,
    conversion: Conversion,
    dry_run: bool,
    mut on_row: impl FnMut(&RowResult),
    mut before_update: F,
) -> Result<Report, Error>
where
    F: FnMut(i64) -> Fut,
    Fut: Future<Output = ()>,
{
    match (conversion, &keyring.current) {
        (Conversion::Encrypt | Conversion::Rewrap, None) => return Err(Error::NoCurrentKey),
        (Conversion::Decrypt, Some(_)) => return Err(Error::CurrentKeyConfigured),
        _ => {}
    }

    let rows = Cache::find()
        .order_by_asc(cache::Column::Id)
        .all(db)
        .await?;

    let mut report = Report::default();
    for mut row in rows {
        let mut attempts = 0;
        let outcome = loop {
            let new = match plan(keyring, conversion, &row.name, &row.keypair) {
                Ok(Plan::Write(new)) => new,
                Ok(Plan::Unchanged) => break RowOutcome::Unchanged,
                Ok(Plan::Left) => break RowOutcome::Left,
                Err(error) => break RowOutcome::Failed(error),
            };
            if dry_run {
                break RowOutcome::Converted;
            }

            before_update(row.id).await;
            let updated = Cache::update_many()
                .col_expr(cache::Column::Keypair, Expr::value(new.as_str()))
                .filter(cache::Column::Id.eq(row.id))
                .filter(cache::Column::Keypair.eq(row.keypair.as_str()))
                .exec(db)
                .await?;

            let Some(fresh) = Cache::find_by_id(row.id).one(db).await? else {
                break RowOutcome::Gone;
            };

            if updated.rows_affected == 0 {
                attempts += 1;
                if attempts >= MAX_ATTEMPTS {
                    break RowOutcome::Conflict;
                }
                row = fresh;
                continue;
            }

            break match verify(keyring, conversion, &row.name, &row.keypair, &fresh.keypair) {
                Ok(()) if fresh.keypair == *new => RowOutcome::Converted,
                Ok(()) => RowOutcome::Failed(RowError::ReadBack),
                Err(error) => RowOutcome::Failed(error),
            };
        };

        let result = RowResult {
            cache: row.name,
            deleted: row.deleted_at.is_some(),
            outcome,
        };
        on_row(&result);
        report.rows.push(result);
    }

    Ok(report)
}

/// What to do with one stored keypair.
enum Plan {
    /// Replace it with this value.
    Write(Zeroizing<String>),

    /// It is already in the target form.
    Unchanged,

    /// It is in a form the conversion does not touch.
    Left,
}

/// Decides what `conversion` does with the keypair `stored` of the cache
/// `cache_name`, and computes and verifies the new value.
fn plan(
    keyring: &CacheKeyring,
    conversion: Conversion,
    cache_name: &str,
    stored: &str,
) -> Result<Plan, RowError> {
    let current = keyring.current.as_ref().map(|kek| kek.id.as_str());
    let convert = match (conversion, classify(stored)) {
        (Conversion::Encrypt, StoredKeypair::Plaintext) => true,
        (Conversion::Encrypt, StoredKeypair::Envelope { .. }) => false,
        (Conversion::Rewrap, StoredKeypair::Envelope { kid }) => Some(kid) != current,
        (Conversion::Rewrap, StoredKeypair::Plaintext) => return Ok(Plan::Left),
        (Conversion::Decrypt, StoredKeypair::Envelope { .. }) => true,
        (Conversion::Decrypt, StoredKeypair::Plaintext) => false,
        (_, StoredKeypair::UnsupportedVersion { .. } | StoredKeypair::Corrupt) => true,
    };
    if !convert {
        return Ok(Plan::Unchanged);
    }

    let keypair = keyring
        .open(cache_name, stored)
        .map_err(RowError::Keyring)?;
    let new = match conversion {
        Conversion::Encrypt | Conversion::Rewrap => keyring
            .seal(cache_name, &keypair)
            .map(Zeroizing::new)
            .map_err(RowError::Keyring)?,
        Conversion::Decrypt => Zeroizing::new(keypair.export_keypair()),
    };
    verify(keyring, conversion, cache_name, stored, &new)?;

    Ok(Plan::Write(new))
}

/// Checks that `new` is in the target form of `conversion` and opens to the
/// same keypair as `old`.
fn verify(
    keyring: &CacheKeyring,
    conversion: Conversion,
    cache_name: &str,
    old: &str,
    new: &str,
) -> Result<(), RowError> {
    let in_target_form = match (conversion, classify(new)) {
        (Conversion::Encrypt | Conversion::Rewrap, StoredKeypair::Envelope { kid }) => {
            keyring.current.as_ref().is_some_and(|kek| kek.id == kid)
        }
        (Conversion::Decrypt, StoredKeypair::Plaintext) => true,
        _ => false,
    };
    if !in_target_form {
        return Err(RowError::Mismatch);
    }

    let old = keyring.open(cache_name, old).map_err(RowError::Keyring)?;
    let new = keyring.open(cache_name, new).map_err(RowError::Keyring)?;
    if Zeroizing::new(old.export_keypair()) != Zeroizing::new(new.export_keypair()) {
        return Err(RowError::Mismatch);
    }

    Ok(())
}

/// Returns the role of the key `kid` in `keyring`.
fn role(keyring: Option<&CacheKeyring>, kid: &str) -> KekRole {
    let Some(keyring) = keyring else {
        return KekRole::Unknown;
    };
    if keyring.current.as_ref().is_some_and(|kek| kek.id == kid) {
        KekRole::Current
    } else if keyring.previous.iter().any(|kek| kek.id == kid) {
        KekRole::Previous
    } else {
        KekRole::Unknown
    }
}
