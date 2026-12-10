//! Reads and writes of the token revocation list.
//!
//! Every writer of `token_revocation` goes through this module, so that each
//! change also increments the version in `token_revocation_state` within the
//! same transaction. Readers compare that version to detect changes.
//!
//! Times are unix seconds, the unit of the JWT `iat`, `nbf` and `exp` claims.

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use displaydoc::Display;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ActiveValue::Set, DatabaseTransaction, ExprTrait, TransactionTrait};

use super::entity::token_revocation::{self, Entity as TokenRevocation, RevocationScope};
use super::entity::token_revocation_state::{self, Entity as TokenRevocationState};
use crate::error::{ServerError, ServerResult};

/// How long after its `expires_at` a revocation is kept, in seconds.
///
/// The margin covers clock skew between the hosts that mint and verify tokens.
pub const PRUNE_MARGIN_SECS: i64 = 86_400;

/// The ID of the only row in `token_revocation_state`.
const STATE_ID: i32 = 1;

/// A set of tokens to revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// Every token issued before `revoked_before`.
    All {
        /// The cutoff, in unix seconds.
        revoked_before: i64,
    },

    /// Every token of subject `sub` issued before `revoked_before`.
    Subject {
        /// The `sub` claim.
        sub: String,

        /// The cutoff, in unix seconds.
        revoked_before: i64,
    },

    /// The token with JWT ID `jti`.
    JwtId {
        /// The `jti` claim.
        jti: String,

        /// The token's `exp` claim, after which the revocation can be pruned.
        ///
        /// `None` keeps the revocation until it is deleted by hand.
        expires_at: Option<i64>,
    },
}

/// The row of `token_revocation` that a revocation is stored in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationTarget {
    /// The row revoking every token.
    All,

    /// The row revoking the tokens of a subject.
    Subject(String),

    /// The row revoking the token with a JWT ID.
    JwtId(String),
}

/// The revocation list at one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The version of the list.
    pub version: i64,

    /// Every row of `token_revocation`.
    pub revocations: Vec<token_revocation::Model>,
}

/// A revocation list indexed for checking tokens.
///
/// Checking a token against it takes a constant number of lookups, whatever
/// the number of revocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSnapshot {
    /// The revocation list.
    snapshot: Snapshot,

    /// The index of `snapshot.revocations`.
    index: Index,
}

/// Positions in a list of revocations, by what they apply to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Index {
    /// The revocation of every token.
    all: Option<usize>,

    /// The revocations of subjects, by `sub`.
    by_subject: HashMap<String, usize>,

    /// The revocations of single tokens, by `jti`.
    by_jwt_id: HashMap<String, usize>,
}

/// An invalid revocation cutoff.
#[derive(Debug, Display)]
pub enum CutoffError {
    /// The cutoff {0} is more than one second in the future.
    InFuture(DateTime<Utc>),
}

impl std::error::Error for CutoffError {}

impl Snapshot {
    /// Returns whether this list revokes a token with these claims.
    ///
    /// `iat` and `nbf` are the token's issue and start times in unix seconds.
    /// See [`Snapshot::revoked_by`] for the rule.
    pub fn is_revoked(
        &self,
        sub: Option<&str>,
        jti: Option<&str>,
        iat: Option<i64>,
        nbf: Option<i64>,
    ) -> bool {
        self.revoked_by(sub, jti, iat, nbf).is_some()
    }

    /// Returns a revocation in this list that revokes a token with these
    /// claims, if any.
    ///
    /// A token is revoked by:
    ///
    /// - a revocation of its `jti`, whenever it was issued;
    /// - a revocation of its `sub`, or of every token, if its issue time is
    ///   before the cutoff, or if it has neither `iat` nor `nbf`.
    ///
    /// The issue time is the earlier of `iat` and `nbf`, so that a token whose
    /// issuer set `nbf` after issuing it is still revoked. A NULL cutoff, which
    /// only a hand edit can produce, revokes every token in its scope.
    ///
    /// If several revocations apply, a `jti` revocation is returned first,
    /// then a `sub` revocation.
    pub fn revoked_by(
        &self,
        sub: Option<&str>,
        jti: Option<&str>,
        iat: Option<i64>,
        nbf: Option<i64>,
    ) -> Option<&token_revocation::Model> {
        Index::new(&self.revocations, None).revoked_by(&self.revocations, sub, jti, iat, nbf)
    }
}

impl IndexedSnapshot {
    /// Indexes a revocation list at `now`, in unix seconds.
    ///
    /// Revocations of single tokens that expired before `now` are left out:
    /// those tokens are rejected anyway.
    pub fn new(snapshot: Snapshot, now: i64) -> Self {
        let index = Index::new(&snapshot.revocations, Some(now));
        Self { snapshot, index }
    }

    /// Returns the version of the revocation list.
    pub fn version(&self) -> i64 {
        self.snapshot.version
    }

    /// Returns whether this list revokes a token with these claims.
    ///
    /// See [`Snapshot::revoked_by`] for the rule.
    pub fn is_revoked(
        &self,
        sub: Option<&str>,
        jti: Option<&str>,
        iat: Option<i64>,
        nbf: Option<i64>,
    ) -> bool {
        self.index
            .revoked_by(&self.snapshot.revocations, sub, jti, iat, nbf)
            .is_some()
    }
}

impl Index {
    /// Indexes `rows`, leaving out `jti` revocations that expired before
    /// `now`, if given.
    fn new(rows: &[token_revocation::Model], now: Option<i64>) -> Self {
        let mut index = Self {
            all: None,
            by_subject: HashMap::new(),
            by_jwt_id: HashMap::new(),
        };
        // Targets are unique in the table, but a caller can add a row to a
        // snapshot. Of two cutoffs for one target, the later revokes more.
        let cutoff = |i: usize| rows[i].revoked_before.unwrap_or(i64::MAX);
        let keep_later = |slot: &mut usize, i: usize| {
            if cutoff(i) > cutoff(*slot) {
                *slot = i;
            }
        };

        for (i, row) in rows.iter().enumerate() {
            match row.scope {
                RevocationScope::All => match &mut index.all {
                    Some(slot) => keep_later(slot, i),
                    None => index.all = Some(i),
                },
                RevocationScope::Subject => {
                    index
                        .by_subject
                        .entry(row.target.clone())
                        .and_modify(|slot| keep_later(slot, i))
                        .or_insert(i);
                }
                RevocationScope::JwtId => {
                    let expired = now
                        .zip(row.expires_at)
                        .is_some_and(|(now, expires_at)| expires_at < now);
                    if !expired {
                        index.by_jwt_id.entry(row.target.clone()).or_insert(i);
                    }
                }
            }
        }

        index
    }

    /// Returns the row of `rows` that revokes a token with these claims, if
    /// any, by the rule of [`Snapshot::revoked_by`].
    ///
    /// `rows` must be the rows this index was built from.
    fn revoked_by<'a>(
        &self,
        rows: &'a [token_revocation::Model],
        sub: Option<&str>,
        jti: Option<&str>,
        iat: Option<i64>,
        nbf: Option<i64>,
    ) -> Option<&'a token_revocation::Model> {
        let issue_time = match (iat, nbf) {
            (Some(iat), Some(nbf)) => Some(Ord::min(iat, nbf)),
            (time, None) | (None, time) => time,
        };
        let issued_before_cutoff = |i: &usize| {
            let cutoff = rows[*i].revoked_before.unwrap_or(i64::MAX);
            issue_time.is_none_or(|time| time < cutoff)
        };

        let by_jwt_id = jti.and_then(|jti| self.by_jwt_id.get(jti)).copied();
        let by_subject = sub
            .and_then(|sub| self.by_subject.get(sub))
            .copied()
            .filter(issued_before_cutoff);
        let all = self.all.filter(issued_before_cutoff);

        by_jwt_id.or(by_subject).or(all).map(|i| &rows[i])
    }
}

impl RevocationTarget {
    fn scope_and_target(&self) -> (RevocationScope, &str) {
        match self {
            Self::All => (RevocationScope::All, ""),
            Self::Subject(sub) => (RevocationScope::Subject, sub),
            Self::JwtId(jti) => (RevocationScope::JwtId, jti),
        }
    }
}

/// Returns the default cutoff for a revocation made at `now`.
///
/// This is the start of the next second, so that every token minted up to
/// `now` is revoked. A token minted once that second has begun is not.
pub fn default_cutoff(now: DateTime<Utc>) -> i64 {
    now.timestamp() + 1
}

/// Returns the cutoff that revokes tokens issued before `before`.
///
/// Token times have whole seconds, so this rounds `before` up. A `before`
/// more than one second after `now` is rejected, because it would also revoke
/// tokens minted after the revocation.
pub fn cutoff_before(before: DateTime<Utc>, now: DateTime<Utc>) -> Result<i64, CutoffError> {
    if before - now > chrono::Duration::seconds(1) {
        return Err(CutoffError::InFuture(before));
    }

    let floor = before.timestamp();
    Ok(if before.timestamp_subsec_nanos() > 0 {
        floor + 1
    } else {
        floor
    })
}

/// Records a revocation.
///
/// If the target is already revoked, its row is updated: `revoked_at` and
/// `reason` are replaced, and the cutoff only ever rises, so a lower cutoff
/// leaves the existing one in place. `expires_at` keeps its first value.
///
/// Returns the cutoff stored once the revocation is recorded, which is higher
/// than the requested one if an existing cutoff was higher. It is `None` for
/// [`Revocation::JwtId`], and for a row whose cutoff was set to NULL by hand.
pub async fn revoke(
    db: &DatabaseConnection,
    revocation: &Revocation,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> ServerResult<Option<i64>> {
    let (scope, target, revoked_before, expires_at) = match revocation {
        Revocation::All { revoked_before } => {
            (RevocationScope::All, "", Some(*revoked_before), None)
        }
        Revocation::Subject {
            sub,
            revoked_before,
        } => (
            RevocationScope::Subject,
            sub.as_str(),
            Some(*revoked_before),
            None,
        ),
        Revocation::JwtId { jti, expires_at } => {
            (RevocationScope::JwtId, jti.as_str(), None, *expires_at)
        }
    };

    let row = token_revocation::ActiveModel {
        scope: Set(scope),
        target: Set(target.to_string()),
        revoked_before: Set(revoked_before),
        expires_at: Set(expires_at),
        revoked_at: Set(now),
        reason: Set(reason),
        ..Default::default()
    };

    // `MAX` and `GREATEST` are not portable between SQLite and PostgreSQL.
    let on_conflict = OnConflict::columns([
        token_revocation::Column::Scope,
        token_revocation::Column::Target,
    ])
    .value(
        token_revocation::Column::RevokedBefore,
        Expr::cust(
            r#"CASE WHEN "excluded"."revoked_before" > "token_revocation"."revoked_before" THEN "excluded"."revoked_before" ELSE "token_revocation"."revoked_before" END"#,
        ),
    )
    .update_columns([
        token_revocation::Column::RevokedAt,
        token_revocation::Column::Reason,
    ])
    .to_owned();

    let txn = begin_with_version_bump(db).await?;
    TokenRevocation::insert(row)
        .on_conflict(on_conflict)
        .exec_without_returning(&txn)
        .await
        .map_err(ServerError::database_error)?;
    let stored = TokenRevocation::find()
        .filter(token_revocation::Column::Scope.eq(scope))
        .filter(token_revocation::Column::Target.eq(target))
        .one(&txn)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| {
            ServerError::database_error(DbErr::RecordNotFound(
                "token_revocation row vanished after its upsert".to_string(),
            ))
        })?;
    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(stored.revoked_before)
}

/// Deletes a revocation.
///
/// Returns whether the target was revoked.
pub async fn unrevoke(db: &DatabaseConnection, target: &RevocationTarget) -> ServerResult<bool> {
    let (scope, target) = target.scope_and_target();

    let txn = begin_with_version_bump(db).await?;
    let deleted = TokenRevocation::delete_many()
        .filter(token_revocation::Column::Scope.eq(scope))
        .filter(token_revocation::Column::Target.eq(target))
        .exec(&txn)
        .await
        .map_err(ServerError::database_error)?;
    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(deleted.rows_affected > 0)
}

/// Deletes the revocations that expired more than [`PRUNE_MARGIN_SECS`]
/// before `now`, in unix seconds.
///
/// Returns the number of revocations deleted. The version is incremented
/// only when an expired revocation was found.
pub async fn prune_expired(db: &DatabaseConnection, now: i64) -> ServerResult<u64> {
    let expired = token_revocation::Column::ExpiresAt.lt(now - PRUNE_MARGIN_SECS);

    // Checked outside the transaction, so that the transaction can bump the
    // version before it deletes. Every writer locks the version row first;
    // deleting first would deadlock on PostgreSQL against a concurrent write
    // to an expired row. If a concurrent unrevoke removes the rows after this
    // check, the version is bumped for nothing, which is harmless.
    let any_expired = TokenRevocation::find()
        .filter(expired.clone())
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if !any_expired {
        return Ok(0);
    }

    let txn = begin_with_version_bump(db).await?;
    let deleted = TokenRevocation::delete_many()
        .filter(expired)
        .exec(&txn)
        .await
        .map_err(ServerError::database_error)?;
    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(deleted.rows_affected)
}

/// Returns the current version of the revocation list.
pub async fn load_version(db: &DatabaseConnection) -> ServerResult<i64> {
    let state = TokenRevocationState::find_by_id(STATE_ID)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| {
            ServerError::database_error(DbErr::RecordNotFound(
                "token_revocation_state has no row".to_string(),
            ))
        })?;

    Ok(state.version)
}

/// Loads the revocation list and its version.
///
/// The version is read before the rows, so a change committed between the two
/// reads pairs the new rows with the old version, and the next version check
/// sees the change. Reading in the other order could pair the old rows with
/// the new version and hide the change.
pub async fn load_snapshot(db: &DatabaseConnection) -> ServerResult<Snapshot> {
    let version = load_version(db).await?;
    let revocations = TokenRevocation::find()
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    Ok(Snapshot {
        version,
        revocations,
    })
}

/// Begins a transaction whose first statement increments the version.
///
/// A SQLite transaction that starts with a write waits for the write lock
/// instead of failing to upgrade a read lock.
async fn begin_with_version_bump(db: &DatabaseConnection) -> ServerResult<DatabaseTransaction> {
    let txn = db.begin().await.map_err(ServerError::database_error)?;
    bump_version(&txn).await?;
    Ok(txn)
}

/// Increments the version of the revocation list.
async fn bump_version(txn: &DatabaseTransaction) -> ServerResult<()> {
    let updated = TokenRevocationState::update_many()
        .col_expr(
            token_revocation_state::Column::Version,
            Expr::col(token_revocation_state::Column::Version).add(1),
        )
        .filter(token_revocation_state::Column::Id.eq(STATE_ID))
        .exec(txn)
        .await
        .map_err(ServerError::database_error)?;
    if updated.rows_affected != 1 {
        return Err(ServerError::database_error(DbErr::RecordNotUpdated));
    }

    Ok(())
}
