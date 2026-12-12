//! Reads and writes of the issued token registry.
//!
//! atticusadm records every token it mints here, so that tokens can be listed
//! and revoked by JWT ID. Request handling never reads the registry.
//!
//! Times are unix seconds, the unit of the JWT `iat`, `nbf` and `exp` claims.

#[cfg(test)]
mod tests;

use sea_orm::entity::prelude::*;
use sea_orm::query::QueryOrder;
use sea_orm::sea_query::Expr;
use sea_orm::{DbBackend, ExprTrait};

use super::entity::issued_token::{self, Entity as IssuedToken};
use crate::error::{ServerError, ServerResult};

/// The name of the migration that creates the registry.
///
/// Tokens minted before it was applied are not in the registry.
pub const REGISTRY_MIGRATION: &str = "m20261210_000003_add_issued_token_table";

/// Records a minted token.
///
/// Fails if a token with the same JWT ID is already recorded.
pub async fn record(
    db: &DatabaseConnection,
    token: issued_token::ActiveModel,
) -> ServerResult<issued_token::Model> {
    token.insert(db).await.map_err(ServerError::database_error)
}

/// Returns the recorded tokens, oldest first.
///
/// With `sub`, only the tokens of that subject are returned. With
/// `unexpired_at`, only the tokens that expire after that time are returned.
pub async fn find(
    db: &DatabaseConnection,
    sub: Option<&str>,
    unexpired_at: Option<i64>,
) -> ServerResult<Vec<issued_token::Model>> {
    let mut query = IssuedToken::find();
    if let Some(sub) = sub {
        query = query.filter(issued_token::Column::Sub.eq(sub));
    }
    if let Some(now) = unexpired_at {
        query = query.filter(issued_token::Column::ExpiresAt.gt(now));
    }

    query
        .order_by_asc(issued_token::Column::CreatedAt)
        .order_by_asc(issued_token::Column::Id)
        .all(db)
        .await
        .map_err(ServerError::database_error)
}

/// Returns the recorded tokens whose JWT ID starts with `prefix`, ordered by
/// JWT ID.
///
/// A full JWT ID is its own prefix. Matching is exact and case-sensitive for
/// JWT IDs made of characters that sort before `~`, such as the lowercase
/// UUIDs that atticusadm mints.
pub async fn find_by_jti_prefix(
    db: &DatabaseConnection,
    prefix: &str,
) -> ServerResult<Vec<issued_token::Model>> {
    // A byte-wise range rather than `LIKE`, which SQLite runs without the
    // index on `jti` unless `case_sensitive_like` is set, and which is
    // case-insensitive there. PostgreSQL compares with the database's
    // collation, which may ignore punctuation such as the hyphens in UUIDs,
    // so the comparison is forced to the byte-wise "C" collation.
    let jti = match db.get_database_backend() {
        DbBackend::Postgres => Expr::cust(r#""jti" COLLATE "C""#),
        _ => Expr::col(issued_token::Column::Jti),
    };

    IssuedToken::find()
        .filter(jti.clone().gte(prefix))
        .filter(jti.lt(format!("{prefix}~")))
        .order_by_asc(issued_token::Column::Jti)
        .all(db)
        .await
        .map_err(ServerError::database_error)
}
