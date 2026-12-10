//! A token minted by atticusadm.
//!
//! The registry holds what a token grants and when it is valid, never the
//! token itself, its signature, or anything derived from them.

use sea_orm::entity::prelude::*;

use super::Json;

pub type IssuedTokenModel = Model;

/// A minted token.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "issued_token")]
pub struct Model {
    /// Unique numeric ID of the entry.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// The token's JWT ID (`jti` claim).
    pub jti: String,

    /// The token's subject (`sub` claim).
    pub sub: String,

    /// The token's cache permissions, exactly as in its claims.
    pub permissions: Json<serde_json::Value>,

    /// The token's issuer (`iss` claim), if any.
    pub issuer: Option<String>,

    /// The token's audiences (`aud` claim); empty if it has none.
    pub audiences: Json<Vec<String>>,

    /// The token's issue time (`iat` claim), in unix seconds.
    pub issued_at: i64,

    /// The token's start of validity (`nbf` claim), in unix seconds.
    pub not_before: i64,

    /// The token's expiry (`exp` claim), in unix seconds.
    pub expires_at: i64,

    /// When the token was recorded.
    pub created_at: ChronoDateTimeUtc,

    /// Free-form note from the administrator.
    pub note: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
