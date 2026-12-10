//! A revocation of API tokens.
//!
//! A row revokes either every token, every token of one subject, or the
//! single token with a given `jti`.

use sea_orm::entity::prelude::*;

pub type TokenRevocationModel = Model;

/// What a revocation applies to.
#[derive(EnumIter, DeriveActiveEnum, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(1))")]
pub enum RevocationScope {
    /// Every token. `target` is empty.
    #[sea_orm(string_value = "A")]
    All,

    /// Every token whose `sub` claim equals `target`.
    #[sea_orm(string_value = "S")]
    Subject,

    /// The token whose `jti` claim equals `target`.
    #[sea_orm(string_value = "J")]
    JwtId,
}

/// A token revocation.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "token_revocation")]
pub struct Model {
    /// Unique numeric ID of the revocation.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// What the revocation applies to.
    pub scope: RevocationScope,

    /// The subject or JWT ID the revocation applies to; empty for `All`.
    pub target: String,

    /// Tokens in scope issued before this time, in unix seconds, are revoked.
    ///
    /// `None` for `JwtId`, which revokes its token whenever it was issued.
    pub revoked_before: Option<i64>,

    /// When the row may be deleted, in unix seconds.
    ///
    /// `None` means the row is kept until it is deleted by hand.
    pub expires_at: Option<i64>,

    /// When the revocation was last written.
    pub revoked_at: ChronoDateTimeUtc,

    /// Free-form note from the administrator.
    pub reason: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
