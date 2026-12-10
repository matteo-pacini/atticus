//! The version of the token revocation list.
//!
//! The table holds exactly one row, with ID 1. Every change to
//! `token_revocation` increments its version in the same transaction, so a
//! reader can detect changes without reading the revocations.

use sea_orm::entity::prelude::*;

/// The version row.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "token_revocation_state")]
pub struct Model {
    /// Always 1.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: i32,

    /// Incremented by every transaction that writes to `token_revocation`.
    ///
    /// Only a change in the value is meaningful.
    pub version: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
