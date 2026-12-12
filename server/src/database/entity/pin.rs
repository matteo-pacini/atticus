//! A pin: a named root that keeps a store path and its closure in a cache.
//!
//! The objects a pin keeps are recorded in `pin_object`.

use sea_orm::entity::prelude::*;

/// A pin in a binary cache.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pin")]
pub struct Model {
    /// Unique numeric ID of the pin.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// ID of the binary cache the pin belongs to.
    pub cache_id: i64,

    /// Name of the pin, unique within the cache.
    #[sea_orm(column_type = "String(StringLen::N(50))")]
    pub name: String,

    /// The hash portion of the pinned store path.
    #[sea_orm(column_type = "String(StringLen::N(32))")]
    pub store_path_hash: String,

    /// The full pinned store path, including the store directory.
    pub store_path: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::cache::Entity",
        from = "Column::CacheId",
        to = "super::cache::Column::Id"
    )]
    Cache,

    #[sea_orm(has_many = "super::pin_object::Entity")]
    PinObject,
}

impl Related<super::cache::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Cache.def()
    }
}

impl Related<super::pin_object::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::PinObject.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
