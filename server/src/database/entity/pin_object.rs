//! An object kept by a pin.
//!
//! When a path is pinned, its closure within the cache is recorded here, one
//! row per object, so that garbage collection can skip those objects.

use sea_orm::entity::prelude::*;

/// An object kept by a pin.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pin_object")]
pub struct Model {
    /// Unique numeric ID of the row.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// ID of the pin that keeps the object.
    pub pin_id: i64,

    /// ID of the binary cache the object is in.
    pub cache_id: i64,

    /// The hash portion of the kept object's store path.
    #[sea_orm(column_type = "String(StringLen::N(32))")]
    pub store_path_hash: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::pin::Entity",
        from = "Column::PinId",
        to = "super::pin::Column::Id"
    )]
    Pin,

    #[sea_orm(
        belongs_to = "super::cache::Entity",
        from = "Column::CacheId",
        to = "super::cache::Column::Id"
    )]
    Cache,
}

impl Related<super::pin::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Pin.def()
    }
}

impl Related<super::cache::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Cache.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
