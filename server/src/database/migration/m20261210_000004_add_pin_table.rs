use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000004_add_pin_table"
    }
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum Cache {
    Table,
    Id,
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum Pin {
    Table,
    Id,
    CacheId,
    Name,
    StorePathHash,
    StorePath,
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum PinObject {
    Table,
    Id,
    PinId,
    CacheId,
    StorePathHash,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Pin::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(Pin::Id)
                            .big_integer()
                            .not_null()
                            .auto_increment()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(Pin::CacheId).big_integer().not_null())
                    .col(ColumnDef::new(Pin::Name).string_len(50).not_null())
                    .col(ColumnDef::new(Pin::StorePathHash).string_len(32).not_null())
                    .col(ColumnDef::new(Pin::StorePath).string().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_pin_cache")
                            .from_tbl(Pin::Table)
                            .from_col(Pin::CacheId)
                            .to_tbl(Cache::Table)
                            .to_col(Cache::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-pin-cache-name")
                    .table(Pin::Table)
                    .col(Pin::CacheId)
                    .col(Pin::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(PinObject::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(PinObject::Id)
                            .big_integer()
                            .not_null()
                            .auto_increment()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(PinObject::PinId).big_integer().not_null())
                    .col(ColumnDef::new(PinObject::CacheId).big_integer().not_null())
                    .col(
                        ColumnDef::new(PinObject::StorePathHash)
                            .string_len(32)
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_pin_object_pin")
                            .from_tbl(PinObject::Table)
                            .from_col(PinObject::PinId)
                            .to_tbl(Pin::Table)
                            .to_col(Pin::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_pin_object_cache")
                            .from_tbl(PinObject::Table)
                            .from_col(PinObject::CacheId)
                            .to_tbl(Cache::Table)
                            .to_col(Cache::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-pin-object-pin")
                    .table(PinObject::Table)
                    .col(PinObject::PinId)
                    .to_owned(),
            )
            .await?;

        // Garbage collection looks up the pinned hashes of one cache.
        manager
            .create_index(
                Index::create()
                    .name("idx-pin-object-cache-hash")
                    .table(PinObject::Table)
                    .col(PinObject::CacheId)
                    .col(PinObject::StorePathHash)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(PinObject::Table).to_owned())
            .await?;

        manager
            .drop_table(Table::drop().table(Pin::Table).to_owned())
            .await
    }
}
