use sea_orm_migration::prelude::*;

use crate::database::entity::chunk;
use crate::database::entity::nar;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000001_add_hash_state_indexes"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // With no planner statistics, SQLite costs a one-column equality on
        // the hash index the same as one on the newer `(state, holders_count)`
        // index, picks the latter, and walks every valid row on a miss. These
        // indexes cover every equality term of the dedup lookups, so SQLite
        // prefers them regardless of statistics or creation order.
        manager
            .create_index(
                Index::create()
                    .name("idx-chunk-chunk-hash-state-compression")
                    .table(chunk::Entity)
                    .col(chunk::Column::ChunkHash)
                    .col(chunk::Column::State)
                    .col(chunk::Column::Compression)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-nar-nar-hash-state")
                    .table(nar::Entity)
                    .col(nar::Column::NarHash)
                    .col(nar::Column::State)
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name("idx-nar-nar-hash-state")
                    .table(nar::Entity)
                    .to_owned(),
            )
            .await?;

        manager
            .drop_index(
                Index::drop()
                    .name("idx-chunk-chunk-hash-state-compression")
                    .table(chunk::Entity)
                    .to_owned(),
            )
            .await
    }
}
