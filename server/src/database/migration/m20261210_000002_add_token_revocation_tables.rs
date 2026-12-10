use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000002_add_token_revocation_tables"
    }
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum TokenRevocation {
    Table,
    Id,
    Scope,
    Target,
    RevokedBefore,
    ExpiresAt,
    RevokedAt,
    Reason,
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum TokenRevocationState {
    Table,
    Id,
    Version,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(TokenRevocation::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(TokenRevocation::Id)
                            .big_integer()
                            .not_null()
                            .auto_increment()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(TokenRevocation::Scope)
                            .string_len(1)
                            .not_null(),
                    )
                    .col(ColumnDef::new(TokenRevocation::Target).string().not_null())
                    .col(
                        ColumnDef::new(TokenRevocation::RevokedBefore)
                            .big_integer()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(TokenRevocation::ExpiresAt)
                            .big_integer()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(TokenRevocation::RevokedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(TokenRevocation::Reason).string().null())
                    .to_owned(),
            )
            .await?;

        // `target` is NOT NULL (empty for "all"), because SQLite and
        // PostgreSQL both treat NULLs as distinct in a unique index.
        manager
            .create_index(
                Index::create()
                    .name("idx-token-revocation-scope-target")
                    .table(TokenRevocation::Table)
                    .col(TokenRevocation::Scope)
                    .col(TokenRevocation::Target)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-token-revocation-expires-at")
                    .table(TokenRevocation::Table)
                    .col(TokenRevocation::ExpiresAt)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(TokenRevocationState::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(TokenRevocationState::Id)
                            .integer()
                            .not_null()
                            .primary_key()
                            .check(Expr::col(TokenRevocationState::Id).eq(1)),
                    )
                    .col(
                        ColumnDef::new(TokenRevocationState::Version)
                            .big_integer()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .exec_stmt(
                Query::insert()
                    .into_table(TokenRevocationState::Table)
                    .columns([TokenRevocationState::Id, TokenRevocationState::Version])
                    .values_panic([1.into(), 0i64.into()])
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(TokenRevocationState::Table).to_owned())
            .await?;

        manager
            .drop_table(Table::drop().table(TokenRevocation::Table).to_owned())
            .await
    }
}
