use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000003_add_issued_token_table"
    }
}

/// Identifiers as of this migration, so that later entity changes leave it
/// alone.
#[derive(DeriveIden)]
enum IssuedToken {
    Table,
    Id,
    Jti,
    Sub,
    Permissions,
    Issuer,
    Audiences,
    IssuedAt,
    NotBefore,
    ExpiresAt,
    CreatedAt,
    Note,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(IssuedToken::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(IssuedToken::Id)
                            .big_integer()
                            .not_null()
                            .auto_increment()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(IssuedToken::Jti)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(IssuedToken::Sub).string().not_null())
                    .col(ColumnDef::new(IssuedToken::Permissions).string().not_null())
                    .col(ColumnDef::new(IssuedToken::Issuer).string().null())
                    .col(ColumnDef::new(IssuedToken::Audiences).string().not_null())
                    .col(
                        ColumnDef::new(IssuedToken::IssuedAt)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(IssuedToken::NotBefore)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(IssuedToken::ExpiresAt)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(IssuedToken::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(IssuedToken::Note).string().null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-issued-token-sub")
                    .table(IssuedToken::Table)
                    .col(IssuedToken::Sub)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-issued-token-expires-at")
                    .table(IssuedToken::Table)
                    .col(IssuedToken::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(IssuedToken::Table).to_owned())
            .await
    }
}
