//! `atticusadm list-revocations`: prints the token revocation list.

#[cfg(test)]
mod tests;

use anyhow::Result;
use chrono::{DateTime, SecondsFormat};
use clap::Parser;
use sea_orm::DatabaseConnection;

use super::{database_error, open_database};
use crate::Opts;
use attic_server::config::Config;
use attic_server::database::entity::token_revocation::{Model, RevocationScope};
use attic_server::database::revocation;

/// List the token revocations.
///
/// Each row revokes every token (scope "all"), the tokens of one subject
/// ("sub") issued before a time, or the token with one JWT ID ("jti").
#[derive(Debug, Parser)]
pub struct ListRevocations {}

pub async fn run(config: Config, _opts: Opts) -> Result<()> {
    let db = open_database(&config.database).await?;
    print!("{}", list(&db).await?);
    Ok(())
}

/// Returns the revocations as a table, sorted by scope and target.
async fn list(db: &DatabaseConnection) -> Result<String> {
    let mut rows = revocation::load_snapshot(db)
        .await
        .map_err(database_error)?
        .revocations;
    if rows.is_empty() {
        return Ok("No revocations.\n".to_string());
    }

    rows.sort_by(|a, b| (scope_order(a.scope), &a.target).cmp(&(scope_order(b.scope), &b.target)));
    Ok(format_table(&rows))
}

/// Formats revocations as a table with aligned columns.
pub fn format_table(rows: &[Model]) -> String {
    let header = [
        "SCOPE",
        "TARGET",
        "REVOKED BEFORE",
        "EXPIRES AT",
        "REVOKED AT",
        "REASON",
    ]
    .map(String::from);
    let lines: Vec<[String; 6]> = std::iter::once(header)
        .chain(rows.iter().map(|row| {
            [
                scope_name(row.scope).to_string(),
                row.target.clone(),
                row.revoked_before
                    .map_or_else(|| "-".to_string(), format_time),
                row.expires_at.map_or_else(|| "-".to_string(), format_time),
                row.revoked_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                row.reason.clone().unwrap_or_else(|| "-".to_string()),
            ]
        }))
        .collect();

    align_columns(&lines)
}

/// Formats lines of cells as a table with aligned columns.
pub fn align_columns<const N: usize>(lines: &[[String; N]]) -> String {
    let mut widths = [0; N];
    for line in lines {
        for (width, cell) in widths.iter_mut().zip(line) {
            *width = (*width).max(cell.chars().count());
        }
    }

    let mut table = String::new();
    for line in lines {
        let cells: Vec<String> = line
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:width$}"))
            .collect();
        table.push_str(cells.join("  ").trim_end());
        table.push('\n');
    }
    table
}

/// Formats a time in unix seconds as RFC 3339, or as the number if it is out of
/// range.
pub fn format_time(secs: i64) -> String {
    DateTime::from_timestamp(secs, 0).map_or_else(
        || secs.to_string(),
        |time| time.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

pub fn scope_name(scope: RevocationScope) -> &'static str {
    match scope {
        RevocationScope::All => "all",
        RevocationScope::Subject => "sub",
        RevocationScope::JwtId => "jti",
    }
}

fn scope_order(scope: RevocationScope) -> u8 {
    match scope {
        RevocationScope::All => 0,
        RevocationScope::Subject => 1,
        RevocationScope::JwtId => 2,
    }
}
