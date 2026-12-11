//! `atticusadm list-tokens`: lists the tokens recorded by make-token.

#[cfg(test)]
mod tests;

use anyhow::Result;
use chrono::{SecondsFormat, Utc};
use clap::{Parser, ValueEnum};
use sea_orm::{DatabaseConnection, EntityTrait};
use sea_orm_migration::seaql_migrations;
use serde_json::{Value, json};

use super::list_revocations::{align_columns, format_time, scope_name};
use super::{database_error, open_database};
use crate::Opts;
use attic_server::config::Config;
use attic_server::database::entity::issued_token::IssuedTokenModel;
use attic_server::database::entity::token_revocation::{RevocationScope, TokenRevocationModel};
use attic_server::database::registry::{self, REGISTRY_MIGRATION};
use attic_server::database::revocation::{self, Snapshot};
use attic_server::error::ServerError;

/// The permission letters of a token's claims, in the order they are shown.
const PERMISSION_ORDER: [&str; 7] = ["r", "w", "d", "cc", "cr", "cq", "cd"];

/// List the tokens recorded by make-token.
///
/// Shows each token's JWT ID, subject, status, validity, permissions and
/// note, oldest first. A token is "revoked" if a revocation applies to it,
/// otherwise "expired" once it has expired, and "active" until then. The
/// VIA column says which revocation applies: the token's JWT ID ("jti"), its
/// subject ("sub<T"), or all tokens ("all<T"), where T is the cutoff.
///
/// Tokens minted before the registry was created or with --no-record, the
/// root token printed when the server first started, and tokens from other
/// issuers are not listed. Subject and all-token revocations still apply to
/// them.
#[derive(Debug, Parser)]
pub struct ListTokens {
    /// Only list the tokens of this subject.
    #[clap(long)]
    sub: Option<String>,

    /// Only list the tokens with this status.
    #[clap(long, value_enum, default_value_t = StatusFilter::Active)]
    status: StatusFilter,

    /// Print a JSON array instead of a table.
    ///
    /// The note about unlisted tokens goes to stderr.
    #[clap(long)]
    json: bool,
}

/// Which tokens to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StatusFilter {
    /// Tokens that are neither revoked nor expired.
    Active,

    /// Expired tokens that are not revoked.
    Expired,

    /// Revoked tokens, expired or not.
    ///
    /// A token revoked by its JWT ID shows as expired once its revocation is
    /// pruned, by the first garbage collection more than a day after the
    /// token expires, if garbage collection is enabled. Subject and all-token
    /// revocations are never pruned.
    Revoked,

    /// Every token.
    All,
}

/// The status of a recorded token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    /// Neither revoked nor expired.
    Active,

    /// Expired, and not revoked.
    Expired,

    /// Revoked by this revocation.
    Revoked(TokenRevocationModel),
}

/// A recorded token and its status.
#[derive(Debug)]
struct Listed {
    /// The recorded token.
    token: IssuedTokenModel,

    /// Its status.
    status: Status,
}

pub async fn run(config: Config, opts: Opts) -> Result<()> {
    let args = opts.command.as_list_tokens().unwrap();
    let db = open_database(&config.database).await?;

    let tokens = list(
        &db,
        args.sub.as_deref(),
        args.status,
        Utc::now().timestamp(),
    )
    .await?;
    let note = unlisted_note(&db).await?;

    if args.json {
        println!("{}", format_json(&tokens)?);
        eprintln!("{note}");
    } else {
        print!("{}", format_table(&tokens, args.status));
        println!("{note}");
    }

    Ok(())
}

/// Returns the recorded tokens with status `filter` at `now`, in unix
/// seconds, oldest first.
async fn list(
    db: &DatabaseConnection,
    sub: Option<&str>,
    filter: StatusFilter,
    now: i64,
) -> Result<Vec<Listed>> {
    let unexpired_at = (filter == StatusFilter::Active).then_some(now);
    let tokens = registry::find(db, sub, unexpired_at)
        .await
        .map_err(database_error)?;
    let snapshot = revocation::load_snapshot(db)
        .await
        .map_err(database_error)?;

    Ok(tokens
        .into_iter()
        .map(|token| Listed {
            status: status(&token, &snapshot, now),
            token,
        })
        .filter(|listed| match filter {
            StatusFilter::Active => listed.status == Status::Active,
            StatusFilter::Expired => listed.status == Status::Expired,
            StatusFilter::Revoked => matches!(listed.status, Status::Revoked(_)),
            StatusFilter::All => true,
        })
        .collect())
}

/// Returns the status of `token` at `now`, in unix seconds.
///
/// A token stays revoked after it expires, for as long as the revocation is
/// stored: garbage collection, if enabled, prunes a revocation by JWT ID once
/// the token has been expired for more than a day.
fn status(token: &IssuedTokenModel, snapshot: &Snapshot, now: i64) -> Status {
    let revoked_by = snapshot.revoked_by(
        Some(&token.sub),
        Some(&token.jti),
        Some(token.issued_at),
        Some(token.not_before),
    );
    match revoked_by {
        Some(revocation) => Status::Revoked(revocation.clone()),
        None if token.expires_at <= now => Status::Expired,
        None => Status::Active,
    }
}

/// Returns the note about tokens that list-tokens cannot show.
async fn unlisted_note(db: &DatabaseConnection) -> Result<String> {
    let created = seaql_migrations::Entity::find_by_id(REGISTRY_MIGRATION.to_string())
        .one(db)
        .await
        .map_err(|e| database_error(ServerError::database_error(e)))?;
    let since = match created {
        Some(migration) => format!("before {}", format_time(migration.applied_at)),
        None => "before the token registry was created".to_string(),
    };

    Ok(format!(
        "Not listed: tokens minted {since} or with --no-record, the root token printed \
        when the server first started, and tokens from other issuers. Subject and \
        all-token revocations still apply to them."
    ))
}

/// Formats tokens as a table with aligned columns, followed by their count.
fn format_table(tokens: &[Listed], filter: StatusFilter) -> String {
    let filter = filter.to_possible_value().unwrap();
    let filter = filter.get_name();
    if tokens.is_empty() {
        return format!("No tokens (status: {filter}).\n");
    }

    let header = [
        "JTI",
        "SUB",
        "STATUS",
        "VIA",
        "NOT BEFORE",
        "EXPIRES AT",
        "PERMISSIONS",
        "NOTE",
    ]
    .map(String::from);
    let lines: Vec<[String; 8]> = std::iter::once(header)
        .chain(tokens.iter().map(|Listed { token, status }| {
            [
                token.jti.clone(),
                token.sub.clone(),
                status_name(status).to_string(),
                match status {
                    Status::Revoked(revocation) => revoked_via(revocation),
                    _ => "-".to_string(),
                },
                format_time(token.not_before),
                format_time(token.expires_at),
                summarize_permissions(&token.permissions.0),
                token.note.clone().unwrap_or_else(|| "-".to_string()),
            ]
        }))
        .collect();

    let count = match tokens.len() {
        1 => "1 token".to_string(),
        n => format!("{n} tokens"),
    };
    format!(
        "{}{count} shown (status: {filter}).\n",
        align_columns(&lines)
    )
}

/// Formats tokens as a JSON array, with every recorded field.
fn format_json(tokens: &[Listed]) -> Result<String> {
    let tokens: Vec<Value> = tokens
        .iter()
        .map(|Listed { token, status }| {
            let revoked_via = match status {
                Status::Revoked(revocation) => json!({
                    "scope": scope_name(revocation.scope),
                    "revoked_before": revocation.revoked_before,
                }),
                _ => Value::Null,
            };
            json!({
                "jti": token.jti,
                "sub": token.sub,
                "status": status_name(status),
                "revoked_via": revoked_via,
                "issued_at": token.issued_at,
                "not_before": token.not_before,
                "expires_at": token.expires_at,
                "created_at": token.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                "permissions": token.permissions.0,
                "issuer": token.issuer,
                "audiences": token.audiences.0,
                "note": token.note,
            })
        })
        .collect();

    Ok(serde_json::to_string_pretty(&tokens)?)
}

/// Describes the revocation that revokes a token: its JWT ID ("jti"), or the
/// cutoff of its subject ("sub<T") or of all tokens ("all<T").
fn revoked_via(revocation: &TokenRevocationModel) -> String {
    let scope = scope_name(revocation.scope);
    match (revocation.scope, revocation.revoked_before) {
        (RevocationScope::JwtId, _) | (_, None) => scope.to_string(),
        (_, Some(cutoff)) => format!("{scope}<{}", format_time(cutoff)),
    }
}

/// Summarizes a permission map such as `{"dev-*":{"r":1,"w":1}}` as
/// `dev-*:r,w`, with the letters of the token claims.
fn summarize_permissions(permissions: &Value) -> String {
    let Some(caches) = permissions.as_object() else {
        return permissions.to_string();
    };
    if caches.is_empty() {
        return "-".to_string();
    }

    let summaries: Vec<String> = caches
        .iter()
        .map(|(pattern, permission)| {
            let granted: Vec<&str> = match permission.as_object() {
                Some(permission) => {
                    let is_granted = |letter: &str| {
                        permission
                            .get(letter)
                            .is_some_and(|value| *value == 1 || *value == true)
                    };
                    let known = PERMISSION_ORDER.into_iter().filter(|&l| is_granted(l));
                    let unknown = permission
                        .keys()
                        .map(String::as_str)
                        .filter(|&l| !PERMISSION_ORDER.contains(&l) && is_granted(l));
                    known.chain(unknown).collect()
                }
                None => Vec::new(),
            };

            if granted.is_empty() {
                format!("{pattern}:-")
            } else {
                format!("{pattern}:{}", granted.join(","))
            }
        })
        .collect();
    summaries.join(" ")
}

fn status_name(status: &Status) -> &'static str {
    match status {
        Status::Active => "active",
        Status::Expired => "expired",
        Status::Revoked(_) => "revoked",
    }
}
