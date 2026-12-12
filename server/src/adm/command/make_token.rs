use std::cmp::Reverse;
use std::collections::HashSet;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::Parser;
use humantime::Duration;
use sea_orm::ActiveValue::Set;
use uuid::Uuid;

use super::{database_error, open_database};
use crate::Opts;
use attic::cache::CacheNamePattern;
use attic::netrc::netrc_token_problem;
use attic_server::access::Token;
use attic_server::config::Config;
use attic_server::database::entity::Json;
use attic_server::database::entity::issued_token;
use attic_server::database::registry;
use attic_token::CLAIM_NAMESPACE;

/// Printed on stderr when a token is minted with `--no-record`.
const NO_RECORD_WARNING: &str = "\
WARNING: --no-record: this token is not recorded, so list-tokens does not show
it and `revoke-token --jti` cannot find it. Revoke it with `revoke-token --sub`,
`--all`, or `--token`.";

/// The error for a configuration that can verify tokens but not sign them.
const VERIFY_ONLY_ERROR: &str = "This is a verify-only server: [jwt.signing] has no signing key. \
Run make-token with a configuration that has the secret key (`token-secret-base64`).";

/// Generate a new token.
///
/// For example, to generate a token for Alice with read-write access
/// to any cache starting with `dev-` and read-only access to `prod`,
/// expiring in 2 years:
///
/// $ atticusadm make-token --sub "alice" --validity "2y" --pull "dev-*" --push "dev-*" --pull "prod"
///
/// The token is recorded in the database before it is printed, without the
/// token itself, so that list-tokens shows it. If it cannot be recorded, no
/// token is printed.
#[derive(Debug, Parser)]
pub struct MakeToken {
    /// The subject of the JWT token.
    #[clap(long)]
    sub: String,

    /// The validity period of the JWT token.
    ///
    /// You can use expressions like "2 years", "3 months"
    /// and "1y".
    #[clap(long)]
    validity: Duration,

    /// Dump the claims without signing and encoding it.
    ///
    /// Nothing is recorded.
    #[clap(long)]
    dump_claims: bool,

    /// A note to record with the token, shown by list-tokens.
    #[clap(long, conflicts_with_all = ["dump_claims", "no_record"])]
    note: Option<String>,

    /// Do not record the token, and do not access the database.
    ///
    /// list-tokens does not show such a token, and it can only be revoked
    /// with `revoke-token --sub`, `--all` or `--token`.
    #[clap(long)]
    no_record: bool,

    /// A cache that the token may pull from.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "pull", value_name = "PATTERN")]
    pull_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may push to.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "push", value_name = "PATTERN")]
    push_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may delete store paths from.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "delete", value_name = "PATTERN")]
    delete_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may create.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "create-cache", value_name = "PATTERN")]
    create_cache_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may configure.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "configure-cache", value_name = "PATTERN")]
    configure_cache_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may configure retention/quota for.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "configure-cache-retention", value_name = "PATTERN")]
    configure_cache_retention_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may destroy.
    ///
    /// The value may contain wildcards. Specify this flag multiple
    /// times to allow multiple patterns.
    #[clap(long = "destroy-cache", value_name = "PATTERN")]
    destroy_cache_patterns: Vec<CacheNamePattern>,
}

/// Grants `$perm` on every pattern in `$patterns` that a pattern in `$list`
/// contains.
///
/// The server applies only one entry to a cache, so a pattern also needs the
/// grants of every broader pattern.
macro_rules! grant_permissions {
    ($token:ident, $patterns:expr, $list:expr, $perm:ident) => {
        for pattern in $list {
            for &granted in $patterns.iter().filter(|p| pattern.contains(p)) {
                let perm = $token.get_or_insert_permission_mut(granted.to_owned());
                perm.$perm = true;
            }
        }
    };
}

pub async fn run(config: Config, opts: Opts) -> Result<()> {
    let sub = opts.command.as_make_token().unwrap();
    let output = make(sub, &config).await?;
    if let Some(warning) = netrc_warning(sub, &output) {
        eprintln!("{warning}");
    }
    println!("{output}");

    Ok(())
}

/// Returns what make-token prints: the claims as JSON with `--dump-claims`,
/// otherwise the token signed with the configured key.
///
/// Unless `--no-record` or `--dump-claims` is given, the token is recorded
/// first, and an error is returned if it cannot be. Otherwise the database
/// is never opened.
async fn make(sub: &MakeToken, config: &Config) -> Result<String> {
    if sub.dump_claims {
        return output(sub, config);
    }
    if sub.no_record {
        eprintln!("{NO_RECORD_WARNING}");
        return output(sub, config);
    }

    let token = build_token(sub)?;
    let issuer = &config.jwt.token_bound_issuer;
    let audiences = &config.jwt.token_bound_audiences;
    let signer = config
        .jwt
        .signing_config()
        .signer()
        .ok_or_else(|| anyhow!(VERIFY_ONLY_ERROR))?;
    let encoded_token = token.encode(signer, issuer, audiences)?;

    let entry = registry_entry(
        &token,
        issuer.clone(),
        audiences.clone(),
        sub.note.clone(),
        Utc::now(),
    )?;
    let recorded = async {
        let db = open_database(&config.database).await?;
        registry::record(&db, entry).await.map_err(database_error)
    };
    recorded
        .await
        .context("cannot record the token (use --no-record to mint it without recording)")?;

    Ok(encoded_token)
}

/// Returns the registry entry for `token`, signed with `issuer` and
/// `audiences` and recorded at `now`.
fn registry_entry(
    token: &Token,
    issuer: Option<String>,
    audiences: Option<HashSet<String>>,
    note: Option<String>,
    now: DateTime<Utc>,
) -> Result<issued_token::ActiveModel> {
    let claims = serde_json::to_value(token.opaque_claims())?;
    let permissions = claims
        .get(CLAIM_NAMESPACE)
        .and_then(|ns| ns.get("caches"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));

    let mut audiences: Vec<String> = audiences.into_iter().flatten().collect();
    audiences.sort_unstable();

    let missing = |claim| anyhow!("the token has no valid {claim} claim");
    let time = |secs: Option<u64>, claim| {
        secs.and_then(|secs| i64::try_from(secs).ok())
            .ok_or_else(|| missing(claim))
    };

    Ok(issued_token::ActiveModel {
        jti: Set(token.jwt_id().ok_or_else(|| missing("jti"))?.to_string()),
        sub: Set(token.sub().ok_or_else(|| missing("sub"))?.to_string()),
        permissions: Set(Json(permissions)),
        issuer: Set(issuer),
        audiences: Set(Json(audiences)),
        issued_at: Set(time(token.issued_at(), "iat")?),
        not_before: Set(time(token.not_before(), "nbf")?),
        expires_at: Set(time(token.expires_at(), "exp")?),
        created_at: Set(now),
        note: Set(note),
        ..Default::default()
    })
}

/// Builds the unsigned token described by `sub`, expiring `sub.validity` from now,
/// with a random JWT ID.
fn build_token(sub: &MakeToken) -> Result<Token> {
    let duration = ChronoDuration::from_std(sub.validity.into())?;
    let exp = Utc::now()
        .checked_add_signed(duration)
        .ok_or_else(|| anyhow!("Expiry timestamp overflowed"))?;

    let mut token = Token::new(sub.sub.to_owned(), &exp);
    token.set_jwt_id(Uuid::new_v4().to_string());

    let mut patterns: Vec<&CacheNamePattern> = [
        &sub.pull_patterns,
        &sub.push_patterns,
        &sub.delete_patterns,
        &sub.create_cache_patterns,
        &sub.configure_cache_patterns,
        &sub.configure_cache_retention_patterns,
        &sub.destroy_cache_patterns,
    ]
    .into_iter()
    .flatten()
    .collect();
    // The server takes the first wildcard entry that matches a cache, in
    // insertion order, so each pattern goes before the patterns that contain
    // it: a pattern has more containers than any pattern strictly containing it.
    let all = patterns.clone();
    patterns.sort_by_cached_key(|p| Reverse(all.iter().filter(|q| q.contains(p)).count()));
    for &pattern in &patterns {
        token.get_or_insert_permission_mut(pattern.to_owned());
    }

    grant_permissions!(token, patterns, &sub.pull_patterns, pull);
    grant_permissions!(token, patterns, &sub.push_patterns, push);
    grant_permissions!(token, patterns, &sub.delete_patterns, delete);
    grant_permissions!(token, patterns, &sub.create_cache_patterns, create_cache);
    grant_permissions!(
        token,
        patterns,
        &sub.configure_cache_patterns,
        configure_cache
    );
    grant_permissions!(
        token,
        patterns,
        &sub.configure_cache_retention_patterns,
        configure_cache_retention
    );
    grant_permissions!(token, patterns, &sub.destroy_cache_patterns, destroy_cache);

    Ok(token)
}

/// Returns what `make-token` prints: the claims as JSON with `--dump-claims`,
/// otherwise the token signed with the configured key.
fn output(sub: &MakeToken, config: &Config) -> Result<String> {
    let token = build_token(sub)?;

    if sub.dump_claims {
        Ok(serde_json::to_string(token.opaque_claims())?)
    } else {
        let signer = config
            .jwt
            .signing_config()
            .signer()
            .ok_or_else(|| anyhow!(VERIFY_ONLY_ERROR))?;

        Ok(token.encode(
            signer,
            &config.jwt.token_bound_issuer,
            &config.jwt.token_bound_audiences,
        )?)
    }
}

/// Returns the warning to print on stderr if `output`, a signed token, is too
/// long for Nix to read from a netrc.
fn netrc_warning(sub: &MakeToken, output: &str) -> Option<String> {
    if sub.dump_claims {
        return None;
    }
    netrc_token_problem(output).map(|problem| format!("Warning: {problem}"))
}

#[cfg(test)]
mod tests;
