//! `atticusadm revoke-token`: revokes tokens by subject, all at once, or one by one.

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io::Read;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Utc};
use clap::{ArgGroup, Parser};
use sea_orm::DatabaseConnection;

use super::list_revocations::{format_table, format_time};
use super::{PROPAGATION_NOTE, database_error, find_revocation, open_database};
use crate::Opts;
use attic_server::access::Token;
use attic_server::config::Config;
use attic_server::database::entity::token_revocation::{Model, RevocationScope};
use attic_server::database::registry;
use attic_server::database::revocation::{
    self, Revocation, Snapshot, cutoff_before, default_cutoff,
};
use attic_token::{Error as TokenError, JWTError, VerifyingKey};

/// Printed on stderr before revoking every token.
const ALL_WARNING: &str = "\
WARNING: --all revokes EVERY token issued so far, including the root token
printed when the server first started. Mint new tokens afterwards. To undo,
run `atticusadm unrevoke-token --all`.";

/// The shortest JWT ID prefix that `--jti` accepts.
const MIN_JTI_PREFIX: usize = 8;

/// The longest wait for a stored cutoff.
///
/// atticusadm stores cutoffs at most about two seconds ahead, so only a
/// revocation edited by hand can be further ahead.
const MAX_CUTOFF_WAIT: Duration = Duration::from_secs(5);

/// What to do once a cutoff is stored.
#[derive(Debug, PartialEq, Eq)]
enum CutoffWait {
    /// The cutoff second has begun.
    Begun,

    /// Wait this long for the cutoff second to begin.
    Sleep(Duration),

    /// The cutoff is more than [`MAX_CUTOFF_WAIT`] ahead.
    TooFar,
}

/// Revoke tokens.
///
/// Revokes every token of a subject, every token, or one token, which is
/// then treated as no token at all. Running servers apply the revocation
/// within about 10 seconds.
///
/// With --sub or --all, tokens issued before the revocation are revoked, and
/// tokens minted after the command returns are not. For example, to revoke
/// Alice's tokens and then give her a new one:
///
/// $ atticusadm revoke-token --sub "alice" --reason "laptop stolen"
///
/// $ atticusadm make-token --sub "alice" --validity "1y" --pull "prod"
///
/// To revoke a single token, give its JWT ID as list-tokens shows it, or at
/// least its first 8 characters:
///
/// $ atticusadm revoke-token --jti 0b6f4c1e
///
/// To revoke a single token that list-tokens does not show, pass it on stdin:
///
/// $ atticusadm revoke-token --token - < token.jwt
#[derive(Debug, Parser)]
#[clap(group(ArgGroup::new("target").required(true).args(["sub", "all", "jti", "token"])))]
pub struct RevokeToken {
    /// Revoke the tokens of this subject.
    #[clap(long)]
    sub: Option<String>,

    /// Revoke every token, including the root token.
    #[clap(long)]
    all: bool,

    /// Revoke the recorded token with this JWT ID, or whose JWT ID starts
    /// with this prefix of at least 8 characters.
    ///
    /// The revocation lasts until the token expires.
    #[clap(long, value_name = "ID|PREFIX")]
    jti: Option<String>,

    /// Revoke this token, or the token read from stdin if "-".
    ///
    /// The token must be valid for this server and carry a JWT ID (`jti`).
    #[clap(long, value_name = "JWT|-")]
    token: Option<String>,

    /// Revoke only the tokens issued before this time, in RFC 3339 format.
    ///
    /// Defaults to now. The time may be at most one second in the future.
    #[clap(long, value_name = "RFC3339", value_parser = parse_rfc3339, conflicts_with_all = ["jti", "token"])]
    before: Option<DateTime<Utc>>,

    /// Why the tokens are revoked, shown by list-revocations.
    #[clap(long)]
    reason: Option<String>,

    /// Show the revocation that would be stored, without storing it.
    #[clap(long)]
    dry_run: bool,
}

pub async fn run(config: Config, opts: Opts) -> Result<()> {
    let args = opts.command.as_revoke_token().unwrap();
    let now = Utc::now();

    let given_token = match &args.token {
        Some(token) => {
            let jwt = read_jwt(token, std::io::stdin())?;
            let verifier = config
                .jwt
                .verifier()
                .ok_or_else(|| anyhow!("No JWT key is configured to verify the token"))?;
            match token_revocation(
                &jwt,
                verifier,
                &config.jwt.token_bound_issuer,
                &config.jwt.token_bound_audiences,
            )? {
                Some(revocation) => Some(revocation),
                None => {
                    println!("Nothing to revoke: the token has expired.");
                    return Ok(());
                }
            }
        }
        None => None,
    };

    if args.all {
        eprintln!("{ALL_WARNING}");
    }

    let db = open_database(&config.database).await?;

    let revocation = match (given_token, &args.jti) {
        (Some(revocation), _) => revocation,
        (None, Some(prefix)) => match registered_revocation(&db, prefix, now.timestamp()).await? {
            Some(revocation) => revocation,
            None => {
                println!("Nothing to revoke: the token has expired.");
                return Ok(());
            }
        },
        (None, None) => cutoff_revocation(args, now)?,
    };
    let before = revocation::load_snapshot(&db)
        .await
        .map_err(database_error)?;

    if args.dry_run {
        print!(
            "{}",
            dry_run(&db, &revocation, args.reason.clone(), now).await?
        );
        if let Some(cutoff) = requested_cutoff(&revocation) {
            // Mirrors `revocation::revoke`: the cutoff only rises.
            let stored = before
                .revocations
                .iter()
                .find(|row| (row.scope, row.target.as_str()) == scope_and_target(&revocation))
                .map_or(Some(cutoff), |row| {
                    row.revoked_before.map(|old| old.max(cutoff))
                });
            let count =
                count_newly_revoked(&db, &before, &revocation, stored, now.timestamp()).await?;
            println!("{}", describe_count(count, true));
        }
        return Ok(());
    }

    let stored_cutoff = revocation::revoke(&db, &revocation, args.reason.clone(), now)
        .await
        .map_err(database_error)?;
    let stored = match &revocation {
        // The row is gone only if it was unrevoked concurrently.
        Revocation::JwtId { jti, expires_at } => find_revocation(&db, RevocationScope::JwtId, jti)
            .await?
            .map_or(*expires_at, |row| row.expires_at),
        _ => stored_cutoff,
    };
    println!("{}", describe_revoked(&revocation, stored));
    // The count is informational: the revocation is committed, so a failure
    // here must neither fail the command nor skip the wait for the cutoff.
    if requested_cutoff(&revocation).is_some() {
        match count_newly_revoked(&db, &before, &revocation, stored_cutoff, now.timestamp()).await {
            Ok(count) => println!("{}", describe_count(count, false)),
            Err(e) => eprintln!("Could not count the recorded tokens this revokes: {e:#}"),
        }
    }
    eprintln!("{PROPAGATION_NOTE}");

    // Once the cutoff second has begun, a token minted after this command
    // returns has `nbf` at or after the cutoff, so it is not revoked.
    if let Some(cutoff) = stored_cutoff {
        match wait_for_cutoff(cutoff, Utc::now()) {
            CutoffWait::Begun => {}
            CutoffWait::Sleep(wait) => tokio::time::sleep(wait).await,
            CutoffWait::TooFar => eprintln!(
                "Not waiting for the stored cutoff {}: it is more than {} seconds ahead, \
                so the revocation was probably edited by hand. Tokens minted before then \
                are revoked too.",
                format_time(cutoff),
                MAX_CUTOFF_WAIT.as_secs()
            ),
        }
    }

    Ok(())
}

fn parse_rfc3339(s: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    DateTime::parse_from_rfc3339(s).map(|time| time.with_timezone(&Utc))
}

/// Returns the token given as `arg`, or read from `stdin` if `arg` is "-".
fn read_jwt(arg: &str, mut stdin: impl Read) -> Result<String> {
    let jwt = if arg == "-" {
        let mut jwt = String::new();
        stdin.read_to_string(&mut jwt)?;
        jwt.trim().to_string()
    } else {
        arg.to_string()
    };

    if jwt.is_empty() {
        bail!("no token given");
    }
    Ok(jwt)
}

/// Returns the revocation of a single token, or `None` if it has expired.
fn token_revocation(
    jwt: &str,
    verifier: &VerifyingKey,
    bound_issuer: &Option<String>,
    bound_audiences: &Option<HashSet<String>>,
) -> Result<Option<Revocation>> {
    let token = match Token::from_jwt(jwt, verifier, bound_issuer, bound_audiences) {
        Ok(token) => token,
        Err(TokenError::TokenError(e))
            if matches!(e.downcast_ref(), Some(JWTError::TokenHasExpired)) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(anyhow!("the token is not valid for this server: {e}")),
    };

    let Some(jti) = token.jwt_id() else {
        return Err(match token.sub() {
            Some(sub) => anyhow!(
                "the token has no JWT ID (jti), so it cannot be revoked on its own. \
                To revoke every token of its subject, run:\n\n    \
                atticusadm revoke-token --sub {}",
                shell_quote(sub)
            ),
            None => anyhow!(
                "the token has no JWT ID (jti) and no subject (sub), so only \
                `atticusadm revoke-token --all` revokes it"
            ),
        });
    };

    Ok(Some(Revocation::JwtId {
        jti: jti.to_string(),
        // `expires_at` is capped at `u32::MAX`, so it fits in an `i64`.
        expires_at: token.expires_at().map(|exp| exp as i64),
    }))
}

/// Returns the revocation of the recorded token whose JWT ID is `prefix` or
/// starts with it, or `None` if that token has expired at `now`, in unix
/// seconds.
///
/// Fails if `prefix` is shorter than [`MIN_JTI_PREFIX`], or if no token or
/// more than one token matches, unless one of them has exactly that JWT ID.
async fn registered_revocation(
    db: &DatabaseConnection,
    prefix: &str,
    now: i64,
) -> Result<Option<Revocation>> {
    if prefix.chars().count() < MIN_JTI_PREFIX {
        bail!("--jti needs the JWT ID or at least its first {MIN_JTI_PREFIX} characters");
    }

    let mut tokens = registry::find_by_jti_prefix(db, prefix)
        .await
        .map_err(database_error)?;
    let token = match tokens.iter().position(|token| token.jti == prefix) {
        Some(exact) => tokens.swap_remove(exact),
        None if tokens.len() == 1 => tokens.remove(0),
        None if tokens.is_empty() => bail!(
            "no recorded token has a JWT ID starting with {prefix:?}. If you hold the \
            token, revoke it with `atticusadm revoke-token --token -`."
        ),
        None => {
            let jtis: Vec<&str> = tokens.iter().map(|token| token.jti.as_str()).collect();
            bail!(
                "{} recorded tokens have a JWT ID starting with {prefix:?}: {}. Give more \
                characters.",
                tokens.len(),
                jtis.join(", ")
            )
        }
    };

    if token.expires_at <= now {
        return Ok(None);
    }
    Ok(Some(Revocation::JwtId {
        jti: token.jti,
        expires_at: Some(token.expires_at),
    }))
}

/// Returns the revocation by `--sub` or `--all` requested at `now`.
fn cutoff_revocation(args: &RevokeToken, now: DateTime<Utc>) -> Result<Revocation> {
    let revoked_before = match args.before {
        Some(before) => cutoff_before(before, now)?,
        None => default_cutoff(now),
    };

    Ok(match &args.sub {
        Some(sub) => Revocation::Subject {
            sub: sub.clone(),
            revoked_before,
        },
        None => Revocation::All { revoked_before },
    })
}

/// Describes the stored revocation and the one `revoke` would store.
async fn dry_run(
    db: &DatabaseConnection,
    revocation: &Revocation,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> Result<String> {
    let (scope, target, revoked_before, expires_at) = match revocation {
        Revocation::All { revoked_before } => {
            (RevocationScope::All, "", Some(*revoked_before), None)
        }
        Revocation::Subject {
            sub,
            revoked_before,
        } => (
            RevocationScope::Subject,
            sub.as_str(),
            Some(*revoked_before),
            None,
        ),
        Revocation::JwtId { jti, expires_at } => {
            (RevocationScope::JwtId, jti.as_str(), None, *expires_at)
        }
    };

    let existing = find_revocation(db, scope, target).await?;

    // Mirrors `revocation::revoke`: the cutoff only rises, and `expires_at`
    // keeps its first value.
    let next = Model {
        id: existing.as_ref().map_or(0, |row| row.id),
        scope,
        target: target.to_string(),
        revoked_before: match &existing {
            Some(row) => match (row.revoked_before, revoked_before) {
                (Some(old), Some(new)) => Some(old.max(new)),
                (old, _) => old,
            },
            None => revoked_before,
        },
        expires_at: existing.as_ref().map_or(expires_at, |row| row.expires_at),
        revoked_at: now,
        reason,
    };

    let mut out = String::from("Stored revocation:\n");
    match &existing {
        Some(row) => out.push_str(&format_table(std::slice::from_ref(row))),
        None => out.push_str("(none)\n"),
    }
    out.push_str("\nAfter revoke-token:\n");
    out.push_str(&format_table(&[next]));
    out.push_str("\nDry run: nothing was written.\n");
    Ok(out)
}

/// Describes a stored revocation.
///
/// `stored` is the stored cutoff of a subject or all-token revocation, or the
/// stored expiry of a token revocation.
fn describe_revoked(revocation: &Revocation, stored: Option<i64>) -> String {
    let (target, requested) = match revocation {
        Revocation::All { revoked_before } => ("all tokens".to_string(), *revoked_before),
        Revocation::Subject {
            sub,
            revoked_before,
        } => (format!("subject {sub:?}"), *revoked_before),
        Revocation::JwtId { jti, .. } => {
            let until = match stored {
                Some(exp) => format!("until it expires at {}", format_time(exp)),
                None => "until it is unrevoked".to_string(),
            };
            return format!("Revoked the token with jti {jti:?}: it is rejected {until}.");
        }
    };

    match stored {
        Some(cutoff) if cutoff > requested => format!(
            "Revoked {target}: tokens issued before {} are rejected \
            (an existing revocation already had this later cutoff).",
            format_time(cutoff)
        ),
        Some(cutoff) => format!(
            "Revoked {target}: tokens issued before {} are rejected.",
            format_time(cutoff)
        ),
        None => format!("Revoked {target}: the stored revocation has no cutoff."),
    }
}

/// Returns the requested cutoff of a subject or all-token revocation.
fn requested_cutoff(revocation: &Revocation) -> Option<i64> {
    match revocation {
        Revocation::All { revoked_before } | Revocation::Subject { revoked_before, .. } => {
            Some(*revoked_before)
        }
        Revocation::JwtId { .. } => None,
    }
}

fn scope_and_target(revocation: &Revocation) -> (RevocationScope, &str) {
    match revocation {
        Revocation::All { .. } => (RevocationScope::All, ""),
        Revocation::Subject { sub, .. } => (RevocationScope::Subject, sub),
        Revocation::JwtId { jti, .. } => (RevocationScope::JwtId, jti),
    }
}

/// Returns how many recorded tokens that `before` leaves active at `now`, in
/// unix seconds, `revocation` revokes once its stored cutoff is `cutoff`.
async fn count_newly_revoked(
    db: &DatabaseConnection,
    before: &Snapshot,
    revocation: &Revocation,
    cutoff: Option<i64>,
    now: i64,
) -> Result<usize> {
    let (scope, target) = scope_and_target(revocation);
    let mut after = before.clone();
    after.revocations.push(Model {
        id: 0,
        scope,
        target: target.to_string(),
        revoked_before: cutoff,
        expires_at: None,
        revoked_at: DateTime::UNIX_EPOCH,
        reason: None,
    });

    let sub = (scope == RevocationScope::Subject).then_some(target);
    let tokens = registry::find(db, sub, Some(now))
        .await
        .map_err(database_error)?;
    Ok(tokens
        .iter()
        .filter(|token| {
            let claims = (
                Some(token.sub.as_str()),
                Some(token.jti.as_str()),
                Some(token.issued_at),
                Some(token.not_before),
            );
            !before.is_revoked(claims.0, claims.1, claims.2, claims.3)
                && after.is_revoked(claims.0, claims.1, claims.2, claims.3)
        })
        .count())
}

/// Describes how many recorded active tokens a revocation revokes.
fn describe_count(count: usize, dry_run: bool) -> String {
    let tokens = match count {
        1 => "1 recorded active token".to_string(),
        n => format!("{n} recorded active tokens"),
    };
    let verb = match (count, dry_run) {
        (_, true) => "would be",
        (1, false) => "is",
        (_, false) => "are",
    };
    format!("{tokens} {verb} revoked; tokens that are not recorded may be revoked too.")
}

/// Returns whether to wait at `now` until the second `cutoff` has begun.
fn wait_for_cutoff(cutoff: i64, now: DateTime<Utc>) -> CutoffWait {
    let Some(cutoff_time) = DateTime::from_timestamp(cutoff, 0) else {
        return if cutoff > now.timestamp() {
            CutoffWait::TooFar
        } else {
            CutoffWait::Begun
        };
    };

    match (cutoff_time - now).to_std() {
        Ok(wait) if wait > MAX_CUTOFF_WAIT => CutoffWait::TooFar,
        Ok(wait) if !wait.is_zero() => CutoffWait::Sleep(wait),
        _ => CutoffWait::Begun,
    }
}

/// Quotes `s` for a POSIX shell.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}
