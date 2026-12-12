//! `atticusadm unrevoke-token`: removes a token revocation.

#[cfg(test)]
mod tests;

use anyhow::Result;
use clap::{ArgGroup, Parser};
use sea_orm::DatabaseConnection;

use super::list_revocations::format_table;
use super::{PROPAGATION_NOTE, database_error, find_revocation, open_database};
use crate::Opts;
use attic_server::config::Config;
use attic_server::database::entity::token_revocation::RevocationScope;
use attic_server::database::revocation::{self, RevocationTarget};

/// Remove a token revocation.
///
/// The tokens it revoked are accepted again, unless another revocation
/// still applies to them. Running servers apply the change within about 10
/// seconds.
///
/// For example, to undo a mistaken `atticusadm revoke-token --all`:
///
/// $ atticusadm unrevoke-token --all
#[derive(Debug, Parser)]
#[clap(group(ArgGroup::new("target").required(true).args(["sub", "all", "jti"])))]
pub struct UnrevokeToken {
    /// Remove the revocation of this subject's tokens.
    #[clap(long)]
    sub: Option<String>,

    /// Remove the revocation of every token.
    #[clap(long)]
    all: bool,

    /// Remove the revocation of the token with this full JWT ID.
    #[clap(long)]
    jti: Option<String>,

    /// Show the revocation that would be removed, without removing it.
    #[clap(long)]
    dry_run: bool,
}

pub async fn run(config: Config, opts: Opts) -> Result<()> {
    let args = opts.command.as_unrevoke_token().unwrap();
    let target = target(args);

    let db = open_database(&config.database).await?;
    let (output, removed) = unrevoke(&db, &target, args.dry_run).await?;
    print!("{output}");
    if removed {
        eprintln!("{PROPAGATION_NOTE}");
    }

    Ok(())
}

fn target(args: &UnrevokeToken) -> RevocationTarget {
    match (&args.sub, &args.jti) {
        (Some(sub), _) => RevocationTarget::Subject(sub.clone()),
        (_, Some(jti)) => RevocationTarget::JwtId(jti.clone()),
        (None, None) => RevocationTarget::All,
    }
}

/// Removes the revocation of `target`, unless `dry_run`.
///
/// Returns a description of the result, and whether a revocation was removed.
async fn unrevoke(
    db: &DatabaseConnection,
    target: &RevocationTarget,
    dry_run: bool,
) -> Result<(String, bool)> {
    let name = match target {
        RevocationTarget::All => "all tokens".to_string(),
        RevocationTarget::Subject(sub) => format!("subject {sub:?}"),
        RevocationTarget::JwtId(jti) => format!("the token with jti {jti:?}"),
    };

    if dry_run {
        let (scope, key) = match target {
            RevocationTarget::All => (RevocationScope::All, ""),
            RevocationTarget::Subject(sub) => (RevocationScope::Subject, sub.as_str()),
            RevocationTarget::JwtId(jti) => (RevocationScope::JwtId, jti.as_str()),
        };
        let output = match find_revocation(db, scope, key).await? {
            Some(row) => format!(
                "Would remove the revocation of {name}:\n{}\nDry run: nothing was written.\n",
                format_table(&[row])
            ),
            None => format!("Nothing to remove: there is no revocation of {name}.\n"),
        };
        return Ok((output, false));
    }

    let removed = revocation::unrevoke(db, target)
        .await
        .map_err(database_error)?;
    let output = if removed {
        format!("Removed the revocation of {name}.\n")
    } else {
        format!("Nothing to remove: there is no revocation of {name}.\n")
    };
    Ok((output, removed))
}
