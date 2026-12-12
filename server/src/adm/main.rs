mod command;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use enum_as_inner::EnumAsInner;

use attic_server::config;
use command::cache_keys::{self, CacheKeys};
use command::generate_jwt_key::{self, GenerateJwtKey};
use command::list_revocations::{self, ListRevocations};
use command::list_tokens::{self, ListTokens};
use command::make_token::{self, MakeToken};
use command::revoke_token::{self, RevokeToken};
use command::show_jwt_public_key::{self, ShowJwtPublicKey};
use command::unrevoke_token::{self, UnrevokeToken};

/// Atticus server administration utilities.
#[derive(Debug, Parser)]
#[clap(name = "atticusadm")]
#[clap(version, author = "Zhaofeng Li <hello@zhaofeng.li>")]
#[clap(propagate_version = true)]
pub struct Opts {
    /// Path to the config file.
    #[clap(short = 'f', long, global = true)]
    config: Option<PathBuf>,

    /// The sub-command.
    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, EnumAsInner)]
// Parsed once per process, so the size of the largest variant does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    MakeToken(MakeToken),
    RevokeToken(RevokeToken),
    UnrevokeToken(UnrevokeToken),
    ListRevocations(ListRevocations),
    ListTokens(ListTokens),
    CacheKeys(CacheKeys),
    GenerateJwtKey(GenerateJwtKey),
    ShowJwtPublicKey(ShowJwtPublicKey),
}

#[tokio::main]
async fn main() -> Result<()> {
    let opts = Opts::parse();

    // These run before the configuration is loaded, so that they work without one.
    match &opts.command {
        Command::GenerateJwtKey(sub) => return generate_jwt_key::run(sub),
        Command::ShowJwtPublicKey(sub) if !sub.needs_config() => {
            return show_jwt_public_key::run(sub, None);
        }
        _ => {}
    }

    let config = config::load_config(opts.config.as_deref(), false).await?;

    match opts.command {
        Command::MakeToken(_) => make_token::run(config, opts).await?,
        Command::RevokeToken(_) => revoke_token::run(config, opts).await?,
        Command::UnrevokeToken(_) => unrevoke_token::run(config, opts).await?,
        Command::ListRevocations(_) => list_revocations::run(config, opts).await?,
        Command::ListTokens(_) => list_tokens::run(config, opts).await?,
        Command::CacheKeys(_) => cache_keys::run(config, opts).await?,
        Command::ShowJwtPublicKey(ref sub) => show_jwt_public_key::run(sub, Some(&config))?,
        Command::GenerateJwtKey(_) => unreachable!("runs before the configuration is loaded"),
    }

    Ok(())
}
