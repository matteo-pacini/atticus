//! Global CLI Setup.

use std::env;

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use enum_as_inner::EnumAsInner;

use crate::command::cache::{self, Cache};
use crate::command::get_closure::{self, GetClosure};
use crate::command::login::{self, Login};
use crate::command::pin::{self, Pin};
use crate::command::push::{self, Push};
use crate::command::server::{self, Server};
use crate::command::unpin::{self, Unpin};
use crate::command::r#use::{self, Use};
use crate::command::watch_store::{self, WatchStore};
use crate::config::Config;
use crate::nix_config::NixConfig;
use crate::nix_netrc::NixNetrc;

#[cfg(test)]
mod tests;

/// Atticus binary cache client.
#[derive(Debug, Parser)]
#[clap(name = "atticus")]
#[clap(version)]
#[clap(propagate_version = true)]
pub struct Opts {
    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, EnumAsInner)]
pub enum Command {
    Login(Login),
    Use(Use),
    Push(Push),
    Cache(Cache),
    Server(Server),
    Pin(Pin),
    Unpin(Unpin),
    WatchStore(WatchStore),

    #[clap(hide = true)]
    GetClosure(GetClosure),
}

/// Generate shell autocompletion files.
#[derive(Debug, Parser)]
pub struct GenCompletions {
    /// The shell to generate autocompletion files for.
    shell: Shell,
}

pub async fn run() -> Result<()> {
    // https://github.com/clap-rs/clap/issues/1335
    if let Some("gen-completions") = env::args().nth(1).as_deref() {
        return gen_completions(env::args().nth(2)).await;
    }

    let opts = Opts::parse();

    match opts.command {
        Command::Login(_) => login::run(opts, Config::load()?).await,
        Command::Use(_) => {
            r#use::run(
                opts,
                Config::load()?,
                NixConfig::default_path(),
                NixNetrc::default_path(),
            )
            .await
        }
        Command::Push(_) => push::run(opts, Config::load).await,
        Command::Cache(_) => cache::run(opts, Config::load()?).await,
        Command::Server(_) => server::run(opts).await,
        Command::Pin(_) => pin::run(opts, Config::load()?).await,
        Command::Unpin(_) => unpin::run(opts, Config::load()?).await,
        Command::WatchStore(_) => watch_store::run(opts, Config::load).await,
        Command::GetClosure(_) => get_closure::run(opts).await,
    }
}

async fn gen_completions(shell: Option<String>) -> Result<()> {
    let shell = shell.ok_or_else(|| anyhow!("Must specify a shell."))?;
    let shell: Shell = shell.parse().map_err(|_| {
        let known: Vec<_> = Shell::value_variants()
            .iter()
            .filter_map(|s| s.to_possible_value())
            .map(|v| v.get_name().to_owned())
            .collect();
        anyhow!(
            "Unknown shell \"{shell}\". Supported shells: {}.",
            known.join(", ")
        )
    })?;

    clap_complete::generate(
        shell,
        &mut Opts::command(),
        "atticus",
        &mut std::io::stdout(),
    );

    Ok(())
}
