use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, ValueEnum};
use reqwest::Url;

use crate::api::ApiClient;
use crate::cache::CacheRef;
use crate::cli::Opts;
use crate::config::Config;
use crate::nix_config::NixConfig;
use crate::nix_netrc::NixNetrc;
use attic::netrc::netrc_token_problem;

#[cfg(test)]
mod tests;

/// Configure Nix to use a binary cache.
#[derive(Debug, Parser)]
pub struct Use {
    /// The cache to configure.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Print a configuration snippet in this format instead of editing
    /// nix.conf and the netrc.
    ///
    /// Nothing is written. For a private cache, the snippet shows where the
    /// access token goes, with a `<TOKEN>` placeholder.
    #[clap(long, value_name = "FORMAT")]
    print: Option<PrintFormat>,

    /// Write the access token to Nix's netrc even if it is 4096 bytes
    /// or longer.
    ///
    /// Nix (libcurl) ignores such a netrc password, so substitution from
    /// a private cache fails with 401 Unauthorized.
    #[clap(long)]
    allow_long_token: bool,
}

/// The format of the snippet printed by `use --print`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PrintFormat {
    /// Lines for `nix.conf`.
    NixConf,

    /// A `nix.settings` block for a NixOS configuration.
    Nixos,

    /// A `nix.settings` block for a Home Manager configuration.
    HomeManager,

    /// A `nixConfig` block for a `flake.nix`.
    Flake,
}

/// Runs `use` with the client configuration and the paths of the `nix.conf`
/// and netrc to edit; their directories are created when they are saved.
pub async fn run(
    opts: Opts,
    config: Config,
    nix_conf: Option<PathBuf>,
    netrc: Option<PathBuf>,
) -> Result<()> {
    let sub = opts.command.as_use().unwrap();

    let (server_name, server, cache) = config.resolve_cache(&sub.cache)?;

    let api = ApiClient::from_server_config(server_name, server.clone())?;
    let cache_config = api.get_cache_config(cache).await?;

    let substituter = cache_config
        .substituter_endpoint
        .ok_or_else(|| anyhow!("The server did not tell us where the binary cache endpoint is."))?;
    let public_key = cache_config.public_key.ok_or_else(|| {
        anyhow!(
            "The server did not tell us which public key it uses. Is signing managed by the client?"
        )
    })?;

    if let Some(format) = sub.print {
        let is_private = cache_config.is_public != Some(true);
        if let Some(problem) = server.token()?.as_deref().and_then(netrc_token_problem) {
            eprintln!("Warning: {problem}");
        }
        print!("{}", render(format, &substituter, &public_key, is_private));
        return Ok(());
    }

    let print_hint = format!(
        "atticus use --print nix-conf {}:{}",
        server_name.as_str(),
        cache.as_str()
    );

    eprintln!(
        "Configuring Nix to use \"{cache}\" on \"{server_name}\":",
        cache = cache.as_str(),
        server_name = server_name.as_str(),
    );

    // Modify nix.conf
    eprintln!("+ Substituter: {}", substituter);
    eprintln!("+ Trusted Public Key: {}", public_key);

    let mut nix_config = NixConfig::load(nix_conf.clone()).await?;
    nix_config.add_substituter(&substituter);
    nix_config.add_trusted_public_key(&public_key);

    // Modify netrc
    if let Some(token) = server.token()? {
        eprintln!("+ Access Token");

        let mut nix_netrc = NixNetrc::load(netrc).await?;
        let host = Url::parse(&substituter)?
            .host()
            .map(|h| h.to_string())
            .ok_or_else(|| {
                anyhow!(
                    "The binary cache endpoint {substituter} has no host to give the access token for."
                )
            })?;
        nix_netrc.add_token(host, token.to_string(), sub.allow_long_token)?;
        nix_netrc
            .save()
            .await
            .with_context(|| write_error(nix_netrc.path(), &print_hint))?;

        let netrc_path = nix_netrc.path().unwrap().to_str().unwrap();

        nix_config.set_netrc_file(netrc_path);
    }

    nix_config
        .save()
        .await
        .with_context(|| write_error(nix_conf.as_deref(), &print_hint))?;

    Ok(())
}

fn write_error(path: Option<&Path>, print_hint: &str) -> String {
    let file = path.map_or_else(
        || "the Nix configuration".to_string(),
        |p| p.display().to_string(),
    );
    format!("Could not write {file}. To configure Nix yourself, see `{print_hint}`.")
}

/// Renders the snippet that configures Nix to use the binary cache at
/// `substituter`, signed with `public_key`.
///
/// For a private cache it adds comments on giving Nix the access token,
/// with a `<TOKEN>` placeholder in place of the token.
fn render(format: PrintFormat, substituter: &str, public_key: &str, is_private: bool) -> String {
    let mut token_note: Vec<String> = Vec::new();
    if is_private {
        let host = Url::parse(substituter)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| "<HOST>".to_string());
        let machine = format!("  machine {host} password <TOKEN>");
        token_note = match format {
            PrintFormat::Flake => vec![
                "The cache is private, and nixConfig cannot carry a netrc file.".into(),
                "Put this line in the netrc file Nix uses (see `atticus use --print nix-conf`):"
                    .into(),
                machine,
            ],
            _ => vec![
                "The cache is private. Put this line in a netrc file outside the".into(),
                "Nix store, e.g. a sops-nix or agenix secret:".into(),
                machine,
                "and point Nix at it:".into(),
                if format == PrintFormat::NixConf {
                    "netrc-file = <NETRC_PATH>".into()
                } else {
                    "netrc-file = \"<NETRC_PATH>\";".into()
                },
            ],
        };
    }

    let mut out = String::new();
    if format == PrintFormat::NixConf {
        out += &format!("extra-substituters = {substituter}\n");
        out += &format!("extra-trusted-public-keys = {public_key}\n");
        for line in token_note {
            out += &format!("# {line}\n");
        }
        return out;
    }

    if format == PrintFormat::HomeManager {
        out += "# The Nix daemon honours these settings only for trusted users. Otherwise the system\n";
        out += "# configuration must list the substituter in trusted-substituters, the key in\n";
        out += "# trusted-public-keys and, for a private cache, the netrc in netrc-file.\n";
        out += "# Standalone Home Manager also needs nix.package, e.g. nix.package = pkgs.nix;\n";
    }
    if format == PrintFormat::Flake {
        out += "# Nix asks before using nixConfig unless accept-flake-config is set.\n";
    }
    let attr = if format == PrintFormat::Flake {
        "nixConfig"
    } else {
        "nix.settings"
    };
    out += &format!("{attr} = {{\n");
    out += &format!("  extra-substituters = [ {} ];\n", nix_string(substituter));
    out += &format!(
        "  extra-trusted-public-keys = [ {} ];\n",
        nix_string(public_key)
    );
    for line in token_note {
        out += &format!("  # {line}\n");
    }
    out += "};\n";
    out
}

/// Quotes `s` as a Nix string literal.
fn nix_string(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${");
    format!("\"{escaped}\"")
}
