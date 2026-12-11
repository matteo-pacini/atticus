use std::fmt;
use std::io::{self, Read};
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, ensure};
use clap::Parser;

use crate::api::ApiClient;
use crate::cache::ServerName;
use crate::cli::Opts;
use crate::config::{Config, Redacted, ServerConfig, ServerTokenConfig};

#[cfg(test)]
mod tests;

/// Log into an Atticus server.
#[derive(Parser)]
pub struct Login {
    /// Name of the server.
    name: ServerName,

    /// Endpoint of the server.
    endpoint: String,

    /// Access token, or `-` to read it from standard input.
    ///
    /// A token given here ends up in the shell history; prefer `-` or
    /// --token-file.
    token: Option<String>,

    /// Read the access token from this file.
    ///
    /// The configuration refers to the file, which is read whenever the
    /// token is needed.
    #[clap(long, value_name = "PATH", conflicts_with = "token")]
    token_file: Option<PathBuf>,

    /// Set the server as the default.
    #[clap(long)]
    set_default: bool,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| Redacted))
            .field("token_file", &self.token_file)
            .field("set_default", &self.set_default)
            .finish()
    }
}

pub async fn run(opts: Opts, config: Config) -> Result<()> {
    run_with(opts, config, io::stdin().lock())
}

/// Runs `login`, reading a token given as `-` from `stdin`.
fn run_with(opts: Opts, mut config: Config, stdin: impl Read) -> Result<()> {
    let sub = opts.command.as_login().unwrap();

    let token = match (sub.token.as_deref(), &sub.token_file) {
        (Some("-"), _) => {
            let token = ServerTokenConfig::Raw {
                token: read_stdin_token(stdin)?,
            };
            check_server(sub, &token)?;
            Some(token)
        }
        (Some(token), _) => Some(ServerTokenConfig::Raw {
            token: token.to_owned(),
        }),
        (None, Some(path)) => {
            let path = std::path::absolute(path)
                .with_context(|| format!("Invalid token file {}", path.display()))?;
            let token_file = path
                .to_str()
                .ok_or_else(|| anyhow!("The token file's path is not valid UTF-8"))?
                .to_owned();
            let token = ServerTokenConfig::File { token_file };
            check_server(sub, &token)?;
            Some(token)
        }
        (None, None) => None,
    };

    let mut config_m = config.as_mut();

    if let Some(server) = config_m.servers.get_mut(&sub.name) {
        eprintln!("✍️ Overwriting server \"{}\"", sub.name.as_str());

        server.endpoint = sub.endpoint.to_owned();

        if let Some(token) = token {
            server.token = Some(token);
        }
    } else {
        eprintln!("✍️ Configuring server \"{}\"", sub.name.as_str());

        config_m.servers.insert(
            sub.name.to_owned(),
            ServerConfig {
                endpoint: sub.endpoint.to_owned(),
                token,
            },
        );
    }

    if sub.set_default || config_m.servers.len() == 1 {
        config_m.default_server = Some(sub.name.to_owned());
    }

    Ok(())
}

/// Reads a token from standard input, without surrounding whitespace.
fn read_stdin_token(mut stdin: impl Read) -> Result<String> {
    let mut token = String::new();
    stdin
        .read_to_string(&mut token)
        .context("Failed to read the token from standard input")?;
    let token = token.trim();
    ensure!(!token.is_empty(), "No token on standard input");
    Ok(token.to_owned())
}

/// Checks that the endpoint and `token` can be used, as they are before each
/// request, so that a bad token is an error now rather than later.
fn check_server(sub: &Login, token: &ServerTokenConfig) -> Result<()> {
    ApiClient::from_server_config(
        &sub.name,
        ServerConfig {
            endpoint: sub.endpoint.to_owned(),
            token: Some(token.to_owned()),
        },
    )?;
    Ok(())
}
