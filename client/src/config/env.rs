//! A server defined by environment variables.
//!
//! `ATTICUS_ENDPOINT` defines a server that is not in the configuration file,
//! for use without `atticus login`, as in CI. It is never saved.

use std::ffi::OsString;

use anyhow::{Context, Result, anyhow, bail, ensure};

use super::{ServerConfig, ServerTokenConfig};
use crate::cache::ServerName;

#[cfg(test)]
mod tests;

/// The endpoint of the server.
const ENDPOINT: &str = "ATTICUS_ENDPOINT";

/// The token of the server.
const TOKEN: &str = "ATTICUS_TOKEN";

/// A file containing the token of the server.
const TOKEN_FILE: &str = "ATTICUS_TOKEN_FILE";

/// The name of the server.
const SERVER: &str = "ATTICUS_SERVER";

/// The name of the server when [`SERVER`] is not set.
const DEFAULT_NAME: &str = "env";

/// Reads the server defined by the environment, if any.
///
/// `var` looks up an environment variable. The server exists if
/// `ATTICUS_ENDPOINT` is set. Its token comes from `ATTICUS_TOKEN` or, read
/// when it is used, from the file `ATTICUS_TOKEN_FILE` names; with neither,
/// it has no token. Its name is `ATTICUS_SERVER`, or `env`.
///
/// It is an error for a variable to be empty or not UTF-8, for both token
/// variables to be set, or for any of the others to be set without
/// `ATTICUS_ENDPOINT`. Errors never include the token.
pub(super) fn env_server(
    var: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<(ServerName, ServerConfig)>> {
    let get = |name: &str| -> Result<Option<String>> {
        let Some(value) = var(name) else {
            return Ok(None);
        };
        let value = value
            .into_string()
            .map_err(|_| anyhow!("{name} is not valid UTF-8"))?;
        ensure!(!value.trim().is_empty(), "{name} is set but empty");
        Ok(Some(value))
    };

    let endpoint = get(ENDPOINT)?;
    let token = get(TOKEN)?;
    let token_file = get(TOKEN_FILE)?;
    let name = get(SERVER)?;

    let Some(endpoint) = endpoint else {
        for (var, value) in [(TOKEN, &token), (TOKEN_FILE, &token_file), (SERVER, &name)] {
            ensure!(value.is_none(), "{var} is set but {ENDPOINT} is not");
        }
        return Ok(None);
    };

    let token = match (token, token_file) {
        (Some(_), Some(_)) => bail!("{TOKEN} and {TOKEN_FILE} are both set; set only one"),
        (Some(token), None) => Some(ServerTokenConfig::Raw { token }),
        (None, Some(token_file)) => Some(ServerTokenConfig::File { token_file }),
        (None, None) => None,
    };

    let name = name
        .as_deref()
        .unwrap_or(DEFAULT_NAME)
        .parse()
        .with_context(|| format!("Invalid {SERVER}"))?;

    Ok(Some((name, ServerConfig { endpoint, token })))
}
