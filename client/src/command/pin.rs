//! `atticus pin`: pin a store path in a cache, or list the pins.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use clap::Parser;

use crate::api::ApiClient;
use crate::cache::{CacheName, CacheRef, ServerName};
use crate::cli::Opts;
use crate::config::Config;
use attic::nix_store::NixStore;
use attic::pin::PinName;

#[cfg(test)]
mod tests;

/// Pin a store path, so that garbage collection keeps it and its closure.
///
/// A pin is a name in a cache that points at one store path. Pinning keeps
/// the path, and every path in its closure that the cache holds at that
/// moment, from time-based garbage collection. Paths pushed after pinning
/// are not covered until the path is pinned again.
///
/// Pinning an existing name to the same path refreshes the closure. Pointing
/// it at another path replaces it.
///
/// You need the `push` permission on the cache to pin a path or list the
/// pins, and also the `delete` permission to point an existing pin at
/// another path.
#[derive(Debug, Parser)]
pub struct Pin {
    /// List the pins of the cache instead of pinning a path.
    #[clap(long)]
    list: bool,

    /// The cache to pin in.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the pin.
    ///
    /// It can contain ASCII letters, digits, `-` and `_`, must start with a
    /// letter or digit, and can be up to 50 characters long.
    #[clap(required_unless_present = "list", conflicts_with = "list")]
    name: Option<PinName>,

    /// The store path to pin, or a symlink to it such as `./result`.
    #[clap(required_unless_present = "list", conflicts_with = "list")]
    path: Option<PathBuf>,
}

pub async fn run(opts: Opts, config: Config) -> Result<()> {
    let sub = opts.command.as_pin().unwrap();

    match (&sub.name, &sub.path) {
        (Some(name), Some(path)) => pin_path(&config, &sub.cache, name, path).await,
        _ => list_pins(&config, &sub.cache).await,
    }
}

/// Returns an API client for a cache, using the API endpoint that the server
/// delegates to, if any.
pub(crate) async fn connect<'a>(
    config: &'a Config,
    cache: &'a CacheRef,
) -> Result<(&'a ServerName, &'a CacheName, ApiClient)> {
    let (server_name, server, cache_name) = config.resolve_cache(cache)?;
    let mut api = ApiClient::from_server_config(server_name, server.clone())?;

    let cache_config = api.get_cache_config(cache_name).await?;
    if let Some(api_endpoint) = &cache_config.api_endpoint {
        api.set_endpoint(api_endpoint)?;
    }

    Ok((server_name, cache_name, api))
}

async fn pin_path(config: &Config, cache: &CacheRef, name: &PinName, path: &Path) -> Result<()> {
    let store = NixStore::connect()?;
    let full_path = store.get_full_path(&store.follow_store_path(path)?);
    let store_path = full_path
        .to_str()
        .ok_or_else(|| anyhow!("The store path {full_path:?} is not valid UTF-8"))?;

    let (server_name, cache_name, api) = connect(config, cache).await?;
    api.create_pin(cache_name, name, store_path).await?;

    eprintln!(
        "📌 Pinned \"{}\" as \"{}\" in \"{}\" on \"{}\"",
        store_path,
        name,
        cache_name.as_str(),
        server_name.as_str()
    );

    Ok(())
}

async fn list_pins(config: &Config, cache: &CacheRef) -> Result<()> {
    let (_, cache_name, api) = connect(config, cache).await?;
    let pins = api.list_pins(cache_name).await?;

    for line in format_pins(&pins) {
        println!("{line}");
    }

    Ok(())
}

/// Formats pins as `name -> store path` lines, sorted by name, with the
/// names right-aligned so that the arrows line up.
fn format_pins(pins: &BTreeMap<PinName, String>) -> Vec<String> {
    let width = pins
        .keys()
        .map(|name| name.as_str().len())
        .max()
        .unwrap_or(0);

    pins.iter()
        .map(|(name, store_path)| format!("{:>width$} -> {store_path}", name.as_str()))
        .collect()
}
