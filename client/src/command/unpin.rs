//! `atticus unpin`: remove a pin from a cache.

use anyhow::Result;
use clap::Parser;

use crate::cache::CacheRef;
use crate::cli::Opts;
use crate::command::pin::connect;
use crate::config::Config;
use attic::pin::PinName;

#[cfg(test)]
mod tests;

/// Remove a pin from a cache.
///
/// The paths that the pin kept become subject to garbage collection again,
/// unless another pin keeps them. Removing a pin that does not exist
/// succeeds.
///
/// You need the `delete` permission on the cache.
#[derive(Debug, Parser)]
pub struct Unpin {
    /// The cache to remove the pin from.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the pin to remove.
    name: PinName,
}

pub async fn run(opts: Opts, config: Config) -> Result<()> {
    let sub = opts.command.as_unpin().unwrap();

    let (server_name, cache_name, api) = connect(&config, &sub.cache).await?;
    api.delete_pin(cache_name, &sub.name).await?;

    eprintln!(
        "🗑️ Unpinned \"{}\" in \"{}\" on \"{}\"",
        sub.name,
        cache_name.as_str(),
        server_name.as_str()
    );

    Ok(())
}
