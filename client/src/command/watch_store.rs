use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use indicatif::MultiProgress;
use notify::{EventKind, RecursiveMode, Watcher};
use tokio::sync::mpsc;

use crate::api::ApiClient;
use crate::cache::CacheRef;
use crate::cli::Opts;
use crate::config::Config;
use crate::push::{PushConfig, PushSessionConfig, Pusher};
use crate::retry::RetrySettings;
use attic::nix_store::{NixStore, StorePath};

/// Watch the Nix Store for new paths and upload them to a binary cache.
#[derive(Debug, Parser)]
pub struct WatchStore {
    /// The cache to push to.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Push the new paths only and do not compute closures.
    #[clap(long, hide = true)]
    no_closure: bool,

    /// For derivations, include their outputs.
    #[clap(long)]
    include_outputs: bool,

    /// Include the derivers of every path in the closure.
    #[clap(long)]
    include_derivers: bool,

    /// Ignore the upstream cache filter.
    #[clap(long)]
    ignore_upstream_cache_filter: bool,

    /// The maximum number of parallel upload processes.
    #[clap(short = 'j', long, default_value = "5")]
    jobs: usize,

    #[clap(flatten)]
    retry: RetrySettings,

    /// Always send the upload info as part of the payload.
    #[clap(long, hide = true)]
    force_preamble: bool,
}

impl WatchStore {
    fn push_config(&self, config: &Config) -> PushConfig {
        PushConfig {
            num_workers: self.jobs,
            force_preamble: self.force_preamble,
            retry: self.retry.policy(config.push.as_ref()),
            // Later builds bring more paths, which deserve all their tries
            limit_tries: false,
        }
    }
}

/// Runs the command, loading the configuration with `load_config` once the
/// arguments have been validated.
pub async fn run(opts: Opts, load_config: impl FnOnce() -> Result<Config>) -> Result<()> {
    let sub = opts.command.as_watch_store().unwrap();
    if sub.jobs == 0 {
        return Err(anyhow!("The number of jobs cannot be 0"));
    }

    let config = load_config()?;

    let store = Arc::new(NixStore::connect()?);
    let store_dir = store.store_dir().to_owned();

    let (server_name, server, cache) = config.resolve_cache(&sub.cache)?;
    let mut api = ApiClient::from_server_config(server_name, server.clone())?;

    // Confirm remote cache validity, query cache config
    let cache_config = api.get_cache_config(cache).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint
        api.set_endpoint(api_endpoint)?;
    }

    let push_session_config = PushSessionConfig {
        no_closure: sub.no_closure,
        include_outputs: sub.include_outputs,
        include_derivers: sub.include_derivers,
        ignore_upstream_cache_filter: sub.ignore_upstream_cache_filter,
        // A removed lock file does not always mean a path became valid
        keep_going: true,
    };

    let mp = MultiProgress::new();
    let pusher = Pusher::new(
        store.clone(),
        api,
        cache.to_owned(),
        cache_config,
        mp,
        sub.push_config(&config),
    );
    pusher.check_access().await?;
    let session = pusher.into_push_session(push_session_config);
    let mut session_failure = session.failure_receiver();

    let (tx, mut rx) = mpsc::unbounded_channel();

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let _ = tx.send(res);
    })?;

    watcher.watch(&store_dir, RecursiveMode::NonRecursive)?;

    eprintln!(
        "👀 Pushing new store paths to \"{cache}\" on \"{server}\"",
        cache = cache.as_str(),
        server = server_name.as_str(),
    );

    // Created once, so that a Ctrl-C while an event is handled is not lost.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            res = rx.recv() => {
                let Some(res) = res else {
                    return Err(anyhow!("store watcher stopped unexpectedly"));
                };

                match res {
                    Ok(event) => {
                        // We watch the removals of lock files which signify
                        // store paths becoming valid
                        if let EventKind::Remove(_) = event.kind {
                            let paths = event
                                .paths
                                .iter()
                                .filter_map(|p| {
                                    let base = strip_lock_file(p)?;
                                    store.parse_store_path(base).ok()
                                })
                                .collect::<Vec<StorePath>>();

                            if !paths.is_empty() {
                                session
                                    .queue_many(paths)
                                    .context("failed to queue store paths for push session")?;
                            }
                        }
                    }
                    Err(e) => eprintln!("Error during watch: {:?}", e),
                }
            }
            changed = session_failure.changed() => {
                if changed.is_err() {
                    return Err(anyhow!("push session failure monitor stopped unexpectedly"));
                }

                if let Some(failure) = session_failure.borrow().as_ref() {
                    return Err(anyhow!("push session failed: {failure}"));
                }
            }
            _ = &mut ctrl_c => {
                let results = tokio::select! {
                    results = session.wait() => {
                        results.context("failed to shut down push session")?
                    }
                    _ = tokio::signal::ctrl_c() => {
                        return Err(anyhow!("interrupted before the queued uploads finished"));
                    }
                };
                results.into_result()?;
                return Ok(());
            }
        }
    }
}

fn strip_lock_file(p: &Path) -> Option<PathBuf> {
    p.to_str()
        .and_then(|p| p.strip_suffix(".lock"))
        .filter(|t| !t.ends_with(".drv") && !t.ends_with("-source"))
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests;
