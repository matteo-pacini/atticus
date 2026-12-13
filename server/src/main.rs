use std::env;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::spawn;
use tokio_util::sync::CancellationToken;
use tracing_error::ErrorLayer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use attic_server::cache_keyring::CacheKeyring;
use attic_server::log_format::LogFormat;
use attic_server::telemetry::Telemetry;
use attic_server::{StateInner, config};

/// Nix binary cache server.
#[derive(Debug, Parser)]
#[clap(name = "atticusd")]
#[clap(version, author = "Zhaofeng Li <hello@zhaofeng.li>")]
#[clap(propagate_version = true)]
struct Opts {
    /// Path to the config file.
    #[clap(short = 'f', long)]
    config: Option<PathBuf>,

    /// Socket address to listen on.
    ///
    /// This overrides `listen` in the config.
    #[clap(short = 'l', long)]
    listen: Option<SocketAddr>,

    /// Mode to run.
    #[clap(long, default_value = "monolithic")]
    mode: ServerMode,

    /// Whether to enable tokio-console.
    ///
    /// The console server will listen on its default port.
    #[clap(long)]
    tokio_console: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ServerMode {
    /// Run all components.
    Monolithic,

    /// Run the API server.
    ApiServer,

    /// Run the garbage collector periodically.
    GarbageCollector,

    /// Run the database migrations then exit.
    DbMigrations,

    /// Run garbage collection then exit.
    GarbageCollectorOnce,

    /// Check the configuration then exit.
    CheckConfig,
}

#[tokio::main]
async fn main() -> Result<()> {
    let opts = Opts::parse();

    let _telemetry = init_logging(opts.tokio_console)?;
    dump_version();

    let config = if opts.mode == ServerMode::CheckConfig {
        config::check_config(opts.config.as_deref()).await?
    } else {
        config::load_config(opts.config.as_deref(), opts.mode == ServerMode::Monolithic).await?
    };

    match opts.mode {
        ServerMode::Monolithic => {
            // One state, and so one database pool: on SQLite, separate pools
            // contend for the write lock on the same file.
            let keyring = CacheKeyring::load(&config.cache_key_encryption, |k| env::var_os(k))?;
            let state = StateInner::new(config, keyring.map(Arc::new)).await;
            attic_server::run_migrations(&state).await?;

            let shutdown = run_shutdown_handler();
            let gc_handle = spawn(attic_server::gc::run_garbage_collection(
                state.clone(),
                shutdown.clone(),
            ));

            let api_server =
                attic_server::run_api_server(opts.listen, state, shutdown.clone()).await;

            shutdown.cancel();
            let _ = gc_handle.await;

            api_server?;
        }
        ServerMode::ApiServer => {
            let shutdown = run_shutdown_handler();
            let keyring = CacheKeyring::load(&config.cache_key_encryption, |k| env::var_os(k))?;
            let state = StateInner::new(config, keyring.map(Arc::new)).await;
            attic_server::run_api_server(opts.listen, state, shutdown).await?;
        }
        ServerMode::GarbageCollector => {
            let shutdown = run_shutdown_handler();
            // Only the API server reads keypairs, so GC and migrations do
            // not need the cache key encryption key.
            let state = StateInner::new(config, None).await;
            attic_server::gc::run_garbage_collection(state, shutdown).await;
        }
        ServerMode::DbMigrations => {
            let state = StateInner::new(config, None).await;
            attic_server::run_migrations(&state).await?;
        }
        ServerMode::GarbageCollectorOnce => {
            let state = StateInner::new(config, None).await;
            attic_server::gc::run_garbage_collection_once(&state).await?;
        }
        ServerMode::CheckConfig => {
            // config is valid, let's just exit :)
        }
    }

    Ok(())
}

fn run_shutdown_handler() -> CancellationToken {
    async fn wait_for_signal(shutdown: CancellationToken) {
        let mut sigterm = signal(SignalKind::terminate()).expect("Could not listen for SIGTERM");
        let mut sigint = signal(SignalKind::interrupt()).expect("Could not listen for SIGINT");

        let signal_name = tokio::select! {
            _ = sigterm.recv() => "SIGTERM",
            _ = sigint.recv() => "SIGINT",
            _ = shutdown.cancelled() => {
                return;
            }
        };

        begin_shutdown(io::stderr(), signal_name, &shutdown);
    }

    let shutdown = CancellationToken::new();

    spawn({
        let shutdown = shutdown.clone();
        async move {
            wait_for_signal(shutdown).await;
        }
    });

    shutdown
}

/// Reports `signal_name` to `out` and cancels `shutdown`.
///
/// Write errors are ignored, so shutdown proceeds even when `out` is a closed
/// pipe.
fn begin_shutdown(mut out: impl Write, signal_name: &str, shutdown: &CancellationToken) {
    let _ = writeln!(out, "Received {signal_name}, exiting gracefully...");
    shutdown.cancel();
}

/// Sets up logging in the format `ATTICUS_LOG_FORMAT` selects, and trace
/// export if the `OTEL_*` environment asks for it.
///
/// Returns the trace export, which flushes when dropped.
fn init_logging(tokio_console: bool) -> Result<Option<Telemetry>> {
    let env_filter = EnvFilter::from_default_env();
    let fmt_layer = LogFormat::from_env()?
        .fmt_layer(std::io::stdout)
        .with_filter(env_filter);

    let error_layer = ErrorLayer::default();

    let console_layer = if tokio_console {
        let (layer, server) = console_subscriber::ConsoleLayer::new();
        spawn(server.serve());
        Some(layer)
    } else {
        None
    };

    let telemetry = Telemetry::from_env()?;
    let otel_layer = telemetry.as_ref().map(Telemetry::layer);

    tracing_subscriber::registry()
        .with(fmt_layer)
        .with(error_layer)
        .with(console_layer)
        .with(otel_layer)
        .init();

    if tokio_console {
        eprintln!("Note: tokio-console is enabled");
    }

    Ok(telemetry)
}

fn dump_version() {
    #[cfg(debug_assertions)]
    eprintln!("Atticus Server {} (debug)", env!("CARGO_PKG_VERSION"));

    #[cfg(not(debug_assertions))]
    eprintln!("Atticus Server {} (release)", env!("CARGO_PKG_VERSION"));
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipe;

    impl Write for BrokenPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn begin_shutdown_cancels_when_output_is_a_broken_pipe() {
        let shutdown = CancellationToken::new();

        begin_shutdown(BrokenPipe, "SIGTERM", &shutdown);

        assert!(shutdown.is_cancelled());
    }

    #[test]
    fn begin_shutdown_reports_the_signal() {
        let shutdown = CancellationToken::new();
        let mut out = Vec::new();

        begin_shutdown(&mut out, "SIGINT", &shutdown);

        assert_eq!(out, b"Received SIGINT, exiting gracefully...\n");
        assert!(shutdown.is_cancelled());
    }
}
