#![deny(
    asm_sub_register,
    deprecated,
    missing_abi,
    unsafe_code,
    unused_macros,
    unused_must_use,
    unused_unsafe
)]
#![deny(clippy::from_over_into, clippy::needless_question_mark)]
#![cfg_attr(
    not(debug_assertions),
    deny(unused_imports, unused_mut, unused_variables,)
)]

pub mod access;
mod api;
pub mod cache_keyring;
mod compression;
pub mod config;
pub mod database;
pub mod error;
pub mod gc;
pub mod log_format;
mod middleware;
mod narinfo;
pub mod nix_manifest;
pub mod oobe;
mod storage;
pub mod telemetry;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::{
    Router,
    extract::Extension,
    http::{Uri, uri::Scheme},
};
use sea_orm::sqlx::sqlite::{SqliteJournalMode, SqliteSynchronous};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, query::Statement};
use tokio::net::TcpListener;
use tokio::sync::OnceCell;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::TraceLayer;

use access::http::{AuthState, apply_auth};
use access::revocation::{REFRESH_INTERVAL, Revocations};
use attic::cache::CacheName;
use cache_keyring::CacheKeyring;
use config::{Config, DatabaseConfig, StorageConfig};
use database::migration::{Migrator, MigratorTrait};
use error::{ErrorKind, ServerError, ServerResult};
use middleware::{init_request_state, restrict_host, set_visibility_header};
use storage::{AzureBackend, GcsBackend, LocalBackend, S3Backend, StorageBackendImpl};

/// How long one refresh of the token revocation list may take.
const REVOCATION_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared handle to the global server state.
///
/// Clones share one database pool and one storage backend.
pub type State = Arc<StateInner>;
type RequestState = Arc<RequestStateInner>;

/// Global server state.
#[derive(Debug)]
pub struct StateInner {
    /// The Atticus Server configuration.
    config: Config,

    /// Handle to the database.
    database: OnceCell<DatabaseConnection>,

    /// Handle to the storage backend.
    storage: OnceCell<Arc<StorageBackendImpl>>,

    /// The cached token revocation list.
    revocations: Revocations,

    /// Keys that encrypt cache signing keypairs at rest.
    keyring: Option<Arc<CacheKeyring>>,
}

/// Request state.
#[derive(Debug)]
struct RequestStateInner {
    /// Auth state.
    auth: AuthState,

    /// The canonical API endpoint.
    api_endpoint: Option<String>,

    /// The canonical substituter endpoint.
    substituter_endpoint: Option<String>,

    /// The potentially-invalid Host header supplied by the client.
    host: String,

    /// Whether the client claims the connection is HTTPS or not.
    client_claims_https: bool,

    /// Whether the cache the client's interacting with is public.
    ///
    /// This is purely informational and used to add the `X-Attic-Cache-Visibility`.
    /// header in responses.
    public_cache: AtomicBool,
}

impl StateInner {
    /// Creates the server state for `config`.
    ///
    /// The database and the storage backend are opened on first use.
    pub async fn new(config: Config, keyring: Option<Arc<CacheKeyring>>) -> State {
        Arc::new(Self {
            config,
            database: OnceCell::new(),
            storage: OnceCell::new(),
            revocations: Revocations::default(),
            keyring,
        })
    }

    /// Returns the keyring for cache signing keypairs, if one is configured.
    fn keyring(&self) -> Option<&CacheKeyring> {
        self.keyring.as_deref()
    }

    /// Returns whether plaintext cache signing keypairs are rejected.
    fn require_encrypted(&self) -> bool {
        self.config.cache_key_encryption.require_encrypted
    }

    /// Returns a handle to the database.
    async fn database(&self) -> ServerResult<&DatabaseConnection> {
        self.database
            .get_or_try_init(|| connect_database(&self.config.database))
            .await
    }

    /// Returns a handle to the storage backend.
    async fn storage(&self) -> ServerResult<&Arc<StorageBackendImpl>> {
        self.storage
            .get_or_try_init(|| async {
                match &self.config.storage {
                    StorageConfig::Local(local_config) => {
                        let local = LocalBackend::new(local_config.clone()).await?;
                        Ok(Arc::new(local.into()))
                    }
                    StorageConfig::S3(s3_config) => {
                        let s3 = S3Backend::new(s3_config.clone()).await?;
                        Ok(Arc::new(s3.into()))
                    }
                    StorageConfig::Gcs(gcs_config) => {
                        let gcs = GcsBackend::new(gcs_config.clone()).await?;
                        Ok(Arc::new(gcs.into()))
                    }
                    StorageConfig::Azure(azure_config) => {
                        let azure = AzureBackend::new(azure_config.clone()).await?;
                        Ok(Arc::new(azure.into()))
                    }
                }
            })
            .await
    }

    /// Sends periodic heartbeat queries to the database.
    async fn run_db_heartbeat(&self) -> ServerResult<()> {
        let db = self.database().await?;
        let stmt =
            Statement::from_string(db.get_database_backend(), "SELECT 'heartbeat';".to_string());

        loop {
            let _ = db.execute_raw(stmt.clone()).await;
            time::sleep(Duration::from_secs(60)).await;
        }
    }

    /// Refreshes the cached token revocation list.
    async fn refresh_revocations(&self) -> ServerResult<()> {
        let db = self.database().await?;
        self.revocations.refresh(db, Instant::now()).await
    }

    /// Refreshes the cached token revocation list every [`REFRESH_INTERVAL`].
    async fn run_revocation_refresh(&self) {
        let mut interval =
            time::interval_at(time::Instant::now() + REFRESH_INTERVAL, REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

        loop {
            interval.tick().await;
            // Without a bound, one hung query would stop every later refresh.
            match time::timeout(REVOCATION_REFRESH_TIMEOUT, self.refresh_revocations()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!("Failed to refresh the token revocation list: {}", e)
                }
                Err(_) => tracing::warn!("Timed out refreshing the token revocation list"),
            }
        }
    }
}

impl RequestStateInner {
    /// Returns the base API endpoint for clients.
    ///
    /// The APIs encompass both the Atticus API and the Nix binary
    /// cache API.
    fn api_endpoint(&self) -> ServerResult<String> {
        if let Some(endpoint) = &self.api_endpoint {
            Ok(endpoint.to_owned())
        } else {
            // Naively synthesize from client's Host header
            // For convenience and shouldn't be used in production!
            let uri = Uri::builder()
                .scheme(if self.client_claims_https {
                    Scheme::HTTPS
                } else {
                    Scheme::HTTP
                })
                .authority(self.host.to_owned())
                .path_and_query("/")
                .build()
                .map_err(ServerError::request_error)?;

            Ok(uri.to_string())
        }
    }

    /// Returns the Nix binary cache endpoint for clients.
    ///
    /// The binary cache endpoint may live on another host than
    /// the canonical API endpoint.
    fn substituter_endpoint(&self, cache: CacheName) -> ServerResult<String> {
        if let Some(substituter_endpoint) = &self.substituter_endpoint {
            Ok(format!("{}{}", substituter_endpoint, cache.as_str()))
        } else {
            Ok(format!("{}{}", self.api_endpoint()?, cache.as_str()))
        }
    }

    /// Indicates whether the cache the client is interacting with is public.
    fn set_public_cache(&self, public: bool) {
        self.public_cache.store(public, Ordering::Relaxed);
    }
}

/// The fallback route.
#[axum_macros::debug_handler]
async fn fallback(_: Uri) -> ServerResult<()> {
    Err(ErrorKind::NotFound.into())
}

/// Builds the HTTP router, with all middlewares, for `state`.
fn build_router(state: State) -> Router {
    Router::new()
        .merge(api::get_router())
        .fallback(fallback)
        // middlewares
        .layer(axum::middleware::from_fn(apply_auth))
        .layer(axum::middleware::from_fn(set_visibility_header))
        .layer(axum::middleware::from_fn(init_request_state))
        .layer(axum::middleware::from_fn(restrict_host))
        .layer(Extension(state))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(telemetry::request_span)
                .on_response(telemetry::on_response),
        )
        .layer(CatchPanicLayer::new())
}

/// Runs the API server on `state` until shutdown is requested.
pub async fn run_api_server(
    cli_listen: Option<SocketAddr>,
    state: State,
    shutdown: CancellationToken,
) -> Result<()> {
    eprintln!("Starting API server...");

    cache_keyring::startup::check(&state).await.report()?;

    let listen = if let Some(cli_listen) = cli_listen {
        cli_listen
    } else {
        state.config.listen.to_owned()
    };

    let rest = build_router(state.clone());

    eprintln!("Listening on {:?}...", listen);

    let listener = TcpListener::bind(&listen).await?;

    // Loaded before serving, so that requests see an unloaded list only if
    // this load fails.
    match time::timeout(Duration::from_secs(10), state.refresh_revocations()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(
            "Failed to load the token revocation list, so every token is treated as anonymous until it loads. If the database has not been migrated, run `atticusd --mode db-migrations`. Error: {}",
            e
        ),
        Err(_) => tracing::error!(
            "Timed out loading the token revocation list, so every token is treated as anonymous until it loads"
        ),
    }

    let revocation_handle = {
        let state_clone = state.clone();
        tokio::spawn(async move { state_clone.run_revocation_refresh().await })
    };

    let server = axum::serve(listener, rest);

    let heartbeat_handle = if state.config.database.heartbeat {
        let state_clone = state.clone();
        Some(tokio::spawn(async move {
            let _ = state_clone.run_db_heartbeat().await;
        }))
    } else {
        None
    };

    let server_result = server
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;

    if let Some(handle) = heartbeat_handle {
        handle.abort();
        let _ = handle.await;
    }

    revocation_handle.abort();
    let _ = revocation_handle.await;

    server_result?;

    Ok(())
}

/// Connects to the configured database, with the pool size and acquire timeout of `config`.
///
/// On SQLite, every connection the pool opens gets the performance pragmas
/// and a 5 s busy timeout. A connection whose pragmas fail is not handed out.
pub async fn connect_database(config: &DatabaseConfig) -> ServerResult<DatabaseConnection> {
    let mut options = config.connect_options();

    #[cfg(not(test))]
    let busy_timeout = Duration::from_secs(5);
    #[cfg(test)]
    let busy_timeout = testing::TEST_DATABASE_BUSY_TIMEOUT;

    // See https://phiresky.github.io/blog/2020/sqlite-performance-tuning/
    options.map_sqlx_sqlite_opts(move |opts| {
        opts.journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .pragma("temp_store", "memory")
            .pragma("mmap_size", "30000000000")
            .busy_timeout(busy_timeout)
    });

    // The ping before handing out an idle connection is an await inside
    // `acquire`: a query cancelled there closes the pool's only SQLite
    // connection, and for `sqlite::memory:` that is the whole database.
    #[cfg(any(test, feature = "testing"))]
    options.map_sqlx_sqlite_pool_opts(|opts| opts.test_before_acquire(false));

    Database::connect(options)
        .await
        .map_err(ServerError::database_error)
}

/// Runs database migrations on the database of `state`.
///
/// The connection stays open, so `state` can be shared with the API server
/// and the garbage collector.
pub async fn run_migrations(state: &State) -> Result<()> {
    eprintln!("Running migrations...");

    let db = state.database().await?;
    Migrator::up(db, None).await?;

    Ok(())
}
