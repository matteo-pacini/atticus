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
mod middleware;
mod narinfo;
pub mod nix_manifest;
pub mod oobe;
mod storage;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use axum::{
    Router,
    extract::Extension,
    http::{Uri, uri::Scheme},
};
use sea_orm::{
    ConnectionTrait, Database, DatabaseConnection, DatabaseConnectionType, query::Statement,
};
use tokio::net::TcpListener;
use tokio::sync::OnceCell;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::TraceLayer;

use access::http::{AuthState, apply_auth};
use attic::cache::CacheName;
use cache_keyring::CacheKeyring;
use config::{Config, DatabaseConfig, StorageConfig};
use database::migration::{Migrator, MigratorTrait};
use error::{ErrorKind, ServerError, ServerResult};
use middleware::{init_request_state, restrict_host, set_visibility_header};
use storage::{LocalBackend, S3Backend, StorageBackendImpl};

type State = Arc<StateInner>;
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
    async fn new(config: Config, keyring: Option<Arc<CacheKeyring>>) -> State {
        Arc::new(Self {
            config,
            database: OnceCell::new(),
            storage: OnceCell::new(),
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
        .layer(TraceLayer::new_for_http())
        .layer(CatchPanicLayer::new())
}

/// Runs the API server until shutdown is requested.
pub async fn run_api_server(
    cli_listen: Option<SocketAddr>,
    config: Config,
    shutdown: CancellationToken,
) -> Result<()> {
    eprintln!("Starting API server...");

    let keyring = CacheKeyring::load(&config.cache_key_encryption, |k| std::env::var_os(k))?;
    let state = StateInner::new(config, keyring.map(Arc::new)).await;
    cache_keyring::startup::check(&state).await.report()?;

    let listen = if let Some(cli_listen) = cli_listen {
        cli_listen
    } else {
        state.config.listen.to_owned()
    };

    let rest = build_router(state.clone());

    eprintln!("Listening on {:?}...", listen);

    let listener = TcpListener::bind(&listen).await?;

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

    server_result?;

    Ok(())
}

/// Connects to the configured database.
///
/// On SQLite, this also applies performance pragmas to the connection.
pub async fn connect_database(config: &DatabaseConfig) -> ServerResult<DatabaseConnection> {
    let db = Database::connect(&config.url)
        .await
        .map_err(ServerError::database_error);
    if let Ok(db_conn) = &db
        && let DatabaseConnectionType::SqlxSqlitePoolConnection(conn) = &db_conn.inner
    {
        // execute some sqlite-specific performance optimizations
        // see https://phiresky.github.io/blog/2020/sqlite-performance-tuning/ for
        // more details
        // intentionally ignore errors from this: this is purely for performance,
        // not for correctness, so we can live without this
        _ = conn
            .execute_unprepared(
                "
            pragma journal_mode=WAL;
            pragma synchronous=normal;
            pragma temp_store=memory;
            pragma mmap_size = 30000000000;
            ",
            )
            .await;
    }

    db
}

/// Runs database migrations.
pub async fn run_migrations(config: Config) -> Result<()> {
    eprintln!("Running migrations...");

    let state = StateInner::new(config, None).await;
    let db = state.database().await?;
    Migrator::up(db, None).await?;
    db.close_by_ref().await?;

    Ok(())
}
