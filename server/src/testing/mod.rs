//! In-process test harness for the server.
//!
//! [`TestServer`] builds the real application state and router from a TOML
//! configuration, with no config file and no environment variables, runs all
//! migrations, and serves requests either in-process or over TCP.
//!
//! Invariants that tests must respect:
//!
//! - Every request needs a `Host` header, or the middlewares reject it with
//!   400. [`TestServer::req`] sets one; [`TestServer::req_raw`] does not.
//! - Tokens are signed with HS256 by default. RS256 and ML-DSA-44 are
//!   available through [`Signing`], but RSA operations are slow in debug
//!   builds, so use RS256 only in tests that are about RS256.
//! - The default database is a private in-memory SQLite database that lives
//!   as long as the [`TestServer`]. Pass [`TestServer::state`] to entry points
//!   such as `gc::run_garbage_collection_once`. Code that opens its own
//!   connection from a [`Config`] would see a different, empty database: use
//!   [`TestServerBuilder::file_db`] for that.
//! - The token revocation list is loaded once, when the server is built, and
//!   never refreshed. A test that changes revocations must call
//!   [`TestServer::refresh_revocations`] before sending requests. The server
//!   treats every token as anonymous once the list has not been confirmed
//!   current for longer than
//!   `access::revocation::MAX_STALENESS`, so a test must finish sooner.
//! - Some cleanup (NAR and chunk `holders_count` decrements, aborted-upload
//!   cleanup) runs in detached tasks after a response is sent. Use
//!   [`TestServer::wait_holders_zero`] or [`eventually`] before asserting on
//!   it.

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::header::HOST;
use axum::http::{Method, Response, request::Builder as RequestBuilder};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectOptions, Database, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter,
};
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use toml::{Table, Value};
use uuid::Uuid;

use crate::access::{
    Algorithm, CachePermission, JWTClaims, MACLike, RS256KeyPair, SigningKey, Token, UnixTimeStamp,
    VerifyingKey, decode_secret_base64,
};
use crate::cache_keyring::CacheKeyring;
use crate::config::{Config, JWTSigningConfig};
use crate::database::entity::Json as DbJson;
use crate::database::entity::cache::{self, Entity as Cache};
use crate::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::database::entity::chunkref;
use crate::database::entity::nar::{self, Entity as Nar, NarState};
use crate::database::entity::object;
use crate::database::migration::{Migrator, MigratorTrait};
use crate::database::revocation::{self, Revocation, RevocationTarget};
use crate::error::ServerResult;
use crate::storage::{LocalRemoteFile, RemoteFile};
use crate::{State, StateInner, build_router};
use attic::cache::CacheNamePattern;
use attic::hash::Hash;
use attic::signing::NixKeypair;

/// Base64-encoded HS256 secret used by [`Signing::Hs256`].
pub const HS256_SECRET_BASE64: &str = "dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQ=";

/// A 2048-bit RSA private key (PKCS#1 PEM) for RS256 tests.
///
/// Test data only; it protects nothing.
pub const RS256_PRIVATE_KEY_PEM: &str = include_str!("rs256-private.pem");

/// The base64-encoded seed (private key) of an ML-DSA-44 key, for ML-DSA-44 tests.
///
/// Test data only; it protects nothing.
pub const ML_DSA_44_SEED_BASE64: &str =
    include_str!("../../../token/src/test-keys/ml-dsa-44.seed.b64");

/// The `Host` header that [`TestServer::req`] sends.
pub const TEST_HOST: &str = "localhost";

/// The `database.acquire-timeout` of every test server configuration,
/// instead of the 30 s default.
///
/// SeaORM gives an SQLite pool a single connection, and opening it (WAL
/// setup and the pragmas in `connect_database`) needs CPU and disk time. On
/// a heavily loaded machine that can take longer than 30 s, and the test
/// then fails with "pool timed out while waiting for an open connection".
pub const TEST_DATABASE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(300);

/// How long tests let SQLite wait for a lock, instead of the server's 5 s,
/// for the same reason. `connect_database` applies it in the crate's own
/// tests.
pub const TEST_DATABASE_BUSY_TIMEOUT: Duration = Duration::from_secs(60);

/// Opens a connection to the database at `url`, outside any server, with
/// [`TEST_DATABASE_ACQUIRE_TIMEOUT`].
pub async fn connect_test_database(url: &str) -> DatabaseConnection {
    let mut options = ConnectOptions::new(url);
    options.acquire_timeout(TEST_DATABASE_ACQUIRE_TIMEOUT);
    Database::connect(options)
        .await
        .expect("failed to connect to the test database")
}

/// The base configuration. [`TestServerBuilder::config`] overlays onto it.
const BASE_CONFIG: &str = r#"
[database]
url = "sqlite::memory:"

[storage]
type = "local"
path = "/placeholder"

[chunking]
nar-size-threshold = 65536
min-size = 1024
avg-size = 4096
max-size = 16384
"#;

static RS256_KEYPAIR: LazyLock<RS256KeyPair> = LazyLock::new(|| {
    RS256KeyPair::from_pem(RS256_PRIVATE_KEY_PEM).expect("test RSA key must parse")
});

/// Returns the keypair of [`RS256_PRIVATE_KEY_PEM`], parsed once per process.
pub fn rs256_keypair() -> &'static RS256KeyPair {
    &RS256_KEYPAIR
}

/// Returns the signing key of [`ML_DSA_44_SEED_BASE64`], with its key ID.
pub fn ml_dsa_44_signing_key() -> SigningKey {
    decode_secret_base64(Algorithm::MlDsa44, ML_DSA_44_SEED_BASE64)
        .expect("test ML-DSA-44 seed must decode")
}

/// How the server signs and verifies JWTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signing {
    /// HS256 with [`HS256_SECRET_BASE64`].
    Hs256,

    /// RS256 with [`RS256_PRIVATE_KEY_PEM`], signing and verifying.
    Rs256,

    /// RS256 verification only, with the public half of [`RS256_PRIVATE_KEY_PEM`].
    ///
    /// [`TestServer::token`] still works: it signs with the private key.
    Rs256VerifyOnly,

    /// ML-DSA-44 with [`ML_DSA_44_SEED_BASE64`], signing and verifying.
    MlDsa44,

    /// ML-DSA-44 verification only, with the public key of
    /// [`ML_DSA_44_SEED_BASE64`].
    ///
    /// [`TestServer::token`] still works: it signs with the seed.
    MlDsa44VerifyOnly,
}

/// Builder for a [`TestServer`].
#[derive(Debug)]
pub struct TestServerBuilder {
    overlay: String,
    signing: Signing,
    file_db: bool,
    load_revocations: bool,
}

impl TestServerBuilder {
    /// Overlays TOML onto the base configuration.
    ///
    /// Tables are merged recursively; any other value in the overlay replaces
    /// the base value. Top-level keys such as `allowed-hosts` must come before
    /// the first table header, as in any TOML document. `[jwt.signing]` must not
    /// be set here (use [`Self::signing`]), and `database.url` and
    /// `storage.path` are always replaced by the harness.
    ///
    /// [`Self::build`] panics if the overlay is not valid TOML or contains a key
    /// the server doesn't recognise, which it would otherwise silently ignore.
    pub fn config(mut self, toml: &str) -> Self {
        self.overlay = toml.to_string();
        self
    }

    /// Selects how JWTs are signed. The default is [`Signing::Hs256`].
    pub fn signing(mut self, signing: Signing) -> Self {
        self.signing = signing;
        self
    }

    /// Uses an SQLite database file in the server's temporary directory instead
    /// of an in-memory database, so that code opening its own connection from
    /// [`TestServer::config`] sees the same data.
    pub fn file_db(mut self) -> Self {
        self.file_db = true;
        self
    }

    /// Leaves the token revocation list unloaded, as on a server whose
    /// startup load failed. Every token is then treated as anonymous until
    /// [`TestServer::refresh_revocations`] succeeds.
    pub fn without_revocation_list(mut self) -> Self {
        self.load_revocations = false;
        self
    }

    /// Builds the server, runs all migrations and, unless
    /// [`Self::without_revocation_list`] was called, loads the token
    /// revocation list once.
    ///
    /// Panics on any configuration, database or storage error.
    pub async fn build(self) -> TestServer {
        let dir = tempfile::tempdir().expect("failed to create temporary directory");
        let storage_path = dir.path().join("storage");
        let database_url = if self.file_db {
            format!(
                "sqlite://{}?mode=rwc",
                dir.path().join("server.db").display()
            )
        } else {
            "sqlite::memory:".to_string()
        };

        let mut table: Table = toml::from_str(BASE_CONFIG).unwrap();
        let overlay: Table = toml::from_str(&self.overlay).expect("invalid TOML overlay");
        assert!(
            overlay
                .get("jwt")
                .and_then(|jwt| jwt.get("signing"))
                .is_none(),
            "set JWT signing with TestServerBuilder::signing, not in the TOML overlay"
        );
        merge_toml(&mut table, overlay);
        set_toml(&mut table, &["database", "url"], database_url);
        set_toml(
            &mut table,
            &["storage", "path"],
            storage_path.display().to_string(),
        );
        set_toml(
            &mut table,
            &["jwt", "signing", "token-hs256-secret-base64"],
            HS256_SECRET_BASE64.to_string(),
        );

        let mut config: Config = Value::Table(table)
            .try_into()
            .expect("invalid test server configuration");
        config.database.acquire_timeout = TEST_DATABASE_ACQUIRE_TIMEOUT;
        let unknown = config.unknown_keys();
        assert!(
            unknown.is_empty(),
            "unknown keys in the test server configuration: {unknown:?}"
        );
        let signing_config = match self.signing {
            Signing::Hs256 => None,
            Signing::Rs256 => Some(JWTSigningConfig::SignAndVerify(SigningKey::Rs256(
                Box::new(rs256_keypair().clone()),
            ))),
            Signing::Rs256VerifyOnly => Some(JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(
                rs256_keypair().public_key(),
            ))),
            Signing::MlDsa44 => Some(JWTSigningConfig::SignAndVerify(ml_dsa_44_signing_key())),
            Signing::MlDsa44VerifyOnly => Some(JWTSigningConfig::VerifyOnly(
                ml_dsa_44_signing_key().verifying_key(),
            )),
        };
        if let Some(signing_config) = signing_config {
            config.jwt.set_signing_config(signing_config);
        }

        let keyring = CacheKeyring::load(&config.cache_key_encryption, |_| None)
            .expect("invalid cache key encryption configuration");
        let state = StateInner::new(config, keyring.map(Arc::new)).await;
        let db = state.database().await.expect("failed to open database");
        Migrator::up(db, None).await.expect("migrations failed");
        if self.load_revocations {
            state
                .refresh_revocations()
                .await
                .expect("failed to load the revocation list");
        }
        state.storage().await.expect("failed to open storage");
        let router = build_router(state.clone());

        TestServer {
            state,
            router,
            signing: self.signing,
            storage_path,
            _dir: dir,
        }
    }
}

/// A fully-migrated server with local storage in a temporary directory.
///
/// Dropping it deletes the storage directory and the database.
pub struct TestServer {
    state: State,
    router: Router,
    signing: Signing,
    storage_path: PathBuf,
    _dir: TempDir,
}

impl TestServer {
    /// Builds a server with the base configuration.
    pub async fn new() -> Self {
        Self::builder().build().await
    }

    /// Builds a server with `toml` overlaid onto the base configuration.
    ///
    /// See [`TestServerBuilder::config`].
    pub async fn with_config(toml: &str) -> Self {
        Self::builder().config(toml).build().await
    }

    /// Returns a builder for a customised server.
    pub fn builder() -> TestServerBuilder {
        TestServerBuilder {
            overlay: String::new(),
            signing: Signing::Hs256,
            file_db: false,
            load_revocations: true,
        }
    }

    /// Returns the effective configuration.
    pub fn config(&self) -> &Config {
        &self.state.config
    }

    /// Returns the server state.
    pub fn state(&self) -> &Arc<StateInner> {
        &self.state
    }

    /// Returns the database connection that the server uses.
    pub fn db(&self) -> &DatabaseConnection {
        self.state
            .database
            .get()
            .expect("database is opened by the builder")
    }

    /// Returns the local storage directory.
    pub fn storage_path(&self) -> &Path {
        &self.storage_path
    }

    /// Returns a clone of the router, e.g. to drive concurrent requests.
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves the router on 127.0.0.1 with an OS-assigned port.
    ///
    /// Returns the base URL, with a trailing slash. The server runs until the
    /// test's runtime shuts down.
    pub async fn spawn_tcp(&self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind 127.0.0.1:0");
        let addr = listener.local_addr().unwrap();
        let router = self.router.clone();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{addr}/")
    }

    /// Mints a token for subject `tester`, valid for one hour, granting the
    /// permissions set by `perms` on caches matching `pattern`.
    ///
    /// The token carries the configured bound issuer and audiences, if any, so
    /// the server accepts it.
    pub fn token(&self, pattern: &str, perms: impl FnOnce(&mut CachePermission)) -> String {
        let jwt = &self.config().jwt;
        self.token_with(
            TokenSpec {
                issuer: jwt.token_bound_issuer.clone(),
                audiences: jwt.token_bound_audiences.clone(),
                ..TokenSpec::default()
            }
            .grant(pattern, perms),
        )
    }

    /// Mints a token granting every permission on every cache.
    pub fn admin_token(&self) -> String {
        self.token("*", |p| {
            p.pull = true;
            p.push = true;
            p.delete = true;
            p.create_cache = true;
            p.configure_cache = true;
            p.configure_cache_retention = true;
            p.destroy_cache = true;
        })
    }

    /// Mints a token exactly as described by `spec`, signed with the server's
    /// key (with the private key for [`Signing::Rs256VerifyOnly`] and
    /// [`Signing::MlDsa44VerifyOnly`]).
    ///
    /// Its `iat` and `nbf` claims are the current time, or
    /// [`TokenSpec::not_before`] if set. A token with `not_before` set can
    /// only be minted on an HS256 server; see [`Self::sign_claims`].
    pub fn token_with(&self, spec: TokenSpec) -> String {
        if spec.not_before.is_some() {
            return self.sign_claims(self.claims(spec));
        }

        let token = spec_token(&spec);

        let signer = match self.signing {
            Signing::Rs256VerifyOnly => SigningKey::Rs256(Box::new(rs256_keypair().clone())),
            Signing::MlDsa44VerifyOnly => ml_dsa_44_signing_key(),
            _ => self
                .config()
                .jwt
                .signing_config()
                .signer()
                .expect("the signing config cannot sign")
                .clone(),
        };

        token
            .encode(&signer, &spec.issuer, &spec.audiences)
            .expect("failed to encode token")
    }

    /// Returns the claims of the token that [`Self::token_with`] mints for
    /// `spec`, for a test to edit and sign with [`Self::sign_claims`].
    pub fn claims(&self, spec: TokenSpec) -> JWTClaims<serde_json::Value> {
        let token = spec_token(&spec);
        let claims = serde_json::to_value(token.opaque_claims()).unwrap();
        let mut claims: JWTClaims<serde_json::Value> =
            serde_json::from_value(claims).expect("token claims must round-trip through JSON");

        if let Some(issuer) = spec.issuer {
            claims = claims.with_issuer(issuer);
        }
        if let Some(audiences) = spec.audiences {
            claims = claims.with_audiences(audiences);
        }
        if let Some(not_before) = spec.not_before {
            let not_before = UnixTimeStamp::from_secs(
                not_before
                    .timestamp()
                    .try_into()
                    .expect("not_before is before the epoch"),
            );
            claims.issued_at = Some(not_before);
            claims.invalid_before = Some(not_before);
        }
        claims
    }

    /// Signs arbitrary claims with the server's HS256 key.
    ///
    /// Panics unless the server uses [`Signing::Hs256`].
    pub fn sign_claims(&self, claims: JWTClaims<serde_json::Value>) -> String {
        let Some(SigningKey::Hs256(key)) = self.config().jwt.signing_config().signer() else {
            panic!("sign_claims supports only HS256 servers");
        };
        key.authenticate(claims).expect("failed to sign claims")
    }

    /// Records a revocation as `atticusadm revoke-token` does, without
    /// waiting for the cutoff second to begin.
    ///
    /// The server applies it only after [`Self::refresh_revocations`].
    pub async fn revoke(&self, revocation: Revocation) {
        revocation::revoke(self.db(), &revocation, None, Utc::now())
            .await
            .expect("failed to record the revocation");
    }

    /// Deletes a revocation as `atticusadm unrevoke-token` does.
    ///
    /// Returns whether the target was revoked. The server applies it only
    /// after [`Self::refresh_revocations`].
    pub async fn unrevoke(&self, target: RevocationTarget) -> bool {
        revocation::unrevoke(self.db(), &target)
            .await
            .expect("failed to delete the revocation")
    }

    /// Refreshes the server's token revocation list now, as its background
    /// task does.
    pub async fn refresh_revocations(&self) -> ServerResult<()> {
        self.refresh_revocations_at(Instant::now()).await
    }

    /// Refreshes the server's token revocation list as if the time were `at`.
    ///
    /// Requests check the list at the real current time, so an `at` more than
    /// `access::revocation::MAX_STALENESS` in the past leaves the list stale.
    pub async fn refresh_revocations_at(&self, at: Instant) -> ServerResult<()> {
        self.state.revocations.refresh(self.db(), at).await
    }

    /// Starts a request to `uri` with `Host: localhost` and, if given, a bearer
    /// token.
    pub fn req(method: Method, uri: &str, token: Option<&str>) -> RequestBuilder {
        Self::req_raw(method, uri, token).header(HOST, TEST_HOST)
    }

    /// Like [`Self::req`], but without a `Host` header.
    pub fn req_raw(method: Method, uri: &str, token: Option<&str>) -> RequestBuilder {
        let builder = axum::http::Request::builder().method(method).uri(uri);
        match token {
            Some(token) => builder.header("Authorization", format!("Bearer {token}")),
            None => builder,
        }
    }

    /// Sends a request through the router in-process.
    #[cfg(test)]
    pub async fn send(&self, req: axum::http::Request<Body>) -> Response<Body> {
        use tower::ServiceExt;

        self.router
            .clone()
            .oneshot(req)
            .await
            .expect("the router is infallible")
    }

    /// Sends `GET uri` with an empty body.
    #[cfg(test)]
    pub async fn get(&self, uri: &str, token: Option<&str>) -> Response<Body> {
        self.send(
            Self::req(Method::GET, uri, token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    /// Creates a cache through the API with a generated keypair,
    /// `/nix/store` as store dir and priority 41.
    ///
    /// Panics unless the server answers 200.
    #[cfg(test)]
    pub async fn create_cache(&self, name: &str, is_public: bool) {
        use attic::api::v1::cache_config::{CreateCacheRequest, KeypairConfig};

        let body = serde_json::to_vec(&CreateCacheRequest {
            keypair: KeypairConfig::Generate,
            is_public,
            store_dir: "/nix/store".to_string(),
            priority: 41,
            upstream_cache_key_names: vec![],
        })
        .unwrap();
        let req = Self::req(
            Method::POST,
            &format!("/_api/v1/cache-config/{name}"),
            Some(&self.admin_token()),
        )
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap();

        let res = self.send(req).await;
        let status = res.status();
        assert_eq!(status, 200, "create_cache: {}", body_string(res).await);
    }

    /// Uploads `nar` as `/nix/store/<store_path_hash>-test` to `cache` with an
    /// admin token, sending the upload info in the `X-Attic-Nar-Info` header.
    ///
    /// Panics unless the server answers 200.
    #[cfg(test)]
    pub async fn upload(
        &self,
        cache: &str,
        nar: &[u8],
        store_path_hash: &str,
    ) -> attic::api::v1::upload_path::UploadPathResult {
        use attic::api::v1::upload_path::ATTIC_NAR_INFO;

        let info = serde_json::to_string(&fake_nar_info(cache, nar, store_path_hash)).unwrap();
        let req = Self::req(
            Method::PUT,
            "/_api/v1/upload-path",
            Some(&self.admin_token()),
        )
        .header(ATTIC_NAR_INFO, info)
        .body(Body::from(nar.to_vec()))
        .unwrap();

        let res = self.send(req).await;
        let status = res.status();
        if status != 200 {
            panic!("upload: {status}: {}", body_string(res).await);
        }
        body_json(res).await
    }

    /// Waits until every `nar` and `chunk` row has `holders_count == 0`.
    pub async fn wait_holders_zero(&self) {
        let db = self.db();
        eventually("all holders_count to drop to zero", || async move {
            let nars = Nar::find()
                .filter(nar::Column::HoldersCount.ne(0))
                .count(db)
                .await
                .unwrap();
            let chunks = Chunk::find()
                .filter(chunk::Column::HoldersCount.ne(0))
                .count(db)
                .await
                .unwrap();
            nars == 0 && chunks == 0
        })
        .await;
    }

    /// Inserts a cache row named `name`, then applies `f` before insertion.
    ///
    /// Defaults: private, generated keypair, `/nix/store`, priority 41, no
    /// upstream keys, created now, not deleted, no retention period.
    pub async fn seed_cache(
        &self,
        name: &str,
        f: impl FnOnce(&mut cache::ActiveModel),
    ) -> cache::Model {
        let keypair = NixKeypair::generate(name).expect("invalid cache name");
        let mut model = cache::ActiveModel {
            name: Set(name.to_string()),
            keypair: Set(keypair.export_keypair()),
            is_public: Set(false),
            store_dir: Set("/nix/store".to_string()),
            priority: Set(41),
            upstream_cache_key_names: Set(DbJson(vec![])),
            created_at: Set(Utc::now()),
            deleted_at: Set(None),
            retention_period: Set(None),
            ..Default::default()
        };
        f(&mut model);
        model.insert(self.db()).await.expect("failed to seed cache")
    }

    /// Inserts a NAR row, then applies `f` before insertion.
    ///
    /// Defaults: `Valid`, a unique `sha256:` hash, size 0, compression
    /// `none`, one chunk, `holders_count` 0, created now.
    pub async fn seed_nar(&self, f: impl FnOnce(&mut nar::ActiveModel)) -> nar::Model {
        let mut model = nar::ActiveModel {
            state: Set(NarState::Valid),
            nar_hash: Set(unique_hash()),
            nar_size: Set(0),
            compression: Set("none".to_string()),
            num_chunks: Set(1),
            holders_count: Set(0),
            created_at: Set(Utc::now()),
            ..Default::default()
        };
        f(&mut model);
        model.insert(self.db()).await.expect("failed to seed nar")
    }

    /// Inserts a chunk row, then applies `f` before insertion.
    ///
    /// Defaults: `Valid`, a unique `sha256:` hash, size 0, no file hash or
    /// size, compression `none`, a local remote file with a unique name (not
    /// created on disk; see [`Self::put_storage_file`]), `holders_count` 0,
    /// created now. If `f` changes `remote_file`, it must set `remote_file_id`
    /// to match.
    pub async fn seed_chunk(&self, f: impl FnOnce(&mut chunk::ActiveModel)) -> chunk::Model {
        let remote_file = RemoteFile::Local(LocalRemoteFile {
            name: format!("seed-{}", Uuid::new_v4()),
        });
        let mut model = chunk::ActiveModel {
            state: Set(ChunkState::Valid),
            chunk_hash: Set(unique_hash()),
            chunk_size: Set(0),
            file_hash: Set(None),
            file_size: Set(None),
            compression: Set("none".to_string()),
            remote_file_id: Set(remote_file.remote_file_id()),
            remote_file: Set(DbJson(remote_file)),
            holders_count: Set(0),
            created_at: Set(Utc::now()),
            ..Default::default()
        };
        f(&mut model);
        model.insert(self.db()).await.expect("failed to seed chunk")
    }

    /// Returns the `created_at` of NAR `id`, which must exist.
    pub async fn nar_created_at(&self, id: i64) -> DateTime<Utc> {
        Nar::find_by_id(id)
            .one(self.db())
            .await
            .unwrap()
            .expect("no such NAR")
            .created_at
    }

    /// Returns the `created_at` of chunk `id`, which must exist.
    pub async fn chunk_created_at(&self, id: i64) -> DateTime<Utc> {
        Chunk::find_by_id(id)
            .one(self.db())
            .await
            .unwrap()
            .expect("no such chunk")
            .created_at
    }

    /// Inserts a chunkref linking chunk `chunk_id` (or a missing chunk, if
    /// `None`) to NAR `nar_id` at position `seq`.
    pub async fn seed_chunkref(
        &self,
        nar_id: i64,
        seq: i32,
        chunk_id: Option<i64>,
    ) -> chunkref::Model {
        chunkref::ActiveModel {
            nar_id: Set(nar_id),
            seq: Set(seq),
            chunk_id: Set(chunk_id),
            ..Default::default()
        }
        .insert(self.db())
        .await
        .expect("failed to seed chunkref")
    }

    /// Inserts an object for `/nix/store/<store_path_hash>-test` in cache
    /// `cache_id` backed by NAR `nar_id`, then applies `f` before insertion.
    ///
    /// Defaults: no references, system, deriver, signatures or CA; created
    /// now; never accessed; no creator.
    pub async fn seed_object(
        &self,
        cache_id: i64,
        nar_id: i64,
        store_path_hash: &str,
        f: impl FnOnce(&mut object::ActiveModel),
    ) -> object::Model {
        let mut model = object::ActiveModel {
            cache_id: Set(cache_id),
            nar_id: Set(nar_id),
            store_path_hash: Set(store_path_hash.to_string()),
            store_path: Set(format!("/nix/store/{store_path_hash}-test")),
            references: Set(DbJson(vec![])),
            system: Set(None),
            deriver: Set(None),
            sigs: Set(DbJson(vec![])),
            ca: Set(None),
            created_at: Set(Utc::now()),
            last_accessed_at: Set(None),
            created_by: Set(None),
            ..Default::default()
        };
        f(&mut model);
        model
            .insert(self.db())
            .await
            .expect("failed to seed object")
    }

    /// Writes `contents` to the storage backend as file `name`, using the
    /// backend's on-disk layout, and returns its reference.
    pub async fn put_storage_file(&self, name: &str, contents: &[u8]) -> RemoteFile {
        use crate::storage::StorageBackend;

        let storage = self.state.storage().await.expect("storage is open");
        let mut reader = contents;
        storage
            .upload_file(name.to_string(), &mut reader)
            .await
            .expect("failed to write storage file")
    }

    /// Returns the names of all regular files in storage, except the layout
    /// `VERSION` file, sorted.
    pub fn storage_files(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if entry.file_name() != "VERSION" {
                    out.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }

        let mut files = Vec::new();
        walk(&self.storage_path, &mut files);
        files.sort();
        files
    }

    /// Finds a cache row by name, including soft-deleted caches.
    pub async fn find_cache(&self, name: &str) -> Option<cache::Model> {
        Cache::find()
            .filter(cache::Column::Name.eq(name))
            .one(self.db())
            .await
            .unwrap()
    }
}

/// Describes a token for [`TestServer::token_with`].
#[derive(Debug, Clone)]
pub struct TokenSpec {
    /// The `sub` claim.
    pub sub: String,

    /// The `exp` claim.
    pub expires_at: DateTime<Utc>,

    /// The `iss` claim, if any.
    pub issuer: Option<String>,

    /// The `aud` claim, if any.
    pub audiences: Option<HashSet<String>>,

    /// Permissions per cache name pattern, in order.
    pub permissions: Vec<(String, CachePermission)>,

    /// The `iat` and `nbf` claims, if not the current time.
    pub not_before: Option<DateTime<Utc>>,
}

impl Default for TokenSpec {
    /// Subject `tester`, expiring in one hour, no issuer, audiences or
    /// permissions, issued now.
    fn default() -> Self {
        Self {
            sub: "tester".to_string(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            issuer: None,
            audiences: None,
            permissions: vec![],
            not_before: None,
        }
    }
}

impl TokenSpec {
    /// Adds the permissions set by `perms` on caches matching `pattern`.
    pub fn grant(mut self, pattern: &str, perms: impl FnOnce(&mut CachePermission)) -> Self {
        let mut permission = CachePermission::default();
        perms(&mut permission);
        self.permissions.push((pattern.to_string(), permission));
        self
    }
}

/// Builds upload info for `nar` as `/nix/store/<store_path_hash>-test` in
/// `cache`, with the correct NAR hash and size and no references.
///
/// Panics if `cache` or `store_path_hash` is invalid.
pub fn fake_nar_info(
    cache: &str,
    nar: &[u8],
    store_path_hash: &str,
) -> attic::api::v1::upload_path::UploadPathNarInfo {
    use attic::cache::CacheName;
    use attic::nix_store::StorePathHash;

    attic::api::v1::upload_path::UploadPathNarInfo {
        cache: CacheName::new(cache.to_string()).expect("invalid cache name"),
        store_path_hash: StorePathHash::new(store_path_hash.to_string())
            .expect("invalid store path hash"),
        store_path: format!("/nix/store/{store_path_hash}-test"),
        references: vec![],
        system: None,
        deriver: None,
        sigs: vec![],
        ca: None,
        nar_hash: Hash::sha256_from_bytes(nar),
        nar_size: nar.len(),
    }
}

/// Polls `check` every 10 ms until it returns true.
///
/// Panics, naming `what`, if it is still false after 60 seconds. The bound
/// only matters when `check` never holds; on a loaded machine background work
/// can take several seconds, so a tight bound fails tests that would pass.
pub async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !check().await {
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Collects a response body.
pub async fn body_bytes(res: Response<Body>) -> bytes::Bytes {
    res.into_body()
        .collect()
        .await
        .expect("failed to read body")
        .to_bytes()
}

/// Collects a response body as UTF-8.
pub async fn body_string(res: Response<Body>) -> String {
    String::from_utf8(body_bytes(res).await.to_vec()).expect("body is not UTF-8")
}

/// Collects a response body and parses it as JSON.
pub async fn body_json<T: DeserializeOwned>(res: Response<Body>) -> T {
    let bytes = body_bytes(res).await;
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "body is not the expected JSON ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

/// Builds the token for `spec`, without its issuer, audiences or
/// `not_before`.
fn spec_token(spec: &TokenSpec) -> Token {
    let mut token = Token::new(spec.sub.clone(), &spec.expires_at);
    for (pattern, permission) in &spec.permissions {
        let pattern = CacheNamePattern::new(pattern.clone()).expect("invalid cache name pattern");
        *token.get_or_insert_permission_mut(pattern) = permission.clone();
    }
    token
}

fn unique_hash() -> String {
    Hash::sha256_from_bytes(Uuid::new_v4().as_bytes()).to_typed_base16()
}

fn merge_toml(base: &mut Table, overlay: Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(Value::Table(base)), Value::Table(overlay)) => merge_toml(base, overlay),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

fn set_toml(table: &mut Table, path: &[&str], value: String) {
    let (last, parents) = path.split_last().unwrap();
    let mut table = table;
    for key in parents {
        table = table
            .entry(key.to_string())
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .expect("config key is not a table");
    }
    table.insert(last.to_string(), Value::String(value));
}

#[cfg(test)]
mod tests;
