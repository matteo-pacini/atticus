//! Server configuration.

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_compression::Level as CompressionLevel;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use sea_orm::ConnectOptions;
use serde::{Deserialize, de, de::IgnoredAny};
use url::{Position, Url};
use xdg::BaseDirectories;
use zeroize::Zeroizing;

use crate::access::strength::{KeyStrength, check_key_strength};
use crate::access::{
    HS256Key, RS256KeyPair, RS256PublicKey, SigningKey, VerifyingKey,
    decode_token_hs256_secret_base64, decode_token_rs256_pubkey_base64,
    decode_token_rs256_secret_base64,
};
use crate::cache_keyring::{RawKek, parse_kek};
use crate::database::postgres_tls::postgres_tls_warning;
use crate::narinfo::Compression as NixCompression;
use crate::storage::{AzureStorageConfig, GcsStorageConfig, LocalStorageConfig, S3StorageConfig};

/// Application prefix in XDG base directories.
///
/// This will be concatenated into `$XDG_CONFIG_HOME/atticus` and `$XDG_DATA_HOME/atticus`.
const XDG_PREFIX: &str = "atticus";

/// Deprecated application prefix in XDG base directories.
///
/// A configuration in `$XDG_CONFIG_HOME/attic` is still loaded if none exists under
/// [`XDG_PREFIX`].
const XDG_PREFIX_DEPRECATED: &str = "attic";

/// Name of the configuration file in the XDG configuration directory.
const XDG_CONFIG_FILE: &str = "server.toml";

/// Environment variable storing the Base64-encoded TOML configuration.
///
/// This is useful for deploying to certain application platforms like Fly.io
const ENV_CONFIG_BASE64: &str = "ATTICUS_SERVER_CONFIG_BASE64";

/// Deprecated name of [`ENV_CONFIG_BASE64`].
const ENV_CONFIG_BASE64_DEPRECATED: &str = "ATTIC_SERVER_CONFIG_BASE64";

/// Environment variable storing the base64-encoded HMAC secret (used for signing and verifying
/// received JWTs).
const ENV_TOKEN_HS256_SECRET_BASE64: &str = "ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64";

/// Deprecated name of [`ENV_TOKEN_HS256_SECRET_BASE64`].
const ENV_TOKEN_HS256_SECRET_BASE64_DEPRECATED: &str = "ATTIC_SERVER_TOKEN_HS256_SECRET_BASE64";

/// Environment variable storing the base64-encoded RSA PEM PKCS1 private key (used for signing and
/// verifying received JWTs).
const ENV_TOKEN_RS256_SECRET_BASE64: &str = "ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64";

/// Deprecated name of [`ENV_TOKEN_RS256_SECRET_BASE64`].
const ENV_TOKEN_RS256_SECRET_BASE64_DEPRECATED: &str = "ATTIC_SERVER_TOKEN_RS256_SECRET_BASE64";

/// Environment variable storing the base64-encoded RSA PEM PKCS1 public key (used for verifying
/// received JWTs only).
const ENV_TOKEN_RS256_PUBKEY_BASE64: &str = "ATTICUS_SERVER_TOKEN_RS256_PUBKEY_BASE64";

/// Deprecated name of [`ENV_TOKEN_RS256_PUBKEY_BASE64`].
const ENV_TOKEN_RS256_PUBKEY_BASE64_DEPRECATED: &str = "ATTIC_SERVER_TOKEN_RS256_PUBKEY_BASE64";

/// Environment variable storing the database connection string.
const ENV_DATABASE_URL: &str = "ATTICUS_SERVER_DATABASE_URL";

/// Deprecated name of [`ENV_DATABASE_URL`].
const ENV_DATABASE_URL_DEPRECATED: &str = "ATTIC_SERVER_DATABASE_URL";

/// Environment variable storing the base64-encoded current cache key encryption key.
pub(crate) const ENV_CACHE_KEK_BASE64: &str = "ATTICUS_SERVER_CACHE_KEK_BASE64";

/// Environment variable storing the path of a file holding the base64-encoded current cache
/// key encryption key.
pub(crate) const ENV_CACHE_KEK_FILE: &str = "ATTICUS_SERVER_CACHE_KEK_FILE";

/// Configuration keys, as paths of table names, whose values are secrets.
///
/// `database.url` is checked separately, as only a URL with a password is secret.
const SECRET_KEYS: &[&[&str]] = &[
    &["jwt", "signing", "token-rs256-secret-base64"],
    &["jwt", "signing", "token-hs256-secret-base64"],
    &["storage", "credentials", "secret_access_key"],
    &["cache-key-encryption", "kek-base64"],
];

/// Unrecognized keys of a configuration table, collected with `#[serde(flatten)]`.
///
/// The values are discarded, so a mistyped secret is never kept.
pub(crate) type UnknownKeys = BTreeMap<String, IgnoredAny>;

/// Stands in for a secret in `Debug` output, which it formats as `<redacted>`.
pub(crate) struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Configuration for the Atticus Server.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Socket address to listen on.
    #[serde(default = "default_listen_address")]
    pub listen: SocketAddr,

    /// Allowed `Host` headers.
    ///
    /// This _must_ be configured for production use. If unconfigured or the
    /// list is empty, all `Host` headers are allowed.
    #[serde(rename = "allowed-hosts")]
    #[serde(default = "Vec::new")]
    pub allowed_hosts: Vec<String>,

    /// The canonical API endpoint of this server.
    ///
    /// This is the endpoint exposed to clients in `cache-config` responses.
    ///
    /// This _must_ be configured for production use. If not configured, the
    /// API endpoint is synthesized from the client's `Host` header which may
    /// be insecure.
    ///
    /// A trailing slash is appended if missing, so `https://domain.tld/atticus`
    /// becomes `https://domain.tld/atticus/`.
    #[serde(rename = "api-endpoint")]
    #[serde(default, deserialize_with = "deserialize_endpoint")]
    pub api_endpoint: Option<String>,

    /// The canonical Nix Binary Cache endpoint of this server.
    ///
    /// This is usually the same as `api_endpoint` but can be configured
    /// to a different value.
    ///
    /// If unconfigured, it's assumed to be the same as `api_endpoint`.
    ///
    /// A trailing slash is appended if missing.
    #[serde(rename = "substituter-endpoint")]
    #[serde(default, deserialize_with = "deserialize_endpoint")]
    pub substituter_endpoint: Option<String>,

    /// Whether to soft-delete caches.
    ///
    /// If this is enabled, caches are soft-deleted instead of actually
    /// removed from the database. Note that soft-deleted caches cannot
    /// have their names reused as long as the original database records
    /// are there.
    #[serde(rename = "soft-delete-caches")]
    #[serde(default = "default_soft_delete_caches")]
    pub soft_delete_caches: bool,

    /// Whether to require fully uploading a NAR if it exists in the global cache.
    ///
    /// If set to false, simply knowing the NAR hash is enough for
    /// an uploader to gain access to an existing NAR in the global
    /// cache.
    #[serde(rename = "require-proof-of-possession")]
    #[serde(default = "default_require_proof_of_possession")]
    pub require_proof_of_possession: bool,

    /// The maximum size of the upload info JSON, in bytes.
    #[serde(rename = "max-nar-info-size")]
    #[serde(default = "default_max_nar_info_size")]
    pub max_nar_info_size: usize,

    /// Database connection.
    pub database: DatabaseConfig,

    /// Storage.
    pub storage: StorageConfig,

    /// Data chunking.
    pub chunking: ChunkingConfig,

    /// Compression.
    #[serde(default = "Default::default")]
    pub compression: CompressionConfig,

    /// Garbage collection.
    #[serde(rename = "garbage-collection")]
    #[serde(default = "Default::default")]
    pub garbage_collection: GarbageCollectionConfig,

    /// Encryption of cache signing keys at rest.
    #[serde(rename = "cache-key-encryption")]
    #[serde(default = "Default::default")]
    pub cache_key_encryption: CacheKeyEncryptionConfig,

    /// JSON Web Token.
    // No `default` here: serde deserializes a missing field through `Option`'s impl, so a
    // missing `[jwt]` table reaches `JWTConfig`'s `TryFrom<Option<_>>` as `None` and falls
    // back to the environment.
    pub jwt: JWTConfig,

    /// (Deprecated Stub)
    ///
    /// This simply results in an error telling the user to update
    /// their configuration.
    #[serde(rename = "token-hs256-secret-base64")]
    #[serde(default = "Default::default")]
    #[serde(deserialize_with = "deserialize_deprecated_token_hs256_secret")]
    #[debug(skip)]
    pub _depreated_token_hs256_secret: Option<String>,
}

/// JSON Web Token configuration.
///
/// If `[jwt.signing]` is not set, the signing configuration is read from the environment.
/// Deserialization fails if it is set in neither.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(try_from = "Option<JWTConfigToml>")]
pub struct JWTConfig {
    /// The `iss` claim of the JWT.
    ///
    /// If specified, received JWTs must have this claim, and its value must match this
    /// configuration.
    pub token_bound_issuer: Option<String>,

    /// The `aud` claim of the JWT.
    ///
    /// If specified, received JWTs must have this claim, and must contain one of the configured
    /// values.
    pub token_bound_audiences: Option<HashSet<String>>,

    /// JSON Web Token signing.
    #[debug(skip)]
    pub signing_config: JWTSigningConfig,

    /// Unrecognized keys in `[jwt]`.
    unknown: UnknownKeys,
}

/// The `[jwt]` table as written in the configuration file.
#[derive(Default, Deserialize)]
struct JWTConfigToml {
    /// See [`JWTConfig::token_bound_issuer`].
    #[serde(rename = "token-bound-issuer")]
    #[serde(default = "Default::default")]
    token_bound_issuer: Option<String>,

    /// See [`JWTConfig::token_bound_audiences`].
    #[serde(rename = "token-bound-audiences")]
    #[serde(default = "Default::default")]
    token_bound_audiences: Option<HashSet<String>>,

    /// See [`JWTConfig::signing_config`]. `None` falls back to the environment.
    #[serde(rename = "signing")]
    #[serde(default = "Default::default")]
    signing_config: Option<JWTSigningConfig>,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

/// JSON Web Token signing configuration.
#[derive(Clone, Deserialize)]
pub enum JWTSigningConfig {
    /// JSON Web Token RSA pubkey.
    ///
    /// Set this to the base64-encoded RSA PEM PKCS1 public key to use for verifying JWTs only.
    #[serde(rename = "token-rs256-pubkey-base64")]
    #[serde(deserialize_with = "deserialize_token_rs256_pubkey_base64")]
    RS256VerifyOnly(RS256PublicKey),

    /// JSON Web Token RSA secret.
    ///
    /// Set this to the base64-encoded RSA PEM PKCS1 private key to use for signing and verifying
    /// JWTs.
    #[serde(rename = "token-rs256-secret-base64")]
    #[serde(deserialize_with = "deserialize_token_rs256_secret_base64")]
    RS256SignAndVerify(Box<RS256KeyPair>),

    /// JSON Web Token HMAC secret.
    ///
    /// Set this to the base64-encoded HMAC secret to use for signing and verifying JWTs.
    #[serde(rename = "token-hs256-secret-base64")]
    #[serde(deserialize_with = "deserialize_token_hs256_secret_base64")]
    HS256SignAndVerify(HS256Key),
}

impl Config {
    /// Returns the unrecognized keys in nested tables, as dotted paths such as
    /// `chunking.minimum-size`.
    ///
    /// These keys are ignored. Unrecognized top-level keys fail deserialization instead.
    pub fn unknown_keys(&self) -> Vec<String> {
        let storage = match &self.storage {
            StorageConfig::Local(config) => config.unknown_keys(),
            StorageConfig::S3(config) => config.unknown_keys(),
            StorageConfig::Gcs(config) => config.unknown_keys(),
            StorageConfig::Azure(config) => config.unknown_keys(),
        };
        let tables = [
            ("database", keys(&self.database.unknown)),
            ("storage", storage),
            ("chunking", keys(&self.chunking.unknown)),
            ("compression", keys(&self.compression.unknown)),
            ("garbage-collection", keys(&self.garbage_collection.unknown)),
            ("jwt", keys(&self.jwt.unknown)),
        ];

        tables
            .into_iter()
            .flat_map(|(table, keys)| keys.into_iter().map(move |key| format!("{table}.{key}")))
            .collect()
    }
}

/// Returns the names in `unknown`.
pub(crate) fn keys(unknown: &UnknownKeys) -> Vec<String> {
    unknown.keys().cloned().collect()
}

impl JWTSigningConfig {
    /// Returns a [`VerifyingKey`] that verifies the tokens this configuration accepts.
    ///
    /// For an RS256 key pair it holds only the public key, so verifying does not need a copy
    /// of the private key.
    pub fn verifier(&self) -> VerifyingKey {
        match self {
            Self::RS256VerifyOnly(key) => VerifyingKey::Rs256(key.clone()),
            Self::RS256SignAndVerify(key) => VerifyingKey::Rs256(key.public_key()),
            Self::HS256SignAndVerify(key) => VerifyingKey::Hs256(key.clone()),
        }
    }

    /// Returns the key that signs tokens, or `None` if the configuration can
    /// only verify them.
    pub fn signer(&self) -> Option<SigningKey> {
        match self {
            Self::RS256VerifyOnly(_) => None,
            Self::RS256SignAndVerify(key) => Some(SigningKey::Rs256(key.clone())),
            Self::HS256SignAndVerify(key) => Some(SigningKey::Hs256(key.clone())),
        }
    }
}

/// Configuration of the encryption of cache signing keys at rest.
///
/// This holds only what the configuration file sets. The keys may also come from the
/// environment or from systemd credentials; [`CacheKeyring::load`] combines them.
///
/// [`CacheKeyring::load`]: crate::cache_keyring::CacheKeyring::load
#[derive(Clone, Default, Deserialize, derive_more::Debug)]
#[serde(try_from = "CacheKeyEncryptionConfigToml")]
pub struct CacheKeyEncryptionConfig {
    /// Absolute path of a file holding the current key encryption key.
    pub kek_file: Option<PathBuf>,

    /// The current key encryption key, given inline, decoded.
    #[debug(skip)]
    pub kek_base64: Option<RawKek>,

    /// Absolute paths of files holding previous key encryption keys, which only decrypt.
    pub previous_kek_files: Vec<PathBuf>,

    /// Whether to refuse cache signing keys that are stored unencrypted.
    pub require_encrypted: bool,

    /// Whether storing cache signing keys unencrypted, without any key encryption key, is
    /// intended.
    pub allow_plaintext: bool,
}

/// The `[cache-key-encryption]` table as written in the configuration file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheKeyEncryptionConfigToml {
    /// See [`CacheKeyEncryptionConfig::kek_file`].
    #[serde(rename = "kek-file")]
    kek_file: Option<PathBuf>,

    /// The base64 encoding of [`CacheKeyEncryptionConfig::kek_base64`].
    #[serde(rename = "kek-base64")]
    kek_base64: Option<String>,

    /// See [`CacheKeyEncryptionConfig::previous_kek_files`].
    #[serde(rename = "previous-kek-files")]
    #[serde(default = "Vec::new")]
    previous_kek_files: Vec<PathBuf>,

    /// See [`CacheKeyEncryptionConfig::require_encrypted`].
    #[serde(rename = "require-encrypted")]
    #[serde(default)]
    require_encrypted: bool,

    /// See [`CacheKeyEncryptionConfig::allow_plaintext`].
    #[serde(rename = "allow-plaintext")]
    #[serde(default)]
    allow_plaintext: bool,
}

/// Database connection configuration.
///
/// If `url` is not set, it is read from the environment. Deserialization fails if it is set
/// in neither.
///
/// Its `Debug` output masks the password in `url`.
#[derive(Clone, Deserialize)]
#[serde(try_from = "DatabaseConfigToml")]
pub struct DatabaseConfig {
    /// Connection URL.
    pub url: String,

    /// Whether to enable sending of periodic heartbeat queries.
    ///
    /// If enabled, a heartbeat query will be sent every minute.
    pub heartbeat: bool,

    /// Maximum number of connections in the pool.
    ///
    /// `None` keeps the driver's default: 10 on PostgreSQL, 1 on SQLite. On SQLite it is at
    /// most 1, because the migrations only work on a single connection.
    pub max_connections: Option<u32>,

    /// How long a query waits for a free connection from the pool before it fails.
    pub acquire_timeout: Duration,

    /// Unrecognized keys in `[database]`.
    unknown: UnknownKeys,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("DatabaseConfig");
        match redact_database_url(&self.url) {
            Some(url) => s.field("url", &url),
            None => s.field("url", &Redacted),
        };
        s.field("heartbeat", &self.heartbeat)
            .field("unknown", &self.unknown)
            .finish()
    }
}

/// Returns `url` with its password, and the value of every query parameter whose name
/// contains `password`, replaced by `***`.
///
/// Returns `None` if `url` may hold a password in a place this cannot recognize: if it does not
/// parse as a URL, if its scheme is not `postgres`, `postgresql` or `sqlite`, or if an `@`
/// follows the host.
fn redact_database_url(url: &str) -> Option<String> {
    let mut url = Url::parse(url).ok()?;
    // Any `word:rest` parses, with `word` as the scheme and `rest` as an opaque path.
    if !matches!(url.scheme(), "postgres" | "postgresql" | "sqlite") {
        return None;
    }
    // An unescaped `/`, `?` or `#` in the password ends the authority early, moving the rest
    // of the password and the `@` after it into the path, query or fragment.
    if url[Position::BeforePath..].contains('@') {
        return None;
    }
    if url.password().is_some() {
        url.set_password(Some("***")).ok()?;
    }

    let is_secret = |key: &str| key.to_ascii_lowercase().contains("password");
    if url.query_pairs().any(|(key, _)| is_secret(&key)) {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| {
                let value = if is_secret(&key) {
                    "***".to_owned()
                } else {
                    value.into_owned()
                };
                (key.into_owned(), value)
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }

    Some(url.into())
}

/// The `[database]` table as written in the configuration file.
#[derive(Deserialize)]
struct DatabaseConfigToml {
    /// See [`DatabaseConfig::url`]. `None` falls back to the environment.
    url: Option<String>,

    /// See [`DatabaseConfig::heartbeat`].
    #[serde(default = "default_db_heartbeat")]
    heartbeat: bool,

    /// See [`DatabaseConfig::max_connections`].
    #[serde(rename = "max-connections")]
    max_connections: Option<u32>,

    /// See [`DatabaseConfig::acquire_timeout`].
    #[serde(rename = "acquire-timeout")]
    #[serde(with = "humantime_serde", default = "default_db_acquire_timeout")]
    acquire_timeout: Duration,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

/// File storage configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum StorageConfig {
    /// Local file storage.
    #[serde(rename = "local")]
    Local(LocalStorageConfig),

    /// S3 storage.
    #[serde(rename = "s3")]
    S3(S3StorageConfig),

    /// Google Cloud Storage.
    #[serde(rename = "gcs")]
    Gcs(GcsStorageConfig),

    /// Azure Blob Storage.
    #[serde(rename = "azure")]
    Azure(AzureStorageConfig),
}

/// Data chunking.
///
/// This must be set, but a default set of values is provided
/// through the OOBE sequence. The reason is that this allows
/// us to provide a new set of recommended "defaults" for newer
/// deployments without affecting existing ones.
///
/// Warning: If you change any of the values here, it will be
/// difficult to reuse existing chunks for newly-uploaded NARs
/// since the cutpoints will be different. As a result, the
/// deduplication ratio will suffer for a while after the change.
#[derive(Debug, Clone, Deserialize)]
pub struct ChunkingConfig {
    /// The minimum NAR size to trigger chunking.
    ///
    /// If 0, chunking is disabled entirely for newly-uploaded
    /// NARs.
    ///
    /// If 1, all newly-uploaded NARs are chunked.
    ///
    /// There is no built-in default. The configuration written on
    /// first run sets 64 KiB.
    #[serde(rename = "nar-size-threshold")]
    pub nar_size_threshold: usize,

    /// The preferred minimum size of a chunk, in bytes.
    #[serde(rename = "min-size")]
    pub min_size: usize,

    /// The preferred average size of a chunk, in bytes.
    #[serde(rename = "avg-size")]
    pub avg_size: usize,

    /// The preferred maximum size of a chunk, in bytes.
    #[serde(rename = "max-size")]
    pub max_size: usize,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

/// Compression configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct CompressionConfig {
    /// Compression type.
    pub r#type: CompressionType,

    /// Compression level.
    ///
    /// If unspecified, Atticus will choose a default one.
    pub level: Option<i32>,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

/// Compression type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum CompressionType {
    /// No compression.
    #[serde(rename = "none")]
    None,

    /// Brotli.
    #[serde(rename = "brotli")]
    Brotli,

    /// ZSTD.
    #[serde(rename = "zstd")]
    Zstd,

    /// XZ.
    #[serde(rename = "xz")]
    Xz,
}

/// Garbage collection config.
#[derive(Debug, Clone, Deserialize)]
pub struct GarbageCollectionConfig {
    /// The frequency to run garbage collection at.
    ///
    /// If zero, automatic garbage collection is disabled, but
    /// it can still be run manually with `atticusd --mode garbage-collector-once`.
    #[serde(with = "humantime_serde", default = "default_gc_interval")]
    pub interval: Duration,

    /// The default retention period of unaccessed objects.
    ///
    /// Objects are subject to garbage collection if both the
    /// `created_at` and `last_accessed_at` timestamps are older
    /// than the retention period.
    ///
    /// Zero (default) means time-based garbage-collection is
    /// disabled by default. You can enable it on a per-cache basis.
    #[serde(rename = "default-retention-period")]
    #[serde(with = "humantime_serde", default = "default_default_retention_period")]
    pub default_retention_period: Duration,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

fn load_jwt_signing_config_from_env() -> Result<JWTSigningConfig> {
    if let Some(config) = load_token_rs256_pubkey_from_env()? {
        Ok(config)
    } else if let Some(config) = load_token_rs256_secret_from_env()? {
        Ok(config)
    } else if let Some(config) = load_token_hs256_secret_from_env()? {
        Ok(config)
    } else {
        bail!(
            "\n\
            You must configure JWT signing and verification inside your TOML \
            configuration by setting one of the following options in the \
            [jwt.signing] block:\n\
            \n\
            * token-rs256-pubkey-base64\n\
            * token-rs256-secret-base64\n\
            * token-hs256-secret-base64\n\
            \n\
            or by setting one of the following environment variables:\n\
            \n\
            * {ENV_TOKEN_RS256_PUBKEY_BASE64}\n\
            * {ENV_TOKEN_RS256_SECRET_BASE64}\n\
            * {ENV_TOKEN_HS256_SECRET_BASE64}\n\
            \n\
            Options will be tried in that same order (configuration options \
            first, then environment options if none of the configuration options \
            were set, starting with the respective RSA pubkey option, the RSA \
            secret option, and finally the HMAC secret option). \
            The first option that is found will be used.\n\
            \n\
            If an RS256 pubkey (asymmetric RSA PEM PKCS1 public key) is \
            provided, it will only be possible to verify received JWTs, and not \
            sign new JWTs.\n\
            \n\
            If an RS256 secret (asymmetric RSA PEM PKCS1 private key) is \
            provided, it will be used for both signing new JWTs and verifying \
            received JWTs.\n\
            \n\
            If an HS256 secret (symmetric HMAC secret) is provided, it will be \
            used for both signing new JWTs and verifying received JWTs.\n\
            "
        )
    }
}

/// A value looked up under a primary name with a deprecated fallback name.
#[derive(Debug, PartialEq, Eq)]
struct Resolved<T> {
    /// The value found, if any.
    value: Option<T>,

    /// The deprecation warning to print, if the deprecated name was present.
    warning: Option<String>,
}

impl<T> Resolved<T> {
    /// Prints the deprecation warning, if any, to stderr and returns the value.
    fn emit(self) -> Option<T> {
        if let Some(warning) = &self.warning {
            eprintln!("{warning}");
        }
        self.value
    }
}

/// Picks `new` over `old`, with a warning whenever `old` is present.
///
/// `new_name` and `old_name` are what the warning calls them.
fn resolve_fallback<T>(
    new_name: &str,
    new: Option<T>,
    old_name: &str,
    old: Option<T>,
) -> Resolved<T> {
    let warning = match (&new, &old) {
        (Some(_), Some(_)) => Some(format!(
            "warning: ignoring {old_name} because {new_name} is set; \
            {old_name} is deprecated and will be removed in a future version"
        )),
        (None, Some(_)) => Some(format!(
            "warning: {old_name} is deprecated and will be removed in a future version; \
            use {new_name} instead"
        )),
        _ => None,
    };

    Resolved {
        value: new.or(old),
        warning,
    }
}

/// Looks up the environment variable `new`, falling back to the deprecated `old`.
///
/// Like [`env::var`], a variable that is set to the empty string counts as set.
fn resolve_env(new: &str, old: &str, lookup: impl Fn(&str) -> Option<String>) -> Resolved<String> {
    resolve_fallback(new, lookup(new), old, lookup(old))
}

/// Like [`resolve_env`], but a variable that is set to the empty string counts as unset.
fn resolve_non_empty_env(
    new: &str,
    old: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Resolved<String> {
    resolve_env(new, old, |key| {
        lookup(key).filter(|value| !value.is_empty())
    })
}

/// Picks the configuration file at `new` over the deprecated one at `old`.
///
/// The value is `None` if neither exists.
fn resolve_config_path(
    new: &Path,
    old: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Resolved<PathBuf> {
    resolve_fallback(
        &new.display().to_string(),
        exists(new).then(|| new.to_owned()),
        &old.display().to_string(),
        exists(old).then(|| old.to_owned()),
    )
}

/// Reads the environment variable `key`, falling back to the deprecated `deprecated_key`.
///
/// Empty variables count as unset. Fails if either variable is not valid Unicode.
fn read_non_empty_var(key: &str, deprecated_key: &str) -> Result<Option<String>> {
    for k in [key, deprecated_key] {
        if let Err(e @ env::VarError::NotUnicode(_)) = env::var(k) {
            return Err(e.into());
        }
    }

    Ok(resolve_non_empty_env(key, deprecated_key, |k| env::var(k).ok()).emit())
}

fn load_token_hs256_secret_from_env() -> Result<Option<JWTSigningConfig>> {
    let Some(s) = read_non_empty_var(
        ENV_TOKEN_HS256_SECRET_BASE64,
        ENV_TOKEN_HS256_SECRET_BASE64_DEPRECATED,
    )
    .context("HS256 environment cannot be read")?
    else {
        return Ok(None);
    };

    let secret = decode_token_hs256_secret_base64(&s).context("HS256 secret cannot be decoded")?;

    Ok(Some(JWTSigningConfig::HS256SignAndVerify(secret)))
}

fn load_token_rs256_secret_from_env() -> Result<Option<JWTSigningConfig>> {
    let Some(s) = read_non_empty_var(
        ENV_TOKEN_RS256_SECRET_BASE64,
        ENV_TOKEN_RS256_SECRET_BASE64_DEPRECATED,
    )
    .context("RS256 environment cannot be read")?
    else {
        return Ok(None);
    };

    let secret = decode_token_rs256_secret_base64(&s).context("RS256 cannot be decoded")?;

    Ok(Some(JWTSigningConfig::RS256SignAndVerify(Box::new(secret))))
}

fn load_token_rs256_pubkey_from_env() -> Result<Option<JWTSigningConfig>> {
    let Some(s) = read_non_empty_var(
        ENV_TOKEN_RS256_PUBKEY_BASE64,
        ENV_TOKEN_RS256_PUBKEY_BASE64_DEPRECATED,
    )
    .context("RS256 pubkey environment cannot be read")?
    else {
        return Ok(None);
    };

    let pubkey = decode_token_rs256_pubkey_base64(&s).context("RS256 pubkey cannot be decoded")?;

    Ok(Some(JWTSigningConfig::RS256VerifyOnly(pubkey)))
}

fn load_database_url_from_env() -> Result<String> {
    resolve_env(ENV_DATABASE_URL, ENV_DATABASE_URL_DEPRECATED, |key| {
        env::var(key).ok()
    })
    .emit()
    .with_context(|| {
        format!(
            "Database URL must be specified in either database.url \
        or the {ENV_DATABASE_URL} environment."
        )
    })
}

impl TryFrom<Option<JWTConfigToml>> for JWTConfig {
    type Error = String;

    fn try_from(toml: Option<JWTConfigToml>) -> Result<Self, String> {
        let JWTConfigToml {
            token_bound_issuer,
            token_bound_audiences,
            signing_config,
            unknown,
        } = toml.unwrap_or_default();

        let signing_config = match signing_config {
            Some(config) => config,
            None => load_jwt_signing_config_from_env().map_err(|e| format!("{e:#}"))?,
        };

        Ok(Self {
            token_bound_issuer,
            token_bound_audiences,
            signing_config,
            unknown,
        })
    }
}

impl TryFrom<CacheKeyEncryptionConfigToml> for CacheKeyEncryptionConfig {
    type Error = String;

    /// Checks the shape of the table only: it reads no file, so that a configuration can be
    /// checked where the keys are not available.
    fn try_from(toml: CacheKeyEncryptionConfigToml) -> Result<Self, String> {
        if toml.kek_file.is_some() && toml.kek_base64.is_some() {
            return Err("kek-file and kek-base64 are both set; set at most one".to_string());
        }

        let relative = toml
            .kek_file
            .iter()
            .chain(&toml.previous_kek_files)
            .find(|path| !path.is_absolute());
        if let Some(path) = relative {
            return Err(format!(
                "key encryption key files must be absolute paths, but {path:?} is not"
            ));
        }

        let kek_base64 = toml
            .kek_base64
            .map(|encoded| {
                let encoded = Zeroizing::new(encoded);
                parse_kek(&encoded).ok_or_else(|| {
                    "kek-base64 is not the base64 encoding of exactly 32 bytes; \
                    generate a key with `openssl rand -base64 32`"
                        .to_string()
                })
            })
            .transpose()?;

        Ok(Self {
            kek_file: toml.kek_file,
            kek_base64,
            previous_kek_files: toml.previous_kek_files,
            require_encrypted: toml.require_encrypted,
            allow_plaintext: toml.allow_plaintext,
        })
    }
}

impl TryFrom<DatabaseConfigToml> for DatabaseConfig {
    type Error = String;

    fn try_from(toml: DatabaseConfigToml) -> Result<Self, String> {
        let url = match toml.url {
            Some(url) => url,
            None => load_database_url_from_env().map_err(|e| format!("{e:#}"))?,
        };

        match toml.max_connections {
            Some(0) => return Err("database.max-connections must be at least 1".to_owned()),
            Some(max) if max > 1 && is_sqlite_url(&url) => {
                return Err(format!(
                    "database.max-connections is {max}, but a SQLite database must use 1 \
                    connection, because the migrations only work on a single connection; \
                    remove the key or set it to 1"
                ));
            }
            _ => {}
        }
        if toml.acquire_timeout.is_zero() {
            return Err("database.acquire-timeout must be greater than zero".to_owned());
        }

        Ok(Self {
            url,
            heartbeat: toml.heartbeat,
            max_connections: toml.max_connections,
            acquire_timeout: toml.acquire_timeout,
            unknown: toml.unknown,
        })
    }
}

impl DatabaseConfig {
    /// Returns the options to connect to this database with: the URL and the pool settings.
    pub(crate) fn connect_options(&self) -> ConnectOptions {
        let mut options = ConnectOptions::new(self.url.clone());
        if let Some(max_connections) = self.max_connections {
            options.max_connections(max_connections);
        }
        options.acquire_timeout(self.acquire_timeout);
        options
    }
}

/// Returns whether `url` is a SQLite URL, by its scheme, as sea-orm decides.
fn is_sqlite_url(url: &str) -> bool {
    url.split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("sqlite"))
}

impl CompressionConfig {
    /// Returns the warning to print at startup if the compression type is
    /// deprecated.
    pub fn deprecation_warning(&self) -> Option<&'static str> {
        match self.r#type {
            CompressionType::Brotli => Some(
                "warning: compression type \"brotli\" is deprecated and will be refused in a \
                future version; it disables chunking. Use \"zstd\" instead",
            ),
            _ => None,
        }
    }

    pub fn level(&self) -> CompressionLevel {
        if let Some(level) = self.level {
            return CompressionLevel::Precise(level);
        }

        match self.r#type {
            CompressionType::Brotli => CompressionLevel::Precise(5),
            CompressionType::Zstd => CompressionLevel::Precise(8),
            CompressionType::Xz => CompressionLevel::Precise(2),
            _ => CompressionLevel::Default,
        }
    }
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            r#type: CompressionType::Zstd,
            level: None,
            unknown: UnknownKeys::new(),
        }
    }
}

impl From<CompressionType> for NixCompression {
    fn from(t: CompressionType) -> Self {
        match t {
            CompressionType::None => NixCompression::None,
            CompressionType::Brotli => NixCompression::Brotli,
            CompressionType::Zstd => NixCompression::Zstd,
            CompressionType::Xz => NixCompression::Xz,
        }
    }
}

impl Default for GarbageCollectionConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(43200),
            default_retention_period: Duration::ZERO,
            unknown: UnknownKeys::new(),
        }
    }
}

fn deserialize_deprecated_token_hs256_secret<'de, D>(
    _deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    Err(Error::custom(
        "\n\
            The token-hs256-secret-base64 field has been moved to [jwt.signing].\n\
            \n\
            To continue using HS256 signing, move your current config:\n\
            \n\
            token-hs256-secret-base64 = \"your token\"\n\
            \n\
            To the bottom of the file like so:\n\
            \n\
            [jwt.signing]\n\
            token-hs256-secret-base64 = \"your token\"\n\
            ",
    ))
}

/// Deserializes an optional endpoint URL, appending a trailing slash if missing.
fn deserialize_endpoint<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: de::Deserializer<'de>,
{
    let endpoint = Option::<String>::deserialize(deserializer)?;

    Ok(endpoint.map(|mut endpoint| {
        if !endpoint.ends_with('/') {
            endpoint.push('/');
        }
        endpoint
    }))
}

fn deserialize_token_hs256_secret_base64<'de, D>(deserializer: D) -> Result<HS256Key, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    let key = decode_token_hs256_secret_base64(&s).map_err(Error::custom)?;

    Ok(key)
}

fn deserialize_token_rs256_secret_base64<'de, D>(
    deserializer: D,
) -> Result<Box<RS256KeyPair>, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    let key = decode_token_rs256_secret_base64(&s).map_err(Error::custom)?;

    Ok(Box::new(key))
}

fn deserialize_token_rs256_pubkey_base64<'de, D>(
    deserializer: D,
) -> Result<RS256PublicKey, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    let key = decode_token_rs256_pubkey_base64(&s).map_err(Error::custom)?;

    Ok(key)
}

fn default_listen_address() -> SocketAddr {
    "[::]:8080".parse().unwrap()
}

fn default_db_heartbeat() -> bool {
    false
}

/// The sqlx default, so leaving the key out changes nothing.
fn default_db_acquire_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_soft_delete_caches() -> bool {
    false
}

fn default_require_proof_of_possession() -> bool {
    true
}

fn default_gc_interval() -> Duration {
    Duration::from_secs(43200)
}

fn default_default_retention_period() -> Duration {
    Duration::ZERO
}

fn default_max_nar_info_size() -> usize {
    1024 * 1024 // 1 MiB
}

fn load_config_from_path(path: &Path) -> Result<Config> {
    tracing::info!("Using configurations: {:?}", path);

    let s = std::fs::read_to_string(path)?;
    let config = parse_config(&s, &path.display().to_string())?;

    let mode = std::fs::metadata(path)?.permissions().mode();
    if let Some(warning) = permission_warning(path, mode, &s) {
        eprintln!("{warning}");
    }

    Ok(config)
}

/// Returns a warning if the configuration `s`, read from `path`, holds a secret and its
/// `mode` lets the group or others read it.
fn permission_warning(path: &Path, mode: u32, s: &str) -> Option<String> {
    if mode & 0o044 == 0 || !holds_secret(s) {
        return None;
    }

    Some(format!(
        "warning: {path} holds secrets but has mode {mode:04o}, so other users can read it; \
        run `chmod 600 {path}`",
        path = path.display(),
        mode = mode & 0o777,
    ))
}

/// Returns whether the configuration `s` holds a secret itself, rather than taking it from
/// the environment.
fn holds_secret(s: &str) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(s) else {
        return false;
    };
    let get = |key: &[&str]| -> Option<&toml::Value> {
        let (last, parents) = key.split_last()?;
        parents
            .iter()
            .try_fold(&table, |table, name| table.get(*name)?.as_table())?
            .get(*last)
    };

    SECRET_KEYS.iter().any(|key| get(key).is_some())
        || get(&["database", "url"])
            .and_then(toml::Value::as_str)
            .is_some_and(url_has_password)
}

/// Returns whether the URL `url` has a password in its userinfo, as in
/// `postgres://user:password@host/db`, or in a query parameter, as in
/// `postgres://host/db?password=password`.
///
/// A query parameter holds a password if its name, percent-decoded and with case ignored,
/// contains `password` and its value is not empty.
fn url_has_password(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let in_userinfo = rest
        .split(['/', '?', '#'])
        .next()
        .and_then(|authority| authority.rsplit_once('@'))
        .is_some_and(|(userinfo, _)| userinfo.contains(':'));

    let query = rest
        .split('#')
        .next()
        .and_then(|rest| rest.split_once('?'))
        .map_or("", |(_, query)| query);
    let in_query = query.split('&').any(|pair| {
        pair.split_once('=').is_some_and(|(key, value)| {
            !value.is_empty() && percent_decode(key).to_lowercase().contains("password")
        })
    });

    in_userinfo || in_query
}

/// Decodes the `%XX` escapes and `+` in the URL query component `s`, leaving a malformed
/// escape as it is.
fn percent_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let escaped = (byte == b'%')
            .then(|| tail.get(..2))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        match escaped {
            Some(decoded) => {
                bytes.push(decoded);
                rest = &tail[2..];
            }
            None => {
                bytes.push(if byte == b'+' { b' ' } else { byte });
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn load_config_from_str(s: &str) -> Result<Config> {
    tracing::info!("Using configurations from environment variable");
    parse_config(s, "the configuration from the environment")
}

/// Parses a configuration, printing a warning to stderr for each unrecognized key.
///
/// `source` names where the configuration came from, for the warnings.
fn parse_config(s: &str, source: &str) -> Result<Config> {
    let config: Config = toml::from_str(s)?;
    for key in config.unknown_keys() {
        eprintln!("{}", unknown_key_warning(&key, source));
    }
    Ok(config)
}

fn unknown_key_warning(key: &str, source: &str) -> String {
    format!(
        "warning: ignoring unknown key `{key}` in {source}; \
        unknown keys will be rejected in a future version"
    )
}

/// Loads the configuration in the standard order.
///
/// Refuses to load a configuration whose JWT key is too weak to use, and
/// prints a warning to stderr if the key is below the recommended size, if
/// a PostgreSQL connection over TCP would not verify the server's
/// certificate, or if the compression type is deprecated.
pub async fn load_config(config_path: Option<&Path>, allow_oobe: bool) -> Result<Config> {
    let config = if let Some(config_path) = config_path {
        load_config_from_path(config_path)
    } else if let Some(config_env) =
        resolve_env(ENV_CONFIG_BASE64, ENV_CONFIG_BASE64_DEPRECATED, |key| {
            env::var(key).ok()
        })
        .emit()
    {
        let decoded = String::from_utf8(BASE64_STANDARD.decode(config_env.as_bytes())?)?;
        load_config_from_str(&decoded)
    } else {
        // Config from XDG
        let config_path = get_xdg_config_path()?;

        if allow_oobe {
            // Special OOBE sequence
            crate::oobe::run_oobe(&config_path).await?;
        }

        load_config_from_path(&config_path)
    }?;

    if let Some(warning) = check_jwt_key_strength(&config.jwt.signing_config)? {
        eprintln!("warning: {warning}");
    }
    if let Some(warning) = postgres_tls_warning(&config.database.url) {
        eprintln!("warning: {warning}");
    }
    if let Some(warning) = config.compression.deprecation_warning() {
        eprintln!("{warning}");
    }
    Ok(config)
}

/// Applies the key-strength policy of [`check_key_strength`] to a signing
/// config, returning the warning to print, if any.
fn check_jwt_key_strength(signing_config: &JWTSigningConfig) -> Result<Option<String>> {
    let strength = match signing_config {
        JWTSigningConfig::RS256SignAndVerify(key) => KeyStrength::of_rs256_keypair(key),
        JWTSigningConfig::RS256VerifyOnly(key) => KeyStrength::of_rs256_pubkey(key),
        JWTSigningConfig::HS256SignAndVerify(key) => KeyStrength::of_hs256(key),
    };

    Ok(check_key_strength(strength)?)
}

/// Returns the path of the configuration file in `$XDG_CONFIG_HOME`.
///
/// This is `atticus/server.toml` if it exists, otherwise the deprecated `attic/server.toml`
/// if that exists, with a warning on stderr. If neither exists, it is `atticus/server.toml`,
/// whose parent directory is created.
pub fn get_xdg_config_path() -> anyhow::Result<PathBuf> {
    let xdg_dirs = BaseDirectories::with_prefix(XDG_PREFIX);
    let new = xdg_dirs.get_config_file(XDG_CONFIG_FILE);
    let old = BaseDirectories::with_prefix(XDG_PREFIX_DEPRECATED).get_config_file(XDG_CONFIG_FILE);

    if let (Some(new), Some(old)) = (new, old)
        && let Some(path) = resolve_config_path(&new, &old, Path::exists).emit()
    {
        return Ok(path);
    }

    Ok(xdg_dirs.place_config_file(XDG_CONFIG_FILE)?)
}

pub fn get_xdg_data_path() -> anyhow::Result<PathBuf> {
    let xdg_dirs = BaseDirectories::with_prefix(XDG_PREFIX);
    let data_path = xdg_dirs.create_data_directory("")?;

    Ok(data_path)
}

/// Returns the deprecated data directory, `$XDG_DATA_HOME/attic`, without creating it.
pub fn get_deprecated_xdg_data_path() -> Option<PathBuf> {
    BaseDirectories::with_prefix(XDG_PREFIX_DEPRECATED).get_data_home()
}

#[cfg(test)]
mod tests;
