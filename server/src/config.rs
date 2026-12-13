//! Server configuration.

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_compression::Level as CompressionLevel;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use sea_orm::ConnectOptions;
use serde::{Deserialize, de, de::IgnoredAny, de::IntoDeserializer};
use url::{Position, Url};
use xdg::BaseDirectories;
use zeroize::Zeroizing;

use crate::access::strength::{KeyStrength, check_key_strength};
use crate::access::{
    Algorithm, MAX_ALSO_VERIFY, SigningKey, VerifierSet, VerifyingKey, decode_pubkey_base64,
    decode_secret_base64, decode_token_hs256_secret_base64, decode_token_rs256_pubkey_base64,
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

/// Environment variable storing the JWT signature algorithm, the fallback for
/// `token-algorithm`: `hs256`, `rs256` or `ml-dsa-44`.
const ENV_TOKEN_ALGORITHM: &str = "ATTICUS_SERVER_TOKEN_ALGORITHM";

/// Environment variable storing the base64-encoded key that signs and verifies JWTs, the
/// fallback for `token-secret-base64`.
const ENV_TOKEN_SECRET_BASE64: &str = "ATTICUS_SERVER_TOKEN_SECRET_BASE64";

/// Environment variable storing the base64-encoded public key that only verifies JWTs, the
/// fallback for `token-pubkey-base64`.
const ENV_TOKEN_PUBKEY_BASE64: &str = "ATTICUS_SERVER_TOKEN_PUBKEY_BASE64";

/// Environment variable storing the base64 of a TOML document of `[[also-verify]]` tables,
/// entries appended to `[[jwt.also-verify]]`.
const ENV_TOKEN_ALSO_VERIFY_BASE64: &str = "ATTICUS_SERVER_TOKEN_ALSO_VERIFY_BASE64";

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
/// `database.url` and the `[[jwt.also-verify]]` entries are checked separately, as only a URL
/// with a password, and only an entry with `token-secret-base64`, is secret.
const SECRET_KEYS: &[&[&str]] = &[
    &["jwt", "signing", "token-rs256-secret-base64"],
    &["jwt", "signing", "token-hs256-secret-base64"],
    &["jwt", "signing", "token-secret-base64"],
    &["storage", "credentials", "secret_access_key"],
    &["cache-key-encryption", "kek-base64"],
];

/// The older environment variables of the JWT key, each an alias for the
/// `token-algorithm` form.
const LEGACY_TOKEN_ENV: [&str; 6] = [
    ENV_TOKEN_HS256_SECRET_BASE64,
    ENV_TOKEN_HS256_SECRET_BASE64_DEPRECATED,
    ENV_TOKEN_RS256_SECRET_BASE64,
    ENV_TOKEN_RS256_SECRET_BASE64_DEPRECATED,
    ENV_TOKEN_RS256_PUBKEY_BASE64,
    ENV_TOKEN_RS256_PUBKEY_BASE64_DEPRECATED,
];

/// The text of the warning printed while RS256 is configured, after the list of where it is.
const RS256_DEPRECATION_ADVICE: &str = concat!(
    "  Tokens signed with RS256 will then stop working. Switch to `ml-dsa-44` (post-quantum, ",
    "verify-only servers)\n",
    "  or `hs256` (symmetric): generate a key with `atticusadm generate-jwt-key`, make it ",
    "[jwt.signing],\n",
    "  keep the RS256 public key under [[jwt.also-verify]] until every token is reissued, then ",
    "remove it.\n",
    "  See https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration",
    "#moving-off-rs256",
);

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
    #[serde(deserialize_with = "deserialize_chunking")]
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
/// If it is set in neither, it is [`JWTSigningConfig::Missing`], which only
/// [`check_config`] accepts.
///
/// Tokens of up to [`MAX_ALSO_VERIFY`] more keys, from `[[jwt.also-verify]]` and then
/// `ATTICUS_SERVER_TOKEN_ALSO_VERIFY_BASE64`, are accepted too.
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
    signing_config: JWTSigningConfig,

    /// The `[[jwt.also-verify]]` keys, then those of [`ENV_TOKEN_ALSO_VERIFY_BASE64`].
    #[debug(skip)]
    also_verify: Vec<AlsoVerifyKey>,

    /// The keys that verify received JWTs, built once from `signing_config` and
    /// `also_verify`, the only places they may come from. `None` if there is no signing key.
    #[debug(skip)]
    verifiers: Option<VerifierSet>,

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

    /// See [`JWTConfig::signing_config`]. Missing fields fall back to the environment.
    #[serde(rename = "signing")]
    #[serde(default = "Default::default")]
    signing_config: Option<JWTSigningToml>,

    /// See [`JWTConfig::also_verify`].
    #[serde(rename = "also-verify")]
    #[serde(default = "Default::default")]
    also_verify: Vec<JWTAlsoVerifyToml>,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

/// The `[jwt.signing]` table as written in the configuration file.
///
/// It holds either the `token-algorithm` form or one of the older keys, which are aliases
/// for it. [`resolve_jwt_signing`] checks which, and falls back to the environment.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct JWTSigningToml {
    /// The algorithm of `secret_base64` or `pubkey_base64`.
    #[serde(rename = "token-algorithm")]
    algorithm: Option<Algorithm>,

    /// The base64-encoded key that signs and verifies JWTs.
    #[serde(rename = "token-secret-base64")]
    secret_base64: Option<String>,

    /// The base64-encoded public key that only verifies JWTs.
    #[serde(rename = "token-pubkey-base64")]
    pubkey_base64: Option<String>,

    /// Alias for `token-algorithm = "hs256"` with `token-secret-base64`.
    #[serde(rename = "token-hs256-secret-base64")]
    hs256_secret_base64: Option<String>,

    /// Alias for `token-algorithm = "rs256"` with `token-secret-base64`.
    #[serde(rename = "token-rs256-secret-base64")]
    rs256_secret_base64: Option<String>,

    /// Alias for `token-algorithm = "rs256"` with `token-pubkey-base64`.
    #[serde(rename = "token-rs256-pubkey-base64")]
    rs256_pubkey_base64: Option<String>,
}

/// A `[[jwt.also-verify]]` table as written in the configuration file: a key whose tokens
/// are accepted besides those of `[jwt.signing]`. [`resolve_also_verify`] checks it.
///
/// It has no `Debug`, as it may hold an HS256 secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JWTAlsoVerifyToml {
    /// The algorithm of the key.
    #[serde(rename = "token-algorithm")]
    algorithm: Option<Algorithm>,

    /// The base64-encoded HS256 secret. Refused for the other algorithms, whose private keys
    /// do not belong here.
    #[serde(rename = "token-secret-base64")]
    secret_base64: Option<String>,

    /// The base64-encoded RS256 or ML-DSA-44 public key.
    #[serde(rename = "token-pubkey-base64")]
    pubkey_base64: Option<String>,

    /// The older `[jwt.signing]` keys, refused here with advice. Their values are discarded.
    #[serde(rename = "token-hs256-secret-base64")]
    hs256_secret_base64: Option<IgnoredAny>,

    /// See `hs256_secret_base64`.
    #[serde(rename = "token-rs256-secret-base64")]
    rs256_secret_base64: Option<IgnoredAny>,

    /// See `hs256_secret_base64`.
    #[serde(rename = "token-rs256-pubkey-base64")]
    rs256_pubkey_base64: Option<IgnoredAny>,
}

/// The document in [`ENV_TOKEN_ALSO_VERIFY_BASE64`], once decoded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlsoVerifyEnvToml {
    /// Entries to append to `[[jwt.also-verify]]`.
    #[serde(rename = "also-verify")]
    #[serde(default = "Default::default")]
    also_verify: Vec<JWTAlsoVerifyToml>,
}

/// A key whose tokens are accepted besides those of the signing key.
#[derive(Clone)]
struct AlsoVerifyKey {
    /// Where it is configured, such as `[[jwt.also-verify]] #2`, for messages.
    location: String,

    /// The key.
    key: VerifyingKey,
}

/// JSON Web Token signing configuration.
#[derive(Clone)]
pub enum JWTSigningConfig {
    /// A key that signs and verifies JWTs.
    SignAndVerify(SigningKey),

    /// A key that only verifies JWTs.
    VerifyOnly(VerifyingKey),

    /// No key, only the algorithm if one is set. Only [`check_config`] accepts this, as the
    /// running server may take its key from the environment; [`load_config`] refuses it.
    Missing(Option<Algorithm>),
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

impl JWTConfig {
    /// Returns the signing configuration.
    pub fn signing_config(&self) -> &JWTSigningConfig {
        &self.signing_config
    }

    /// Returns the key that verifies the signing key's tokens, or `None` if no key is
    /// configured.
    pub fn verifier(&self) -> Option<&VerifyingKey> {
        self.verifiers.as_ref().map(|set| &set.keys()[0])
    }

    /// Returns the keys that verify received tokens, the signing key's first, or `None` if no
    /// signing key is configured.
    ///
    /// They are built once, when the configuration is loaded.
    pub fn verifiers(&self) -> Option<&VerifierSet> {
        self.verifiers.as_ref()
    }

    /// Replaces the signing configuration, and the verifiers built from it.
    ///
    /// Panics if the new signing key is also an also-verify key.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_signing_config(&mut self, signing_config: JWTSigningConfig) {
        self.verifiers = build_verifiers(&signing_config, &self.also_verify)
            .expect("invalid signing key for the also-verify keys");
        self.signing_config = signing_config;
    }
}

impl JWTSigningConfig {
    /// Returns the algorithm of the key, or the configured algorithm if there is no key.
    pub fn algorithm(&self) -> Option<Algorithm> {
        match self {
            Self::SignAndVerify(key) => Some(key.algorithm()),
            Self::VerifyOnly(key) => Some(key.algorithm()),
            Self::Missing(algorithm) => *algorithm,
        }
    }

    /// Returns the key that verifies tokens, or `None` if there is no key.
    ///
    /// For an RS256 key pair it holds only the public key, so verifying does not need a copy
    /// of the private key.
    pub fn verifier(&self) -> Option<VerifyingKey> {
        match self {
            Self::SignAndVerify(key) => Some(key.verifying_key()),
            Self::VerifyOnly(key) => Some(key.clone()),
            Self::Missing(_) => None,
        }
    }

    /// Returns the key that signs tokens, or `None` if the configuration can
    /// only verify them or has no key.
    pub fn signer(&self) -> Option<&SigningKey> {
        match self {
            Self::SignAndVerify(key) => Some(key),
            Self::VerifyOnly(_) | Self::Missing(_) => None,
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

/// Reads the older JWT key environment variables, in order of precedence.
///
/// Returns [`JWTSigningConfig::Missing`] if none is set.
fn load_jwt_signing_config_from_env() -> Result<JWTSigningConfig> {
    if let Some(config) = load_token_rs256_pubkey_from_env()? {
        Ok(config)
    } else if let Some(config) = load_token_rs256_secret_from_env()? {
        Ok(config)
    } else if let Some(config) = load_token_hs256_secret_from_env()? {
        Ok(config)
    } else {
        Ok(JWTSigningConfig::Missing(None))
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
        if let Err(env::VarError::NotUnicode(_)) = env::var(k) {
            bail!("the environment variable {k} is not valid Unicode");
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

    Ok(Some(JWTSigningConfig::SignAndVerify(SigningKey::Hs256(
        secret,
    ))))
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

    Ok(Some(JWTSigningConfig::SignAndVerify(SigningKey::Rs256(
        Box::new(secret),
    ))))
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

    Ok(Some(JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(
        pubkey,
    ))))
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
            also_verify,
            unknown,
        } = toml.unwrap_or_default();

        let signing_config =
            resolve_jwt_signing(signing_config.unwrap_or_default(), read_token_var)
                .map_err(|e| format!("{e:#}"))?;
        let also_verify =
            resolve_also_verify(also_verify, read_token_var).map_err(|e| format!("{e:#}"))?;
        let verifiers =
            build_verifiers(&signing_config, &also_verify).map_err(|e| format!("{e:#}"))?;

        Ok(Self {
            token_bound_issuer,
            token_bound_audiences,
            signing_config,
            also_verify,
            verifiers,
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

/// Resolves the also-verify keys: the `[[jwt.also-verify]]` entries `toml`, then those of
/// [`ENV_TOKEN_ALSO_VERIFY_BASE64`], which `lookup` returns as [`resolve_jwt_signing`]'s does.
///
/// Each entry has `token-algorithm` and one key: the secret for `hs256`, the public key for
/// `rs256` and `ml-dsa-44`. There are at most [`MAX_ALSO_VERIFY`] in all. Every error names
/// the entry.
fn resolve_also_verify(
    toml: Vec<JWTAlsoVerifyToml>,
    lookup: impl Fn(&str) -> Result<Option<String>>,
) -> Result<Vec<AlsoVerifyKey>> {
    let from_env = match lookup(ENV_TOKEN_ALSO_VERIFY_BASE64)? {
        Some(encoded) => {
            let decoded = BASE64_STANDARD
                .decode(encoded.trim())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .with_context(|| {
                    format!("{ENV_TOKEN_ALSO_VERIFY_BASE64} is not base64 of UTF-8 text")
                })?;
            toml::from_str::<AlsoVerifyEnvToml>(&decoded)
                .map_err(|e| parse_error(&decoded, &e))
                .with_context(|| {
                    format!(
                        "{ENV_TOKEN_ALSO_VERIFY_BASE64} must be the base64 of [[also-verify]] \
                        tables"
                    )
                })?
                .also_verify
        }
        None => Vec::new(),
    };

    let count = toml.len() + from_env.len();
    if count > MAX_ALSO_VERIFY {
        bail!(
            "{count} also-verify keys are configured ({} in [[jwt.also-verify]], {} in \
            {ENV_TOKEN_ALSO_VERIFY_BASE64}); at most {MAX_ALSO_VERIFY} are accepted",
            toml.len(),
            from_env.len()
        );
    }

    let toml_len = toml.len();
    toml.into_iter()
        .chain(from_env)
        .enumerate()
        .map(|(i, entry)| {
            let location = if i < toml_len {
                format!("[[jwt.also-verify]] #{}", i + 1)
            } else {
                format!(
                    "[[jwt.also-verify]] #{} ({ENV_TOKEN_ALSO_VERIFY_BASE64} #{})",
                    i + 1,
                    i - toml_len + 1
                )
            };
            let key = decode_also_verify(entry).with_context(|| location.clone())?;
            Ok(AlsoVerifyKey { location, key })
        })
        .collect()
}

/// Decodes the key of one also-verify entry.
fn decode_also_verify(entry: JWTAlsoVerifyToml) -> Result<VerifyingKey> {
    let JWTAlsoVerifyToml {
        algorithm,
        secret_base64,
        pubkey_base64,
        hs256_secret_base64,
        rs256_secret_base64,
        rs256_pubkey_base64,
    } = entry;

    for (name, value, instead) in [
        (
            "token-hs256-secret-base64",
            hs256_secret_base64.is_some(),
            "token-algorithm = \"hs256\" with token-secret-base64",
        ),
        (
            "token-rs256-secret-base64",
            rs256_secret_base64.is_some(),
            "token-algorithm = \"rs256\" with token-pubkey-base64, the public key. To get it, \
            save the token-rs256-secret-base64 value to a file and run \
            `atticusadm show-jwt-public-key --key-file <file> --algorithm rs256`",
        ),
        (
            "token-rs256-pubkey-base64",
            rs256_pubkey_base64.is_some(),
            "token-algorithm = \"rs256\" with token-pubkey-base64",
        ),
    ] {
        if value {
            bail!("{name} is only accepted in [jwt.signing]; here, use {instead}");
        }
    }

    let Some(algorithm) = algorithm else {
        bail!("token-algorithm is required: hs256, ml-dsa-44 or rs256");
    };
    match (algorithm, secret_base64, pubkey_base64) {
        (_, Some(_), Some(_)) => {
            bail!("token-secret-base64 and token-pubkey-base64 are both set; set only one")
        }
        (Algorithm::Hs256, Some(s), None) => Ok(decode_secret_base64(Algorithm::Hs256, &s)
            .context("token-secret-base64")?
            .verifying_key()),
        (Algorithm::Hs256, None, _) => {
            bail!("HS256 has no public key: set token-secret-base64, the shared secret")
        }
        (_, Some(_), None) => bail!(
            "also-verify keys only verify: set token-pubkey-base64, the public key, instead of \
            token-secret-base64, so that the private key does not stay in the configuration. To get \
            the public key, save the token-secret-base64 value to a file and run \
            `atticusadm show-jwt-public-key --key-file <file> --algorithm <token-algorithm>`"
        ),
        (_, None, Some(s)) => {
            Ok(decode_pubkey_base64(algorithm, &s).context("token-pubkey-base64")?)
        }
        (_, None, None) => bail!("token-pubkey-base64 is required: the public key"),
    }
}

/// Builds the keys that verify received tokens: the signing key's, then `also_verify`.
///
/// Returns `None` if there is no signing key, after checking `also_verify` alone. Fails if a
/// key is configured twice.
fn build_verifiers(
    signing_config: &JWTSigningConfig,
    also_verify: &[AlsoVerifyKey],
) -> Result<Option<VerifierSet>> {
    let primary = signing_config.verifier();
    let mut locations: Vec<&str> = Vec::new();
    let mut keys = Vec::new();
    if let Some(key) = &primary {
        locations.push("[jwt.signing]");
        keys.push(key.clone());
    }
    for entry in also_verify {
        locations.push(&entry.location);
        keys.push(entry.key.clone());
    }
    if keys.is_empty() {
        return Ok(None);
    }

    let set = VerifierSet::new(keys).map_err(|e| match e {
        crate::access::Error::DuplicateVerifyingKey { first, second } => anyhow::anyhow!(
            "{} is the same key as {}; remove one",
            locations[second],
            locations[first]
        ),
        e => e.into(),
    })?;
    Ok(primary.map(|_| set))
}

/// Resolves the JWT signing configuration from the `[jwt.signing]` table and the environment.
///
/// `lookup` returns an environment variable, or `None` if it is unset or empty. The rules,
/// in order, each failing with an error that names the keys involved:
///
/// 1. The older keys and the `token-algorithm` form are never combined, whether they come
///    from the file or the environment.
/// 2. At most one older key is set in the file. It is used, and the older environment
///    variables are not read.
/// 3. Each field of the `token-algorithm` form comes from the file, else from its
///    environment variable. `token-algorithm` is required, and exactly one key field.
/// 4. Otherwise the older environment variables are read, as before the `token-algorithm`
///    form existed.
///
/// A configuration with no key, with or without an algorithm, is [`JWTSigningConfig::Missing`].
/// Only [`check_config`] accepts that: [`require_jwt_key`] refuses it everywhere else.
fn resolve_jwt_signing(
    toml: JWTSigningToml,
    lookup: impl Fn(&str) -> Result<Option<String>>,
) -> Result<JWTSigningConfig> {
    let JWTSigningToml {
        algorithm,
        secret_base64,
        pubkey_base64,
        hs256_secret_base64,
        rs256_secret_base64,
        rs256_pubkey_base64,
    } = toml;

    let legacy_toml: Vec<(&str, String, LegacyKey)> = [
        (
            "token-hs256-secret-base64",
            hs256_secret_base64,
            LegacyKey::Hs256Secret,
        ),
        (
            "token-rs256-secret-base64",
            rs256_secret_base64,
            LegacyKey::Rs256Secret,
        ),
        (
            "token-rs256-pubkey-base64",
            rs256_pubkey_base64,
            LegacyKey::Rs256Pubkey,
        ),
    ]
    .into_iter()
    .filter_map(|(name, value, key)| Some((name, value?, key)))
    .collect();

    let mut legacy_names: Vec<&str> = legacy_toml.iter().map(|(name, ..)| *name).collect();
    for name in LEGACY_TOKEN_ENV {
        // A variable that cannot be read is still set; it is an error only where it is used.
        if !matches!(lookup(name), Ok(None)) {
            legacy_names.push(name);
        }
    }

    let algorithm = match algorithm {
        Some(algorithm) => Some(("token-algorithm", algorithm)),
        None => match lookup(ENV_TOKEN_ALGORITHM)? {
            Some(s) => Some((ENV_TOKEN_ALGORITHM, parse_algorithm(&s)?)),
            None => None,
        },
    };
    let secret = file_or_env(
        "token-secret-base64",
        secret_base64,
        ENV_TOKEN_SECRET_BASE64,
        &lookup,
    )?;
    let pubkey = file_or_env(
        "token-pubkey-base64",
        pubkey_base64,
        ENV_TOKEN_PUBKEY_BASE64,
        &lookup,
    )?;
    let new_names: Vec<&str> = [
        algorithm.map(|(name, _)| name),
        secret.as_ref().map(|(name, _)| *name),
        pubkey.as_ref().map(|(name, _)| *name),
    ]
    .into_iter()
    .flatten()
    .collect();

    if !legacy_names.is_empty() && !new_names.is_empty() {
        let legacy = legacy_names.join(", ");
        bail!(
            "JWT signing is configured in two forms: {legacy} (the older form) and {} (the \
            token-algorithm form). Use one: to switch to token-algorithm, remove {legacy} \
            from the configuration file and the environment.",
            new_names.join(", ")
        );
    }

    match legacy_toml.as_slice() {
        [] => {}
        [(name, value, key)] => return key.decode(value).with_context(|| name.to_string()),
        [(first, ..), (second, ..), ..] => {
            bail!("{first} and {second} are both set in [jwt.signing]; set only one")
        }
    }

    if !new_names.is_empty() {
        let Some((_, algorithm)) = algorithm else {
            bail!(
                "{} is set, but token-algorithm is not; set token-algorithm (or \
                {ENV_TOKEN_ALGORITHM}) to hs256, ml-dsa-44 or rs256",
                new_names.join(", ")
            );
        };
        return match (secret, pubkey) {
            (Some((secret_name, _)), Some((pubkey_name, _))) => bail!(
                "{secret_name} and {pubkey_name} are both set; set only {secret_name} to sign \
                and verify JWTs, or only {pubkey_name} to verify them"
            ),
            (Some((name, s)), None) => Ok(JWTSigningConfig::SignAndVerify(
                decode_secret_base64(algorithm, &s).with_context(|| name.to_string())?,
            )),
            (None, Some((name, s))) => Ok(JWTSigningConfig::VerifyOnly(
                decode_pubkey_base64(algorithm, &s).with_context(|| name.to_string())?,
            )),
            (None, None) => Ok(JWTSigningConfig::Missing(Some(algorithm))),
        };
    }

    if legacy_names.is_empty() {
        return Ok(JWTSigningConfig::Missing(None));
    }
    load_jwt_signing_config_from_env()
}

/// An older `[jwt.signing]` key, an alias for the `token-algorithm` form.
#[derive(Clone, Copy)]
enum LegacyKey {
    /// `token-hs256-secret-base64`.
    Hs256Secret,

    /// `token-rs256-secret-base64`.
    Rs256Secret,

    /// `token-rs256-pubkey-base64`.
    Rs256Pubkey,
}

impl LegacyKey {
    /// Decodes the key's base64 value `s`, exactly as before the `token-algorithm` form
    /// existed.
    fn decode(self, s: &str) -> Result<JWTSigningConfig> {
        Ok(match self {
            Self::Hs256Secret => JWTSigningConfig::SignAndVerify(SigningKey::Hs256(
                decode_token_hs256_secret_base64(s)?,
            )),
            Self::Rs256Secret => JWTSigningConfig::SignAndVerify(SigningKey::Rs256(Box::new(
                decode_token_rs256_secret_base64(s)?,
            ))),
            Self::Rs256Pubkey => JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(
                decode_token_rs256_pubkey_base64(s)?,
            )),
        })
    }
}

/// Returns the `[jwt.signing]` field `file_name` with its value `file_value` if it is set,
/// else the environment variable `env_name`, each with the name it was found under.
fn file_or_env(
    file_name: &'static str,
    file_value: Option<String>,
    env_name: &'static str,
    lookup: impl Fn(&str) -> Result<Option<String>>,
) -> Result<Option<(&'static str, String)>> {
    match file_value {
        Some(value) => Ok(Some((file_name, value))),
        None => Ok(lookup(env_name)?.map(|value| (env_name, value))),
    }
}

/// Parses the value of [`ENV_TOKEN_ALGORITHM`], with the names `token-algorithm` accepts.
fn parse_algorithm(s: &str) -> Result<Algorithm> {
    Algorithm::deserialize(IntoDeserializer::<de::value::Error>::into_deserializer(s))
        .with_context(|| format!("{ENV_TOKEN_ALGORITHM} is invalid"))
}

/// Reads the environment variable `key` for [`resolve_jwt_signing`].
///
/// Empty counts as unset. Fails if the variable is not valid Unicode.
fn read_token_var(key: &str) -> Result<Option<String>> {
    match env::var(key) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            bail!("the environment variable {key} is not valid Unicode")
        }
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
    /// deprecated, without the "warning: " prefix.
    pub fn deprecation_warning(&self) -> Option<&'static str> {
        match self.r#type {
            CompressionType::Brotli => Some(
                "compression type \"brotli\" is deprecated and will be refused in a \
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

/// Deserializes `[chunking]`, refusing sizes that are zero, out of order, or
/// on which the chunker cannot make progress.
///
/// The sizes are not checked while chunking is disabled
/// (`nar-size-threshold = 0`), as nothing reads them then.
fn deserialize_chunking<'de, D>(deserializer: D) -> Result<ChunkingConfig, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let chunking = ChunkingConfig::deserialize(deserializer)?;
    let (min, avg, max) = (chunking.min_size, chunking.avg_size, chunking.max_size);

    // The chunker emits no chunk from a full buffer of `max` bytes unless
    // `min < max`, and the upload then spins forever.
    if chunking.nar_size_threshold != 0 && (min == 0 || min > avg || avg > max || min == max) {
        return Err(Error::custom(format!(
            "chunking sizes must be non-zero, with min-size <= avg-size <= max-size \
            and min-size < max-size, but they are {min}, {avg} and {max}"
        )));
    }

    Ok(chunking)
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

    // An also-verify entry holds a secret only for HS256: the others hold public keys.
    let also_verify_secret = get(&["jwt", "also-verify"])
        .and_then(toml::Value::as_array)
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry.get("token-secret-base64").is_some())
        });

    SECRET_KEYS.iter().any(|key| get(key).is_some())
        || also_verify_secret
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
    let config: Config = toml::from_str(s).map_err(|e| parse_error(s, &e))?;
    for key in config.unknown_keys() {
        eprintln!("{}", unknown_key_warning(&key, source));
    }
    Ok(config)
}

/// Describes the error `e` from parsing the configuration `s` by its position and message.
///
/// It leaves out the excerpt of `s` that the error's `Display` shows, as that line may
/// hold a credential, and the string values that serde quotes in the message.
fn parse_error(s: &str, e: &toml::de::Error) -> anyhow::Error {
    let message = redact_quoted_strings(e.message());
    let Some(before) = e.span().and_then(|span| s.get(..span.start)) else {
        return anyhow!("invalid configuration: {message}");
    };
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        + 1;
    anyhow!("invalid configuration at line {line}, column {column}: {message}")
}

/// Replaces each string value that serde quotes in `message`, as in
/// `invalid type: string "value", expected a boolean`, with `a string`.
fn redact_quoted_strings(message: &str) -> String {
    const QUOTED: &str = "string \"";

    let mut redacted = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(start) = rest.find(QUOTED) {
        redacted.push_str(&rest[..start]);
        redacted.push_str("a string");
        // The value is escaped as by `Debug`, so a quote in it is preceded by a backslash.
        let mut escaped = false;
        let end = rest[start + QUOTED.len()..].find(|c| {
            let closes = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closes
        });
        rest = match end {
            Some(end) => &rest[start + QUOTED.len() + end + 1..],
            None => "",
        };
    }
    redacted.push_str(rest);
    redacted
}

fn unknown_key_warning(key: &str, source: &str) -> String {
    format!(
        "warning: ignoring unknown key `{key}` in {source}; \
        unknown keys will be rejected in a future version"
    )
}

/// Loads the configuration in the standard order.
///
/// Refuses to load a configuration whose JWT key is missing or too weak to
/// use. Prints a warning to stderr if the key is below the recommended size,
/// if it is RS256, which is deprecated, if a PostgreSQL connection over TCP
/// would not verify the server's certificate, or if the compression type is
/// deprecated.
pub async fn load_config(config_path: Option<&Path>, allow_oobe: bool) -> Result<Config> {
    load(config_path, allow_oobe, false).await
}

/// Loads the configuration as [`load_config`] does, without the out-of-box
/// setup, for `atticusd --mode check-config`.
///
/// Unlike [`load_config`], it accepts a configuration with no JWT key, with or
/// without `token-algorithm`, as the running server may take its key from
/// its environment. Its [`JWTConfig::verifier`] is then `None`. Whatever is
/// set is checked in full.
pub async fn check_config(config_path: Option<&Path>) -> Result<Config> {
    load(config_path, false, true).await
}

async fn load(
    config_path: Option<&Path>,
    allow_oobe: bool,
    allow_missing_jwt_key: bool,
) -> Result<Config> {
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

    // After the parse, so that every source above, the out-of-box setup's included, is
    // checked, and other errors in the configuration are reported first.
    if !allow_missing_jwt_key {
        require_jwt_key(&config)?;
    }

    for warning in config_warnings(&config)? {
        eprintln!("warning: {warning}");
    }
    Ok(config)
}

/// Refuses a configuration with no JWT key, which only [`check_config`] accepts.
fn require_jwt_key(config: &Config) -> Result<()> {
    match config.jwt.signing_config() {
        JWTSigningConfig::Missing(None) => bail!(
            "\n\
            You must configure JWT signing and verification in the [jwt.signing] \
            block of your TOML configuration:\n\
            \n\
            * token-algorithm: hs256, ml-dsa-44, or rs256 (deprecated)\n\
            * and either token-secret-base64, to sign and verify JWTs,\n\
            * or token-pubkey-base64 (ml-dsa-44 and rs256 only), to only verify them.\n\
            \n\
            Each can instead be set by its environment variable: \
            {ENV_TOKEN_ALGORITHM}, {ENV_TOKEN_SECRET_BASE64} and \
            {ENV_TOKEN_PUBKEY_BASE64}. A value in the configuration takes \
            precedence.\n\
            \n\
            The older options still work, but not together with the ones above. \
            In the [jwt.signing] block, set one of:\n\
            \n\
            * token-rs256-pubkey-base64\n\
            * token-rs256-secret-base64\n\
            * token-hs256-secret-base64\n\
            \n\
            or set one of the following environment variables:\n\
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
        ),
        JWTSigningConfig::Missing(Some(_)) => bail!(
            "token-algorithm is set, but no key is: set token-secret-base64 (or \
            {ENV_TOKEN_SECRET_BASE64}) to sign and verify JWTs, or token-pubkey-base64 (or \
            {ENV_TOKEN_PUBKEY_BASE64}) to only verify them"
        ),
        JWTSigningConfig::SignAndVerify(_) | JWTSigningConfig::VerifyOnly(_) => Ok(()),
    }
}

/// Returns the warnings to print for a loaded configuration, without the
/// "warning: " prefix:
///
/// - a JWT key, the signing key or an also-verify key, below the recommended
///   size;
/// - RS256, which is deprecated, configured as the signing algorithm, with or
///   without a key, or as an also-verify key: one warning that lists them;
/// - a PostgreSQL connection over TCP that would not verify the server's
///   certificate;
/// - a deprecated compression type.
///
/// Fails, before returning any warning, if a JWT key is too weak to use.
fn config_warnings(config: &Config) -> Result<Vec<String>> {
    let signing_config = config.jwt.signing_config();
    let mut warnings = Vec::new();

    warnings.extend(check_jwt_key_strength(signing_config)?);
    for entry in &config.jwt.also_verify {
        let warning = check_key_strength(verifying_key_strength(&entry.key))
            .with_context(|| entry.location.clone())?;
        warnings.extend(warning.map(|w| format!("{}: {w}", entry.location)));
    }

    let mut rs256: Vec<&str> = Vec::new();
    if signing_config.algorithm() == Some(Algorithm::Rs256) {
        rs256.push("[jwt.signing]");
    }
    for entry in &config.jwt.also_verify {
        if entry.key.algorithm() == Algorithm::Rs256 {
            rs256.push(&entry.location);
        }
    }
    if !rs256.is_empty() {
        warnings.push(rs256_deprecation_warning(&rs256));
    }
    warnings.extend(postgres_tls_warning(&config.database.url));
    warnings.extend(config.compression.deprecation_warning().map(str::to_string));

    Ok(warnings)
}

/// Returns the warning printed while RS256 keys are configured at `locations`, without the
/// "warning: " prefix.
fn rs256_deprecation_warning(locations: &[&str]) -> String {
    format!(
        "RS256 JWT keys are deprecated and will be refused in a future version: {}.\n\
        {RS256_DEPRECATION_ADVICE}",
        locations.join(", ")
    )
}

/// Applies the key-strength policy of [`check_key_strength`] to a signing
/// config, returning the warning to print, if any.
fn check_jwt_key_strength(signing_config: &JWTSigningConfig) -> Result<Option<String>> {
    use JWTSigningConfig::{Missing, SignAndVerify, VerifyOnly};

    let strength = match signing_config {
        SignAndVerify(SigningKey::Hs256(key)) => KeyStrength::of_hs256(key),
        SignAndVerify(SigningKey::Rs256(key)) => KeyStrength::of_rs256_keypair(key),
        SignAndVerify(SigningKey::MlDsa44(_)) => KeyStrength::Fixed {
            alg: Algorithm::MlDsa44,
        },
        VerifyOnly(key) => verifying_key_strength(key),
        Missing(_) => return Ok(None),
    };

    Ok(check_key_strength(strength)?)
}

/// Measures a key that verifies tokens, for [`check_key_strength`].
fn verifying_key_strength(key: &VerifyingKey) -> KeyStrength {
    match key {
        VerifyingKey::Hs256(key) => KeyStrength::of_hs256(key),
        VerifyingKey::Rs256(key) => KeyStrength::of_rs256_pubkey(key),
        VerifyingKey::MlDsa44(_) => KeyStrength::Fixed {
            alg: Algorithm::MlDsa44,
        },
    }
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
