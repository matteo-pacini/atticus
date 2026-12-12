//! A binary cache.

use std::fmt;

use displaydoc::Display;
use sea_orm::entity::prelude::*;

use super::Json;
use crate::cache_keyring::{self, CacheKeyring, StoredKeypair, classify};
use crate::error::{ErrorKind, ServerResult};
use attic::signing::NixKeypair;

pub type CacheModel = Model;

/// A binary cache.
///
/// Its `Debug` output omits the keypair.
#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cache")]
pub struct Model {
    /// Unique numeric ID of the cache.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// Unique name of the cache.
    #[sea_orm(column_type = "String(StringLen::N(50))", unique, indexed)]
    pub name: String,

    /// Signing keypair for the cache: the canonical plaintext keypair or an
    /// `atticus-enc-v1` envelope (see [`crate::cache_keyring`]).
    ///
    /// Use [`Model::decrypt_keypair`] to read it.
    pub keypair: String,

    /// Whether the cache is public or not.
    ///
    /// Anonymous clients are implicitly granted the "pull"
    /// permission to public caches.
    pub is_public: bool,

    /// The Nix store path this binary cache uses.
    pub store_dir: String,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    pub priority: i32,

    /// A list of signing key names for upstream caches.
    pub upstream_cache_key_names: Json<Vec<String>>,

    /// Timestamp when the binary cache is created.
    pub created_at: ChronoDateTimeUtc,

    /// Timestamp when the binary cache is deleted.
    pub deleted_at: Option<ChronoDateTimeUtc>,

    /// The retention period of the cache, in seconds.
    pub retention_period: Option<i32>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::object::Entity")]
    Object,
}

/// Why the signing keypair of a cache cannot be used.
#[derive(Debug, Display)]
pub enum KeypairError {
    /// Cannot open the signing keypair of cache "{cache}": {error}
    Open {
        /// Name of the cache.
        cache: String,

        /// The keyring error.
        error: cache_keyring::Error,
    },

    /// The signing keypair of cache "{cache}" is encrypted with key id "{kid}", but no cache key encryption key is configured.
    NoKek {
        /// Name of the cache.
        cache: String,

        /// Key id named by the envelope.
        kid: String,
    },

    /// The signing keypair of cache "{cache}" is stored unencrypted, but require-encrypted is set. Run "atticusadm cache-keys encrypt".
    Unencrypted {
        /// Name of the cache.
        cache: String,
    },

    /// Cannot store the signing keypair of cache "{cache}": {error}
    Seal {
        /// Name of the cache.
        cache: String,

        /// The keyring error.
        error: cache_keyring::Error,
    },
}

impl std::error::Error for KeypairError {}

impl Model {
    /// Returns the signing keypair of the cache.
    ///
    /// A plaintext keypair is rejected if `require_encrypted` is set. An
    /// envelope needs `keyring` to hold the key it names.
    pub fn decrypt_keypair(
        &self,
        keyring: Option<&CacheKeyring>,
        require_encrypted: bool,
    ) -> ServerResult<NixKeypair> {
        let cache = self.name.clone();
        let error = match classify(&self.keypair) {
            StoredKeypair::Plaintext if require_encrypted => KeypairError::Unencrypted { cache },
            StoredKeypair::Envelope { kid } if keyring.is_none() => KeypairError::NoKek {
                cache,
                kid: kid.to_string(),
            },
            _ => match CacheKeyring::open_stored(keyring, &self.name, &self.keypair) {
                Ok(keypair) => return Ok(keypair),
                Err(error) => KeypairError::Open { cache, error },
            },
        };
        Err(ErrorKind::KeypairError(error).into())
    }
}

/// Returns the value to store as the keypair of the cache `cache_name`: an
/// envelope if `keyring` has a current key, otherwise the plaintext keypair.
pub fn seal_keypair(
    keyring: Option<&CacheKeyring>,
    cache_name: &str,
    keypair: &NixKeypair,
) -> ServerResult<String> {
    CacheKeyring::seal_for_storage(keyring, cache_name, keypair)
        .map(|sealed| sealed.as_str().to_owned())
        .map_err(|error| {
            ErrorKind::KeypairError(KeypairError::Seal {
                cache: cache_name.to_owned(),
                error,
            })
            .into()
        })
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Model")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("keypair", &"<redacted>")
            .field("is_public", &self.is_public)
            .field("store_dir", &self.store_dir)
            .field("priority", &self.priority)
            .field("upstream_cache_key_names", &self.upstream_cache_key_names)
            .field("created_at", &self.created_at)
            .field("deleted_at", &self.deleted_at)
            .field("retention_period", &self.retention_period)
            .finish()
    }
}

impl Related<super::object::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Object.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
