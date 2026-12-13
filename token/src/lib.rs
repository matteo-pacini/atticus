//! Access control.
//!
//! Access control in Attic is simple and stateless \[0\] - The server validates
//! the JWT against the configured key and allows access based on the `https://jwt.attic.rs/v1`
//! claim.
//!
//! One primary goal of the Attic Server is easy scalability. It's designed
//! to be deployed to serverless platforms like fly.io and have fast
//! cold-start times. Instances are created and destoyed rapidly in response
//! to requests.
//!
//! \[0\] We may revisit this later :)
//!
//! ## Opaqueness
//!
//! The token format is unstable and claims beyond the standard ones defined
//! in RFC 7519 should never be interpreted by the client. The token might not
//! even be a valid JWT, in which case the client must not throw an error.
//!
//! ## Cache discovery
//!
//! If the JWT grants any permission at all to the requested cache name,
//! then the bearer is able to discover the presence of the cache, meaning
//! that NoSuchCache or Forbidden can be returned depending on the scenario.
//! Otherwise, the user will get a generic 401 response (Unauthorized)
//! regardless of the request (or whether the cache exists or not).
//!
//! ## Supplying the token
//!
//! The JWT can be supplied to the server in one of two ways:
//!
//! - As a normal Bearer token.
//! - As the password in Basic Auth (used by Nix). The username is ignored.
//!
//! To add the token to Nix, use the following format in `~/.config/nix/netrc`:
//!
//! ```text
//! machine attic.server.tld password eyJhb...
//! ```
//!
//! ## Example token
//!
//! ```json
//! {
//!   "sub": "meow",
//!   "exp": 4102324986,
//!   "https://jwt.attic.rs/v1": {
//!     "caches": {
//!       "cache-rw": {
//!         "w": 1,
//!         "r": 1
//!       },
//!       "cache-ro": {
//!         "r": 1
//!       },
//!       "team-*": {
//!         "w": 1,
//!         "r": 1,
//!         "cc": 1
//!       }
//!     }
//!   }
//! }
//! ```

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
    deny(unused_imports, unused_mut, unused_variables)
)]

pub mod strength;
pub mod util;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::error::Error as StdError;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Utc};
use displaydoc::Display;
use indexmap::IndexMap;
use jwt_simple::prelude::{
    Duration, MLDSAKeyPairLike, MLDSAPublicKeyLike, RSAKeyPairLike, RSAPublicKeyLike,
    VerificationOptions,
};
pub use jwt_simple::{
    JWTError,
    algorithms::{
        HS256Key, MACLike, MLDSA44KeyPair, MLDSA44PublicKey, RS256KeyPair, RS256PublicKey,
    },
    claims::{Claims, JWTClaims},
    prelude::UnixTimeStamp,
};
use serde::{Deserialize, Serialize};
use serde_with::{BoolFromInt, serde_as};

use attic::cache::{CacheName, CacheNamePattern};

/// Custom claim namespace for the AtticAccess information.
///
/// Custom claim namespaces are required by platforms like Auth0, and
/// custom claims without one will be silently dropped.
///
/// <https://auth0.com/docs/security/tokens/json-web-tokens/create-namespaced-custom-claims>
///
/// Also change the `#[serde(rename)]` below if you change this.
pub const CLAIM_NAMESPACE: &str = "https://jwt.attic.rs/v1";

macro_rules! require_permission_function {
    ($name:ident, $descr:literal, $member:ident) => {
        pub fn $name(&self) -> Result<()> {
            if !self.$member {
                tracing::debug!("Client has no {} permission", $descr);
                if self.can_discover() {
                    Err(Error::PermissionDenied)
                } else {
                    Err(Error::NoDiscoveryPermission)
                }
            } else {
                Ok(())
            }
        }
    };
}

/// A validated JSON Web Token.
#[derive(Debug)]
pub struct Token(JWTClaims<TokenClaims>);

/// Claims of a JSON Web Token.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenClaims {
    /// Attic namespace.
    #[serde(rename = "https://jwt.attic.rs/v1")]
    attic_ns: AtticAccess,
}

/// Permissions granted to a client.
///
/// This is the content of the `attic-access` claim in JWTs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AtticAccess {
    /// Cache permissions.
    ///
    /// Keys here may include wildcards.
    caches: IndexMap<CacheNamePattern, CachePermission>,
}

/// Permission to a single cache.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachePermission {
    /// Can pull objects from the cache.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "r")]
    #[serde_as(as = "BoolFromInt")]
    pub pull: bool,

    /// Can push objects to the cache.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "w")]
    #[serde_as(as = "BoolFromInt")]
    pub push: bool,

    /// Can delete objects from the cache.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "d")]
    #[serde_as(as = "BoolFromInt")]
    pub delete: bool,

    /// Can create the cache itself.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cc")]
    #[serde_as(as = "BoolFromInt")]
    pub create_cache: bool,

    /// Can reconfigure the cache.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cr")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache: bool,

    /// Can configure retention/quota settings.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cq")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache_retention: bool,

    /// Can destroy the cache itself.
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cd")]
    #[serde_as(as = "BoolFromInt")]
    pub destroy_cache: bool,
}

pub type Result<T> = std::result::Result<T, Error>;

/// An access error.
#[derive(Debug, Display)]
#[ignore_extra_doc_attributes]
pub enum Error {
    /// User has no permission to this cache.
    NoDiscoveryPermission,

    /// User does not have permission to complete this action.
    ///
    /// This implies that there is some permission granted to the
    /// user, so the user is authorized to discover the cache.
    PermissionDenied,

    /// JWT error: {0}
    TokenError(jwt_simple::Error),

    /// Base64 decode error: {0}
    Base64Error(base64::DecodeError),

    /// RSA Key error: {0}
    RsaKeyError(rsa::pkcs1::Error),

    /// Failure decoding the base64 layer of the base64 encoded PEM
    Utf8Error(std::str::Utf8Error),

    /// HS256 has no public key: its shared secret both signs and verifies
    Hs256HasNoPublicKey,

    /// This RS256 key is not a PEM key. RS256 takes the base64 of an RSA key in PEM, as OpenSSL writes it.
    Rs256KeyNotPem,

    /// This is a PEM key. ML-DSA-44 takes the base64 of a raw 32-byte seed (private key) or 1312-byte public key, not PEM; any 32 random bytes are a seed, e.g. from `openssl rand -base64 32`.
    MlDsaKeyIsPem,

    /// The ML-DSA-44 secret is {len} bytes; it must be the raw 32-byte seed. Generate one with `openssl rand -base64 32`; from an OpenSSL key file in DER, take its last 32 bytes (`tail -c 32`).
    MlDsaSeedLength {
        /// Length of the decoded secret in bytes.
        len: usize,
    },

    /// The ML-DSA-44 public key is {len} bytes; ML-DSA-44 public keys are 1312 bytes (an ML-DSA-65 key is 1952). From OpenSSL's DER output, take its last 1312 bytes (`tail -c 1312`).
    MlDsaPublicKeyLength {
        /// Length of the decoded public key in bytes.
        len: usize,
    },

    /// The HS256 secret is empty
    EmptyHs256Secret,

    /// The HS256 secret is {len} bytes long; secrets shorter than 12 bytes are refused. Generate a new random secret, e.g. with `openssl rand -base64 32`. Replacing the secret invalidates every token issued with the old one.
    ShortHs256Secret {
        /// Length of the decoded secret in bytes.
        len: usize,
    },

    /// The RS256 key is {bits} bits; keys shorter than 2048 bits are refused. RS256 is deprecated: instead of a new RSA key, switch to ML-DSA-44 or HS256. Replacing the key invalidates every token issued with the old one.
    WeakRs256Key {
        /// Bit length of the RSA modulus.
        bits: usize,
    },

    /// The RS256 key is {bits} bits; keys longer than 4096 bits are not supported. RS256 is deprecated: instead of a new RSA key, switch to ML-DSA-44 or HS256. Replacing the key invalidates every token issued with the old one.
    UnsupportedRs256KeySize {
        /// Bit length of the RSA modulus.
        bits: usize,
    },

    /// The RS256 key's public exponent is not 65537, the only one supported. RS256 is deprecated: instead of a new RSA key, switch to ML-DSA-44 or HS256. Replacing the key invalidates every token issued with the old one.
    UnsupportedRs256Exponent,

    /// A verifier set holds 1 to 5 keys; this one would hold {count}
    VerifyingKeyCount {
        /// The number of keys given.
        count: usize,
    },

    /// Keys {first} and {second} of the verifier set are the same key
    DuplicateVerifyingKey {
        /// The position of the first copy, from 0.
        first: usize,

        /// The position of the second copy, from 0.
        second: usize,
    },

    /// No configured key has the token's algorithm {alg:?} (and, for ML-DSA-44, its key ID)
    NoMatchingKey {
        /// The `alg` header of the token, as it came.
        alg: String,
    },
}

/// A JWT signature algorithm that Atticus accepts.
///
/// It deserializes from `hs256`, `rs256` or `ml-dsa-44`, never from a JOSE
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
pub enum Algorithm {
    /// HMAC with SHA-256, keyed with a shared secret.
    #[serde(rename = "hs256")]
    Hs256,

    /// RSASSA-PKCS1-v1_5 with SHA-256. Deprecated: see
    /// [`Algorithm::is_deprecated`].
    #[serde(rename = "rs256")]
    Rs256,

    /// ML-DSA-44 (FIPS 204), as JOSE defines it in RFC 9964.
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
}

impl Algorithm {
    /// Returns the JOSE `alg` header value: `HS256`, `RS256` or `ML-DSA-44`.
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Rs256 => "RS256",
            Self::MlDsa44 => "ML-DSA-44",
        }
    }

    /// Returns whether the algorithm is deprecated and will be refused in a
    /// future version. Only RS256 is.
    pub const fn is_deprecated(self) -> bool {
        matches!(self, Self::Rs256)
    }
}

/// A key that signs tokens, and therefore also verifies them.
///
/// Build one with [`decode_secret_base64`]. An ML-DSA-44 key pair built that
/// way carries its key ID, so the tokens it signs have a `kid` header.
#[derive(Clone, Debug)]
pub enum SigningKey {
    /// An HS256 shared secret.
    Hs256(HS256Key),

    /// An RS256 key pair.
    Rs256(Box<RS256KeyPair>),

    /// An ML-DSA-44 key pair.
    MlDsa44(Box<MLDSA44KeyPair>),
}

/// A key that only verifies tokens. HS256's verifier is the shared secret.
///
/// Build one with [`decode_pubkey_base64`] or [`SigningKey::verifying_key`].
#[derive(Clone, Debug)]
pub enum VerifyingKey {
    /// An HS256 shared secret.
    Hs256(HS256Key),

    /// An RS256 public key.
    Rs256(RS256PublicKey),

    /// An ML-DSA-44 public key.
    MlDsa44(MLDSA44PublicKey),
}

impl SigningKey {
    /// Returns the algorithm of the key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Hs256(_) => Algorithm::Hs256,
            Self::Rs256(_) => Algorithm::Rs256,
            Self::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    /// Returns the key that verifies this key's tokens.
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Hs256(key) => VerifyingKey::Hs256(key.clone()),
            Self::Rs256(key) => VerifyingKey::Rs256(key.public_key()),
            Self::MlDsa44(key) => VerifyingKey::MlDsa44(key.public_key()),
        }
    }
}

impl VerifyingKey {
    /// Returns the algorithm of the key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Hs256(_) => Algorithm::Hs256,
            Self::Rs256(_) => Algorithm::Rs256,
            Self::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    /// Returns the key ID that tokens of this key carry as `kid`: the RFC 7638
    /// thumbprint of an ML-DSA-44 public key (RFC 9964, section 6), and `None`
    /// for HS256 and RS256, whose tokens have no `kid`.
    pub fn key_id(&self) -> Option<&str> {
        match self {
            Self::MlDsa44(key) => key.key_id().as_deref(),
            Self::Hs256(_) | Self::Rs256(_) => None,
        }
    }
}

/// The most keys a server accepts tokens from besides its signing key.
pub const MAX_ALSO_VERIFY: usize = 4;

/// The keys a server accepts tokens from: the signing key's verifier first,
/// then up to [`MAX_ALSO_VERIFY`] more, in order.
///
/// A token is checked only against the keys of its own `alg`, and an ML-DSA-44
/// token only against the key whose key ID is its `kid`, so it costs at most
/// `1 + MAX_ALSO_VERIFY` signature checks, and an ML-DSA-44 token at most one.
#[derive(Clone)]
pub struct VerifierSet {
    keys: Vec<VerifyingKey>,
}

impl VerifierSet {
    /// Builds a set from `keys`, the signing key's verifier first.
    ///
    /// Fails unless there are 1 to `1 + MAX_ALSO_VERIFY` keys, or if two of
    /// them are the same key: the same HS256 secret, RS256 public key or
    /// ML-DSA-44 public key.
    pub fn new(keys: Vec<VerifyingKey>) -> Result<Self> {
        if keys.is_empty() || keys.len() > 1 + MAX_ALSO_VERIFY {
            return Err(Error::VerifyingKeyCount { count: keys.len() });
        }
        for (second, key) in keys.iter().enumerate() {
            if let Some(first) = keys[..second].iter().position(|k| same_key(k, key)) {
                return Err(Error::DuplicateVerifyingKey { first, second });
            }
        }
        Ok(Self { keys })
    }

    /// Returns the keys, the signing key's verifier first.
    pub fn keys(&self) -> &[VerifyingKey] {
        &self.keys
    }

    /// Verifies and decodes a token, as [`Token::from_jwt`] does, with the
    /// first key that its signature verifies under.
    ///
    /// The candidates are the keys whose [`Algorithm::jose_name`] is the
    /// token's `alg`, byte for byte. For ML-DSA-44 that is only the key whose
    /// key ID is the token's `kid`, so a token without `kid` matches none; for
    /// HS256 and RS256, `kid` is ignored. Candidates are tried in order. Only a
    /// signature that does not verify moves on to the next candidate: any
    /// other error, such as an expired token under the right key, is returned.
    pub fn verify(
        &self,
        token: &str,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<Token> {
        // Unverified: the header only selects candidates, each of which then
        // checks the whole token.
        let metadata =
            jwt_simple::token::Token::decode_metadata(token).map_err(Error::TokenError)?;
        let alg = metadata.algorithm();
        let candidates = self.keys.iter().filter(|key| {
            key.algorithm().jose_name() == alg
                && (key.algorithm() != Algorithm::MlDsa44
                    || metadata
                        .key_id()
                        .is_some_and(|kid| key.key_id() == Some(kid)))
        });

        let mut last_error = None;
        for key in candidates {
            match Token::from_jwt(token, key, maybe_bound_issuer, maybe_bound_audiences) {
                Err(Error::TokenError(e)) if is_bad_signature(&e) => {
                    last_error = Some(Error::TokenError(e))
                }
                result => return result,
            }
        }
        Err(last_error.unwrap_or_else(|| Error::NoMatchingKey {
            alg: alg.to_string(),
        }))
    }
}

/// Whether a jwt-simple error says that the signature or tag did not verify.
fn is_bad_signature(e: &jwt_simple::Error) -> bool {
    matches!(
        e.downcast_ref::<jwt_simple::JWTError>(),
        Some(
            jwt_simple::JWTError::InvalidSignature | jwt_simple::JWTError::InvalidAuthenticationTag
        )
    )
}

/// Whether two verifying keys are the same key. Keys of different algorithms
/// never are.
fn same_key(a: &VerifyingKey, b: &VerifyingKey) -> bool {
    match (a, b) {
        (VerifyingKey::Hs256(a), VerifyingKey::Hs256(b)) => {
            jwt_simple::reexports::ct_codecs::verify(&a.to_bytes(), &b.to_bytes())
        }
        (VerifyingKey::Rs256(a), VerifyingKey::Rs256(b)) => {
            let (a, b) = (a.to_components(), b.to_components());
            a.n == b.n && a.e == b.e
        }
        (VerifyingKey::MlDsa44(a), VerifyingKey::MlDsa44(b)) => a.to_bytes() == b.to_bytes(),
        _ => false,
    }
}

impl Token {
    /// Verifies and decodes a token.
    ///
    /// The token must be signed with the algorithm of `key`, and be at most
    /// [`MAX_TOKEN_LENGTH`] bytes long. An ML-DSA-44 token must carry the key's
    /// key ID as `kid`.
    pub fn from_jwt(
        token: &str,
        key: &VerifyingKey,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<Self> {
        let mut opts = VerificationOptions {
            reject_before: None,
            accept_future: false,
            required_subject: None,
            required_key_id: None,
            required_signature_type: None,
            required_content_type: None,
            required_nonce: None,
            allowed_issuers: maybe_bound_issuer
                .as_ref()
                .map(|s| [s.to_owned()].into())
                .to_owned(),
            allowed_audiences: maybe_bound_audiences.to_owned(),
            time_tolerance: None,
            max_validity: None,
            max_token_length: Some(MAX_TOKEN_LENGTH),
            max_header_length: None,
            artificial_time: None,
        };

        match key {
            VerifyingKey::Hs256(key) => key.verify_token(token, Some(opts)),
            VerifyingKey::Rs256(key) => key.verify_token(token, Some(opts)),
            VerifyingKey::MlDsa44(key) => {
                // Atticus has signed every ML-DSA-44 token with a kid, so one
                // without is foreign. A key with no key ID requires its
                // thumbprint, so the kid is required either way.
                opts.required_key_id =
                    Some(key.key_id().clone().unwrap_or_else(|| key.jwk_thumbprint()));
                key.verify_token(token, Some(opts))
            }
        }
        .map_err(Error::TokenError)
        .map(Token)
    }

    /// Creates a new token with an expiration timestamp.
    ///
    /// The token is valid from the current time, which is also recorded as its
    /// issue time. An expiry before the Unix epoch is encoded as the epoch, so
    /// the token is already expired.
    pub fn new(sub: String, exp: &DateTime<Utc>) -> Self {
        let claims = TokenClaims {
            attic_ns: Default::default(),
        };

        let now_epoch = Utc::now().signed_duration_since(DateTime::UNIX_EPOCH);
        let now = Duration::new(now_epoch.num_seconds().try_into().unwrap(), 0);

        Self(JWTClaims {
            issued_at: Some(now),
            // `exp` is unsigned; an expiry before the epoch is still in the past.
            expires_at: Some(UnixTimeStamp::from_secs(
                exp.timestamp().try_into().unwrap_or(0),
            )),
            invalid_before: Some(now),
            issuer: None,
            subject: Some(sub),
            audiences: None,
            jwt_id: None,
            nonce: None,
            custom: claims,
        })
    }

    /// Encodes the token.
    ///
    /// An ML-DSA-44 token carries the key ID of `key`, if it has one, as `kid`:
    /// see [`SigningKey`].
    pub fn encode(
        &self,
        key: &SigningKey,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<String> {
        let mut token = self.0.clone();

        if let Some(issuer) = maybe_bound_issuer {
            token = token.with_issuer(issuer);
        }
        if let Some(audiences) = maybe_bound_audiences {
            token = token.with_audiences(audiences.to_owned());
        }

        match key {
            SigningKey::Hs256(key) => key.authenticate(token),
            SigningKey::Rs256(key) => key.sign(token),
            SigningKey::MlDsa44(key) => key.sign(token),
        }
        .map_err(Error::TokenError)
    }

    /// Returns the subject of the token.
    pub fn sub(&self) -> Option<&str> {
        self.0.subject.as_deref()
    }

    /// Returns the issue time (`iat`) of the token, in seconds since the Unix epoch.
    pub fn issued_at(&self) -> Option<u64> {
        self.0.issued_at.map(|t| t.as_secs())
    }

    /// Returns the time (`nbf`) before which the token is not valid, in seconds
    /// since the Unix epoch.
    pub fn not_before(&self) -> Option<u64> {
        self.0.invalid_before.map(|t| t.as_secs())
    }

    /// Returns the expiry time (`exp`) of the token, in seconds since the Unix epoch,
    /// capped at `u32::MAX` (2^32 - 1).
    pub fn expires_at(&self) -> Option<u64> {
        self.0.expires_at.map(|t| t.as_secs())
    }

    /// Returns the JWT ID (`jti`) of the token.
    pub fn jwt_id(&self) -> Option<&str> {
        self.0.jwt_id.as_deref()
    }

    /// Sets the JWT ID (`jti`) of the token.
    pub fn set_jwt_id(&mut self, jti: String) {
        self.0.jwt_id = Some(jti);
    }

    /// Returns the claims as a serializable value.
    pub fn opaque_claims(&self) -> &impl Serialize {
        &self.0
    }

    /// Returns a mutable reference to a permission entry.
    pub fn get_or_insert_permission_mut(
        &mut self,
        pattern: CacheNamePattern,
    ) -> &mut CachePermission {
        use indexmap::map::Entry;

        let access = self.attic_access_mut();
        match access.caches.entry(pattern) {
            Entry::Occupied(v) => v.into_mut(),
            Entry::Vacant(v) => v.insert(CachePermission::default()),
        }
    }

    /// Returns explicit permission granted for a cache.
    pub fn get_permission_for_cache(&self, cache: &CacheName) -> CachePermission {
        let access = self.attic_access();

        let pattern_key = cache.to_pattern();
        if let Some(direct_match) = access.caches.get(&pattern_key) {
            return direct_match.clone();
        }

        for (pattern, permission) in access.caches.iter() {
            if pattern.matches(cache) {
                return permission.clone();
            }
        }

        CachePermission::default()
    }

    /// Returns whether the token grants push permission on at least one cache
    /// pattern.
    ///
    /// A server can use this to refuse a push before it knows which cache the
    /// push is for.
    pub fn grants_push_anywhere(&self) -> bool {
        self.attic_access()
            .caches
            .values()
            .any(|permission| permission.push)
    }

    fn attic_access(&self) -> &AtticAccess {
        &self.0.custom.attic_ns
    }

    fn attic_access_mut(&mut self) -> &mut AtticAccess {
        &mut self.0.custom.attic_ns
    }
}

impl CachePermission {
    /// Adds implicit grants for public caches.
    pub fn add_public_permissions(&mut self) {
        self.pull = true;
    }

    /// Returns whether the user is allowed to discover this cache.
    ///
    /// This permission is implied when any permission is explicitly
    /// granted.
    pub const fn can_discover(&self) -> bool {
        self.push
            || self.pull
            || self.delete
            || self.create_cache
            || self.configure_cache
            || self.destroy_cache
            || self.configure_cache_retention
    }

    pub fn require_discover(&self) -> Result<()> {
        if !self.can_discover() {
            Err(Error::NoDiscoveryPermission)
        } else {
            Ok(())
        }
    }

    require_permission_function!(require_pull, "pull", pull);
    require_permission_function!(require_push, "push", push);
    require_permission_function!(require_delete, "delete", delete);
    require_permission_function!(require_create_cache, "create cache", create_cache);
    require_permission_function!(
        require_configure_cache,
        "reconfigure cache",
        configure_cache
    );
    require_permission_function!(
        require_configure_cache_retention,
        "configure cache retention",
        configure_cache_retention
    );
    require_permission_function!(require_destroy_cache, "destroy cache", destroy_cache);

    fn permission_default() -> bool {
        false
    }
}

impl StdError for Error {}

/// The shortest HS256 secret accepted, in raw bytes.
///
/// jwt-simple refuses to sign or verify with a shorter key, but only when a
/// token is used, not when the key is created. Checking it on decoding makes
/// the server refuse such a secret at startup instead.
const MIN_HS256_SECRET_LEN: usize = 12;

/// Decodes a base64-encoded HS256 secret.
///
/// Fails if the input is not valid base64, or decodes to an empty secret or
/// one shorter than 12 bytes.
pub fn decode_token_hs256_secret_base64(s: &str) -> Result<HS256Key> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    if decoded.is_empty() {
        return Err(Error::EmptyHs256Secret);
    }
    if decoded.len() < MIN_HS256_SECRET_LEN {
        return Err(Error::ShortHs256Secret { len: decoded.len() });
    }
    Ok(HS256Key::from_bytes(&decoded))
}

pub fn decode_token_rs256_secret_base64(s: &str) -> Result<RS256KeyPair> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    let secret = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    strength::check_rs256_pem(secret)?;
    let keypair = RS256KeyPair::from_pem(secret).map_err(Error::TokenError)?;

    Ok(keypair)
}

pub fn decode_token_rs256_pubkey_base64(s: &str) -> Result<RS256PublicKey> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    let pubkey = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    strength::check_rs256_pem(pubkey)?;
    let pubkey = RS256PublicKey::from_pem(pubkey).map_err(Error::TokenError)?;

    Ok(pubkey)
}

/// The longest token accepted, in bytes.
///
/// It leaves room for an ML-DSA-44 token with a few hundred cache patterns,
/// far more than Nix can send: libcurl drops a netrc password of 4096 bytes
/// or more.
pub const MAX_TOKEN_LENGTH: usize = 16 * 1024;

/// The length of an ML-DSA-44 seed, the private key, in bytes (RFC 9964,
/// section 4).
const ML_DSA_44_SEED_LEN: usize = 32;

/// The length of an encoded ML-DSA-44 public key, in bytes (FIPS 204).
const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;

/// Decodes the base64-encoded secret of a key that signs tokens.
///
/// - HS256: the raw shared secret, as [`decode_token_hs256_secret_base64`].
/// - RS256: an RSA private key in PEM, as [`decode_token_rs256_secret_base64`].
/// - ML-DSA-44: the raw 32-byte seed. The key pair carries its key ID (see
///   [`VerifyingKey::key_id`]).
///
/// Fails with an error that says what the key should be if it does not fit
/// the algorithm. An HS256 secret and an ML-DSA-44 seed cannot be told apart.
pub fn decode_secret_base64(alg: Algorithm, s: &str) -> Result<SigningKey> {
    match alg {
        Algorithm::Hs256 => decode_token_hs256_secret_base64(s).map(SigningKey::Hs256),
        Algorithm::Rs256 => {
            require_pem(s)?;
            decode_token_rs256_secret_base64(s).map(|key| SigningKey::Rs256(Box::new(key)))
        }
        Algorithm::MlDsa44 => {
            let seed = decode_ml_dsa_base64(s)?;
            if seed.len() != ML_DSA_44_SEED_LEN {
                return Err(Error::MlDsaSeedLength { len: seed.len() });
            }
            let key = MLDSA44KeyPair::from_bytes(&seed).map_err(Error::TokenError)?;
            let kid = key.jwk_thumbprint();
            Ok(SigningKey::MlDsa44(Box::new(key.with_key_id(&kid))))
        }
    }
}

/// Decodes the base64-encoded public key of a key that only verifies tokens.
///
/// - HS256: fails, as HS256 has no public key.
/// - RS256: an RSA public key in PEM, as [`decode_token_rs256_pubkey_base64`].
/// - ML-DSA-44: the raw 1312-byte public key. The key carries its key ID (see
///   [`VerifyingKey::key_id`]).
///
/// Fails with an error that says what the key should be if it does not fit
/// the algorithm.
pub fn decode_pubkey_base64(alg: Algorithm, s: &str) -> Result<VerifyingKey> {
    match alg {
        Algorithm::Hs256 => Err(Error::Hs256HasNoPublicKey),
        Algorithm::Rs256 => {
            require_pem(s)?;
            decode_token_rs256_pubkey_base64(s).map(VerifyingKey::Rs256)
        }
        Algorithm::MlDsa44 => {
            let raw = decode_ml_dsa_base64(s)?;
            if raw.len() != ML_DSA_44_PUBLIC_KEY_LEN {
                return Err(Error::MlDsaPublicKeyLength { len: raw.len() });
            }
            let key = MLDSA44PublicKey::from_bytes(&raw).map_err(Error::TokenError)?;
            let kid = key.jwk_thumbprint();
            Ok(VerifyingKey::MlDsa44(key.with_key_id(&kid)))
        }
    }
}

/// Returns whether decoded key material is PEM.
fn is_pem(decoded: &[u8]) -> bool {
    decoded.trim_ascii_start().starts_with(b"-----BEGIN ")
}

/// Refuses base64 that does not decode to PEM, for RS256.
fn require_pem(s: &str) -> Result<()> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    if is_pem(&decoded) {
        Ok(())
    } else {
        Err(Error::Rs256KeyNotPem)
    }
}

/// Decodes base64 ML-DSA key material, refusing PEM.
fn decode_ml_dsa_base64(s: &str) -> Result<Vec<u8>> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    if is_pem(&decoded) {
        return Err(Error::MlDsaKeyIsPem);
    }
    Ok(decoded)
}
