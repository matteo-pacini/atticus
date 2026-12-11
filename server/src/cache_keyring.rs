//! Encryption of cache signing keys at rest.
//!
//! A cache's keypair is stored in the database either as the canonical
//! plaintext `name:base64(sk‖pk)` or as an envelope sealed with a key
//! encryption key (KEK):
//!
//! ```text
//! atticus-enc-v1.<kid>.<payload>
//! ```
//!
//! - `kid` is 8 lowercase hex characters, derived from the KEK.
//! - `payload` is base64url without padding of `nonce ‖ ciphertext ‖ tag`
//!   (AES-256-GCM, 96-bit random nonce).
//! - The plaintext is the canonical keypair string.
//! - The AAD binds the envelope to its kid and to the cache name, so an
//!   envelope cannot be moved to another cache.
//!
//! This format is persisted: once shipped, `atticus-enc-v1` must never
//! change. A new format gets a new version and readers keep v1.
//!
//! The keyring has an optional *current* KEK, which seals and opens, and any
//! number of *previous* KEKs, which only open. A keyring without a current
//! KEK is decrypt-only: it reads envelopes and stores keypairs in plaintext.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use displaydoc::Display;
use zeroize::Zeroizing;

use attic::signing::NixKeypair;

pub mod admin;
#[cfg(test)]
mod api_tests;
mod load;
pub(crate) mod startup;
#[cfg(test)]
mod tests;

pub(crate) use load::parse_kek;
pub use load::{CREDENTIAL_CURRENT, CREDENTIAL_PREVIOUS_PREFIX, LoadError, RawKek};

/// Prefix of a v1 envelope, including the separator before the kid.
const ENVELOPE_V1_PREFIX: &str = "atticus-enc-v1.";

/// Prefix shared by every envelope version.
const ENVELOPE_PREFIX: &str = "atticus-enc-v";

/// Domain separator at the start of the AAD.
const AAD_DOMAIN: &[u8] = b"atticus cache keypair v1";

/// HKDF info for the AEAD key.
const HKDF_INFO_AEAD: &[u8] = b"atticus cache keypair aead v1";

/// HKDF info for the KEK id.
const HKDF_INFO_KID: &[u8] = b"atticus kek id v1";

/// Length of a KEK id in bytes, before hex encoding.
const KID_BYTES: usize = 4;

/// Maximum number of characters of an unsupported version echoed in errors.
///
/// The version comes from the database, so it is not trusted.
const MAX_ECHOED_VERSION_CHARS: usize = 16;

/// An error from the cache keyring.
#[derive(Debug, Display)]
pub enum Error {
    /// The keypair is encrypted with key id "{kid}", which is not configured.
    UnknownKek {
        /// Key id named by the envelope.
        kid: String,
    },

    /// The keypair is encrypted, but no cache key encryption key is configured.
    NoKek,

    /// Failed to decrypt the keypair with key id "{kid}": wrong key, wrong cache, or a tampered value.
    Decrypt {
        /// Key id named by the envelope.
        kid: String,
    },

    /// Failed to encrypt the keypair.
    Encrypt,

    /// Unsupported keypair envelope version {version:?}.
    UnsupportedVersion {
        /// The version string, truncated.
        version: String,
    },

    /// The stored keypair is corrupt: {reason}.
    Corrupt {
        /// What is wrong with the stored value.
        reason: &'static str,
    },

    /// Invalid cache key encryption key.
    InvalidKek,

    /// No current cache key encryption key is configured, so keypairs cannot be encrypted.
    NoCurrentKey,

    /// More than one configured cache key encryption key has id "{kid}".
    DuplicateKek {
        /// The duplicated key id.
        kid: String,
    },
}

impl std::error::Error for Error {}

/// The form of a stored keypair, determined without decrypting it.
#[derive(Debug, PartialEq, Eq)]
pub enum StoredKeypair<'a> {
    /// A canonical plaintext keypair.
    Plaintext,

    /// A v1 envelope.
    Envelope {
        /// The key id, 8 lowercase hex characters.
        kid: &'a str,
    },

    /// An envelope of a version this server cannot read.
    UnsupportedVersion {
        /// The version string, truncated.
        version: &'a str,
    },

    /// Neither a plaintext keypair nor a well-formed envelope.
    Corrupt,
}

/// A key encryption key, reduced to the keys derived from it.
struct Kek {
    /// Key id: 8 lowercase hex characters.
    id: String,

    /// AES-256-GCM key.
    key: RandomizedNonceKey,
}

/// A set of key encryption keys that seal and open cache keypairs.
pub struct CacheKeyring {
    /// The KEK that seals new envelopes. `None` makes the keyring decrypt-only.
    current: Option<Kek>,

    /// KEKs that only open envelopes.
    previous: Vec<Kek>,
}

/// An HKDF output length.
struct OutputLen(usize);

impl KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl Kek {
    /// Derives the key id and the AEAD key from raw KEK bytes.
    fn derive(raw: &[u8; 32]) -> Result<Self, Error> {
        let prk = Salt::new(HKDF_SHA256, b"").extract(raw);

        let mut aead_key = Zeroizing::new([0u8; 32]);
        prk.expand(&[HKDF_INFO_AEAD], OutputLen(aead_key.len()))
            .and_then(|okm| okm.fill(aead_key.as_mut()))
            .map_err(|_| Error::InvalidKek)?;

        let mut kid = [0u8; KID_BYTES];
        prk.expand(&[HKDF_INFO_KID], OutputLen(kid.len()))
            .and_then(|okm| okm.fill(&mut kid))
            .map_err(|_| Error::InvalidKek)?;

        let key = RandomizedNonceKey::new(&AES_256_GCM, aead_key.as_ref())
            .map_err(|_| Error::InvalidKek)?;

        Ok(Self {
            id: hex::encode(kid),
            key,
        })
    }
}

impl CacheKeyring {
    /// Builds a keyring from raw 32-byte KEKs.
    ///
    /// `current` seals and opens; `previous` only open. Without `current`
    /// the keyring is decrypt-only. It is an error to pass no key at all, or
    /// two keys with the same id.
    pub fn from_keys(current: Option<[u8; 32]>, previous: &[[u8; 32]]) -> Result<Self, Error> {
        if current.is_none() && previous.is_empty() {
            return Err(Error::NoKek);
        }

        let current = current.map(Zeroizing::new);
        let current = current.as_deref().map(Kek::derive).transpose()?;
        let previous = previous
            .iter()
            .map(Kek::derive)
            .collect::<Result<Vec<_>, _>>()?;

        let mut ids: Vec<&str> = current
            .iter()
            .chain(&previous)
            .map(|k| k.id.as_str())
            .collect();
        ids.sort_unstable();
        if let Some(pair) = ids.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error::DuplicateKek {
                kid: pair[0].to_string(),
            });
        }

        Ok(Self { current, previous })
    }

    /// Returns whether the keyring has a current KEK, so that it seals.
    pub fn has_current(&self) -> bool {
        self.current.is_some()
    }

    /// Seals a keypair for the cache `cache_name` under the current KEK.
    ///
    /// Fails with [`Error::NoCurrentKey`] on a decrypt-only keyring.
    pub fn seal(&self, cache_name: &str, keypair: &NixKeypair) -> Result<String, Error> {
        let kek = self.current.as_ref().ok_or(Error::NoCurrentKey)?;
        let plaintext = Zeroizing::new(keypair.export_keypair());
        let aad = build_aad(&kek.id, cache_name).ok_or(Error::Encrypt)?;
        let tag_len = AES_256_GCM.tag_len();

        // Sized up front so that no reallocation leaves a copy of the
        // plaintext behind.
        let mut payload = Zeroizing::new(Vec::with_capacity(NONCE_LEN + plaintext.len() + tag_len));
        payload.resize(NONCE_LEN, 0);
        payload.extend_from_slice(plaintext.as_bytes());

        let (nonce, tag) = kek
            .key
            .seal_in_place_separate_tag(Aad::from(aad), &mut payload[NONCE_LEN..])
            .map_err(|_| Error::Encrypt)?;
        payload[..NONCE_LEN].copy_from_slice(nonce.as_ref());
        payload.extend_from_slice(tag.as_ref());

        Ok(format!(
            "{ENVELOPE_V1_PREFIX}{}.{}",
            kek.id,
            URL_SAFE_NO_PAD.encode(payload.as_slice())
        ))
    }

    /// Opens a stored keypair of the cache `cache_name`.
    ///
    /// A plaintext keypair is parsed as is. An envelope is opened with the
    /// KEK its kid names, current or previous.
    pub fn open(&self, cache_name: &str, stored: &str) -> Result<NixKeypair, Error> {
        Self::open_stored(Some(self), cache_name, stored)
    }

    /// Returns the value to store for a keypair of the cache `cache_name`.
    ///
    /// With a current KEK this is an envelope. Without a keyring, or with a
    /// decrypt-only one, it is the plaintext canonical keypair.
    pub fn seal_for_storage(
        keyring: Option<&Self>,
        cache_name: &str,
        keypair: &NixKeypair,
    ) -> Result<Zeroizing<String>, Error> {
        match keyring {
            Some(keyring) if keyring.current.is_some() => {
                keyring.seal(cache_name, keypair).map(Zeroizing::new)
            }
            _ => Ok(Zeroizing::new(keypair.export_keypair())),
        }
    }

    /// Opens a stored keypair of the cache `cache_name`, with or without a
    /// keyring.
    ///
    /// Without a keyring, plaintext keypairs still open and envelopes fail
    /// with [`Error::NoKek`].
    pub fn open_stored(
        keyring: Option<&Self>,
        cache_name: &str,
        stored: &str,
    ) -> Result<NixKeypair, Error> {
        match classify(stored) {
            StoredKeypair::Plaintext => NixKeypair::from_str(stored).map_err(|_| Error::Corrupt {
                reason: "not a valid keypair",
            }),
            StoredKeypair::Envelope { kid } => {
                let keyring = keyring.ok_or(Error::NoKek)?;
                let kek = keyring.find(kid).ok_or_else(|| Error::UnknownKek {
                    kid: kid.to_string(),
                })?;
                let payload = &stored[ENVELOPE_V1_PREFIX.len() + kid.len() + 1..];
                open_envelope(kek, cache_name, payload)
            }
            StoredKeypair::UnsupportedVersion { version } => Err(Error::UnsupportedVersion {
                version: version.to_string(),
            }),
            StoredKeypair::Corrupt => Err(Error::Corrupt {
                reason: "neither a keypair nor an envelope",
            }),
        }
    }

    /// Returns the KEK with id `kid`.
    fn find(&self, kid: &str) -> Option<&Kek> {
        self.current
            .iter()
            .chain(&self.previous)
            .find(|kek| kek.id == kid)
    }
}

impl fmt::Debug for CacheKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheKeyring")
            .field("current", &self.current.as_ref().map(|k| &k.id))
            .field(
                "previous",
                &self.previous.iter().map(|k| &k.id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Determines the form of a stored keypair without decrypting it.
pub fn classify(stored: &str) -> StoredKeypair<'_> {
    // Plaintext first: a key name may itself look like an envelope, but
    // every plaintext keypair has a ':', and no envelope does.
    if stored.contains(':') {
        return StoredKeypair::Plaintext;
    }

    if let Some(rest) = stored.strip_prefix(ENVELOPE_V1_PREFIX) {
        return match rest.split_once('.') {
            Some((kid, _)) if is_valid_kid(kid) => StoredKeypair::Envelope { kid },
            _ => StoredKeypair::Corrupt,
        };
    }

    if let Some(rest) = stored.strip_prefix(ENVELOPE_PREFIX) {
        let version = rest.split('.').next().unwrap_or_default();
        if version == "1" {
            return StoredKeypair::Corrupt;
        }
        let end = version
            .char_indices()
            .nth(MAX_ECHOED_VERSION_CHARS)
            .map_or(version.len(), |(i, _)| i);
        return StoredKeypair::UnsupportedVersion {
            version: &version[..end],
        };
    }

    StoredKeypair::Corrupt
}

/// Returns whether `kid` is exactly 8 lowercase hex characters.
fn is_valid_kid(kid: &str) -> bool {
    kid.len() == KID_BYTES * 2 && kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Builds the AAD, or returns `None` if a length does not fit its prefix.
fn build_aad(kid: &str, cache_name: &str) -> Option<Vec<u8>> {
    let kid_len = u8::try_from(kid.len()).ok()?;
    let name_len = u16::try_from(cache_name.len()).ok()?;

    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 1 + kid.len() + 2 + cache_name.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.push(kid_len);
    aad.extend_from_slice(kid.as_bytes());
    aad.extend_from_slice(&name_len.to_be_bytes());
    aad.extend_from_slice(cache_name.as_bytes());
    Some(aad)
}

/// Opens the base64url payload of a v1 envelope with `kek`.
fn open_envelope(kek: &Kek, cache_name: &str, payload: &str) -> Result<NixKeypair, Error> {
    let mut payload =
        Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(payload)
                .map_err(|_| Error::Corrupt {
                    reason: "the envelope payload is not base64url",
                })?,
        );
    if payload.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(Error::Corrupt {
            reason: "the envelope payload is too short",
        });
    }

    let aad = build_aad(&kek.id, cache_name).ok_or(Error::Corrupt {
        reason: "the cache name is too long",
    })?;
    let (nonce, ciphertext) = payload.split_at_mut(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Corrupt {
        reason: "the envelope nonce is invalid",
    })?;

    let plaintext = kek
        .key
        .open_in_place(nonce, Aad::from(aad), ciphertext)
        .map_err(|_| Error::Decrypt {
            kid: kek.id.clone(),
        })?;
    let plaintext = std::str::from_utf8(plaintext).map_err(|_| Error::Corrupt {
        reason: "the decrypted keypair is not UTF-8",
    })?;

    NixKeypair::from_str(plaintext).map_err(|_| Error::Corrupt {
        reason: "the decrypted value is not a valid keypair",
    })
}
