//! Key-strength policy for JWT signing and verification keys.
//!
//! The server applies [`check_key_strength`] once, after loading its
//! configuration. A key that is too weak to use is an [`Error`]; a key
//! that is usable but below the recommended size yields a warning message
//! for the caller to print.

#[cfg(test)]
mod tests;

use crate::{Error, HS256Key, RS256KeyPair, RS256PublicKey, Result};

/// Measured strength of a configured JWT key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStrength {
    /// An RS256 key pair or public key.
    Rs256 {
        /// Bit length of the RSA modulus.
        bits: usize,
    },

    /// An HS256 secret.
    Hs256 {
        /// Length of the secret in bytes, as HMAC-SHA-256 sees it: see
        /// [`KeyStrength::of_hs256`].
        effective_len: usize,
    },
}

impl KeyStrength {
    /// Measures an RS256 key pair.
    pub fn of_rs256_keypair(key: &RS256KeyPair) -> Self {
        Self::Rs256 {
            bits: modulus_bits(&key.public_key().to_components().n),
        }
    }

    /// Measures an RS256 public key.
    pub fn of_rs256_pubkey(key: &RS256PublicKey) -> Self {
        Self::Rs256 {
            bits: modulus_bits(&key.to_components().n),
        }
    }

    /// Measures an HS256 secret.
    ///
    /// HMAC-SHA-256 zero-pads a secret of up to 64 bytes to its block size
    /// (RFC 2104), so such a secret followed by zero bytes is the same key.
    /// The effective length of such a secret therefore excludes trailing
    /// zero bytes. A longer secret is hashed first and counts in full.
    pub fn of_hs256(key: &HS256Key) -> Self {
        let secret = key.to_bytes();
        let effective_len = if secret.len() <= 64 {
            secret.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)
        } else {
            secret.len()
        };
        Self::Hs256 { effective_len }
    }
}

/// Applies the key-strength policy.
///
/// Returns `Ok(None)` for an acceptable key, `Ok(Some(message))` for a key
/// that is accepted with a warning, and an error for a key that must be
/// refused. The warning message has no "warning:" prefix.
///
/// - RS256: below 1024 bits is an error; 1024 to 2047 bits warns that the
///   key is insecure and will be refused in a future version; 2048 to 3071
///   bits warns to use at least 3072 bits.
/// - HS256: an effective length below 32 bytes warns that the secret will be
///   refused in a future version.
pub fn check_key_strength(strength: KeyStrength) -> Result<Option<String>> {
    match strength {
        KeyStrength::Rs256 { bits } if bits < 1024 => Err(Error::WeakRs256Key { bits }),
        KeyStrength::Rs256 { bits } if bits < 2048 => Ok(Some(format!(
            "The RS256 key is {bits} bits, which is insecure. Keys shorter than 2048 bits \
             will be refused in a future version. {RS256_ADVICE}"
        ))),
        KeyStrength::Rs256 { bits } if bits < 3072 => Ok(Some(format!(
            "The RS256 key is {bits} bits. Use a key of at least 3072 bits. {RS256_ADVICE}"
        ))),
        KeyStrength::Rs256 { .. } => Ok(None),
        KeyStrength::Hs256 { effective_len } if effective_len < 32 => Ok(Some(format!(
            "The HS256 secret is {effective_len} bytes long, not counting trailing zero \
             bytes. Secrets shorter than 32 bytes will be refused in a future version. \
             Generate a new random secret, e.g. with `openssl rand -base64 32`; padding the \
             existing secret does not count. Replacing the secret invalidates every token \
             issued with the old one."
        ))),
        KeyStrength::Hs256 { .. } => Ok(None),
    }
}

/// What to do about a short RS256 key. Keep in step with the
/// [`Error::WeakRs256Key`] message.
const RS256_ADVICE: &str = "Generate a new key, e.g. with `openssl genrsa -traditional 4096`. \
    Replacing the key invalidates every token issued with the old one.";

/// Returns the bit length of a big-endian unsigned integer.
fn modulus_bits(n: &[u8]) -> usize {
    match n.iter().position(|&b| b != 0) {
        Some(i) => (n.len() - i) * 8 - n[i].leading_zeros() as usize,
        None => 0,
    }
}
