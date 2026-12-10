//! Key-strength policy for JWT signing and verification keys.
//!
//! The server applies [`check_key_strength`] once, after loading its
//! configuration. A key that is too weak to use is an [`Error`]; a key
//! that is usable but below the recommended size yields a warning message
//! for the caller to print.

#[cfg(test)]
mod tests;

use crate::{Error, RS256KeyPair, RS256PublicKey, Result};

/// Measured strength of a configured JWT key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStrength {
    /// An RS256 key pair or public key.
    Rs256 {
        /// Bit length of the RSA modulus.
        bits: usize,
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
