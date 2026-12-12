//! Key-strength policy for JWT signing and verification keys.
//!
//! The server applies [`check_key_strength`] once, after loading its
//! configuration. A key that is too weak to use is an [`Error`]; a key
//! that is usable but below the recommended size yields a warning message
//! for the caller to print.

#[cfg(test)]
mod tests;

use rsa::pkcs1::der::{Decode, pem};
use rsa::pkcs1::{RsaPrivateKeyRef, RsaPublicKeyRef};
use rsa::pkcs8::{PrivateKeyInfoRef, SubjectPublicKeyInfoRef};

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
/// - RS256: below 2048 or above 4096 bits is an error; 2048 to 3071 bits
///   warns to use at least 3072 bits. [`check_rs256_pem`] also refuses a
///   public exponent other than 65537, which this measure cannot see.
/// - HS256: an effective length below 32 bytes warns that the secret will be
///   refused in a future version. [`crate::decode_token_hs256_secret_base64`]
///   also refuses secrets shorter than 12 raw bytes.
pub fn check_key_strength(strength: KeyStrength) -> Result<Option<String>> {
    match strength {
        KeyStrength::Rs256 { bits } if bits < MIN_RS256_BITS => Err(Error::WeakRs256Key { bits }),
        KeyStrength::Rs256 { bits } if bits > MAX_RS256_BITS => {
            Err(Error::UnsupportedRs256KeySize { bits })
        }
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

/// What to do about an unsuitable RS256 key. Keep in step with the messages
/// of [`Error::WeakRs256Key`], [`Error::UnsupportedRs256KeySize`] and
/// [`Error::UnsupportedRs256Exponent`].
const RS256_ADVICE: &str = "Generate a new key, e.g. with \
    `openssl genrsa -traditional 4096 | base64 -w0`. \
    Replacing the key invalidates every token issued with the old one.";

/// The shortest RS256 modulus accepted, in bits.
///
/// This and [`MAX_RS256_BITS`] must not be looser than jwt-simple's own
/// bounds, 2048 to 4096 bits, or its terser errors reach the user instead.
const MIN_RS256_BITS: usize = 2048;

/// The longest RS256 modulus accepted, in bits.
const MAX_RS256_BITS: usize = 4096;

/// The only RS256 public exponent accepted, 65537, as big-endian bytes.
const RS256_EXPONENT: [u8; 3] = [1, 0, 1];

/// Refuses an RS256 key, given as PEM, that is outside the key policy.
///
/// The policy is a modulus of 2048 to 4096 bits and the public exponent
/// 65537. Call this before handing the PEM to jwt-simple, which enforces the
/// same policy but with errors that do not say what to do. Accepts PKCS#1
/// and PKCS#8 private keys and PKCS#1 and SubjectPublicKeyInfo public keys.
/// PEM that cannot be parsed here passes, and is left for jwt-simple to
/// refuse.
pub fn check_rs256_pem(pem: &str) -> Result<()> {
    let Some((n, e)) = rs256_pem_components(pem) else {
        return Ok(());
    };

    let bits = modulus_bits(&n);
    check_key_strength(KeyStrength::Rs256 { bits })?;

    let exponent_start = e.iter().position(|&b| b != 0).unwrap_or(e.len());
    if e[exponent_start..] != RS256_EXPONENT {
        return Err(Error::UnsupportedRs256Exponent);
    }

    Ok(())
}

/// Extracts the modulus and public exponent of an RSA key in PEM.
fn rs256_pem_components(pem: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (label, der) = pem::decode_vec(pem.trim().as_bytes()).ok()?;
    let components = |k: RsaPublicKeyRef| {
        (
            k.modulus.as_bytes().to_vec(),
            k.public_exponent.as_bytes().to_vec(),
        )
    };
    let public_key = |der: &[u8]| RsaPublicKeyRef::from_der(der).ok().map(components);
    let private_key = |der: &[u8]| {
        RsaPrivateKeyRef::from_der(der)
            .ok()
            .map(|k| components(k.public_key()))
    };

    match label {
        "RSA PRIVATE KEY" => private_key(&der),
        "PRIVATE KEY" => private_key(
            PrivateKeyInfoRef::from_der(&der)
                .ok()?
                .private_key
                .as_bytes(),
        ),
        "RSA PUBLIC KEY" => public_key(&der),
        "PUBLIC KEY" => public_key(
            SubjectPublicKeyInfoRef::from_der(&der)
                .ok()?
                .subject_public_key
                .raw_bytes(),
        ),
        _ => None,
    }
}

/// Returns the bit length of a big-endian unsigned integer.
fn modulus_bits(n: &[u8]) -> usize {
    match n.iter().position(|&b| b != 0) {
        Some(i) => (n.len() - i) * 8 - n[i].leading_zeros() as usize,
        None => 0,
    }
}
