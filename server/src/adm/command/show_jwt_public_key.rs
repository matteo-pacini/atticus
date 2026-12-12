use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use clap::Parser;

use attic_server::access::{Algorithm, VerifyingKey, decode_secret_base64};
use attic_server::config::Config;

/// Show the public key of a JWT signing key.
///
/// It prints the public key as configuration: as [jwt.signing], for a server
/// that only verifies tokens, and as a `[[jwt.also-verify]]` entry, which
/// keeps the key's tokens valid after you move to another signing key. This
/// works for ML-DSA-44 and RS256 keys; an HS256 secret has no public key.
///
/// By default it shows the key in [jwt.signing] of the configuration. With
/// `--key-file`, it shows that key instead and reads no configuration.
#[derive(Debug, Parser)]
pub struct ShowJwtPublicKey {
    /// A file with the private key, base64-encoded as for
    /// `token-secret-base64`: the 32-byte seed for ML-DSA-44, the RSA PEM
    /// for RS256.
    #[clap(long, value_name = "PATH", requires = "algorithm")]
    key_file: Option<PathBuf>,

    /// The algorithm of the key in `--key-file`: `ml-dsa-44` or `rs256`.
    #[clap(
        long,
        value_name = "ALGORITHM",
        requires = "key_file",
        value_parser = parse_algorithm
    )]
    algorithm: Option<Algorithm>,
}

impl ShowJwtPublicKey {
    /// Returns whether the command reads the key from the configuration.
    pub fn needs_config(&self) -> bool {
        self.key_file.is_none()
    }
}

/// Parses `--algorithm`.
fn parse_algorithm(s: &str) -> Result<Algorithm, String> {
    match s {
        "hs256" => Ok(Algorithm::Hs256),
        "rs256" => Ok(Algorithm::Rs256),
        "ml-dsa-44" => Ok(Algorithm::MlDsa44),
        _ => Err("possible values: hs256, ml-dsa-44, rs256".to_string()),
    }
}

/// Prints the public key; `config` is read if [`ShowJwtPublicKey::needs_config`].
pub fn run(sub: &ShowJwtPublicKey, config: Option<&Config>) -> Result<()> {
    print!("{}", output(sub, config)?);
    Ok(())
}

/// Returns what `show-jwt-public-key` prints.
fn output(sub: &ShowJwtPublicKey, config: Option<&Config>) -> Result<String> {
    let key = match (&sub.key_file, sub.algorithm) {
        (Some(path), Some(alg)) => {
            let secret = fs::read_to_string(path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            decode_secret_base64(alg, secret.trim())
                .with_context(|| format!("Failed to decode the key in {}", path.display()))?
                .verifying_key()
        }
        _ => config
            .ok_or_else(|| anyhow!("No configuration to read [jwt.signing] from"))?
            .jwt
            .verifier()
            .ok_or_else(|| anyhow!("[jwt.signing] has no key"))?
            .clone(),
    };
    public_key_config(&key)
}

/// Returns the TOML for a server that verifies tokens with `key`: as its
/// [jwt.signing] key, or as a `[[jwt.also-verify]]` entry next to another
/// signing key. For ML-DSA-44 the key ID comes first, as a comment. Fails for
/// HS256, which has no public key.
pub fn public_key_config(key: &VerifyingKey) -> Result<String> {
    let (algorithm, public_key) = match key {
        VerifyingKey::Hs256(_) => bail!(
            "HS256 has no public key: the secret both signs and verifies tokens, \
             so every server that verifies them needs the secret itself. \
             Use ml-dsa-44 for a server that must only verify tokens."
        ),
        VerifyingKey::Rs256(key) => ("rs256", key.to_pem()?.into_bytes()),
        VerifyingKey::MlDsa44(key) => ("ml-dsa-44", key.to_bytes()),
    };

    let mut config = String::new();
    if let Some(kid) = key.key_id() {
        config.push_str(&format!("# kid (RFC 7638 thumbprint): {kid}\n"));
    }
    let entry = format!(
        "token-algorithm = \"{algorithm}\"\ntoken-pubkey-base64 = \"{}\"\n",
        BASE64_STANDARD.encode(public_key)
    );
    config.push_str(&format!(
        "[jwt.signing]\n{entry}\
         # or, to keep accepting this key's tokens after you move to another key:\n\
         [[jwt.also-verify]]\n{entry}"
    ));
    Ok(config)
}

#[cfg(test)]
mod tests;
