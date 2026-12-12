use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use clap::Parser;

use super::show_jwt_public_key::public_key_config;
use attic::netrc::NETRC_TOKEN_LIMIT;
use attic_server::access::{Algorithm, HS256Key, MLDSA44KeyPair, decode_secret_base64};

/// Generate a new JWT signing key.
///
/// The secret is written to a new file, with mode 0600, as the environment
/// variables `ATTICUS_SERVER_TOKEN_ALGORITHM` and
/// `ATTICUS_SERVER_TOKEN_SECRET_BASE64`, one `NAME=value` line each. atticusd
/// reads them, for example from a systemd EnvironmentFile.
///
/// For ML-DSA-44, the public key is printed as configuration for a server
/// that only verifies tokens, and as a `[[jwt.also-verify]]` entry.
///
/// This command reads no configuration.
///
/// $ atticusadm generate-jwt-key --algorithm ml-dsa-44 --secret-file atticusd.env
#[derive(Debug, Parser)]
pub struct GenerateJwtKey {
    /// The algorithm: `hs256` (symmetric) or `ml-dsa-44` (post-quantum
    /// signatures, for servers that only verify tokens).
    ///
    /// RS256 is deprecated and not offered.
    #[clap(long, value_name = "ALGORITHM", value_parser = parse_algorithm)]
    algorithm: Algorithm,

    /// The file to write the secret to. It must not exist.
    ///
    /// With `-`, the secret is printed to standard output instead, and
    /// everything else to standard error.
    #[clap(long, value_name = "PATH")]
    secret_file: PathBuf,
}

/// A generated key, as `generate-jwt-key` prints and writes it.
struct GeneratedKey {
    /// The environment-variable lines that hold the secret.
    secret_env: String,

    /// The public configuration: the public key, or for HS256 a note that
    /// there is none.
    public: String,

    /// Advice about the key, for standard error.
    notes: String,
}

/// Returns the note printed for every ML-DSA-44 key, about the length of its tokens.
fn ml_dsa_44_netrc_note() -> String {
    format!(
        "note: ML-DSA-44 tokens are about 3550 bytes, plus about 47 per cache pattern.\n  \
         Nix (libcurl) ignores netrc passwords of {NETRC_TOKEN_LIMIT} bytes or more:\n  \
         keep to about 11 cache patterns per token, or use wildcards (`team-*`).\n"
    )
}

/// Parses `--algorithm`, refusing RS256 with advice.
fn parse_algorithm(s: &str) -> Result<Algorithm, String> {
    match s {
        "hs256" => Ok(Algorithm::Hs256),
        "ml-dsa-44" => Ok(Algorithm::MlDsa44),
        "rs256" => Err(
            "RS256 is deprecated and will be refused in a future version; use ml-dsa-44 or hs256"
                .to_string(),
        ),
        _ => Err("possible values: hs256, ml-dsa-44".to_string()),
    }
}

pub fn run(sub: &GenerateJwtKey) -> Result<()> {
    let key = generate(sub.algorithm)?;
    emit(
        &key,
        &sub.secret_file,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// Generates a random key for `alg`, which must not be RS256.
fn generate(alg: Algorithm) -> Result<GeneratedKey> {
    let secret = match alg {
        Algorithm::Hs256 => HS256Key::generate().to_bytes(),
        Algorithm::MlDsa44 => MLDSA44KeyPair::generate().to_bytes(),
        Algorithm::Rs256 => unreachable!("--algorithm refuses rs256"),
    };
    let secret_base64 = BASE64_STANDARD.encode(secret);
    let signing_key = decode_secret_base64(alg, &secret_base64)?;

    let secret_env = format!(
        "ATTICUS_SERVER_TOKEN_ALGORITHM={}\nATTICUS_SERVER_TOKEN_SECRET_BASE64={secret_base64}\n",
        algorithm_name(alg),
    );
    let (public, notes) = match alg {
        Algorithm::Hs256 => (
            "# HS256 has no public key: the secret both signs and verifies tokens.\n\
             # Give the secret to every server that verifies them.\n"
                .to_string(),
            String::new(),
        ),
        _ => (
            public_key_config(&signing_key.verifying_key())?,
            ml_dsa_44_netrc_note(),
        ),
    };

    Ok(GeneratedKey {
        secret_env,
        public,
        notes,
    })
}

/// Returns the `token-algorithm` value of `alg`.
fn algorithm_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::Hs256 => "hs256",
        Algorithm::Rs256 => "rs256",
        Algorithm::MlDsa44 => "ml-dsa-44",
    }
}

/// Writes the secret of `key` to `secret_file`, or to `stdout` if it is `-`,
/// and the rest to `stdout` and `stderr`. The secret never goes to `stderr`,
/// and to `stdout` only for `-`.
fn emit(
    key: &GeneratedKey,
    secret_file: &Path,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<()> {
    if secret_file == Path::new("-") {
        stdout.write_all(key.secret_env.as_bytes())?;
        stderr.write_all(key.public.as_bytes())?;
    } else {
        write_secret_file(secret_file, &key.secret_env)?;
        writeln!(
            stderr,
            "Wrote the secret to {} (mode 0600).",
            secret_file.display()
        )?;
        stdout.write_all(key.public.as_bytes())?;
    }
    stderr.write_all(key.notes.as_bytes())?;
    Ok(())
}

/// Creates `path` with mode 0600 and writes `contents` to it. Fails if `path`
/// exists.
fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("Failed to create the secret file {}", path.display()))?;
    file.write_all(contents.as_bytes())
        .with_context(|| format!("Failed to write the secret file {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests;
