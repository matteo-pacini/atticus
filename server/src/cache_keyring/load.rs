//! Loading key encryption keys from the configuration, the environment and
//! systemd credentials.
//!
//! The current KEK and the previous KEKs are resolved independently. Each
//! may be set by at most one source:
//!
//! - current: `cache-key-encryption.kek-file` or `kek-base64`,
//!   [`ENV_CACHE_KEK_BASE64`], [`ENV_CACHE_KEK_FILE`], or the credential
//!   [`CREDENTIAL_CURRENT`];
//! - previous: `cache-key-encryption.previous-kek-files`, or the credentials
//!   named [`CREDENTIAL_PREVIOUS_PREFIX`]`*`.
//!
//! A KEK is the standard base64 encoding of exactly 32 bytes. Surrounding
//! whitespace, such as a trailing newline, is ignored.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD};
use displaydoc::Display;
use zeroize::Zeroizing;

use super::{CacheKeyring, Error};
use crate::config::{CacheKeyEncryptionConfig, ENV_CACHE_KEK_BASE64, ENV_CACHE_KEK_FILE};

#[cfg(test)]
mod tests;

/// Environment variable that systemd sets to the service's credentials directory.
const ENV_CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// Name of the systemd credential that holds the current KEK.
pub const CREDENTIAL_CURRENT: &str = "atticus-cache-kek";

/// Name prefix of the systemd credentials that hold previous KEKs.
pub const CREDENTIAL_PREVIOUS_PREFIX: &str = "atticus-cache-kek-previous-";

/// A raw key encryption key.
pub type RawKek = Zeroizing<[u8; 32]>;

/// An error loading the key encryption keys.
#[derive(Debug, Display)]
pub enum LoadError {
    /// More than one source sets the {role} cache key encryption key: {sources}. Set it in one place only.
    ConflictingSources {
        /// "current" or "previous".
        role: &'static str,

        /// The sources, comma-separated.
        sources: String,
    },

    /// The environment variable {var} is not valid Unicode.
    NotUnicode {
        /// Name of the variable.
        var: &'static str,
    },

    /// Failed to read the cache key encryption key from {origin}: {error}
    Read {
        /// Where the key was read from.
        origin: String,

        /// The I/O error.
        error: io::Error,
    },

    /// The cache key encryption key from {origin} is not the base64 encoding of exactly 32 bytes.
    Invalid {
        /// Where the key was read from.
        origin: String,
    },

    /// cache-key-encryption.require-encrypted is set, but no current cache key encryption key is configured.
    RequireEncryptedWithoutCurrent,

    /// {0}
    Keyring(Error),
}

impl std::error::Error for LoadError {}

/// A source of one KEK, not read yet.
enum Source {
    /// A key that is already decoded.
    Decoded(RawKek),

    /// The base64 encoding of a key.
    Base64(Zeroizing<String>),

    /// A file holding the base64 encoding of a key.
    File(PathBuf),
}

/// A source together with its description for error messages.
struct Named<T> {
    /// What the source is called in error messages.
    origin: String,

    /// The source.
    source: T,
}

impl CacheKeyring {
    /// Loads the keyring that `config`, the environment and systemd
    /// credentials describe.
    ///
    /// `lookup` reads an environment variable; a variable set to the empty
    /// string counts as unset. Returns `None` if no KEK is configured at all.
    /// It is an error if a role is set by more than one source, if a key
    /// cannot be read or is malformed, or if `require-encrypted` is set
    /// without a current key.
    pub fn load(
        config: &CacheKeyEncryptionConfig,
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, LoadError> {
        let lookup = |key: &str| lookup(key).filter(|value| !value.is_empty());
        let credentials = lookup(ENV_CREDENTIALS_DIRECTORY).map(PathBuf::from);

        let mut current = Vec::new();
        if let Some(path) = &config.kek_file {
            current.push(named_file("cache-key-encryption.kek-file", path));
        }
        if let Some(key) = &config.kek_base64 {
            current.push(Named {
                origin: "cache-key-encryption.kek-base64".to_string(),
                source: Source::Decoded(key.clone()),
            });
        }
        if let Some(value) = lookup(ENV_CACHE_KEK_BASE64) {
            let value = value.into_string().map_err(|_| LoadError::NotUnicode {
                var: ENV_CACHE_KEK_BASE64,
            })?;
            current.push(Named {
                origin: ENV_CACHE_KEK_BASE64.to_string(),
                source: Source::Base64(Zeroizing::new(value)),
            });
        }
        if let Some(path) = lookup(ENV_CACHE_KEK_FILE) {
            current.push(named_file(ENV_CACHE_KEK_FILE, Path::new(&path)));
        }
        if let Some(dir) = &credentials {
            let path = dir.join(CREDENTIAL_CURRENT);
            let origin = format!("credential {}", path.display());
            let exists = path.try_exists().map_err(|error| LoadError::Read {
                origin: origin.clone(),
                error,
            })?;
            if exists {
                current.push(Named {
                    origin,
                    source: Source::File(path),
                });
            }
        }

        let mut previous = Vec::new();
        if !config.previous_kek_files.is_empty() {
            previous.push(Named {
                origin: "cache-key-encryption.previous-kek-files".to_string(),
                source: config.previous_kek_files.clone(),
            });
        }
        if let Some(dir) = &credentials {
            let files = previous_credentials(dir)?;
            if !files.is_empty() {
                previous.push(Named {
                    origin: format!(
                        "credentials {}*",
                        dir.join(CREDENTIAL_PREVIOUS_PREFIX).display()
                    ),
                    source: files,
                });
            }
        }

        let current = only_one("current", current)?
            .map(|Named { origin, source }| read_kek(&origin, source))
            .transpose()?;

        let mut previous_keys = Zeroizing::new(Vec::new());
        if let Some(Named { origin, source }) = only_one("previous", previous)? {
            for path in source {
                let origin = format!("{origin} ({})", path.display());
                previous_keys.push(*read_kek(&origin, Source::File(path))?);
            }
        }

        if config.require_encrypted && current.is_none() {
            return Err(LoadError::RequireEncryptedWithoutCurrent);
        }
        if current.is_none() && previous_keys.is_empty() {
            return Ok(None);
        }

        Self::from_keys(current.as_deref().copied(), &previous_keys)
            .map(Some)
            .map_err(LoadError::Keyring)
    }
}

/// Decodes a KEK: the standard base64 encoding of exactly 32 bytes,
/// ignoring surrounding whitespace.
///
/// Returns `None` if `encoded` is anything else. The error carries no detail,
/// so that no part of a malformed secret ends up in a message.
pub(crate) fn parse_kek(encoded: &str) -> Option<RawKek> {
    // Larger than any valid key decodes to, so that a too-long key is
    // reported by the length check rather than as a decode error.
    let mut buf = Zeroizing::new([0u8; 64]);
    let len = STANDARD.decode_slice(encoded.trim(), buf.as_mut()).ok()?;
    if len != 32 {
        return None;
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buf[..32]);
    Some(key)
}

/// Names a file source after the setting that points to it.
fn named_file(setting: &str, path: &Path) -> Named<Source> {
    Named {
        origin: format!("{setting} ({})", path.display()),
        source: Source::File(path.to_owned()),
    }
}

/// Returns the previous-KEK credentials in `dir`, sorted by name.
fn previous_credentials(dir: &Path) -> Result<Vec<PathBuf>, LoadError> {
    let read_error = |error| LoadError::Read {
        origin: format!("credentials directory {}", dir.display()),
        error,
    };

    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(read_error)? {
        let entry = entry.map_err(read_error)?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(CREDENTIAL_PREVIOUS_PREFIX))
        {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

/// Returns the only source in `sources`, or `None` if it is empty.
fn only_one<T>(
    role: &'static str,
    mut sources: Vec<Named<T>>,
) -> Result<Option<Named<T>>, LoadError> {
    if sources.len() > 1 {
        let sources = sources
            .iter()
            .map(|named| named.origin.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(LoadError::ConflictingSources { role, sources });
    }
    Ok(sources.pop())
}

/// Reads and decodes the KEK from `source`; `origin` names it in errors.
fn read_kek(origin: &str, source: Source) -> Result<RawKek, LoadError> {
    let invalid = || LoadError::Invalid {
        origin: origin.to_string(),
    };

    match source {
        Source::Decoded(key) => Ok(key),
        Source::Base64(encoded) => parse_kek(&encoded).ok_or_else(invalid),
        Source::File(path) => {
            let contents = Zeroizing::new(fs::read(&path).map_err(|error| LoadError::Read {
                origin: origin.to_string(),
                error,
            })?);
            let encoded = std::str::from_utf8(&contents).map_err(|_| invalid())?;
            parse_kek(encoded).ok_or_else(invalid)
        }
    }
}
