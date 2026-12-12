//! The check of stored cache keypairs when the API server starts.
//!
//! Without a keyring the check only warns that keypairs are stored in
//! plaintext, and does not touch the database. With a keyring it reads every
//! cache row, soft-deleted ones included, and tries to open each keypair.
//!
//! It refuses to start only on positive evidence that live caches cannot be
//! served: a key id the keyring does not have, or a plaintext keypair when
//! `require-encrypted` is set. A keypair that fails to open with a known key
//! is reported, and only that cache fails. Problems with soft-deleted caches
//! only warn. A database error skips the check, so that the server does not
//! need the database to start.

use anyhow::anyhow;

use super::Error as KeyringError;
use super::admin::{self, Form, KekRole};
use crate::StateInner;

#[cfg(test)]
mod tests;

/// The command that encrypts plaintext keypairs, as named in messages.
const ENCRYPT_ADVICE: &str =
    "run \"atticusadm cache-keys encrypt\" (on NixOS: \"atticusd-atticusadm cache-keys encrypt\")";

/// The outcome of the startup check.
#[derive(Debug, Default)]
pub(crate) struct Check {
    /// Warnings and errors to print, each prefixed with `warning:` or `error:`.
    pub lines: Vec<String>,

    /// Why the server must not start, if it must not.
    pub refusal: Option<String>,
}

impl Check {
    /// Prints the messages to stderr, then fails if the server must not
    /// start.
    pub fn report(self) -> anyhow::Result<()> {
        for line in &self.lines {
            eprintln!("{line}");
        }
        match self.refusal {
            Some(refusal) => Err(anyhow!(refusal)),
            None => Ok(()),
        }
    }
}

/// Checks the stored cache keypairs against the configured keyring.
pub(crate) async fn check(state: &StateInner) -> Check {
    let config = &state.config.cache_key_encryption;
    let mut check = Check::default();

    let Some(keyring) = state.keyring() else {
        if !config.allow_plaintext {
            check.lines.push(
                "warning: cache signing keys are stored unencrypted in the database; set \
                 [cache-key-encryption] or ATTICUS_SERVER_CACHE_KEK_FILE to encrypt them. \
                 Unencrypted keys will be refused in a future version; set \
                 cache-key-encryption.allow-plaintext = true to keep them and silence this \
                 warning."
                    .to_string(),
            );
        }
        return check;
    };

    if !keyring.has_current() && !config.allow_plaintext {
        check.lines.push(
            "warning: no current cache key encryption key is configured, only previous ones; \
             new cache signing keys are stored unencrypted."
                .to_string(),
        );
    }

    let status = match state.database().await {
        Ok(db) => admin::status(db, Some(keyring))
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            check.lines.push(format!(
                "warning: skipping the check of stored cache signing keys: {}",
                e.trim_end()
            ));
            return check;
        }
    };

    for failure in &status.failures {
        if failure.deleted {
            check.lines.push(format!(
                "warning: the signing key of the soft-deleted cache \"{}\" cannot be opened: {}",
                failure.cache, failure.error
            ));
        } else if !matches!(
            failure.error,
            admin::RowError::Keyring(KeyringError::UnknownKek { .. })
        ) {
            check.lines.push(format!(
                "error: the signing key of cache \"{}\" cannot be opened, so the cache cannot \
                 be served: {}",
                failure.cache, failure.error
            ));
        }
    }

    let mut refusals = Vec::new();

    let mut unknown_kids = Vec::new();
    let mut unknown_live = 0;
    for (form, count) in &status.counts {
        if let Form::Envelope {
            kid,
            role: KekRole::Unknown,
        } = form
            && count.live > 0
        {
            unknown_kids.push(kid.as_str());
            unknown_live += count.live;
        }
    }
    if unknown_live > 0 {
        refusals.push(format!(
            "{unknown_live} cache signing keys are encrypted with key id(s) {}, which are not \
             configured",
            unknown_kids.join(", ")
        ));
    }

    let plaintext = status.live_plaintext();
    if plaintext > 0 {
        if config.require_encrypted {
            refusals.push(format!(
                "{plaintext} cache signing keys are stored unencrypted, but \
                 cache-key-encryption.require-encrypted is set; {ENCRYPT_ADVICE}"
            ));
        } else if keyring.has_current() {
            check.lines.push(format!(
                "warning: {plaintext} cache signing keys are stored unencrypted; {ENCRYPT_ADVICE}"
            ));
        }
    }

    if !refusals.is_empty() {
        check.refusal = Some(refusals.join("; "));
    }

    check
}
