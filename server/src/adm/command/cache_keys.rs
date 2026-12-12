#[cfg(test)]
mod tests;

use anyhow::{Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use sea_orm::DatabaseConnection;

use super::check_schema;
use crate::Opts;
use attic_server::cache_keyring::CacheKeyring;
use attic_server::cache_keyring::admin::{
    self, Conversion, Form, KekRole, RowOutcome, RowResult, Scrub,
};
use attic_server::config::Config;

/// Manage the encryption of cache signing keys at rest.
///
/// The commands use the cache key encryption keys configured for atticusd:
/// [cache-key-encryption], ATTICUS_SERVER_CACHE_KEK_BASE64 or
/// ATTICUS_SERVER_CACHE_KEK_FILE, and the systemd credentials
/// atticus-cache-kek and atticus-cache-kek-previous-*.
#[derive(Debug, Parser)]
pub struct CacheKeys {
    #[clap(subcommand)]
    command: CacheKeysCommand,
}

#[derive(Debug, Subcommand)]
enum CacheKeysCommand {
    /// Count the stored cache signing keys by form and key.
    ///
    /// Prints a table to stdout, and exits with an error if a key cannot be
    /// opened with the configured keys, for example because it names an
    /// unknown key.
    Status,

    /// Encrypt unencrypted cache signing keys with the current key.
    Encrypt(WriteOpts),

    /// Re-encrypt cache signing keys that a previous key encrypted with the
    /// current key.
    Rewrap(WriteOpts),

    /// Store all cache signing keys unencrypted.
    ///
    /// This is the way back to a server version without key encryption. It
    /// runs only with previous keys configured and no current key.
    Decrypt(DecryptOpts),
}

/// Options shared by the commands that rewrite keypairs.
#[derive(Debug, Args)]
struct WriteOpts {
    /// Show what would change without writing anything.
    #[clap(long)]
    dry_run: bool,

    /// On SQLite, do not VACUUM the database afterwards.
    ///
    /// Old values then stay in free pages of the database file until it is
    /// vacuumed.
    #[clap(long)]
    no_vacuum: bool,
}

/// Options of the decrypt command.
#[derive(Debug, Args)]
struct DecryptOpts {
    /// Confirm that cache signing keys are to be stored unencrypted.
    #[clap(long)]
    yes_store_plaintext: bool,

    #[clap(flatten)]
    write: WriteOpts,
}

pub async fn run(config: Config, opts: Opts) -> Result<()> {
    let sub = opts.command.as_cache_keys().unwrap();

    if let CacheKeysCommand::Decrypt(decrypt) = &sub.command
        && !decrypt.yes_store_plaintext
    {
        bail!(
            "decrypt stores cache signing keys unencrypted in the database; \
             pass --yes-store-plaintext to confirm"
        );
    }

    let keyring = CacheKeyring::load(&config.cache_key_encryption, |k| std::env::var_os(k))?;

    match &sub.command {
        CacheKeysCommand::Status => status(&config, keyring.as_ref()).await,
        CacheKeysCommand::Encrypt(write) => {
            convert(&config, keyring.as_ref(), Conversion::Encrypt, write).await
        }
        CacheKeysCommand::Rewrap(write) => {
            convert(&config, keyring.as_ref(), Conversion::Rewrap, write).await
        }
        CacheKeysCommand::Decrypt(decrypt) => {
            convert(
                &config,
                keyring.as_ref(),
                Conversion::Decrypt,
                &decrypt.write,
            )
            .await
        }
    }
}

/// Connects to the database at `url` with secure_delete on SQLite, and checks
/// that its schema is current.
async fn connect(url: &str) -> Result<DatabaseConnection> {
    let db = admin::connect(url).await?;
    check_schema(&db).await?;
    Ok(db)
}

/// Prints the state of the stored keypairs.
async fn status(config: &Config, keyring: Option<&CacheKeyring>) -> Result<()> {
    let db = connect(&config.database.url).await?;
    let status = admin::status(&db, keyring).await?;
    db.close().await?;

    println!(
        "{:<12} {:<8} {:<8} {:>6} {:>8}",
        "FORM", "KEY ID", "ROLE", "LIVE", "DELETED"
    );
    for (form, count) in &status.counts {
        let (form, kid, role) = match form {
            Form::Plaintext => ("plaintext", "-", "-"),
            Form::Envelope { kid, role } => (
                "encrypted",
                kid.as_str(),
                match role {
                    KekRole::Current => "current",
                    KekRole::Previous => "previous",
                    KekRole::Unknown => "unknown",
                },
            ),
            Form::UnsupportedVersion { version } => ("unsupported", version.as_str(), "-"),
            Form::Corrupt => ("corrupt", "-", "-"),
        };
        println!(
            "{:<12} {:<8} {:<8} {:>6} {:>8}",
            form, kid, role, count.live, count.deleted
        );
    }

    for failure in &status.failures {
        eprintln!(
            "error: cache \"{}\"{}: {}",
            failure.cache,
            deleted_suffix(failure.deleted),
            failure.error
        );
    }

    let has_current = keyring.is_some_and(|k| k.has_current());
    if has_current
        && status.failures.is_empty()
        && status.live_plaintext() == 0
        && !config.cache_key_encryption.require_encrypted
    {
        eprintln!(
            "hint: no live cache signing key is stored unencrypted. Set \
             cache-key-encryption.require-encrypted = true to refuse unencrypted keys."
        );
    }

    if !status.failures.is_empty() {
        return Err(anyhow!(
            "{} cache signing keys cannot be opened with the configured keys",
            status.failures.len()
        ));
    }

    Ok(())
}

/// Converts every stored keypair, then scrubs old values where it can.
async fn convert(
    config: &Config,
    keyring: Option<&CacheKeyring>,
    conversion: Conversion,
    opts: &WriteOpts,
) -> Result<()> {
    let keyring = keyring.ok_or_else(|| {
        anyhow!("no cache key encryption key is configured; see [cache-key-encryption]")
    })?;

    if conversion == Conversion::Decrypt && keyring.has_current() {
        bail!(
            "a current cache key encryption key is configured. While servers have one, they \
             keep encrypting new and regenerated keys, so decrypting would not last.\n\
             To go back to unencrypted keys:\n\
             1. On every server, move the current key to the previous keys \
             (previous-kek-files, or the atticus-cache-kek-previous-* credentials), \
             leave no current key, and restart.\n\
             2. Run \"atticusadm cache-keys decrypt --yes-store-plaintext\" with only the \
             previous keys configured.\n\
             3. Only then install a server version without key encryption."
        );
    }

    let verb = match conversion {
        Conversion::Encrypt => "encrypt",
        Conversion::Rewrap => "rewrap",
        Conversion::Decrypt => "decrypt",
    };
    let dry_run = opts.dry_run;

    let db = connect(&config.database.url).await?;
    let report = admin::convert(&db, keyring, conversion, dry_run, |row| {
        print_row(verb, dry_run, row)
    })
    .await?;

    let converted = report.count(|o| matches!(o, RowOutcome::Converted));
    let unchanged = report.count(|o| matches!(o, RowOutcome::Unchanged));
    let left = report.count(|o| matches!(o, RowOutcome::Left));
    let gone = report.count(|o| matches!(o, RowOutcome::Gone));
    let conflicts = report.count(|o| matches!(o, RowOutcome::Conflict));
    let failed = report.count(|o| matches!(o, RowOutcome::Failed(_)));

    eprintln!(
        "{verb}: {converted} {}, {unchanged} already done, {left} left as they are, \
         {gone} deleted meanwhile, {conflicts} conflicts, {failed} failed",
        if dry_run { "would change" } else { "changed" },
    );
    if conversion == Conversion::Rewrap && left > 0 {
        eprintln!(
            "note: {left} cache signing keys are unencrypted; run \"atticusadm cache-keys encrypt\""
        );
    }

    if !dry_run {
        let scrub = admin::scrub(&db, !opts.no_vacuum).await;
        db.close().await?;
        print_scrub(scrub?);

        if conversion == Conversion::Decrypt {
            eprintln!(
                "warning: cache signing keys are now stored unencrypted in the database. \
                 New keys stay unencrypted while no current cache key encryption key is configured."
            );
        }
    } else {
        db.close().await?;
    }

    if conflicts + failed > 0 {
        bail!(
            "{} cache signing keys were not converted",
            conflicts + failed
        );
    }

    Ok(())
}

/// Prints the outcome for one cache to stderr.
fn print_row(verb: &str, dry_run: bool, row: &RowResult) {
    let what = match &row.outcome {
        RowOutcome::Converted if dry_run => format!("would {verb}"),
        RowOutcome::Converted => "done".to_string(),
        RowOutcome::Unchanged | RowOutcome::Left => return,
        RowOutcome::Gone => "deleted meanwhile, skipped".to_string(),
        RowOutcome::Conflict => {
            "changed concurrently twice, skipped; run the command again".to_string()
        }
        RowOutcome::Failed(error) => format!("error: {error}"),
    };
    eprintln!(
        "{verb}: cache \"{}\"{}: {what}",
        row.cache,
        deleted_suffix(row.deleted)
    );
}

/// Explains on stderr where old values may remain.
fn print_scrub(scrub: Scrub) {
    match scrub {
        Scrub::Vacuumed { wal_busy } | Scrub::Skipped { wal_busy } => {
            if let Scrub::Skipped { .. } = scrub {
                eprintln!(
                    "note: skipped VACUUM. Old values of the converted keys may remain in free \
                     pages of the database file until it is vacuumed."
                );
            }
            if wal_busy {
                eprintln!(
                    "note: other connections kept the SQLite WAL file from being truncated; \
                     it may hold old values until they close."
                );
            }
            eprintln!(
                "note: copies and backups of the database made before this run are not scrubbed."
            );
        }
        Scrub::NotSqlite => {
            eprintln!(
                "note: PostgreSQL keeps the old values in dead tuples until the table is \
                 rewritten; run \"VACUUM FULL cache\" to do so. Old values in the WAL, WAL \
                 archives, backups and replicas are not scrubbed."
            );
        }
    }
}

/// Marks soft-deleted caches in messages.
fn deleted_suffix(deleted: bool) -> &'static str {
    if deleted { " (deleted)" } else { "" }
}
