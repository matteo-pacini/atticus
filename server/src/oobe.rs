//! Guided out-of-box experience.
//!
//! This performs automatic setup for people running `atticusd`
//! directly without specifying any configurations. The goal is
//! to let them quickly have a taste of Atticus with a config
//! template that provide guidance for them to achieve a more
//! permanent setup.
//!
//! Paths:
//! - Config: `~/.config/atticus/server.toml`
//! - SQLite: `~/.local/share/atticus/server.db`
//! - NARs: `~/.local/share/atticus/storage`

use std::path::Path;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{Months, Utc};
use rsa::pkcs1::EncodeRsaPrivateKey;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;

use crate::access::{SignatureType, Token, decode_token_rs256_secret_base64};
use crate::config;
use attic::cache::CacheNamePattern;

const CONFIG_TEMPLATE: &str = include_str!("config-template.toml");

/// Sets up a local server if no configuration exists at `config_path`.
///
/// This writes a configuration to `config_path` and creates the database and
/// storage it refers to in the XDG data directory. It does nothing if
/// `config_path` already exists.
pub async fn run_oobe(config_path: &Path) -> Result<()> {
    if config_path.exists() {
        return Ok(());
    }

    let data_path = config::get_xdg_data_path()?;

    if let Some(old_database_path) = config::get_deprecated_xdg_data_path()
        .map(|p| p.join("server.db"))
        .filter(|p| p.exists())
    {
        eprintln!(
            "warning: existing data found at {} is not being used; this setup stores its data in {}",
            old_database_path.display(),
            data_path.display(),
        );
    }

    // Generate a simple config
    let database_path = data_path.join("server.db");
    let database_url = format!("sqlite://{}", database_path.to_str().unwrap());
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&database_path)
        .await?;

    let storage_path = data_path.join("storage");
    fs::create_dir_all(&storage_path).await?;

    let rs256_secret_base64 = {
        let mut rng = rand::rng();
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 4096)?;
        let pkcs1_pem = private_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)?;

        BASE64_STANDARD.encode(pkcs1_pem.as_bytes())
    };

    let config_content = CONFIG_TEMPLATE
        .replace("%database_url%", &database_url)
        .replace("%storage_path%", storage_path.to_str().unwrap())
        .replace("%token_rs256_secret_base64%", &rs256_secret_base64);

    write_config(config_path, &config_content).await?;

    // Generate a JWT token
    let root_token = {
        let in_two_years = Utc::now().checked_add_months(Months::new(24)).unwrap();
        let mut token = Token::new("root".to_string(), &in_two_years);
        let any_cache = CacheNamePattern::new("*".to_string()).unwrap();
        let perm = token.get_or_insert_permission_mut(any_cache);
        perm.pull = true;
        perm.push = true;
        perm.delete = true;
        perm.create_cache = true;
        perm.configure_cache = true;
        perm.configure_cache_retention = true;
        perm.destroy_cache = true;

        let key = decode_token_rs256_secret_base64(&rs256_secret_base64).unwrap();
        token.encode(&SignatureType::RS256(Box::new(key)), &None, &None)?
    };

    eprintln!();
    eprintln!("-----------------");
    eprintln!("Welcome to Atticus!");
    eprintln!();
    eprintln!("A simple setup using SQLite and local storage has been configured for you in:");
    eprintln!();
    eprintln!("    {}", config_path.to_str().unwrap());
    eprintln!();
    eprintln!("Run the following command to log into this server:");
    eprintln!();
    eprintln!("    atticus login local http://localhost:8080 {root_token}");
    eprintln!();
    eprintln!("Documentation and guides:");
    eprintln!();
    eprintln!("    https://github.com/matteo-pacini/atticus/wiki");
    eprintln!();
    eprintln!("Enjoy!");
    eprintln!("-----------------");
    eprintln!();

    Ok(())
}

/// Creates the configuration file at `path` with mode 0600 and writes `content` to it.
///
/// Fails if `path` already exists.
async fn write_config(path: &Path, content: &str) -> Result<()> {
    // The mode is set at creation, so the signing key is never readable by others.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await?;
    file.write_all(content.as_bytes()).await?;
    file.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests;
