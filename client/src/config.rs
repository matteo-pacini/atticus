//! Client configurations.
//!
//! Configuration files are stored under `$XDG_CONFIG_HOME/atticus/config.toml`,
//! with `$XDG_CONFIG_HOME/attic/config.toml` read as a deprecated fallback.
//! We automatically write modified configurations back for a good end-user
//! experience (e.g., `atticus login`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions, Permissions, read_to_string};
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use xdg::BaseDirectories;

use crate::cache::{CacheName, CacheRef, ServerName};

/// Application prefix in XDG base directories.
///
/// This will be concatenated into `$XDG_CONFIG_HOME/atticus`.
const XDG_PREFIX: &str = "atticus";

/// Deprecated application prefix in XDG base directories, still read if
/// no configuration exists under [`XDG_PREFIX`].
const XDG_PREFIX_DEPRECATED: &str = "attic";

/// Name of the configuration file inside the XDG prefix.
const CONFIG_FILE: &str = "config.toml";

/// The permission the configuration file should have.
const FILE_MODE: u32 = 0o600;

/// Configuration loader.
#[derive(Debug)]
pub struct Config {
    /// Actual configuration data.
    data: ConfigData,

    /// Path to write modified configurations back to.
    path: Option<PathBuf>,
}

/// Client configurations.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConfigData {
    /// The default server to connect to.
    #[serde(rename = "default-server")]
    pub default_server: Option<ServerName>,

    /// A set of remote servers and access credentials.
    #[serde(default = "HashMap::new")]
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub servers: HashMap<ServerName, ServerConfig>,
}

/// Configuration of a server.
// Deserialized through `ServerConfigEntry`: a flattened untagged `Option`
// would turn an invalid token into no token at all.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(from = "ServerConfigEntry")]
pub struct ServerConfig {
    pub endpoint: String,
    #[serde(flatten)]
    pub token: Option<ServerTokenConfig>,
}

/// A server entry as written in the configuration file.
#[derive(Deserialize)]
struct ServerConfigEntry {
    endpoint: String,
    token: Option<String>,
    #[serde(rename = "token-file")]
    token_file: Option<String>,

    /// Keys that are not part of a server entry.
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

/// The keys of a configuration file, read to find unknown ones.
#[derive(Deserialize)]
struct ConfigKeys {
    #[serde(rename = "default-server")]
    _default_server: Option<IgnoredAny>,

    #[serde(default)]
    servers: BTreeMap<String, ServerConfigEntry>,

    /// Top-level keys that are not part of the configuration.
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

impl From<ServerConfigEntry> for ServerConfig {
    fn from(entry: ServerConfigEntry) -> Self {
        // `token` wins if both are given.
        let token = match (entry.token, entry.token_file) {
            (Some(token), _) => Some(ServerTokenConfig::Raw { token }),
            (None, Some(token_file)) => Some(ServerTokenConfig::File { token_file }),
            (None, None) => None,
        };

        Self {
            endpoint: entry.endpoint,
            token,
        }
    }
}

impl ServerConfig {
    pub fn token(&self) -> Result<Option<String>> {
        self.token.as_ref().map(|token| token.get()).transpose()
    }
}

/// Configured server token
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ServerTokenConfig {
    Raw {
        token: String,
    },
    File {
        #[serde(rename = "token-file")]
        token_file: String,
    },
}

impl ServerTokenConfig {
    /// Get the token either directly from the config or through the token file
    pub fn get(&self) -> Result<String> {
        match self {
            ServerTokenConfig::Raw { token } => Ok(token.clone()),
            ServerTokenConfig::File { token_file } => Ok(read_to_string(token_file)
                .map(|t| t.trim().to_string())
                .with_context(|| format!("Failed to read token from {token_file}"))?),
        }
    }
}

/// Wrapper that automatically saves the config once dropped.
pub struct ConfigWriteGuard<'a>(&'a mut Config);

impl Config {
    /// Loads the configuration from the system.
    pub fn load() -> Result<Self> {
        match get_config_path() {
            Ok(path) => Self::from_path(path),
            Err(e) => {
                tracing::warn!("Could not get config path: {}", e);
                Ok(Self {
                    data: ConfigData::default(),
                    path: None,
                })
            }
        }
    }

    /// Loads the configuration from `path`, which need not exist yet, and
    /// writes modifications back to it.
    pub fn from_path(path: PathBuf) -> Result<Self> {
        let data = ConfigData::load_from_path(Some(&path))?;

        Ok(Self {
            data,
            path: Some(path),
        })
    }

    /// Returns a mutable reference to the configuration.
    pub fn as_mut(&mut self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard(self)
    }

    /// Saves the configuration back to the system, if possible.
    pub fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let serialized = toml::to_string(&self.data)?;

            // This isn't atomic, so some other process might chmod it
            // to something else before we write. We don't handle this case.
            if path.exists() {
                let permissions = Permissions::from_mode(FILE_MODE);
                fs::set_permissions(path, permissions)?;
            }

            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(FILE_MODE)
                .open(path)?;

            file.write_all(serialized.as_bytes())?;

            tracing::debug!("Saved modified configuration to {:?}", path);
        }

        Ok(())
    }
}

impl Deref for Config {
    type Target = ConfigData;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl ConfigData {
    fn load_from_path(path: Option<&PathBuf>) -> Result<Self> {
        if let Some(path) = path
            && path.exists()
        {
            let contents = fs::read(path)?;
            let s = std::str::from_utf8(&contents)?;
            let (data, warnings) = Self::parse(s, path)?;
            for warning in warnings {
                eprintln!("{warning}");
            }
            return Ok(data);
        }

        Ok(ConfigData::default())
    }

    /// Parses the contents of the configuration file at `path`.
    ///
    /// Returns the configuration and the warnings to print. Unknown keys, at
    /// the top level or in a server entry, are ignored with a warning, until
    /// they are rejected in a future version; keys with a wrong type or value
    /// are errors.
    fn parse(s: &str, path: &Path) -> Result<(Self, Vec<String>)> {
        let data = toml::from_str(s)?;

        let keys: ConfigKeys = toml::from_str(s)?;
        let server_keys = keys.servers.into_iter().flat_map(|(name, entry)| {
            entry
                .unknown
                .into_keys()
                .map(move |key| format!("servers.{name}.{key}"))
        });
        let warnings = keys
            .unknown
            .into_keys()
            .chain(server_keys)
            .map(|key| {
                format!(
                    "warning: ignoring unknown key `{key}` in {path}; unknown keys will be rejected in a future version",
                    path = path.display(),
                )
            })
            .collect();

        Ok((data, warnings))
    }

    pub fn default_server(&self) -> Result<(&ServerName, &ServerConfig)> {
        if let Some(name) = &self.default_server {
            let config = self.servers.get(name).ok_or_else(|| {
                anyhow!(
                    "Configured default server \"{}\" does not exist",
                    name.as_str()
                )
            })?;
            Ok((name, config))
        } else if let Some((name, config)) = self.servers.iter().next() {
            Ok((name, config))
        } else {
            Err(anyhow!("No servers are available."))
        }
    }

    pub fn resolve_cache<'a>(
        &'a self,
        r: &'a CacheRef,
    ) -> Result<(&'a ServerName, &'a ServerConfig, &'a CacheName)> {
        match r {
            CacheRef::DefaultServer(cache) => {
                let (name, config) = self.default_server()?;
                Ok((name, config, cache))
            }
            CacheRef::ServerQualified(server, cache) => {
                let config = self
                    .servers
                    .get(server)
                    .ok_or_else(|| anyhow!("Server \"{}\" does not exist", server.as_str()))?;
                Ok((server, config, cache))
            }
        }
    }
}

impl<'a> Deref for ConfigWriteGuard<'a> {
    type Target = ConfigData;

    fn deref(&self) -> &Self::Target {
        &self.0.data
    }
}

impl<'a> DerefMut for ConfigWriteGuard<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.data
    }
}

impl<'a> Drop for ConfigWriteGuard<'a> {
    fn drop(&mut self) {
        if let Err(e) = self.0.save() {
            tracing::error!("Could not save modified configuration: {}", e);
        }
    }
}

/// Returns the configuration file to load and write back to.
///
/// `$XDG_CONFIG_HOME/atticus/config.toml` is used if it exists, otherwise
/// `$XDG_CONFIG_HOME/attic/config.toml` if that exists, with a deprecation
/// warning on stderr either way when the latter exists. If neither exists,
/// the directory for the former is created and its path returned.
fn get_config_path() -> Result<PathBuf> {
    let xdg_dirs = BaseDirectories::with_prefix(XDG_PREFIX);

    // `get_config_file` creates nothing, so probing leaves no empty
    // directories behind.
    if let (Some(new), Some(old)) = (
        xdg_dirs.get_config_file(CONFIG_FILE),
        BaseDirectories::with_prefix(XDG_PREFIX_DEPRECATED).get_config_file(CONFIG_FILE),
    ) {
        let (path, warning) = resolve_config_path(&new, &old, Path::exists);
        if let Some(warning) = warning {
            eprintln!("{warning}");
        }
        if let Some(path) = path {
            return Ok(path);
        }
    }

    let config_path = xdg_dirs.place_config_file(CONFIG_FILE)?;

    Ok(config_path)
}

/// Chooses between the current (`new`) and deprecated (`old`) config file.
///
/// Returns the existing file to use, or `None` if neither exists, along with
/// a deprecation warning to print, if any. `new` wins when both exist.
fn resolve_config_path(
    new: &Path,
    old: &Path,
    exists: impl Fn(&Path) -> bool,
) -> (Option<PathBuf>, Option<String>) {
    match (exists(new), exists(old)) {
        (true, false) => (Some(new.to_owned()), None),
        (true, true) => (
            Some(new.to_owned()),
            Some(format!(
                "warning: ignoring {old} because {new} is set; {old} is deprecated and will be removed in a future version",
                old = old.display(),
                new = new.display(),
            )),
        ),
        (false, true) => (
            Some(old.to_owned()),
            Some(format!(
                "warning: {old} is deprecated and will be removed in a future version; use {new} instead",
                old = old.display(),
                new = new.display(),
            )),
        ),
        (false, false) => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_config_path() {
        let new = Path::new("/c/atticus/config.toml");
        let old = Path::new("/c/attic/config.toml");

        assert_eq!(
            resolve_config_path(new, old, |p| p == new),
            (Some(new.to_owned()), None),
        );

        assert_eq!(
            resolve_config_path(new, old, |p| p == old),
            (
                Some(old.to_owned()),
                Some("warning: /c/attic/config.toml is deprecated and will be removed in a future version; use /c/atticus/config.toml instead".to_string()),
            ),
        );

        assert_eq!(
            resolve_config_path(new, old, |_| true),
            (
                Some(new.to_owned()),
                Some("warning: ignoring /c/attic/config.toml because /c/atticus/config.toml is set; /c/attic/config.toml is deprecated and will be removed in a future version".to_string()),
            ),
        );

        assert_eq!(resolve_config_path(new, old, |_| false), (None, None));
    }

    /// Parses a configuration with a single server entry, returning it and the
    /// warnings.
    fn parse_server(entry: &str) -> Result<(ServerConfig, Vec<String>)> {
        let toml = format!("[servers.demo]\nendpoint = \"https://cache.example/\"\n{entry}");
        let (data, warnings) = ConfigData::parse(&toml, Path::new("/c/atticus/config.toml"))?;
        Ok((data.servers.into_values().next().unwrap(), warnings))
    }

    #[test]
    fn test_server_token_forms() {
        let (server, warnings) = parse_server("").unwrap();
        assert!(server.token.is_none());
        assert!(warnings.is_empty());

        let (server, warnings) = parse_server("token = \"secret\"").unwrap();
        assert_eq!(Some("secret".to_string()), server.token().unwrap());
        assert!(warnings.is_empty());

        let (server, warnings) = parse_server("token-file = \"/run/token\"").unwrap();
        assert!(matches!(
            &server.token,
            Some(ServerTokenConfig::File { token_file }) if token_file == "/run/token"
        ));
        assert!(warnings.is_empty());
    }

    /// Unknown top-level keys, such as a misspelt `default-server`, are
    /// ignored with a warning naming the key and the file.
    #[test]
    fn test_unknown_top_level_keys() {
        let toml = "default_server = \"demo\"\n\n[servers.demo]\nendpoint = \"https://cache.example/\"\ntokn = \"secret\"\n";
        let (data, warnings) =
            ConfigData::parse(toml, Path::new("/c/atticus/config.toml")).unwrap();

        assert!(data.default_server.is_none());
        assert!(data.servers.contains_key(&"demo".parse().unwrap()));
        assert_eq!(
            vec![
                "warning: ignoring unknown key `default_server` in /c/atticus/config.toml; unknown keys will be rejected in a future version",
                "warning: ignoring unknown key `servers.demo.tokn` in /c/atticus/config.toml; unknown keys will be rejected in a future version",
            ],
            warnings
        );

        let toml =
            "default-server = \"demo\"\n\n[servers.demo]\nendpoint = \"https://cache.example/\"\n";
        let (data, warnings) =
            ConfigData::parse(toml, Path::new("/c/atticus/config.toml")).unwrap();
        assert_eq!(
            Some("demo"),
            data.default_server.as_deref().map(|s| s.as_str())
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// What `save` writes, `load` reads back.
    #[test]
    fn test_server_token_round_trip() {
        for token in [
            ServerTokenConfig::Raw {
                token: "secret".to_string(),
            },
            ServerTokenConfig::File {
                token_file: "/run/token".to_string(),
            },
        ] {
            let mut data = ConfigData::default();
            data.servers.insert(
                "demo".parse().unwrap(),
                ServerConfig {
                    endpoint: "https://cache.example/".to_string(),
                    token: Some(token),
                },
            );

            let serialized = toml::to_string(&data).unwrap();
            let parsed: ConfigData = toml::from_str(&serialized).unwrap();
            assert_eq!(
                format!("{:?}", data.servers),
                format!("{:?}", parsed.servers),
                "{serialized}"
            );
        }
    }

    /// A token of the wrong type must not load as an unauthenticated server.
    #[test]
    fn test_server_token_errors() {
        for entry in ["token = 123", "token-file = false"] {
            let result = parse_server(entry);
            assert!(result.is_err(), "{entry}: {result:?}");
        }

        let result = ConfigData::parse("[servers.demo]\ntoken = \"secret\"", Path::new("/c"));
        assert!(result.is_err(), "missing endpoint: {result:?}");
    }

    /// Unknown keys, such as a misspelt `token-file`, are ignored with a
    /// warning naming the key and the file.
    #[test]
    fn test_server_unknown_keys() {
        let (server, warnings) =
            parse_server("token_file = \"/run/token\"\ntokn = \"secret\"").unwrap();

        assert!(server.token.is_none());
        assert_eq!(
            vec![
                "warning: ignoring unknown key `servers.demo.token_file` in /c/atticus/config.toml; unknown keys will be rejected in a future version",
                "warning: ignoring unknown key `servers.demo.tokn` in /c/atticus/config.toml; unknown keys will be rejected in a future version",
            ],
            warnings
        );

        let (server, warnings) = parse_server("token = \"secret\"\npriority = 1").unwrap();
        assert_eq!(Some("secret".to_string()), server.token().unwrap());
        assert_eq!(1, warnings.len());
        assert!(
            warnings[0].contains("`servers.demo.priority`"),
            "{warnings:?}"
        );
    }
}
