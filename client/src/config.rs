//! Client configurations.
//!
//! Configuration files are stored under `$XDG_CONFIG_HOME/atticus/config.toml`,
//! with `$XDG_CONFIG_HOME/attic/config.toml` read as a deprecated fallback.
//! We automatically write modified configurations back for a good end-user
//! experience (e.g., `atticus login`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, Permissions, read_to_string};
use std::io::{ErrorKind, Write};
use std::ops::Deref;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use xdg::BaseDirectories;

use crate::cache::{CacheName, CacheRef, ServerName};
use crate::nix_netrc::check_writable;
use crate::retry::RetrySettings;

mod env;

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

    /// The server defined by the environment, which is never saved.
    env_server: Option<(ServerName, ServerConfig)>,
}

/// Client configurations.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConfigData {
    /// The default server to connect to.
    #[serde(rename = "default-server")]
    pub default_server: Option<ServerName>,

    /// How `push` and `watch-store` retry failed uploads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push: Option<RetrySettings>,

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

    push: Option<PushKeys>,

    #[serde(default)]
    servers: BTreeMap<String, ServerConfigEntry>,

    /// Top-level keys that are not part of the configuration.
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

/// The keys of the `[push]` table, read to find unknown ones.
#[derive(Deserialize)]
struct PushKeys {
    #[serde(rename = "tries")]
    _tries: Option<IgnoredAny>,

    #[serde(rename = "retry-wait")]
    _retry_wait: Option<IgnoredAny>,

    /// Keys that are not part of the table.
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

/// Stands in for a secret in `Debug` output, which it formats as `<redacted>`.
pub(crate) struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Configured server token
///
/// Its `Debug` output redacts a raw token.
#[derive(Clone, Deserialize, Serialize)]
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

impl fmt::Debug for ServerTokenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raw { token: _ } => f.debug_struct("Raw").field("token", &Redacted).finish(),
            Self::File { token_file } => f
                .debug_struct("File")
                .field("token_file", token_file)
                .finish(),
        }
    }
}

impl ServerTokenConfig {
    /// Get the token either directly from the config or through the token file,
    /// without leading or trailing whitespace.
    pub fn get(&self) -> Result<String> {
        match self {
            ServerTokenConfig::Raw { token } => Ok(token.trim().to_string()),
            ServerTokenConfig::File { token_file } => Ok(read_to_string(token_file)
                .map(|t| t.trim().to_string())
                .with_context(|| format!("Failed to read token from {token_file}"))?),
        }
    }
}

/// A resolved cache reference: the server's name and configuration, and the
/// cache's name.
type ResolvedCache<'a> = (&'a ServerName, &'a ServerConfig, &'a CacheName);

/// A resolved server: its name and configuration.
type ResolvedServer<'a> = (&'a ServerName, &'a ServerConfig);

impl Config {
    /// Loads the configuration from the system.
    ///
    /// This includes the server defined by the `ATTICUS_*` environment
    /// variables, if any; see [`Config::resolve_cache`].
    pub fn load() -> Result<Self> {
        let mut config = match get_config_path() {
            Ok(path) => Self::from_path(path)?,
            Err(e) => {
                tracing::warn!("Could not get config path: {}", e);
                Self {
                    data: ConfigData::default(),
                    path: None,
                    env_server: None,
                }
            }
        };
        config.env_server = env::env_server(|name| std::env::var_os(name))?;

        Ok(config)
    }

    /// Loads the configuration from `path`, which need not exist yet, and
    /// writes modifications back to it.
    pub fn from_path(path: PathBuf) -> Result<Self> {
        let data = ConfigData::load_from_path(Some(&path))?;

        Ok(Self {
            data,
            path: Some(path),
            env_server: None,
        })
    }

    /// Resolves a cache reference to the server's name and configuration and
    /// the cache's name, choosing the server as [`Config::resolve_server`]
    /// does.
    pub fn resolve_cache<'a>(
        &'a self,
        r: &'a CacheRef,
    ) -> Result<(&'a ServerName, &'a ServerConfig, &'a CacheName)> {
        let (resolved, warning) = self.resolve_cache_and_warning(r)?;
        if let Some(warning) = warning {
            eprintln!("{warning}");
        }
        Ok(resolved)
    }

    /// Implements [`Config::resolve_cache`], returning the warning to print
    /// instead of printing it.
    fn resolve_cache_and_warning<'a>(
        &'a self,
        r: &'a CacheRef,
    ) -> Result<(ResolvedCache<'a>, Option<String>)> {
        let (server, cache) = match r {
            CacheRef::DefaultServer(cache) => (None, cache),
            CacheRef::ServerQualified(server, cache) => (Some(server), cache),
        };
        let ((name, server), warning) = self.resolve_server_and_warning(server)?;
        Ok(((name, server, cache), warning))
    }

    /// Resolves a server, named or the default one, to its name and
    /// configuration.
    ///
    /// When the environment defines a server (`ATTICUS_ENDPOINT`), it is the
    /// default server, whatever the configuration file's default-server is.
    /// Naming it (`ATTICUS_SERVER`, or `env`) selects it too, even if the
    /// file has a server of that name. Any other name, and every lookup when
    /// the environment defines no server, resolves from the file.
    ///
    /// When the default server falls back to the first of the file's several
    /// servers because it has no default-server, a warning is printed on
    /// stderr.
    pub fn resolve_server<'a>(
        &'a self,
        name: Option<&'a ServerName>,
    ) -> Result<(&'a ServerName, &'a ServerConfig)> {
        let (resolved, warning) = self.resolve_server_and_warning(name)?;
        if let Some(warning) = warning {
            eprintln!("{warning}");
        }
        Ok(resolved)
    }

    /// Implements [`Config::resolve_server`], returning the warning to print
    /// instead of printing it.
    fn resolve_server_and_warning<'a>(
        &'a self,
        name: Option<&'a ServerName>,
    ) -> Result<(ResolvedServer<'a>, Option<String>)> {
        match (&self.env_server, name) {
            (Some((env_name, server)), None) => Ok(((env_name, server), None)),
            (Some((env_name, server)), Some(name)) if name == env_name => {
                Ok(((env_name, server), None))
            }
            (_, None) => {
                let resolved = self.data.default_server()?;
                let warning = self
                    .path
                    .as_deref()
                    .and_then(|path| self.data.default_server_warning(path));
                Ok((resolved, warning))
            }
            (_, Some(name)) => Ok((self.data.server(name)?, None)),
        }
    }

    /// Returns a mutable reference to the configuration. Changes are written
    /// to the system only by [`Config::save`].
    pub fn as_mut(&mut self) -> &mut ConfigData {
        &mut self.data
    }

    /// Saves the configuration back to the system, if possible.
    ///
    /// The new contents are written to a temporary file next to the
    /// configuration file, which then replaces it, so a failed write leaves
    /// the old file intact. A file that can't be written in place is
    /// refused. If the file is a symlink, the file it points to is replaced.
    /// The directory is created if it doesn't exist.
    pub fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let serialized = toml::to_string(&self.data)?;

            // Replace the file a symlink points to, not the symlink.
            let target = match fs::canonicalize(path) {
                Ok(target) => target,
                Err(e) if e.kind() == ErrorKind::NotFound => path.clone(),
                Err(e) => return Err(e.into()),
            };
            check_writable(&target)?;

            let dir = target.parent().unwrap_or(Path::new("."));
            fs::create_dir_all(dir)?;

            let mut file = tempfile::Builder::new()
                .permissions(Permissions::from_mode(FILE_MODE))
                .tempfile_in(dir)?;
            file.write_all(serialized.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(&target)?;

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
    /// the top level, in `[push]` or in a server entry, are ignored with a
    /// warning, until they are rejected in a future version; keys with a wrong
    /// type or value are errors.
    fn parse(s: &str, path: &Path) -> Result<(Self, Vec<String>)> {
        let data: Self = toml::from_str(s)?;

        let keys: ConfigKeys = toml::from_str(s)?;
        let push_keys = keys
            .push
            .into_iter()
            .flat_map(|push| push.unknown.into_keys())
            .map(|key| format!("push.{key}"));
        let server_keys = keys.servers.into_iter().flat_map(|(name, entry)| {
            entry
                .unknown
                .into_keys()
                .map(move |key| format!("servers.{name}.{key}"))
        });
        let warnings: Vec<String> = keys
            .unknown
            .into_keys()
            .chain(push_keys)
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

    /// Returns the warning for a configuration, read from `path`, that has
    /// several servers and no default-server, so that [`Self::default_server`]
    /// picks the first by name. That will be an error in a future version.
    fn default_server_warning(&self, path: &Path) -> Option<String> {
        if self.default_server.is_some() || self.servers.len() < 2 {
            return None;
        }

        let mut names: Vec<_> = self.servers.keys().map(|name| name.as_str()).collect();
        names.sort_unstable();
        Some(format!(
            "warning: {path} has several servers ({names}) and no default-server, so \"{first}\" is used for caches named without a server; set default-server, as this will be an error in a future version",
            path = path.display(),
            names = names.join(", "),
            first = names[0],
        ))
    }

    fn default_server(&self) -> Result<(&ServerName, &ServerConfig)> {
        if let Some(name) = &self.default_server {
            let config = self.servers.get(name).ok_or_else(|| {
                anyhow!(
                    "Configured default server \"{}\" does not exist",
                    name.as_str()
                )
            })?;
            Ok((name, config))
        } else if let Some((name, config)) =
            self.servers.iter().min_by_key(|(name, _)| name.as_str())
        {
            // Without a default, the first by name, so the choice is stable.
            Ok((name, config))
        } else {
            Err(anyhow!("No servers are available."))
        }
    }

    /// Looks up the server `name` in the configuration file alone.
    fn server<'a>(&'a self, name: &'a ServerName) -> Result<ResolvedServer<'a>> {
        let config = self
            .servers
            .get(name)
            .ok_or_else(|| anyhow!("Server \"{}\" does not exist", name.as_str()))?;
        Ok((name, config))
    }
}

/// Returns the configuration file to load and write back to.
///
/// `$XDG_CONFIG_HOME/atticus/config.toml` is used if it exists, otherwise
/// `$XDG_CONFIG_HOME/attic/config.toml` if that exists, with a deprecation
/// warning on stderr either way when the latter exists. If neither exists,
/// the former's path is returned; its directory is created only when the
/// configuration is saved.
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
        return Ok(path.unwrap_or(new));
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

    use crate::testing::child::{CHILD_ENV, is_child, run_child};

    #[test]
    fn test_debug_redacts_raw_token() {
        let data: ConfigData = toml::from_str(
            r#"
            default-server = "raw"

            [servers.raw]
            endpoint = "https://raw.example"
            token = "eyRawT0kenVq8Zx"

            [servers.file]
            endpoint = "https://file.example"
            token-file = "/run/secrets/atticus-token"
            "#,
        )
        .unwrap();

        let raw = &data.servers[&"raw".parse().unwrap()];
        let debug = format!("{raw:?}");
        assert!(!debug.contains("eyRawT0kenVq8Zx"), "{debug}");
        assert!(debug.contains("Raw { token: <redacted> }"), "{debug}");

        let debug = format!("{data:#?}");
        assert!(!debug.contains("eyRawT0kenVq8Zx"), "{debug}");
        assert!(debug.contains("token: <redacted>"), "{debug}");
        assert!(
            debug.contains(r#"token_file: "/run/secrets/atticus-token""#),
            "{debug}"
        );
    }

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

        let (server, _) = parse_server("token = \" secret\\r\\n\"").unwrap();
        assert_eq!(Some("secret".to_string()), server.token().unwrap());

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

    /// The `[push]` table is checked when it is loaded, and its unknown keys
    /// are reported.
    #[test]
    fn test_push_table() {
        let path = Path::new("/c/atticus/config.toml");

        let (data, warnings) =
            ConfigData::parse("[push]\ntries = 8\nretry-wait = \"20s\"\n", path).unwrap();
        let policy = RetrySettings::default().policy(data.push.as_ref());
        assert_eq!(8, policy.tries);
        assert_eq!(std::time::Duration::from_secs(20), policy.first_wait);
        assert!(warnings.is_empty(), "{warnings:?}");

        let (_, warnings) = ConfigData::parse("[push]\nretries = 8\n", path).unwrap();
        assert_eq!(
            vec![
                "warning: ignoring unknown key `push.retries` in /c/atticus/config.toml; unknown keys will be rejected in a future version"
            ],
            warnings
        );

        for entry in [
            "tries = 0",
            "tries = -1",
            "tries = \"8\"",
            "retry-wait = 20",
            "retry-wait = \"999ms\"",
            "retry-wait = \"soon\"",
        ] {
            let result = ConfigData::parse(&format!("[push]\n{entry}\n"), path);
            assert!(result.is_err(), "{entry}: {result:?}");
        }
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
            assert_eq!(serialized, toml::to_string(&parsed).unwrap());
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

    const TWO_SERVERS: &str = "[servers.one]\nendpoint = \"https://one.example/\"\n\n[servers.two]\nendpoint = \"https://two.example/\"\n";

    fn data(toml: &str) -> ConfigData {
        toml::from_str(toml).unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn test_default_server() {
        let config = data(&format!("default-server = \"two\"\n{TWO_SERVERS}"));
        assert_eq!("two", config.default_server().unwrap().0.as_str());

        let config = data(&format!("default-server = \"three\"\n{TWO_SERVERS}"));
        assert_eq!(
            "Configured default server \"three\" does not exist",
            config.default_server().unwrap_err().to_string()
        );

        let config = data("[servers.one]\nendpoint = \"https://one.example/\"\n");
        assert_eq!("one", config.default_server().unwrap().0.as_str());

        assert_eq!(
            "No servers are available.",
            ConfigData::default()
                .default_server()
                .unwrap_err()
                .to_string()
        );
    }

    /// With several servers and no default-server, the first server by name
    /// is used, with a warning that this will be an error.
    #[test]
    fn test_default_server_without_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, TWO_SERVERS).unwrap();
        let expected = format!(
            "warning: {} has several servers (one, two) and no default-server, so \"one\" is used for caches named without a server; set default-server, as this will be an error in a future version",
            path.display()
        );

        for _ in 0..64 {
            let (data, warnings) = ConfigData::parse(TWO_SERVERS, &path).unwrap();
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!("one", data.default_server().unwrap().0.as_str());

            let config = Config::from_path(path.clone()).unwrap();
            let cache: CacheRef = "demo".parse().unwrap();
            let ((name, _, _), warning) = config.resolve_cache_and_warning(&cache).unwrap();
            assert_eq!("one", name.as_str());
            assert_eq!(Some(&expected), warning.as_ref());

            // Naming the server picks no default.
            let cache: CacheRef = "two:demo".parse().unwrap();
            let (_, warning) = config.resolve_cache_and_warning(&cache).unwrap();
            assert_eq!(None, warning);
        }

        let config = data(&format!("default-server = \"two\"\n{TWO_SERVERS}"));
        assert_eq!(None, config.default_server_warning(&path));
    }

    #[test]
    fn test_resolve_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, format!("default-server = \"two\"\n{TWO_SERVERS}")).unwrap();
        let config = Config::from_path(path).unwrap();

        let cache: CacheRef = "one:demo".parse().unwrap();
        let (name, server, cache) = config.resolve_cache(&cache).unwrap();
        assert_eq!(
            ("one", "https://one.example/", "demo"),
            (name.as_str(), server.endpoint.as_str(), cache.as_str())
        );

        let cache: CacheRef = "demo".parse().unwrap();
        let (name, _, cache) = config.resolve_cache(&cache).unwrap();
        assert_eq!(("two", "demo"), (name.as_str(), cache.as_str()));

        let cache: CacheRef = "three:demo".parse().unwrap();
        assert_eq!(
            "Server \"three\" does not exist",
            config.resolve_cache(&cache).unwrap_err().to_string()
        );
    }

    #[test]
    fn test_token_file() {
        let dir = tempfile::tempdir().unwrap();

        let path = dir.path().join("token");
        fs::write(&path, "secret\n").unwrap();
        let token = ServerTokenConfig::File {
            token_file: path.to_str().unwrap().to_string(),
        };
        assert_eq!("secret", token.get().unwrap());

        let missing = dir.path().join("missing");
        let token = ServerTokenConfig::File {
            token_file: missing.to_str().unwrap().to_string(),
        };
        let err = token.get().unwrap_err();
        assert_eq!(
            format!("Failed to read token from {}", missing.display()),
            err.to_string()
        );
    }

    #[test]
    fn test_load_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        let cases: [(&str, &[u8]); 5] = [
            ("invalid TOML", b"[servers"),
            ("missing endpoint", b"[servers.demo]\ntoken = \"x\"\n"),
            (
                "invalid server name",
                b"[servers.\"bad name\"]\nendpoint = \"https://e.example/\"\n",
            ),
            ("invalid default server", b"default-server = \"bad name\"\n"),
            ("not UTF-8", b"\xff\xfe"),
        ];
        for (what, contents) in cases {
            fs::write(&path, contents).unwrap();
            assert!(Config::from_path(path.clone()).is_err(), "{what}");
        }
    }

    #[test]
    fn test_load_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        let config = Config::from_path(path.clone()).unwrap();

        assert!(config.default_server.is_none());
        assert!(config.servers.is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn test_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        let mut config = Config::from_path(path.clone()).unwrap();
        config.as_mut().servers.insert(
            "demo".parse().unwrap(),
            ServerConfig {
                endpoint: "https://cache.example/".to_string(),
                token: Some(ServerTokenConfig::Raw {
                    token: "secret".to_string(),
                }),
            },
        );
        config.save().unwrap();

        // The token is a secret: the file is readable by its owner only.
        assert_eq!(0o600, mode(&path));
        let loaded = Config::from_path(path.clone()).unwrap();
        assert_eq!(
            toml::to_string(&config.data).unwrap(),
            toml::to_string(&loaded.data).unwrap()
        );

        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        config.save().unwrap();
        assert_eq!(0o600, mode(&path));

        let empty = dir.path().join("empty.toml");
        Config::from_path(empty.clone()).unwrap().save().unwrap();
        assert_eq!("", fs::read_to_string(&empty).unwrap());

        let unsaved = Config {
            data: ConfigData::default(),
            path: None,
            env_server: None,
        };
        unsaved.save().unwrap();
    }

    /// Runs in a re-executed copy of the test binary with a controlled
    /// environment; does nothing in a normal test run.
    #[test]
    fn child_load_and_save() {
        if !is_child("config::tests::child_load_and_save") {
            return;
        }

        let mut config = Config::load().unwrap();
        println!("path: {}", config.path.as_ref().unwrap().display());
        println!(
            "default-server: {}",
            config.default_server.as_deref().map_or("-", |s| s.as_str())
        );
        config.as_mut().default_server = Some("saved".parse().unwrap());
        config.save().unwrap();
    }

    /// Loads and saves the configuration in a child process with `HOME` set
    /// to `home` and `XDG_CONFIG_HOME` to `xdg_config_home`, if any. Returns
    /// the path and default server it loaded, and its standard error.
    fn load_in_child(home: &Path, xdg_config_home: Option<&Path>) -> (String, String, String) {
        let output = run_child("config::tests::child_load_and_save", b"", |command| {
            command
                .env("HOME", home)
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("XDG_CONFIG_DIRS");
            if let Some(dir) = xdg_config_home {
                command.env("XDG_CONFIG_HOME", dir);
            }
        });

        let stdout = String::from_utf8(output.stdout).unwrap();
        let field = |name: &str| {
            stdout
                .lines()
                .find_map(|line| line.split_once(name).map(|(_, value)| value))
                .unwrap_or_else(|| panic!("no {name} in:\n{stdout}"))
                .to_string()
        };

        (
            field("path: "),
            field("default-server: "),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// The configuration is read from and written back to
    /// `$XDG_CONFIG_HOME/atticus/config.toml`, falling back to
    /// `~/.config/atticus/config.toml`, and to the deprecated
    /// `attic/config.toml` if only that exists.
    #[test]
    fn test_load_xdg_paths() {
        let home = tempfile::tempdir().unwrap();
        let xdg = home.path().join("xdg");
        let new = xdg.join("atticus/config.toml");
        let old = xdg.join("attic/config.toml");

        // Nothing exists yet: the new path is used and created on save.
        let (path, default, _) = load_in_child(home.path(), Some(&xdg));
        assert_eq!((new.display().to_string(), "-"), (path, default.as_str()));
        assert_eq!(
            "default-server = \"saved\"\n",
            fs::read_to_string(&new).unwrap()
        );
        fs::remove_file(&new).unwrap();

        // Only the deprecated file exists: it is used, with a warning.
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, "default-server = \"old\"\n").unwrap();
        let (path, default, stderr) = load_in_child(home.path(), Some(&xdg));
        assert_eq!((old.display().to_string(), "old"), (path, default.as_str()));
        assert!(stderr.contains("is deprecated"), "{stderr}");
        assert_eq!(
            "default-server = \"saved\"\n",
            fs::read_to_string(&old).unwrap()
        );
        assert!(!new.exists());

        // Both exist: the new one wins.
        fs::write(&new, "default-server = \"new\"\n").unwrap();
        let (path, default, stderr) = load_in_child(home.path(), Some(&xdg));
        assert_eq!((new.display().to_string(), "new"), (path, default.as_str()));
        assert!(stderr.contains("ignoring"), "{stderr}");

        // Without XDG_CONFIG_HOME, the configuration lives under ~/.config.
        let (path, _, _) = load_in_child(home.path(), None);
        assert_eq!(
            home.path()
                .join(".config/atticus/config.toml")
                .display()
                .to_string(),
            path
        );
    }

    /// Saves the configuration given in `ATTICUS_TEST_CONFIG` in a child
    /// process that may not grow any file, and checks that the save fails;
    /// does nothing in a normal test run.
    #[test]
    fn child_save_without_room() {
        if !is_child("config::tests::child_save_without_room") {
            return;
        }

        let path = PathBuf::from(std::env::var_os("ATTICUS_TEST_CONFIG").unwrap());
        let config = Config::from_path(path).unwrap();
        assert!(config.save().is_err(), "the save should run out of room");
    }

    /// A save that fails part-way, as on a full disk or over quota, leaves
    /// the configuration file as it was.
    #[test]
    fn test_failed_save_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let old = "default-server = \"one\"\n\n[servers.one]\nendpoint = \"https://one.example/\"\ntoken = \"secret\"\n";
        fs::write(&path, old).unwrap();

        // RLIMIT_FSIZE 0 makes every write that grows a file fail with EFBIG;
        // SIGXFSZ is ignored so that it doesn't kill the child instead.
        let test = "config::tests::child_save_without_room";
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, test)
            .env("ATTICUS_TEST_CONFIG", &path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child failed: {}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );

        assert_eq!(old, fs::read_to_string(&path).unwrap());
        // The temporary file is gone.
        assert_eq!(1, fs::read_dir(dir.path()).unwrap().count());
    }

    /// Saving through a symlinked configuration file replaces the file it
    /// points to and keeps the symlink.
    #[test]
    fn test_save_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("dotfiles/config.toml");
        fs::create_dir(dir.path().join("dotfiles")).unwrap();
        fs::write(&target, "").unwrap();
        let path = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let mut config = Config::from_path(path.clone()).unwrap();
        config.data.default_server = Some("one".parse().unwrap());
        config.save().unwrap();

        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(
            "default-server = \"one\"\n",
            fs::read_to_string(&target).unwrap()
        );
    }

    /// A configuration file that can't be written in place is left alone,
    /// even in a writable directory and through a symlink.
    #[test]
    fn test_save_refuses_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let old = "default-server = \"one\"\n";
        fs::write(&path, old).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();

        // Permissions don't stop root: there is no read-only file to test.
        if fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        for config_path in [&path, &link] {
            let mut config = Config::from_path(config_path.clone()).unwrap();
            config.data.default_server = Some("two".parse().unwrap());
            assert!(config.save().is_err());
            assert_eq!(old, fs::read_to_string(&path).unwrap());
        }
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(0o400, mode(&path));
    }
}
