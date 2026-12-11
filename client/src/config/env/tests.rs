use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;

use axum::http::Method;
use clap::Parser;

use super::*;
use crate::api::ApiClient;
use crate::cache::CacheRef;
use crate::cli::Opts;
use crate::command::{cache, login};
use crate::config::Config;
use crate::testing::FakeServer;

/// An environment lookup over `vars`.
fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let vars: HashMap<String, OsString> = vars
        .iter()
        .map(|(name, value)| (name.to_string(), OsString::from(value)))
        .collect();
    move |name| vars.get(name).cloned()
}

fn server(vars: &[(&str, &str)]) -> Result<Option<(ServerName, ServerConfig)>> {
    env_server(lookup(vars))
}

fn error(vars: &[(&str, &str)]) -> String {
    format!("{:#}", server(vars).unwrap_err())
}

/// Loads the configuration file `toml`, if any, from a fresh directory, with
/// the server the environment `vars` defines.
fn config(dir: &Path, toml: Option<&str>, vars: &[(&str, &str)]) -> Config {
    let path = dir.join("config.toml");
    if let Some(toml) = toml {
        fs::write(&path, toml).unwrap();
    }
    let mut config = Config::from_path(path).unwrap();
    config.env_server = server(vars).unwrap();
    config
}

/// Resolves `cache` to the server's name and endpoint and the cache's name.
fn resolve(config: &Config, cache: &str) -> Result<(String, String, String)> {
    let cache: CacheRef = cache.parse().unwrap();
    let (name, server, cache) = config.resolve_cache(&cache)?;
    Ok((
        name.as_str().to_string(),
        server.endpoint.clone(),
        cache.as_str().to_string(),
    ))
}

/// Resolves the server `name`, or the default server, to its name and
/// endpoint.
fn resolve_server(config: &Config, name: Option<&str>) -> Result<(String, String)> {
    let name: Option<ServerName> = name.map(|name| name.parse().unwrap());
    let (name, server) = config.resolve_server(name.as_ref())?;
    Ok((name.as_str().to_string(), server.endpoint.clone()))
}

fn owned(name: &str, endpoint: &str, cache: &str) -> (String, String, String) {
    (name.to_string(), endpoint.to_string(), cache.to_string())
}

const ENDPOINT: (&str, &str) = ("ATTICUS_ENDPOINT", "https://env.example/");

const TWO_SERVERS: &str = "default-server = \"two\"\n\n[servers.one]\nendpoint = \"https://one.example/\"\n\n[servers.two]\nendpoint = \"https://two.example/\"\n";

#[test]
fn test_no_env_server() {
    assert!(server(&[]).unwrap().is_none());
    assert!(
        server(&[("ATTIC_ENDPOINT", "https://e.example/")])
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_env_server_tokens() {
    let (name, config) = server(&[ENDPOINT]).unwrap().unwrap();
    assert_eq!("env", name.as_str());
    assert_eq!("https://env.example/", config.endpoint);
    assert!(config.token.is_none());

    let (_, config) = server(&[ENDPOINT, ("ATTICUS_TOKEN", " secret\r\n")])
        .unwrap()
        .unwrap();
    assert_eq!(Some("secret".to_string()), config.token().unwrap());

    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("token");
    fs::write(&token_file, "secret\n").unwrap();
    let (_, config) = server(&[
        ENDPOINT,
        ("ATTICUS_TOKEN_FILE", token_file.to_str().unwrap()),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(Some("secret".to_string()), config.token().unwrap());

    let (name, _) = server(&[ENDPOINT, ("ATTICUS_SERVER", "ci")])
        .unwrap()
        .unwrap();
    assert_eq!("ci", name.as_str());
}

#[test]
fn test_env_server_errors() {
    let cases: [(&[(&str, &str)], &str); 8] = [
        (
            &[
                ENDPOINT,
                ("ATTICUS_TOKEN", "a"),
                ("ATTICUS_TOKEN_FILE", "/f"),
            ],
            "ATTICUS_TOKEN and ATTICUS_TOKEN_FILE are both set; set only one",
        ),
        (
            &[("ATTICUS_TOKEN", "secret")],
            "ATTICUS_TOKEN is set but ATTICUS_ENDPOINT is not",
        ),
        (
            &[("ATTICUS_TOKEN_FILE", "/f")],
            "ATTICUS_TOKEN_FILE is set but ATTICUS_ENDPOINT is not",
        ),
        (
            &[("ATTICUS_SERVER", "ci")],
            "ATTICUS_SERVER is set but ATTICUS_ENDPOINT is not",
        ),
        (
            &[("ATTICUS_ENDPOINT", "")],
            "ATTICUS_ENDPOINT is set but empty",
        ),
        (
            &[("ATTICUS_ENDPOINT", " "), ("ATTICUS_TOKEN", "secret")],
            "ATTICUS_ENDPOINT is set but empty",
        ),
        (
            &[ENDPOINT, ("ATTICUS_TOKEN", "\n")],
            "ATTICUS_TOKEN is set but empty",
        ),
        (
            &[ENDPOINT, ("ATTICUS_TOKEN_FILE", "")],
            "ATTICUS_TOKEN_FILE is set but empty",
        ),
    ];
    for (vars, expected) in cases {
        assert_eq!(expected, error(vars), "{vars:?}");
    }

    assert!(
        error(&[ENDPOINT, ("ATTICUS_SERVER", "bad name")]).starts_with("Invalid ATTICUS_SERVER: "),
    );

    let invalid =
        |var: &str| (var == "ATTICUS_TOKEN").then(|| OsString::from_vec(b"\xff".to_vec()));
    let err = env_server(invalid).unwrap_err();
    assert_eq!("ATTICUS_TOKEN is not valid UTF-8", err.to_string());
}

/// With no configuration file, every reference resolves to the environment's
/// server, and nothing is written.
#[test]
fn test_resolve_env_only() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), None, &[ENDPOINT]);

    let env = owned("env", "https://env.example/", "demo");
    assert_eq!(env, resolve(&config, "demo").unwrap());
    assert_eq!(env, resolve(&config, "env:demo").unwrap());
    assert_eq!(
        "Server \"one\" does not exist",
        resolve(&config, "one:demo").unwrap_err().to_string()
    );

    assert!(!dir.path().join("config.toml").exists());
}

/// The environment's server is the default over the file's default-server;
/// other servers still resolve from the file.
#[test]
fn test_resolve_env_and_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), Some(TWO_SERVERS), &[ENDPOINT]);

    assert_eq!(
        owned("env", "https://env.example/", "demo"),
        resolve(&config, "demo").unwrap()
    );
    assert_eq!(
        owned("one", "https://one.example/", "demo"),
        resolve(&config, "one:demo").unwrap()
    );
    assert_eq!(
        owned("two", "https://two.example/", "demo"),
        resolve(&config, "two:demo").unwrap()
    );

    // Without the environment, the file's default-server is the default.
    let config = self::config(dir.path(), Some(TWO_SERVERS), &[]);
    assert_eq!(
        owned("two", "https://two.example/", "demo"),
        resolve(&config, "demo").unwrap()
    );
}

/// `ATTICUS_SERVER` names the environment's server, which takes the place
/// of a file server of the same name.
#[test]
fn test_resolve_env_server_name() {
    let dir = tempfile::tempdir().unwrap();

    let config = config(
        dir.path(),
        Some(TWO_SERVERS),
        &[ENDPOINT, ("ATTICUS_SERVER", "ci")],
    );
    let env = owned("ci", "https://env.example/", "demo");
    assert_eq!(env, resolve(&config, "demo").unwrap());
    assert_eq!(env, resolve(&config, "ci:demo").unwrap());
    assert!(resolve(&config, "env:demo").is_err());

    let config = self::config(
        dir.path(),
        Some(TWO_SERVERS),
        &[ENDPOINT, ("ATTICUS_SERVER", "one")],
    );
    assert_eq!(
        owned("one", "https://env.example/", "demo"),
        resolve(&config, "one:demo").unwrap()
    );
}

/// Servers resolve by the same rule as caches: the environment's server is
/// the default and answers to its name, and other names come from the file.
#[test]
fn test_resolve_server() {
    let dir = tempfile::tempdir().unwrap();
    let env = ("env".to_string(), "https://env.example/".to_string());

    let config = config(dir.path(), None, &[ENDPOINT]);
    assert_eq!(env, resolve_server(&config, None).unwrap());
    assert_eq!(env, resolve_server(&config, Some("env")).unwrap());
    assert_eq!(
        "Server \"one\" does not exist",
        resolve_server(&config, Some("one"))
            .unwrap_err()
            .to_string()
    );

    let config = self::config(dir.path(), Some(TWO_SERVERS), &[ENDPOINT]);
    assert_eq!(env, resolve_server(&config, None).unwrap());
    assert_eq!(
        ("one".to_string(), "https://one.example/".to_string()),
        resolve_server(&config, Some("one")).unwrap()
    );

    let config = self::config(
        dir.path(),
        Some(TWO_SERVERS),
        &[ENDPOINT, ("ATTICUS_SERVER", "one")],
    );
    let one = ("one".to_string(), "https://env.example/".to_string());
    assert_eq!(one, resolve_server(&config, None).unwrap());
    assert_eq!(one, resolve_server(&config, Some("one")).unwrap());
    assert!(resolve_server(&config, Some("env")).is_err());

    let config = self::config(dir.path(), Some(TWO_SERVERS), &[]);
    assert_eq!(
        ("two".to_string(), "https://two.example/".to_string()),
        resolve_server(&config, None).unwrap()
    );
}

/// `cache list` queries the environment's server when no server is named,
/// and when it is named, even with a file whose default-server is another.
#[tokio::test]
async fn test_cache_list_uses_env_server() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        "/_api/v1/cache-config",
        200,
        &serde_json::json!({ "caches": ["demo"] }),
    );
    let dir = tempfile::tempdir().unwrap();

    for args in [
        &["atticus", "cache", "list"][..],
        &["atticus", "cache", "list", "ci"],
    ] {
        let config = config(
            dir.path(),
            Some(TWO_SERVERS),
            &[("ATTICUS_ENDPOINT", fake.url()), ("ATTICUS_SERVER", "ci")],
        );
        let opts = Opts::try_parse_from(args).unwrap();
        cache::run(opts, config).await.unwrap();
    }

    let requests = fake.requests();
    assert_eq!(2, requests.len());
    assert!(
        requests.iter().all(|r| r.path == "/_api/v1/cache-config"),
        "{requests:?}"
    );
}

/// A token with a line break inside is an error naming the server, not a
/// panic, and the error does not include the token.
#[test]
fn test_env_token_with_line_break() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(
        dir.path(),
        None,
        &[ENDPOINT, ("ATTICUS_TOKEN", "sec\r\nret")],
    );

    let cache: CacheRef = "demo".parse().unwrap();
    let (name, server, _) = config.resolve_cache(&cache).unwrap();
    let err = format!(
        "{:#}",
        ApiClient::from_server_config(name, server.clone()).unwrap_err()
    );

    assert!(
        err.starts_with("Invalid configuration for server \"env\": "),
        "{err}"
    );
    assert!(!err.contains("sec"), "{err}");
}

/// Saving the configuration, as `login` does, never writes the
/// environment's server.
#[tokio::test]
async fn test_env_server_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = config(dir.path(), None, &[ENDPOINT, ("ATTICUS_TOKEN", "secret")]);

    let opts = Opts::try_parse_from(["atticus", "login", "one", "https://one.example/"]).unwrap();
    login::run(opts, config).await.unwrap();

    let saved = fs::read_to_string(&path).unwrap();
    assert!(saved.contains("https://one.example/"), "{saved}");
    assert!(!saved.contains("env"), "{saved}");
    assert!(!saved.contains("secret"), "{saved}");
}

/// With the environment's server as the default, a file with several
/// servers and no default-server gets no warning that its first server is
/// used.
#[test]
fn test_no_default_server_warning_with_env() {
    let dir = tempfile::tempdir().unwrap();
    let toml = TWO_SERVERS.replace("default-server = \"two\"\n", "");
    let config = config(dir.path(), Some(&toml), &[ENDPOINT]);

    let cache: CacheRef = "demo".parse().unwrap();
    let ((name, _, _), warning) = config.resolve_cache_and_warning(&cache).unwrap();
    assert_eq!(("env", None), (name.as_str(), warning));
}
