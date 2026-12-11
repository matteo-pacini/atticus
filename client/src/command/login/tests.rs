use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use clap::Parser;

use super::*;

/// Runs `atticus login <args>` against the configuration at `path`, and
/// returns the configuration as saved.
async fn login(path: &Path, args: &[&str]) -> Config {
    let opts = Opts::try_parse_from([&["atticus", "login"], args].concat()).unwrap();
    run(opts, Config::from_path(path.to_owned()).unwrap())
        .await
        .unwrap();

    Config::from_path(path.to_owned()).unwrap()
}

fn server<'a>(config: &'a Config, name: &str) -> &'a ServerConfig {
    &config.servers[&name.parse::<ServerName>().unwrap()]
}

fn default_server(config: &Config) -> Option<&str> {
    config.default_server.as_deref().map(|name| name.as_str())
}

#[tokio::test]
async fn test_login_first_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    let config = login(&path, &["one", "https://one.example/", "secret"]).await;

    assert_eq!(Some("one"), default_server(&config));
    let one = server(&config, "one");
    assert_eq!("https://one.example/", one.endpoint);
    assert_eq!(Some("secret".to_string()), one.token().unwrap());

    // The file holds the token: it is readable by its owner only.
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(0o600, mode);
}

#[tokio::test]
async fn test_login_default_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    login(&path, &["one", "https://one.example/"]).await;
    let config = login(&path, &["two", "https://two.example/"]).await;
    assert_eq!(Some("one"), default_server(&config));
    assert!(server(&config, "two").token.is_none());

    let config = login(&path, &["three", "https://three.example/", "--set-default"]).await;
    assert_eq!(Some("three"), default_server(&config));
    assert_eq!(3, config.servers.len());
}

#[tokio::test]
async fn test_login_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(
        &path,
        "default-server = \"one\"\n\n[servers.one]\nendpoint = \"https://old.example/\"\ntoken-file = \"/run/token\"\n",
    )
    .unwrap();

    // Without a token, only the endpoint changes.
    let config = login(&path, &["one", "https://new.example/"]).await;
    let one = server(&config, "one");
    assert_eq!("https://new.example/", one.endpoint);
    assert!(matches!(
        &one.token,
        Some(ServerTokenConfig::File { token_file }) if token_file == "/run/token"
    ));

    // A token replaces the token file.
    let config = login(&path, &["one", "https://new.example/", "secret"]).await;
    assert_eq!(
        Some("secret".to_string()),
        server(&config, "one").token().unwrap()
    );
}

#[test]
fn test_debug_redacts_token() {
    let login =
        Login::try_parse_from(["login", "local", "https://cache.example", "LoginT0kenMx4Vb"])
            .unwrap();

    let debug = format!("{login:?}");
    assert!(!debug.contains("LoginT0kenMx4Vb"), "{debug}");
    assert!(debug.contains("token: Some(<redacted>)"), "{debug}");
    assert!(
        debug.contains(r#"endpoint: "https://cache.example""#),
        "{debug}"
    );
}
