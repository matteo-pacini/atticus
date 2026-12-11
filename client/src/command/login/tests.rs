use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use clap::Parser;

use super::*;

/// Runs `atticus login <args>` against the configuration at `path`, and
/// returns the configuration as saved.
async fn login(path: &Path, args: &[&str]) -> Config {
    try_login(path, args, "").unwrap();
    Config::from_path(path.to_owned()).unwrap()
}

/// Runs `atticus login <args>` against the configuration at `path`, with
/// `stdin` as standard input.
fn try_login(path: &Path, args: &[&str], stdin: &str) -> Result<()> {
    let opts = Opts::try_parse_from([&["atticus", "login"], args].concat())?;
    run_with(
        opts,
        Config::from_path(path.to_owned()).unwrap(),
        stdin.as_bytes(),
    )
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

/// `-` reads the token from standard input, trimmed.
#[tokio::test]
async fn test_login_token_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    try_login(&path, &["one", "https://one.example/", "-"], " secret\r\n").unwrap();
    let config = Config::from_path(path.clone()).unwrap();
    assert!(matches!(
        &server(&config, "one").token,
        Some(ServerTokenConfig::Raw { token }) if token == "secret"
    ));
}

/// `--token-file` stores the file's path, which is read when the token is
/// needed.
#[tokio::test]
async fn test_login_token_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let token_file = dir.path().join("token");
    fs::write(&token_file, "secret\n").unwrap();

    let config = login(
        &path,
        &[
            "one",
            "https://one.example/",
            "--token-file",
            token_file.to_str().unwrap(),
        ],
    )
    .await;
    let one = server(&config, "one");
    assert!(matches!(
        &one.token,
        Some(ServerTokenConfig::File { token_file: file }) if file == token_file.to_str().unwrap()
    ));
    assert_eq!(Some("secret".to_string()), one.token().unwrap());
}

/// Bad tokens from the new sources are errors that name the server, and
/// nothing is saved.
#[test]
fn test_login_token_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let missing = dir.path().join("missing");
    let endpoint = "https://one.example/";

    let cases: [(&[&str], &str, &str); 3] = [
        (&["one", endpoint, "-"], "", "No token on standard input"),
        (
            &["one", endpoint, "-"],
            "sec\r\nret",
            "Invalid configuration for server \"one\": The token contains a character that is not allowed in an HTTP header, such as a line break",
        ),
        (
            &["one", endpoint, "--token-file", missing.to_str().unwrap()],
            "",
            &format!(
                "Invalid configuration for server \"one\": Failed to read token from {}: No such file or directory (os error 2)",
                missing.display()
            ),
        ),
    ];
    for (args, stdin, expected) in cases {
        let err = try_login(&path, args, stdin).unwrap_err();
        assert_eq!(expected, format!("{err:#}"), "{args:?}");
        assert!(!format!("{err:#}").contains("sec"), "{args:?}");
        assert!(!path.exists(), "{args:?}");
    }
}

/// At most one token source.
#[test]
fn test_login_conflicting_options() {
    for args in [
        &[
            "one",
            "https://one.example/",
            "secret",
            "--token-file",
            "/f",
        ][..],
        &["one", "https://one.example/", "-", "--token-file", "/f"],
    ] {
        let result = Opts::try_parse_from([&["atticus", "login"], args].concat());
        assert!(result.is_err(), "{args:?}");
    }
}
