use std::fs;
use std::path::Path;

use axum::http::Method;
use clap::Parser;
use serde_json::json;

use super::*;
use crate::config::{ServerConfig, ServerTokenConfig};
use crate::testing::child::{is_child, run_child};
use crate::testing::{FakeServer, client_config};
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};
use attic::cache::CacheName;
use attic::netrc::NETRC_TOKEN_LIMIT;
use attic_server::testing::TestServer;

const CACHE_CONFIG: &str = "/_api/v1/cache-config/demo";
const CACHE_NIXOS_ORG_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn cache_config(substituter: &str, public_key: Option<&str>) -> CacheConfig {
    let mut config = CacheConfig::blank();
    config.substituter_endpoint = Some(substituter.to_string());
    config.public_key = public_key.map(str::to_string);
    config
}

/// Runs `atticus use demo`, editing `nix/nix.conf` and `nix/netrc` under `dir`.
async fn use_demo(config: Config, dir: &Path) -> Result<()> {
    let opts = Opts::try_parse_from(["atticus", "use", "demo"]).unwrap();
    run(
        opts,
        config,
        Some(dir.join("nix/nix.conf")),
        Some(dir.join("nix/netrc")),
    )
    .await
}

fn nix_conf_lines(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("nix/nix.conf"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn test_use() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), fake.url(), Some("secret"));

    use_demo(config, dir.path()).await.unwrap();

    let netrc = dir.path().join("nix/netrc");
    assert_eq!(
        vec![
            "substituters = https://cache.example/demo https://cache.nixos.org".to_string(),
            format!("trusted-public-keys = demo:key {CACHE_NIXOS_ORG_KEY}"),
            format!("netrc-file = {}", netrc.display()),
        ],
        nix_conf_lines(dir.path())
    );
    assert_eq!(
        "machine cache.example\npassword secret\n",
        fs::read_to_string(&netrc).unwrap()
    );
    assert_eq!(fake.requests()[0].headers["authorization"], "bearer secret");
}

/// For an IPv6 substituter, the netrc entry names the address without the
/// URL's brackets, the host name curl (and so Nix) looks up in the netrc.
#[tokio::test]
async fn test_use_ipv6_substituter() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("http://[::1]:8080/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), fake.url(), Some("secret"));

    use_demo(config, dir.path()).await.unwrap();

    assert_eq!(
        "machine ::1\npassword secret\n",
        fs::read_to_string(dir.path().join("nix/netrc")).unwrap()
    );
}

#[tokio::test]
async fn test_use_twice() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    let nix_conf = dir.path().join("nix/nix.conf");
    let netrc = dir.path().join("nix/netrc");

    use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap();
    let first = (
        fs::read_to_string(&nix_conf).unwrap(),
        fs::read_to_string(&netrc).unwrap(),
    );

    use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap();
    let second = (
        fs::read_to_string(&nix_conf).unwrap(),
        fs::read_to_string(&netrc).unwrap(),
    );

    assert_eq!(first, second);
}

#[tokio::test]
async fn test_use_without_token() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();

    use_demo(client_config(dir.path(), fake.url(), None), dir.path())
        .await
        .unwrap();

    assert!(!dir.path().join("nix/netrc").exists());
    assert_eq!(2, nix_conf_lines(dir.path()).len());
    assert!(fake.requests()[0].headers.get("authorization").is_none());
}

/// Nothing is written when the server's answer can't be used.
#[tokio::test]
async fn test_use_errors() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", None),
    );
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        401,
        &json!({"code": 401, "error": "Unauthorized", "message": "Unauthorized."}),
    );
    let dir = tempfile::tempdir().unwrap();

    let err = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Is signing managed by the client?"),
        "{err}"
    );

    let err = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap_err();
    assert_eq!("Unauthorized: Unauthorized.", err.to_string());

    assert!(!dir.path().join("nix").exists());
}

#[tokio::test]
async fn test_use_substituter_without_host() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("file:///srv/cache", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();

    let result = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await;

    assert!(result.is_err());
}

/// The client and the real server agree: `use` configures the server's
/// binary cache endpoint and the cache's signing key.
#[tokio::test]
async fn test_use_with_real_server() {
    let server = TestServer::new().await;
    let url = server.spawn_tcp().await;
    let token = server.admin_token();
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path(), &url, Some(&token));

    let api = ApiClient::from_server_config(
        &"demo".parse().unwrap(),
        ServerConfig {
            endpoint: url.clone(),
            token: Some(ServerTokenConfig::Raw {
                token: token.clone(),
            }),
        },
    )
    .unwrap();
    let cache = CacheName::new("demo".to_string()).unwrap();
    api.create_cache(
        &cache,
        CreateCacheRequest {
            keypair: KeypairConfig::Generate,
            is_public: false,
            store_dir: "/nix/store".to_string(),
            priority: 41,
            upstream_cache_key_names: vec![],
        },
    )
    .await
    .unwrap();
    let public_key = api
        .get_cache_config(&cache)
        .await
        .unwrap()
        .public_key
        .unwrap();

    use_demo(config, dir.path()).await.unwrap();

    let netrc = dir.path().join("nix/netrc");
    assert_eq!(
        vec![
            format!("substituters = {url}demo https://cache.nixos.org"),
            format!("trusted-public-keys = {public_key} {CACHE_NIXOS_ORG_KEY}"),
            format!("netrc-file = {}", netrc.display()),
        ],
        nix_conf_lines(dir.path())
    );
    assert_eq!(
        format!("machine 127.0.0.1\npassword {token}\n"),
        fs::read_to_string(&netrc).unwrap()
    );
}

fn render_demo(format: PrintFormat, is_private: bool) -> String {
    render(format, "https://cache.example/demo", "demo:key", is_private)
}

#[test]
fn test_render_nix_conf() {
    assert_eq!(
        "extra-substituters = https://cache.example/demo\n\
         extra-trusted-public-keys = demo:key\n",
        render_demo(PrintFormat::NixConf, false)
    );
    assert_eq!(
        "extra-substituters = https://cache.example/demo\n\
         extra-trusted-public-keys = demo:key\n\
         # The cache is private. Put this line in a netrc file outside the\n\
         # Nix store, e.g. a sops-nix or agenix secret:\n\
         #   machine cache.example password <TOKEN>\n\
         # and point Nix at it:\n\
         # netrc-file = <NETRC_PATH>\n",
        render_demo(PrintFormat::NixConf, true)
    );
}

#[test]
fn test_render_nixos() {
    assert_eq!(
        r#"nix.settings = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
};
"#,
        render_demo(PrintFormat::Nixos, false)
    );
    assert_eq!(
        r#"nix.settings = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
  # The cache is private. Put this line in a netrc file outside the
  # Nix store, e.g. a sops-nix or agenix secret:
  #   machine cache.example password <TOKEN>
  # and point Nix at it:
  # netrc-file = "<NETRC_PATH>";
};
"#,
        render_demo(PrintFormat::Nixos, true)
    );
}

#[test]
fn test_render_home_manager() {
    assert_eq!(
        r#"# The Nix daemon honours these settings only for trusted users. Otherwise the system
# configuration must list the substituter in trusted-substituters, the key in
# trusted-public-keys and, for a private cache, the netrc in netrc-file.
# Standalone Home Manager also needs nix.package, e.g. nix.package = pkgs.nix;
nix.settings = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
};
"#,
        render_demo(PrintFormat::HomeManager, false)
    );
    assert_eq!(
        r#"# The Nix daemon honours these settings only for trusted users. Otherwise the system
# configuration must list the substituter in trusted-substituters, the key in
# trusted-public-keys and, for a private cache, the netrc in netrc-file.
# Standalone Home Manager also needs nix.package, e.g. nix.package = pkgs.nix;
nix.settings = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
  # The cache is private. Put this line in a netrc file outside the
  # Nix store, e.g. a sops-nix or agenix secret:
  #   machine cache.example password <TOKEN>
  # and point Nix at it:
  # netrc-file = "<NETRC_PATH>";
};
"#,
        render_demo(PrintFormat::HomeManager, true)
    );
}

#[test]
fn test_render_flake() {
    assert_eq!(
        r#"# Nix asks before using nixConfig unless accept-flake-config is set.
nixConfig = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
};
"#,
        render_demo(PrintFormat::Flake, false)
    );
    assert_eq!(
        r#"# Nix asks before using nixConfig unless accept-flake-config is set.
nixConfig = {
  extra-substituters = [ "https://cache.example/demo" ];
  extra-trusted-public-keys = [ "demo:key" ];
  # The cache is private, and nixConfig cannot carry a netrc file.
  # Put this line in the netrc file Nix uses (see `atticus use --print nix-conf`):
  #   machine cache.example password <TOKEN>
};
"#,
        render_demo(PrintFormat::Flake, true)
    );
}

#[test]
fn test_render_escapes_nix_strings() {
    assert_eq!(
        r#"# Nix asks before using nixConfig unless accept-flake-config is set.
nixConfig = {
  extra-substituters = [ "https://cache.example/a\"b\\c\${d}$e" ];
  extra-trusted-public-keys = [ "k:\${x}" ];
};
"#,
        render(
            PrintFormat::Flake,
            r#"https://cache.example/a"b\c${d}$e"#,
            "k:${x}",
            false,
        )
    );
}

#[test]
fn test_render_substituter_without_host() {
    assert!(
        render(PrintFormat::NixConf, "file:///srv/cache", "demo:key", true)
            .contains("#   machine <HOST> password <TOKEN>\n")
    );
}

/// The hint for an IPv6 substituter names the address without brackets.
#[test]
fn test_render_ipv6_substituter() {
    assert!(
        render(
            PrintFormat::NixConf,
            "http://[::1]:8080/demo",
            "demo:key",
            true
        )
        .contains("#   machine ::1 password <TOKEN>\n")
    );
}

/// `use --print` takes the private flag from the server and writes nothing.
#[tokio::test]
async fn test_use_print() {
    let fake = FakeServer::start().await;
    let mut config = cache_config("https://cache.example/demo", Some("demo:key"));
    config.is_public = Some(false);
    fake.respond_json(Method::GET, CACHE_CONFIG, 200, &config);
    let dir = tempfile::tempdir().unwrap();

    let opts = Opts::try_parse_from(["atticus", "use", "--print", "home-manager", "demo"]).unwrap();
    assert_eq!(
        Some(PrintFormat::HomeManager),
        opts.command.as_use().unwrap().print
    );
    run(
        opts,
        client_config(dir.path(), fake.url(), Some("secret")),
        Some(dir.path().join("nix/nix.conf")),
        Some(dir.path().join("nix/netrc")),
    )
    .await
    .unwrap();

    assert!(!dir.path().join("nix").exists());
    assert_eq!(fake.requests()[0].headers["authorization"], "bearer secret");
}

#[tokio::test]
async fn child_use_print_long_token() {
    if !is_child("command::r#use::tests::child_use_print_long_token") {
        return;
    }

    let fake = FakeServer::start().await;
    let mut config = cache_config("https://cache.example/demo", Some("demo:key"));
    config.is_public = Some(false);
    fake.respond_json(Method::GET, CACHE_CONFIG, 200, &config);
    let dir = tempfile::tempdir().unwrap();
    let token = "a".repeat(NETRC_TOKEN_LIMIT);

    let opts = Opts::try_parse_from(["atticus", "use", "--print", "nix-conf", "demo"]).unwrap();
    run(
        opts,
        client_config(dir.path(), fake.url(), Some(&token)),
        Some(dir.path().join("nix/nix.conf")),
        Some(dir.path().join("nix/netrc")),
    )
    .await
    .unwrap();
}

/// `use --print` with a token Nix would ignore in a netrc still prints the
/// snippet, and warns on stderr.
#[test]
fn test_use_print_long_token() {
    let output = run_child(
        "command::r#use::tests::child_use_print_long_token",
        b"",
        |_| {},
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("# The cache is private."), "{stdout}");
    assert!(!stdout.contains("Warning"), "{stdout}");
    assert!(
        stderr.contains("Warning: The token is 4096 bytes long."),
        "{stderr}"
    );
}

/// When nix.conf can't be written, the error names it and points at
/// `--print`.
#[tokio::test]
async fn test_use_unwritable_nix_conf() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    // A file in place of its directory fails the write even for root.
    fs::write(dir.path().join("nix"), "").unwrap();
    let nix_conf = dir.path().join("nix/nix.conf");

    let err = use_demo(client_config(dir.path(), fake.url(), None), dir.path())
        .await
        .unwrap_err();

    assert_eq!(
        format!(
            "Could not write {}. To configure Nix yourself, see `atticus use --print nix-conf demo-server:demo`.",
            nix_conf.display()
        ),
        err.to_string()
    );
}

/// The same holds for the netrc.
#[tokio::test]
async fn test_use_unwritable_netrc() {
    let fake = FakeServer::start().await;
    fake.respond_json(
        Method::GET,
        CACHE_CONFIG,
        200,
        &cache_config("https://cache.example/demo", Some("demo:key")),
    );
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("nix"), "").unwrap();
    let netrc = dir.path().join("nix/netrc");

    let err = use_demo(
        client_config(dir.path(), fake.url(), Some("secret")),
        dir.path(),
    )
    .await
    .unwrap_err();

    assert_eq!(
        format!(
            "Could not write {}. To configure Nix yourself, see `atticus use --print nix-conf demo-server:demo`.",
            netrc.display()
        ),
        err.to_string()
    );
}
