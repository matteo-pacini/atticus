use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use clap::Parser;

use super::*;

/// Runs `atticus login <args>` against the configuration at `path`, and
/// returns the configuration as saved.
async fn login(path: &Path, args: &[&str]) -> Config {
    try_login(path, args, "", &[]).unwrap();
    Config::from_path(path.to_owned()).unwrap()
}

/// Runs `atticus login <args>` against the configuration at `path`, with
/// `stdin` as standard input and `vars` as the environment, and returns
/// what it printed on standard output.
fn try_login(path: &Path, args: &[&str], stdin: &str, vars: &[(&str, &OsStr)]) -> Result<String> {
    let opts = Opts::try_parse_from([&["atticus", "login"], args].concat())?;
    let vars: Vec<(String, OsString)> = vars
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_os_string()))
        .collect();
    let mut stdout = Vec::new();
    run_with(
        opts,
        Config::from_path(path.to_owned()).unwrap(),
        stdin.as_bytes(),
        |name| {
            vars.iter()
                .find(|(var, _)| var == name)
                .map(|(_, value)| value.clone())
        },
        &mut stdout,
    )?;
    Ok(String::from_utf8(stdout).unwrap())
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

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// `-` reads the token from standard input, trimmed.
#[tokio::test]
async fn test_login_token_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    try_login(
        &path,
        &["one", "https://one.example/", "-"],
        " secret\r\n",
        &[],
    )
    .unwrap();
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

    let cases: [(&[&str], &str, &str); 4] = [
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
        (
            &["one", endpoint, "--ephemeral", "-"],
            "sec\0ret",
            "Invalid configuration for server \"one\": The token contains a character that is not allowed in an HTTP header, such as a line break",
        ),
    ];
    for (args, stdin, expected) in cases {
        let err = try_login(&path, args, stdin, &[]).unwrap_err();
        assert_eq!(expected, format!("{err:#}"), "{args:?}");
        assert!(!format!("{err:#}").contains("sec"), "{args:?}");
        assert!(!path.exists(), "{args:?}");
    }
}

/// A login whose configuration cannot be saved fails, rather than reporting
/// success with nothing saved.
#[test]
fn test_login_unsaved_config_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    // The configuration's directory cannot be created: a file is in the way.
    let blocker = dir.path().join("atticus");
    fs::write(&blocker, "").unwrap();
    let path = blocker.join("config.toml");

    let result = try_login(&path, &["one", "https://one.example/", "secret"], "", &[]);

    let error = result.expect_err("login succeeded but saved nothing");
    assert!(
        error.to_string().contains("Could not save"),
        "unexpected error: {error:#}"
    );
    assert!(!path.exists());
}

/// At most one token source, and --ephemeral saves no default server.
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
        &[
            "one",
            "https://one.example/",
            "--ephemeral",
            "--set-default",
        ],
    ] {
        let result = Opts::try_parse_from([&["atticus", "login"], args].concat());
        assert!(result.is_err(), "{args:?}");
    }
}

/// `--ephemeral` writes the token and a netrc file to a new private
/// directory under `$XDG_RUNTIME_DIR/atticus`, prints the exports, and saves
/// no configuration.
#[test]
fn test_login_ephemeral() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("xdg/atticus/config.toml");
    let runtime = dir.path().join("run");
    fs::create_dir(&runtime).unwrap();

    let stdout = try_login(
        &path,
        &[
            "ci",
            "https://cache.example:8443/prefix",
            "--ephemeral",
            "-",
        ],
        "secret\n",
        &[("XDG_RUNTIME_DIR", runtime.as_os_str())],
    )
    .unwrap();

    assert!(!dir.path().join("xdg").exists());
    assert!(!stdout.contains("secret"), "{stdout}");

    let parent = runtime.join("atticus");
    assert_eq!(0o700, mode(&parent));
    let sessions: Vec<_> = fs::read_dir(&parent)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(1, sessions.len());
    let session = &sessions[0];
    assert_eq!(0o700, mode(session));
    for (file, contents) in [
        ("token", "secret\n"),
        ("netrc", "machine cache.example password secret\n"),
    ] {
        let file = session.join(file);
        assert_eq!(0o600, mode(&file));
        assert_eq!(contents, fs::read_to_string(&file).unwrap());
    }

    let s = session.display();
    assert_eq!(
        format!(
            "export ATTICUS_SERVER='ci'\n\
             export ATTICUS_ENDPOINT='https://cache.example:8443/prefix/'\n\
             export ATTICUS_TOKEN_FILE='{s}/token'\n\
             export ATTICUS_EPHEMERAL_DIR='{s}'\n\
             export NIX_CONFIG='netrc-file = {s}/netrc'\n\
             unset ATTICUS_TOKEN\n\
             # To remove the token: rm -rf \"$ATTICUS_EPHEMERAL_DIR\"\n\
             # For the substituter and public key: atticus use --print nix-conf <cache>\n"
        ),
        stdout
    );

    // A second login gets its own directory.
    try_login(
        &path,
        &["ci", "https://cache.example/", "--ephemeral", "secret"],
        "",
        &[("XDG_RUNTIME_DIR", runtime.as_os_str())],
    )
    .unwrap();
    assert_eq!(2, fs::read_dir(&parent).unwrap().count());
}

/// For an IPv6 endpoint, the session's netrc names the address without
/// brackets.
#[test]
fn test_login_ephemeral_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    fs::create_dir(&runtime).unwrap();

    try_login(
        &dir.path().join("config.toml"),
        &["ci", "http://[::1]:8080/", "--ephemeral", "secret"],
        "",
        &[("XDG_RUNTIME_DIR", runtime.as_os_str())],
    )
    .unwrap();

    let session = fs::read_dir(runtime.join("atticus"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        "machine ::1 password secret\n",
        fs::read_to_string(session.join("netrc")).unwrap()
    );
}

/// Without a usable `XDG_RUNTIME_DIR`, the session goes under `$TMPDIR`.
#[test]
fn test_login_ephemeral_tmpdir() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let tmpdir = dir.path().join("tmp");
    fs::create_dir(&tmpdir).unwrap();
    let token_file = dir.path().join("token");
    fs::write(&token_file, "secret").unwrap();
    let args = [
        "ci",
        "https://cache.example/",
        "--ephemeral",
        "--token-file",
        token_file.to_str().unwrap(),
    ];

    for runtime in [None, Some(OsStr::new("relative"))] {
        let mut vars = vec![("TMPDIR", tmpdir.as_os_str())];
        if let Some(runtime) = runtime {
            vars.push(("XDG_RUNTIME_DIR", runtime));
        }
        try_login(&path, &args, "", &vars).unwrap();
    }

    // Directly in the shared directory: a fixed parent there would be the
    // first user's, and any user could create it to block the others.
    let names: Vec<String> = fs::read_dir(&tmpdir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(2, names.len());
    for name in names {
        assert!(name.starts_with("atticus-session-"), "{name}");
        assert_eq!(0o700, mode(&tmpdir.join(name)));
    }
    assert!(!path.exists());
}

/// An environment lookup over `vars`.
fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |name| {
        vars.iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| OsString::from(value))
    }
}

#[test]
fn test_session_parent() {
    let cases: [(&[(&str, &str)], SessionParent); 5] = [
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("TMPDIR", "/t")],
            SessionParent::Private("/run/user/1/atticus".into()),
        ),
        (
            &[("XDG_RUNTIME_DIR", "run"), ("TMPDIR", "/t")],
            SessionParent::Shared("/t".into()),
        ),
        (&[("TMPDIR", "/t")], SessionParent::Shared("/t".into())),
        (&[("TMPDIR", "t")], SessionParent::Shared("/tmp".into())),
        (&[], SessionParent::Shared("/tmp".into())),
    ];
    for (vars, expected) in cases {
        assert_eq!(expected, session_parent(lookup(vars)), "{vars:?}");
    }
}

/// `--ephemeral` refuses tokens that a netrc file cannot hold, and names
/// the server when the token file cannot be read; it creates nothing.
#[test]
fn test_login_ephemeral_token_errors() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    fs::create_dir(&runtime).unwrap();
    let empty = dir.path().join("empty");
    fs::write(&empty, "\n").unwrap();
    let missing = dir.path().join("missing");

    let invalid = "Invalid configuration for server \"ci\": ";
    let cases = [
        (
            vec!["--token-file", empty.to_str().unwrap()],
            format!("{invalid}The token is empty or contains whitespace"),
        ),
        (
            vec![""],
            format!("{invalid}The token is empty or contains whitespace"),
        ),
        (
            vec!["sec ret"],
            format!("{invalid}The token is empty or contains whitespace"),
        ),
        (
            vec!["--token-file", missing.to_str().unwrap()],
            format!(
                "{invalid}Failed to read token from {}: No such file or directory (os error 2)",
                missing.display()
            ),
        ),
    ];
    for (token_args, expected) in cases {
        let args = [
            &["ci", "https://cache.example/", "--ephemeral"][..],
            &token_args,
        ]
        .concat();
        let err = try_login(
            &dir.path().join("config.toml"),
            &args,
            "",
            &[("XDG_RUNTIME_DIR", runtime.as_os_str())],
        )
        .unwrap_err();
        assert_eq!(expected, format!("{err:#}"), "{args:?}");
    }
    assert_eq!(0, fs::read_dir(&runtime).unwrap().count());
}

/// A directory whose path Nix cannot read in NIX_CONFIG is refused before
/// anything is created.
#[test]
fn test_login_ephemeral_unusable_path() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("my run");
    fs::create_dir(&runtime).unwrap();

    let err = try_login(
        &dir.path().join("config.toml"),
        &["ci", "https://cache.example/", "--ephemeral", "secret"],
        "",
        &[("XDG_RUNTIME_DIR", runtime.as_os_str())],
    )
    .unwrap_err();

    assert!(err.to_string().contains("Nix cannot read a path"), "{err}");
    assert_eq!(0, fs::read_dir(&runtime).unwrap().count());
}

/// A writer whose writes always fail, like a closed pipe.
struct ClosedPipe;

impl Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// If the exports cannot be printed, nobody learns the session directory's
/// path, so it is removed.
#[test]
fn test_login_ephemeral_stdout_error() {
    let dir = tempfile::tempdir().unwrap();
    let opts = Opts::try_parse_from([
        "atticus",
        "login",
        "ci",
        "https://cache.example/",
        "--ephemeral",
        "secret",
    ])
    .unwrap();

    let result = run_with(
        opts,
        Config::from_path(dir.path().join("config.toml")).unwrap(),
        io::empty(),
        |name| (name == "XDG_RUNTIME_DIR").then(|| dir.path().as_os_str().to_owned()),
        &mut ClosedPipe,
    );

    assert!(result.is_err());
    assert_eq!(0, fs::read_dir(dir.path().join("atticus")).unwrap().count());
}

/// A parent directory that others can write to is refused, and nothing is
/// left in it.
#[test]
fn test_login_ephemeral_unsafe_parent() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("atticus");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();

    let err = try_login(
        &dir.path().join("config.toml"),
        &["ci", "https://cache.example/", "--ephemeral", "secret"],
        "",
        &[("XDG_RUNTIME_DIR", dir.path().as_os_str())],
    )
    .unwrap_err();

    assert!(err.to_string().contains("mode 0700"), "{err}");
    assert_eq!(0, fs::read_dir(&parent).unwrap().count());
}

/// Without a token, `--ephemeral` creates nothing and only sets the server.
#[test]
fn test_login_ephemeral_without_token() {
    let dir = tempfile::tempdir().unwrap();
    let stdout = try_login(
        &dir.path().join("config.toml"),
        &["ci", "https://cache.example/", "--ephemeral"],
        "",
        &[("XDG_RUNTIME_DIR", dir.path().as_os_str())],
    )
    .unwrap();

    assert_eq!(
        "export ATTICUS_SERVER='ci'\n\
         export ATTICUS_ENDPOINT='https://cache.example/'\n\
         unset ATTICUS_TOKEN ATTICUS_TOKEN_FILE ATTICUS_EPHEMERAL_DIR\n\
         # For the substituter and public key: atticus use --print nix-conf <cache>\n",
        stdout
    );
    assert_eq!(0, fs::read_dir(dir.path()).unwrap().count());
}

/// The exports survive a real shell unchanged, whatever the values contain,
/// and NIX_CONFIG keeps its current value.
#[test]
fn test_render_exports_in_shell() {
    let name: ServerName = "ci".parse().unwrap();
    let dir = Path::new("/tmp/it's a \"dir\"\n$(x)");

    for (nix_config, expected) in [
        (
            None,
            "netrc-file = /tmp/it's a \"dir\"\n$(x)/netrc".to_string(),
        ),
        (
            Some(""),
            "netrc-file = /tmp/it's a \"dir\"\n$(x)/netrc".to_string(),
        ),
        (
            Some("substituters = 'a' b\ntrusted-users = *"),
            "substituters = 'a' b\ntrusted-users = *\nnetrc-file = /tmp/it's a \"dir\"\n$(x)/netrc"
                .to_string(),
        ),
    ] {
        let exports = render_exports(&name, "https://e.example/?q='1'", Some((dir, nix_config)));
        let output = Command::new("sh")
            .args([
                "-c",
                r#"eval "$1"; printf '%s\0' "$ATTICUS_ENDPOINT" "$ATTICUS_EPHEMERAL_DIR" "$NIX_CONFIG""#,
                "sh",
                &exports,
            ])
            .env_remove("NIX_CONFIG")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        let stdout = String::from_utf8(output.stdout).unwrap();
        let values: Vec<&str> = stdout.split_terminator('\0').collect();
        assert_eq!(
            vec![
                "https://e.example/?q='1'",
                "/tmp/it's a \"dir\"\n$(x)",
                expected.as_str()
            ],
            values
        );
    }
}

/// `login` keeps the `[push]` table as it is, and adds none.
#[tokio::test]
async fn test_login_keeps_push_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    login(&path, &["one", "https://one.example/"]).await;
    let saved = fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("push"), "{saved}");

    for table in [
        "[push]\ntries = 8\nretry-wait = \"1m 30s\"\n",
        "[push]\ntries = 8\n",
        "[push]\nretry-wait = \"20s\"\n",
    ] {
        fs::write(&path, table).unwrap();
        login(&path, &["one", "https://one.example/"]).await;
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains(&format!("{table}\n")), "{saved}");
    }
}
