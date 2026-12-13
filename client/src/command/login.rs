use std::ffi::OsString;
use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use clap::Parser;

use crate::api::{ApiClient, parse_endpoint};
use crate::cache::ServerName;
use crate::cli::Opts;
use crate::config::{Config, Redacted, ServerConfig, ServerTokenConfig};
use crate::nix_netrc::machine_name;

#[cfg(test)]
mod tests;

/// Log into an Atticus server.
#[derive(Parser)]
pub struct Login {
    /// Name of the server.
    name: ServerName,

    /// Endpoint of the server.
    endpoint: String,

    /// Access token, or `-` to read it from standard input.
    ///
    /// A token given here ends up in the shell history; prefer `-` or
    /// --token-file.
    token: Option<String>,

    /// Read the access token from this file.
    ///
    /// Without --ephemeral, the configuration refers to the file, which is
    /// read whenever the token is needed.
    #[clap(long, value_name = "PATH", conflicts_with = "token")]
    token_file: Option<PathBuf>,

    /// Set the server as the default.
    #[clap(long)]
    set_default: bool,

    /// Save nothing; print shell commands that set up the server for the
    /// current shell instead.
    ///
    /// Use it as `eval "$(atticus login --ephemeral NAME ENDPOINT --token-file
    /// FILE)"`. The commands export ATTICUS_SERVER and ATTICUS_ENDPOINT, which
    /// make the server the default. With a token, it is written to a new
    /// private directory under $XDG_RUNTIME_DIR/atticus (or in $TMPDIR), with
    /// a netrc file for Nix; ATTICUS_TOKEN_FILE and ATTICUS_EPHEMERAL_DIR
    /// point there, and NIX_CONFIG gets a `netrc-file` line, which overrides
    /// the one in nix.conf and which Nix honours only for trusted users.
    /// Remove the directory with `rm -rf "$ATTICUS_EPHEMERAL_DIR"`.
    #[clap(long, conflicts_with = "set_default")]
    ephemeral: bool,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| Redacted))
            .field("token_file", &self.token_file)
            .field("set_default", &self.set_default)
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

/// The permission of an ephemeral session directory and of its parents that
/// this creates.
const SESSION_DIR_MODE: u32 = 0o700;

/// The permission of the files in an ephemeral session directory.
const SESSION_FILE_MODE: u32 = 0o600;

pub async fn run(opts: Opts, config: Config) -> Result<()> {
    run_with(
        opts,
        config,
        io::stdin().lock(),
        |name| std::env::var_os(name),
        &mut io::stdout().lock(),
    )
}

/// Runs `login`, reading a token given as `-` from `stdin`, environment
/// variables through `var`, and writing the output of --ephemeral to
/// `stdout`.
fn run_with(
    opts: Opts,
    mut config: Config,
    stdin: impl Read,
    var: impl Fn(&str) -> Option<OsString>,
    stdout: &mut impl Write,
) -> Result<()> {
    let sub = opts.command.as_login().unwrap();

    if sub.ephemeral {
        return login_ephemeral(sub, stdin, var, stdout);
    }

    let token = match (sub.token.as_deref(), &sub.token_file) {
        (Some("-"), _) => {
            let token = ServerTokenConfig::Raw {
                token: read_stdin_token(stdin)?,
            };
            check_server(sub, &token)?;
            Some(token)
        }
        (Some(token), _) => Some(ServerTokenConfig::Raw {
            token: token.to_owned(),
        }),
        (None, Some(path)) => {
            let path = std::path::absolute(path)
                .with_context(|| format!("Invalid token file {}", path.display()))?;
            let token_file = path
                .to_str()
                .ok_or_else(|| anyhow!("The token file's path is not valid UTF-8"))?
                .to_owned();
            let token = ServerTokenConfig::File { token_file };
            check_server(sub, &token)?;
            Some(token)
        }
        (None, None) => None,
    };

    let config_m = config.as_mut();

    if let Some(server) = config_m.servers.get_mut(&sub.name) {
        eprintln!("✍️ Overwriting server \"{}\"", sub.name.as_str());

        server.endpoint = sub.endpoint.to_owned();

        if let Some(token) = token {
            server.token = Some(token);
        }
    } else {
        eprintln!("✍️ Configuring server \"{}\"", sub.name.as_str());

        config_m.servers.insert(
            sub.name.to_owned(),
            ServerConfig {
                endpoint: sub.endpoint.to_owned(),
                token,
            },
        );
    }

    if sub.set_default || config_m.servers.len() == 1 {
        config_m.default_server = Some(sub.name.to_owned());
    }

    config
        .save()
        .context("Could not save the modified configuration")
}

/// Reads a token from standard input, without surrounding whitespace.
fn read_stdin_token(mut stdin: impl Read) -> Result<String> {
    let mut token = String::new();
    stdin
        .read_to_string(&mut token)
        .context("Failed to read the token from standard input")?;
    let token = token.trim();
    ensure!(!token.is_empty(), "No token on standard input");
    Ok(token.to_owned())
}

/// Checks that the endpoint and `token` can be used, as they are before each
/// request, so that a bad token is an error now rather than later.
fn check_server(sub: &Login, token: &ServerTokenConfig) -> Result<()> {
    ApiClient::from_server_config(
        &sub.name,
        ServerConfig {
            endpoint: sub.endpoint.to_owned(),
            token: Some(token.to_owned()),
        },
    )?;
    Ok(())
}

/// Implements `login --ephemeral`.
fn login_ephemeral(
    sub: &Login,
    stdin: impl Read,
    var: impl Fn(&str) -> Option<OsString>,
    stdout: &mut impl Write,
) -> Result<()> {
    let invalid = || format!("Invalid configuration for server \"{}\"", sub.name.as_str());

    let token = match (sub.token.as_deref(), &sub.token_file) {
        (Some("-"), _) => Some(read_stdin_token(stdin)?),
        (Some(token), _) => Some(token.trim().to_owned()),
        (None, Some(path)) => Some(
            ServerTokenConfig::File {
                token_file: path
                    .to_str()
                    .ok_or_else(|| anyhow!("The token file's path is not valid UTF-8"))?
                    .to_owned(),
            }
            .get()
            .with_context(invalid)?,
        ),
        (None, None) => None,
    };

    let endpoint = parse_endpoint(&sub.endpoint).with_context(invalid)?;

    let session = match &token {
        Some(token) => {
            // The netrc file separates its fields with whitespace.
            ensure!(
                !token.is_empty() && !token.contains(char::is_whitespace),
                "{}: The token is empty or contains whitespace",
                invalid()
            );
            check_server(
                sub,
                &ServerTokenConfig::Raw {
                    token: token.clone(),
                },
            )?;
            let host = machine_name(&endpoint)
                .ok_or_else(|| anyhow!("The endpoint {endpoint} has no host"))?;
            let nix_config = var("NIX_CONFIG")
                .map(|value| {
                    value
                        .into_string()
                        .map_err(|_| anyhow!("NIX_CONFIG is not valid UTF-8"))
                })
                .transpose()?;
            let dir = create_session(&session_parent(&var), token, host)?;
            Some((dir, nix_config))
        }
        None => None,
    };

    if let Some(previous) = var("ATTICUS_EPHEMERAL_DIR") {
        eprintln!(
            "note: the token of the previous ephemeral login stays in {} until you remove that directory",
            Path::new(&previous).display()
        );
    }

    let exports = render_exports(
        &sub.name,
        endpoint.as_str(),
        session
            .as_ref()
            .map(|(dir, nix_config)| (dir.path(), nix_config.as_deref())),
    );
    stdout.write_all(exports.as_bytes())?;
    stdout.flush()?;

    // Only now that its path is printed may the directory outlive us.
    if let Some((mut dir, _)) = session {
        dir.disable_cleanup(true);
    }

    Ok(())
}

/// Where `login --ephemeral` creates its session directory.
#[derive(Debug, PartialEq)]
enum SessionParent {
    /// `$XDG_RUNTIME_DIR/atticus`, which is created if missing and must be
    /// the user's own and closed to others.
    Private(PathBuf),

    /// A temporary directory shared with other users, such as `/tmp`, in
    /// which the session directory is created directly.
    Shared(PathBuf),
}

/// Returns where to create ephemeral session directories.
///
/// That is `$XDG_RUNTIME_DIR/atticus`, under a per-user directory that is
/// removed when the user logs out. If `XDG_RUNTIME_DIR` is unset or not an
/// absolute path, as on macOS, it is `$TMPDIR`, or `/tmp` if `TMPDIR` is
/// unset or not absolute either.
fn session_parent(var: impl Fn(&str) -> Option<OsString>) -> SessionParent {
    let absolute = |name| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    match absolute("XDG_RUNTIME_DIR") {
        Some(runtime) => SessionParent::Private(runtime.join("atticus")),
        None => SessionParent::Shared(absolute("TMPDIR").unwrap_or_else(|| PathBuf::from("/tmp"))),
    }
}

/// Creates a new session directory with a random name in `parent`, holding
/// the files `token` and `netrc`.
///
/// The directory is removed when the returned [`TempDir`](tempfile::TempDir)
/// is dropped, unless it is kept; no session directory is left behind on
/// error. Its path must be usable in `NIX_CONFIG`, so `parent` must not
/// contain whitespace or `#`.
fn create_session(parent: &SessionParent, token: &str, host: &str) -> Result<tempfile::TempDir> {
    let (path, prefix) = match parent {
        SessionParent::Private(path) => (path, "session-"),
        SessionParent::Shared(path) => (path, "atticus-session-"),
    };

    // Nix splits a configuration line on whitespace, and `#` starts a comment.
    ensure!(
        path.to_str()
            .is_some_and(|path| !path.contains(|c: char| c.is_whitespace() || c == '#')),
        "{} cannot hold the session: Nix cannot read a path with whitespace, `#` or invalid UTF-8",
        path.display()
    );

    if let SessionParent::Private(path) = parent {
        DirBuilder::new()
            .recursive(true)
            .mode(SESSION_DIR_MODE)
            .create(path)
            .with_context(|| format!("Failed to create {}", path.display()))?;
    }

    // Created with `create_dir`, which fails if the name exists, so the
    // directory is new and ours. In a shared directory such as `/tmp`, the
    // sticky bit stops others from renaming or removing it.
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .permissions(std::fs::Permissions::from_mode(SESSION_DIR_MODE))
        .tempdir_in(path)
        .with_context(|| format!("Failed to create a directory in {}", path.display()))?;

    if let SessionParent::Private(path) = parent {
        // Anyone who can write to the parent can replace the session
        // directory. The owner of a directory we created is the current user.
        let uid = dir.path().metadata()?.uid();
        let metadata = path
            .symlink_metadata()
            .with_context(|| format!("Failed to inspect {}", path.display()))?;
        ensure!(
            metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
            "{} must be a directory owned by the current user, with no access for others (mode 0700)",
            path.display()
        );
    }

    write_private(&dir.path().join("token"), &format!("{token}\n"))?;
    write_private(
        &dir.path().join("netrc"),
        &format!("machine {host} password {token}\n"),
    )?;

    Ok(dir)
}

/// Writes `contents` to the new file `path`, which only the owner can read
/// from the moment it is created.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SESSION_FILE_MODE)
        .open(path)
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .with_context(|| format!("Failed to write {}", path.display()))
}

/// Renders the POSIX shell commands that `login --ephemeral` prints.
///
/// `session` is the session directory and the current value of
/// `NIX_CONFIG`, if any, when there is a token.
fn render_exports(
    name: &ServerName,
    endpoint: &str,
    session: Option<(&Path, Option<&str>)>,
) -> String {
    let mut out = String::new();
    let mut export = |var: &str, value: &str| {
        out += &format!("export {var}={}\n", shell_quote(value));
    };

    export("ATTICUS_SERVER", name.as_str());
    export("ATTICUS_ENDPOINT", endpoint);

    let Some((dir, nix_config)) = session else {
        out += "unset ATTICUS_TOKEN ATTICUS_TOKEN_FILE ATTICUS_EPHEMERAL_DIR\n";
        out += "# For the substituter and public key: atticus use --print nix-conf <cache>\n";
        return out;
    };

    let path = |file: &str| dir.join(file).display().to_string();
    let netrc_line = format!("netrc-file = {}", path("netrc"));
    let nix_config = match nix_config {
        Some(existing) if !existing.is_empty() => format!("{existing}\n{netrc_line}"),
        _ => netrc_line,
    };

    export("ATTICUS_TOKEN_FILE", &path("token"));
    export("ATTICUS_EPHEMERAL_DIR", &dir.display().to_string());
    export("NIX_CONFIG", &nix_config);
    out += "unset ATTICUS_TOKEN\n";
    out += "# To remove the token: rm -rf \"$ATTICUS_EPHEMERAL_DIR\"\n";
    out += "# For the substituter and public key: atticus use --print nix-conf <cache>\n";
    out
}

/// Quotes `value` as a single word for a POSIX shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}
