//! Nix netrc files.
//!
//! We automatically edit the user's `netrc` to add cache server
//! tokens.
//!
//! The file is edited in place: only the password of the machine being
//! configured changes, or a new entry is added. Everything else, including
//! comments, macros, other entries and formatting, is kept as it is.

use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use reqwest::Url;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use xdg::BaseDirectories;

use crate::config::Redacted;
use attic::netrc::netrc_token_problem;

/// The permission a new netrc file gets.
const FILE_MODE: u32 = 0o600;

/// A Nix netrc file. Its `Debug` output redacts the contents, which hold
/// passwords.
pub struct NixNetrc {
    /// Path to write the modified netrc back to.
    path: Option<PathBuf>,

    /// The contents of the file, as edited so far.
    text: String,
}

impl fmt::Debug for NixNetrc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NixNetrc")
            .field("path", &self.path)
            .field("text", &Redacted)
            .finish()
    }
}

/// An entry of a netrc file, as read by curl. Its `Debug` output redacts
/// the password.
#[derive(PartialEq, Eq)]
struct Machine {
    /// A password.
    password: Option<String>,
}

impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Machine")
            .field("password", &self.password.as_ref().map(|_| Redacted))
            .finish()
    }
}

impl NixNetrc {
    /// Returns the path of the user's Nix netrc, if the configuration
    /// directory is known. Nothing is created.
    pub fn default_path() -> Option<PathBuf> {
        BaseDirectories::with_prefix("nix").get_config_file("netrc")
    }

    /// Loads the netrc at `path`, which need not exist yet.
    pub async fn load(path: Option<PathBuf>) -> Result<Self> {
        let text = match &path {
            Some(path) if path.exists() => {
                let text = fs::read_to_string(path).await?;
                parse_machines(&text)?;
                text
            }
            _ => String::new(),
        };

        Ok(Self { path, text })
    }

    /// Returns the path to the netrc file.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Saves the modified configuration file.
    ///
    /// The new contents are written to a temporary file next to the netrc,
    /// which then replaces it, so a failed write leaves the old file intact.
    /// A netrc that can't be written in place is refused. If the netrc is a
    /// symlink, the file it points to is replaced. The directory is created
    /// if it doesn't exist.
    pub async fn save(&self) -> Result<()> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| anyhow!("Don't know how to save the netrc"))?;

        let target = replacement_target(path).await?;
        check_writable(&target)?;

        if let Some(dir) = target.parent() {
            fs::create_dir_all(dir).await?;
        }

        match write_replacing(&target, &self.text, FILE_MODE, false).await {
            Ok(()) => Ok(()),
            // The atomic replacement needs to create a file in the directory.
            // When only the file itself is writable, write it in place,
            // keeping its mode.
            Err(e) if e.kind() == ErrorKind::PermissionDenied && target.exists() => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target)
                    .await?;
                file.write_all(self.text.as_bytes()).await?;
                file.flush().await?;
                file.sync_all().await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Sets the password of `machine` to `token`.
    ///
    /// The first entry for `machine` gets the new password, replacing its
    /// password if it has one. Without an entry, one is added before the
    /// `default` entry, or at the end.
    ///
    /// Fails if Nix would ignore the token (see
    /// [`attic::netrc::NETRC_TOKEN_LIMIT`]), unless `allow_long_token` is set,
    /// in which case it adds the token and prints a warning.
    pub fn add_token(
        &mut self,
        machine: String,
        token: String,
        allow_long_token: bool,
    ) -> Result<()> {
        if let Some(problem) = netrc_token_problem(&token) {
            if !allow_long_token {
                return Err(anyhow!(
                    "Refusing to write the token to the netrc. {problem} \
                     To write it anyway, pass --allow-long-token."
                ));
            }
            eprintln!("Warning: {problem}");
        }

        let (range, insert) = self.token_edit(&machine, &token);
        self.text.replace_range(range, &insert);
        Ok(())
    }

    /// Returns the byte range of the text to replace, and its replacement, to
    /// set the password of `machine` to `token`.
    fn token_edit(&self, machine: &str, token: &str) -> (std::ops::Range<usize>, String) {
        let tokens = tokenize(&self.text);

        let mut i = 0;
        let mut entry = None;
        while i < tokens.tokens.len() {
            match tokens.tokens[i].text {
                "machine" => {
                    if entry.is_some() {
                        break;
                    }
                    if tokens.tokens.get(i + 1).map(|t| t.text) == Some(machine) {
                        entry = Some(i + 1);
                    }
                    i += 2;
                }
                "default" if entry.is_some() => break,
                "password" if entry.is_some() => {
                    if let Some(value) = tokens.tokens.get(i + 1) {
                        return (value.start..value.end, token.to_string());
                    }
                    break;
                }
                "login" | "account" | "password" | "macdef" => i += 2,
                _ => i += 1,
            }
        }

        if let Some(name) = entry {
            let end = tokens.tokens[name].end;
            return (end..end, format!(" password {token}"));
        }

        let block = format!("machine {machine}\npassword {token}\n");
        if let Some(default) = tokens.tokens.iter().find(|t| t.text == "default") {
            return (default.start..default.start, block);
        }

        let end = self.text.len();
        let mut insert = String::new();
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            insert.push('\n');
        }
        if tokens.open_macdef {
            // A macro body runs to the first empty line.
            insert.push('\n');
        }
        insert.push_str(&block);
        (end..end, insert)
    }
}

/// Returns the netrc machine name for `url`'s host, if it has one: the name
/// curl looks up, which for an IPv6 address has no brackets.
pub fn machine_name(url: &Url) -> Option<&str> {
    let host = url.host_str()?;
    Some(
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host),
    )
}

/// Returns the file that saving to `path` replaces: the file a symlink
/// points to, not the symlink. A dangling symlink has no such file, so it is
/// replaced itself.
pub(crate) async fn replacement_target(path: &Path) -> std::io::Result<PathBuf> {
    match fs::canonicalize(path).await {
        Ok(target) => Ok(target),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(e) => Err(e),
    }
}

/// Fails as a write in place to `path` would, as for a read-only file or one
/// in a read-only Nix store, so that a save doesn't replace it through a
/// writable directory. A missing file is not an error.
pub(crate) fn check_writable(path: &Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Writes `text` to a new file next to `path` and renames it over `path`.
///
/// The new file gets the mode of the file at `path` if `keep_mode` is set
/// and that file exists, or else `mode` less the umask.
pub(crate) async fn write_replacing(
    path: &Path,
    text: &str,
    mode: u32,
    keep_mode: bool,
) -> std::io::Result<()> {
    let old_permissions = if keep_mode {
        match fs::metadata(path).await {
            Ok(metadata) => Some(metadata.permissions()),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = dir.join(format!(".{name}.atticus-{}-{nanos}", std::process::id()));

    // Owner-only until it has the old mode, so no one else can open it and
    // read what is written next.
    let create_mode = if old_permissions.is_some() {
        0o600
    } else {
        mode
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(create_mode)
        .open(&temp)
        .await?;

    let result = async {
        if let Some(permissions) = old_permissions {
            file.set_permissions(permissions).await?;
        }
        file.write_all(text.as_bytes()).await?;
        // tokio reports a failed background write on flush, not on sync_all.
        file.flush().await?;
        file.sync_all().await?;
        fs::rename(&temp, path).await
    }
    .await;

    if result.is_err() {
        let _ = fs::remove_file(&temp).await;
    }
    result
}

/// A token of a netrc file and its byte range.
struct Token<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

/// The tokens of a netrc file, read the way curl reads them.
struct Tokens<'a> {
    tokens: Vec<Token<'a>>,

    /// Whether the file ends inside a macro body.
    open_macdef: bool,
}

/// Splits a netrc file into tokens.
///
/// A line whose first non-blank character is `#` is a comment. The body of
/// a `macdef` runs from the next line to the first empty line, and is not
/// tokenized. A token that starts with `"` runs to the next unescaped `"`.
fn tokenize(netrc: &str) -> Tokens<'_> {
    let bytes = netrc.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line_start = true;
    let mut open_macdef = false;

    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                line_start = true;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'#' if line_start => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => {
                line_start = false;
                let start = i;
                if bytes[i] == b'"' {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                    i = (i + 1).min(bytes.len());
                    while !netrc.is_char_boundary(i) {
                        i += 1;
                    }
                } else {
                    while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
                        i += 1;
                    }
                }
                tokens.push(Token {
                    text: &netrc[start..i],
                    start,
                    end: i,
                });

                let n = tokens.len();
                if n >= 2 && tokens[n - 2].text == "macdef" {
                    // Skip the body: the rest of this line, then every line up
                    // to and including the first empty one.
                    open_macdef = true;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    while i < bytes.len() {
                        i += 1;
                        let line_end = netrc[i..].find('\n').map_or(bytes.len(), |n| i + n);
                        let empty = netrc[i..line_end].trim_end_matches('\r').is_empty();
                        if empty && line_end < bytes.len() {
                            i = line_end + 1;
                            open_macdef = false;
                            break;
                        }
                        i = line_end;
                    }
                    line_start = true;
                }
            }
        }
    }

    Tokens {
        tokens,
        open_macdef,
    }
}

/// Reads the entries of a netrc file, keyed by machine name, with `""` for
/// the `default` entry.
fn parse_machines(netrc: &str) -> Result<HashMap<String, Machine>> {
    let tokens = tokenize(netrc).tokens;
    let mut machines = HashMap::new();
    let mut cur_machine: Option<(String, Machine)> = None;

    let mut tokens = tokens.iter().map(|t| t.text);
    while let Some(token) = tokens.next() {
        match token {
            "machine" | "default" => {
                if let Some((name, machine)) = cur_machine.take() {
                    machines.entry(name).or_insert(machine);
                }
                let name = if token == "default" {
                    Some("")
                } else {
                    tokens.next()
                };
                // A `machine` keyword without a name starts no entry.
                cur_machine = name.map(|name| (name.to_string(), Machine { password: None }));
            }
            "password" => {
                let password = tokens.next();
                if let Some((_, machine)) = &mut cur_machine {
                    machine.password = password.map(str::to_string);
                } else {
                    return Err(anyhow!("Password field outside a machine block"));
                }
            }
            "login" | "account" | "macdef" => {
                if cur_machine.is_none() {
                    return Err(anyhow!("Unknown token {} outside a machine block", token));
                }
                tokens.next();
            }
            tok => {
                if cur_machine.is_none() {
                    return Err(anyhow!("Unknown token {} outside a machine block", tok));
                }
            }
        }
    }

    if let Some((name, machine)) = cur_machine {
        machines.entry(name).or_insert(machine);
    }

    Ok(machines)
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::testing::child::{CHILD_ENV, is_child};
    use attic::netrc::NETRC_TOKEN_LIMIT;

    #[test]
    fn test_debug_redacts_password() {
        let text =
            "machine cache.example login atticus password NetrcT0kenRw5Lp\nmachine bare.example\n";

        let debug = format!("{:?}", parse_machines(text).unwrap());
        assert!(!debug.contains("NetrcT0kenRw5Lp"), "{debug}");
        assert!(debug.contains("password: Some(<redacted>)"), "{debug}");
        assert!(debug.contains("password: None"), "{debug}");

        let debug = format!("{:?}", netrc(text));
        assert!(!debug.contains("NetrcT0kenRw5Lp"), "{debug}");
        assert!(debug.contains("text: <redacted>"), "{debug}");
    }

    fn netrc(text: &str) -> NixNetrc {
        NixNetrc {
            path: None,
            text: text.to_string(),
        }
    }

    fn edit(text: &str, machine: &str, token: &str) -> String {
        let mut netrc = netrc(text);
        netrc
            .add_token(machine.to_string(), token.to_string(), false)
            .unwrap();
        netrc.text
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn test_netrc_tokenization() {
        let text = "machine a password \"p q\"\n  # c d\nmacdef m\nx y\n\nlogin l";
        let tokens: Vec<_> = tokenize(text).tokens.iter().map(|t| t.text).collect();
        assert_eq!(
            vec![
                "machine", "a", "password", "\"p q\"", "macdef", "m", "login", "l"
            ],
            tokens
        );

        // A `#` that doesn't start a line is part of a token.
        let tokens: Vec<_> = tokenize("password a#b #c")
            .tokens
            .iter()
            .map(|t| t.text)
            .collect();
        assert_eq!(vec!["password", "a#b", "#c"], tokens);

        assert!(tokenize("macdef m\nbody\n").open_macdef);
        assert!(!tokenize("macdef m\nbody\n\n").open_macdef);
    }

    #[test]
    fn test_netrc_parse() {
        let machines = parse_machines(
            "default password hunter2 machine localhost login login password 114514",
        )
        .unwrap();

        assert_eq!(Some("114514".to_string()), machines["localhost"].password);
        assert_eq!(Some("hunter2".to_string()), machines[""].password);
    }

    #[test]
    fn test_netrc_add_token() {
        let text = "machine a.example login alice password old\n";
        assert_eq!(
            "machine a.example login alice password new\n",
            edit(text, "a.example", "new")
        );

        assert_eq!(
            "machine a.example login alice password old\nmachine b.example\npassword tok\n",
            edit(text, "b.example", "tok")
        );

        // An entry without a password gets one after its name.
        assert_eq!(
            "machine a.example password tok login alice\n",
            edit("machine a.example login alice\n", "a.example", "tok")
        );

        // The first entry for a machine is the one curl uses.
        assert_eq!(
            "machine a.example password new\nmachine a.example password other\n",
            edit(
                "machine a.example password old\nmachine a.example password other\n",
                "a.example",
                "new"
            )
        );

        assert_eq!(
            "machine a.example\npassword tok\n",
            edit("", "a.example", "tok")
        );
    }

    #[test]
    fn test_netrc_add_token_length_limit() {
        let mut netrc = netrc("");

        let fits = "a".repeat(NETRC_TOKEN_LIMIT - 1);
        netrc
            .add_token("a.example".to_string(), fits.clone(), false)
            .unwrap();
        let machines = parse_machines(&netrc.text).unwrap();
        assert_eq!(Some(fits), machines["a.example"].password);

        let before = netrc.text.clone();
        let long = "b".repeat(NETRC_TOKEN_LIMIT);
        let err = netrc
            .add_token("b.example".to_string(), long.clone(), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("netrc"), "{err}");
        assert!(err.contains("--allow-long-token"), "{err}");
        assert_eq!(before, netrc.text);

        netrc
            .add_token("b.example".to_string(), long.clone(), true)
            .unwrap();
        let machines = parse_machines(&netrc.text).unwrap();
        assert_eq!(Some(long), machines["b.example"].password);
    }

    /// Everything but the password being replaced is kept byte for byte.
    #[test]
    fn test_netrc_edit_keeps_other_bytes() {
        let text = "# my credentials\r\n\nmachine  a.example\tlogin  alice\n  password old # not a comment\n\nmachine b.example password \"q r\" macdef init\ncd /pub\n\ndefault login anonymous password me@example\n";

        assert_eq!(
            text.replace("password old", "password new"),
            edit(text, "a.example", "new")
        );
        assert_eq!(
            text.replace("password \"q r\"", "password tok"),
            edit(text, "b.example", "tok")
        );
    }

    #[test]
    fn test_netrc_parse_outside_machine() {
        let err = parse_machines("password x\nmachine a.example\n").unwrap_err();
        assert_eq!("Password field outside a machine block", err.to_string());

        let err = parse_machines("login x\nmachine a.example\n").unwrap_err();
        assert_eq!(
            "Unknown token login outside a machine block",
            err.to_string()
        );
    }

    #[test]
    fn test_netrc_parse_leading_comment() {
        let text = "# my credentials\nmachine a.example password p\n";
        let machines = parse_machines(text).unwrap();
        assert_eq!(Some("p"), machines["a.example"].password.as_deref());

        assert_eq!(
            "# my credentials\nmachine a.example password q\n",
            edit(text, "a.example", "q")
        );
    }

    #[test]
    fn test_netrc_comment_in_block() {
        let out = edit(
            "machine a.example password p\n# alpha beta gamma\n",
            "b.example",
            "q",
        );

        for line in out.lines() {
            if ["alpha", "beta", "gamma"].iter().any(|w| line.contains(w)) {
                assert!(
                    line.starts_with('#'),
                    "comment text outside a comment: {out:?}"
                );
            }
        }
        assert_eq!(
            Some("q"),
            parse_machines(&out).unwrap()["b.example"]
                .password
                .as_deref()
        );
    }

    #[test]
    fn test_netrc_trailing_bare_machine() {
        let text = "machine a.example password p\nmachine\n";
        assert!(!parse_machines(text).unwrap().contains_key(""));

        let out = edit(text, "a.example", "q");
        assert!(!out.contains("default"), "{out:?}");
        assert_eq!("machine a.example password q\nmachine\n", out);
    }

    #[test]
    fn test_netrc_default_last() {
        let out = edit(
            "machine a.example password a\nmachine b.example password b\ndefault password d\n",
            "c.example",
            "c",
        );

        assert_eq!(
            "machine a.example password a\nmachine b.example password b\nmachine c.example\npassword c\ndefault password d\n",
            out
        );
        assert!(out.ends_with("default password d\n"), "{out:?}");
    }

    #[test]
    fn test_netrc_macdef() {
        let text = "machine a.example password p macdef init\ncd /pub\npassword leak\n\nmachine b.example password q\n";
        let machines = parse_machines(text).unwrap();
        assert_eq!(Some("p"), machines["a.example"].password.as_deref());

        let out = edit(text, "a.example", "new");
        assert!(
            out.contains("macdef init\ncd /pub\npassword leak\n\n"),
            "{out:?}"
        );
        let machines = parse_machines(&out).unwrap();
        assert_eq!(Some("new"), machines["a.example"].password.as_deref());
        assert_eq!(Some("q"), machines["b.example"].password.as_deref());
    }

    /// A new entry after a macro that runs to the end of the file is not
    /// part of the macro.
    #[test]
    fn test_netrc_add_after_open_macdef() {
        let out = edit(
            "machine a.example password p macdef init\ncd /pub\n",
            "b.example",
            "q",
        );

        assert_eq!(
            "machine a.example password p macdef init\ncd /pub\n\nmachine b.example\npassword q\n",
            out
        );
        assert_eq!(
            Some("q"),
            parse_machines(&out).unwrap()["b.example"]
                .password
                .as_deref()
        );
    }

    #[tokio::test]
    async fn test_netrc_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");

        let mut netrc = NixNetrc {
            path: Some(path.clone()),
            text: String::new(),
        };
        netrc
            .add_token("a.example".to_string(), "tok".to_string(), false)
            .unwrap();
        netrc.save().await.unwrap();

        assert_eq!(FILE_MODE, mode(&path));
        assert_eq!(netrc.text, std::fs::read_to_string(&path).unwrap());

        // The replacement is a new file, readable by its owner only.
        std::fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        netrc
            .add_token("b.example".to_string(), "tok2".to_string(), false)
            .unwrap();
        netrc.save().await.unwrap();

        assert_eq!(FILE_MODE, mode(&path));
        assert_eq!(netrc.text, std::fs::read_to_string(&path).unwrap());

        // No temporary files are left behind.
        assert_eq!(1, std::fs::read_dir(dir.path()).unwrap().count());

        netrc.path = None;
        assert!(netrc.save().await.is_err());
    }

    /// The netrc is replaced, not rewritten: a reader that opened the old
    /// file still sees all of it.
    #[tokio::test]
    async fn test_netrc_save_replaces_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        std::fs::write(&path, "machine a.example password old\n").unwrap();
        let old = std::fs::File::open(&path).unwrap();

        let mut netrc = NixNetrc {
            path: Some(path.clone()),
            text: std::fs::read_to_string(&path).unwrap(),
        };
        netrc
            .add_token("a.example".to_string(), "new".to_string(), false)
            .unwrap();
        netrc.save().await.unwrap();

        assert_eq!(
            "machine a.example password old\n",
            std::io::read_to_string(old).unwrap()
        );
        assert_eq!(
            "machine a.example password new\n",
            std::fs::read_to_string(&path).unwrap()
        );
    }

    #[tokio::test]
    async fn test_netrc_save_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secrets/netrc");
        std::fs::create_dir(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "machine a.example password old\n").unwrap();
        let link = dir.path().join("netrc");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut netrc = NixNetrc {
            path: Some(link.clone()),
            text: std::fs::read_to_string(&link).unwrap(),
        };
        netrc
            .add_token("a.example".to_string(), "new".to_string(), false)
            .unwrap();
        netrc.save().await.unwrap();

        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            "machine a.example password new\n",
            std::fs::read_to_string(&target).unwrap()
        );
    }

    /// Saves a netrc at `ATTICUS_TEST_NETRC` in a child process that may not
    /// grow any file, and checks that the save fails; does nothing in a
    /// normal test run.
    #[tokio::test]
    async fn child_save_without_room() {
        if !is_child("nix_netrc::tests::child_save_without_room") {
            return;
        }

        let path = PathBuf::from(std::env::var_os("ATTICUS_TEST_NETRC").unwrap());
        let mut netrc = NixNetrc::load(Some(path)).await.unwrap();
        netrc
            .add_token("b.example".to_string(), "tok".to_string(), false)
            .unwrap();
        assert!(
            netrc.save().await.is_err(),
            "the save should run out of room"
        );
    }

    /// Runs `child_save_without_room` on the netrc at `path`.
    fn save_without_room(path: &Path) {
        // RLIMIT_FSIZE 0 makes every write that grows a file fail with EFBIG;
        // SIGXFSZ is ignored so that it doesn't kill the child instead.
        let test = "nix_netrc::tests::child_save_without_room";
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, test)
            .env("ATTICUS_TEST_NETRC", path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child failed: {}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A save that fails part-way, as on a full disk or over quota, leaves
    /// the netrc as it was.
    #[test]
    fn test_netrc_failed_save_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        let old = "machine a.example password old\n";
        std::fs::write(&path, old).unwrap();

        save_without_room(&path);

        assert_eq!(old, std::fs::read_to_string(&path).unwrap());
        // The temporary file is gone.
        assert_eq!(1, std::fs::read_dir(dir.path()).unwrap().count());
    }

    /// A failed write in place, in a directory that can't take a new file,
    /// is reported.
    #[test]
    fn test_netrc_failed_in_place_save_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        std::fs::write(&path, "machine a.example password old\n").unwrap();
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o555)).unwrap();

        // Permissions don't stop root: there is no read-only directory to test.
        if std::fs::write(dir.path().join("probe"), "").is_ok() {
            std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let result = std::panic::catch_unwind(|| save_without_room(&path));
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        result.unwrap();
    }

    /// A dangling symlink is replaced by a regular file; its target is not
    /// created.
    #[tokio::test]
    async fn test_netrc_save_through_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing");
        let link = dir.path().join("netrc");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut netrc = NixNetrc {
            path: Some(link.clone()),
            text: String::new(),
        };
        netrc
            .add_token("a.example".to_string(), "tok".to_string(), false)
            .unwrap();
        netrc.save().await.unwrap();

        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
        assert_eq!(netrc.text, std::fs::read_to_string(&link).unwrap());
        assert!(!target.exists());
    }

    /// When the netrc's directory can't take a new file but the netrc is
    /// writable, the netrc is written in place and keeps its mode.
    #[tokio::test]
    async fn test_netrc_save_in_read_only_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        std::fs::write(&path, "machine a.example password old\n").unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o555)).unwrap();

        // Permissions don't stop root: there is no read-only directory to test.
        if std::fs::write(dir.path().join("probe"), "").is_ok() {
            std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let mut netrc = NixNetrc {
            path: Some(path.clone()),
            text: std::fs::read_to_string(&path).unwrap(),
        };
        netrc
            .add_token("a.example".to_string(), "new".to_string(), false)
            .unwrap();
        let result = netrc.save().await;
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();

        result.unwrap();
        assert_eq!(
            "machine a.example password new\n",
            std::fs::read_to_string(&path).unwrap()
        );
        assert_eq!(0o640, mode(&path));
    }

    /// A netrc that can't be written in place is left alone, even in a
    /// writable directory and through a symlink.
    #[tokio::test]
    async fn test_netrc_save_refuses_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        let old = "machine a.example password old\n";
        std::fs::write(&path, old).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();

        // Permissions don't stop root: there is no read-only file to test.
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        for netrc_path in [&path, &link] {
            let mut netrc = NixNetrc {
                path: Some(netrc_path.clone()),
                text: old.to_string(),
            };
            netrc
                .add_token("a.example".to_string(), "new".to_string(), false)
                .unwrap();
            assert!(netrc.save().await.is_err());
            assert_eq!(old, std::fs::read_to_string(&path).unwrap());
        }
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(0o400, mode(&path));
    }
}
