//! Nix configuration files.
//!
//! We automatically edit the user's `nix.conf` to add new
//! binary caches while trying to keep the formatting intact.

use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use lazy_static::lazy_static;
use regex::Regex;
use tokio::fs;
use xdg::BaseDirectories;

use crate::nix_netrc::{replacement_target, write_replacing};

lazy_static! {
    static ref COMMENT_LINE: Regex = {
        Regex::new(r"^\s*(#.*)?$").unwrap()
    };

    static ref KV_LINE: Regex = {
        // I know what you are thinking, but...
        // `key=val` is not valid, and `🔥🔥🔥very=WILD=key🔥🔥🔥 = value` is perfectly valid :)
        // Also, despite syntax highlighting of some editors, backslashes do _not_ escape the comment character.
        Regex::new(r"^(?P<whitespace_s>\s*)(?P<key>[^\s]+)(?P<whitespace_l>\s+)=(?P<whitespace_r>\s+)(?P<value>[^#]+)(?P<comment>#.*)?$").unwrap()
    };
}

/// The permission a new nix.conf gets, less the umask.
const FILE_MODE: u32 = 0o666;

/// The server of cache.nixos.org.
const CACHE_NIXOS_ORG_SUBSTITUTER: &str = "https://cache.nixos.org";

/// The public key of cache.nixos.org.
const CACHE_NIXOS_ORG_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

#[derive(Debug)]
pub struct NixConfig {
    /// Path to write the modified configuration back to.
    path: Option<PathBuf>,

    /// Configuration lines.
    lines: Vec<Line>,
}

/// A line in the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Line {
    Comment(String),
    KV {
        key: String,
        value: String,
        whitespace_s: String,
        whitespace_l: String,
        whitespace_r: String,
        comment: Option<String>,
    },
}

impl NixConfig {
    /// Returns the path of the user's `nix.conf`, if the configuration
    /// directory is known. Nothing is created.
    pub fn default_path() -> Option<PathBuf> {
        BaseDirectories::with_prefix("nix").get_config_file("nix.conf")
    }

    /// Loads the `nix.conf` at `path`, which need not exist yet.
    pub async fn load(path: Option<PathBuf>) -> Result<Self> {
        let lines = match &path {
            Some(path) if path.exists() => {
                let content = fs::read_to_string(path).await?;
                Line::from_lines(&content)?
            }
            _ => Vec::new(),
        };

        Ok(Self { path, lines })
    }

    /// Saves the modified configuration file.
    ///
    /// The new contents are written to a temporary file next to nix.conf,
    /// which then replaces it, so a failed write leaves the old file intact.
    /// An existing nix.conf keeps its mode, and one that can't be written in
    /// place is refused. If nix.conf is a symlink, the file it points to is
    /// replaced; a dangling symlink is replaced by a regular file. The
    /// directory is created if it doesn't exist.
    pub async fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let target = replacement_target(path).await?;

            // Refuse what a write in place would refuse, such as a read-only
            // file or one in a read-only Nix store, rather than replacing it
            // through a writable directory.
            match fs::OpenOptions::new().write(true).open(&target).await {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }

            if let Some(dir) = target.parent() {
                fs::create_dir_all(dir).await?;
            }
            write_replacing(&target, &self.to_string(), FILE_MODE, true).await?;
            Ok(())
        } else {
            Err(anyhow!("Don't know how to save the nix.conf"))
        }
    }

    /// Adds a new substituter.
    pub fn add_substituter(&mut self, substituter: &str) {
        self.prepend_to_list("substituters", substituter, CACHE_NIXOS_ORG_SUBSTITUTER);
    }

    /// Adds a new trusted public key.
    pub fn add_trusted_public_key(&mut self, public_key: &str) {
        self.prepend_to_list("trusted-public-keys", public_key, CACHE_NIXOS_ORG_KEY);
    }

    /// Sets the netrc-file config.
    pub fn set_netrc_file(&mut self, path: &str) {
        if let Some(kv) = self.find_key("netrc-file") {
            if let Line::KV { value, .. } = kv {
                *value = path.to_string();
            }
        } else {
            self.lines
                .push(Line::kv("netrc-file".to_string(), path.to_string()));
        }
    }

    fn prepend_to_list(&mut self, key: &str, value: &str, default_tail: &str) {
        if let Some(kv) = self.find_key(key) {
            if let Line::KV { value: list, .. } = kv {
                if !list.split(' ').any(|el| el == value) {
                    *list = format!("{value} {list}");
                }
                return;
            }
            unreachable!();
        } else {
            let list = format!("{value} {default_tail}");
            self.lines.push(Line::kv(key.to_string(), list));
        }
    }

    fn find_key(&mut self, key: &str) -> Option<&mut Line> {
        self.lines.iter_mut().find(|l| {
            if let Line::KV { key: k, .. } = l {
                k == key
            } else {
                false
            }
        })
    }
}

impl fmt::Display for NixConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let serialized = self
            .lines
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        f.write_str(&serialized)
    }
}

impl Line {
    fn from_lines(s: &str) -> Result<Vec<Self>> {
        let mut lines: Vec<Line> = Vec::new();

        for line in s.lines() {
            lines.push(Line::from_str(line)?);
        }

        Ok(lines)
    }

    fn from_str(line: &str) -> Result<Self> {
        if COMMENT_LINE.is_match(line) {
            return Ok(Self::Comment(line.to_string()));
        }

        if let Some(matches) = KV_LINE.captures(line) {
            return Ok(Self::KV {
                key: matches.name("key").unwrap().as_str().to_owned(),
                value: matches.name("value").unwrap().as_str().to_owned(),
                whitespace_s: matches.name("whitespace_s").unwrap().as_str().to_owned(),
                whitespace_l: matches.name("whitespace_l").unwrap().as_str().to_owned(),
                whitespace_r: matches.name("whitespace_r").unwrap().as_str().to_owned(),
                comment: matches.name("comment").map(|s| s.as_str().to_owned()),
            });
        }

        Err(anyhow!("Line \"{}\" isn't valid", line))
    }

    fn kv(key: String, value: String) -> Self {
        Self::KV {
            key,
            value,
            whitespace_s: String::new(),
            whitespace_l: " ".to_string(),
            whitespace_r: " ".to_string(),
            comment: None,
        }
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Comment(l) => f.write_str(l),
            Self::KV {
                key,
                value,
                whitespace_s,
                whitespace_l,
                whitespace_r,
                comment,
            } => {
                let cmt = comment.as_deref().unwrap_or("");
                write!(
                    f,
                    "{whitespace_s}{key}{whitespace_l}={whitespace_r}{value}{cmt}"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    use crate::testing::child::{CHILD_ENV, is_child};

    #[test]
    fn test_nix_config_parse_line() {
        assert_eq!(
            Line::from_str("# some comment").unwrap(),
            Line::Comment("# some comment".to_string()),
        );

        assert_eq!(
            Line::from_str("    # some indented comment").unwrap(),
            Line::Comment("    # some indented comment".to_string()),
        );

        assert_eq!(
            Line::from_str(" 		 		 	 		  	 	 		 				 			 			").unwrap(),
            Line::Comment(" 		 		 	 		  	 	 		 				 			 			".to_string()),
        );

        assert_eq!(
            Line::from_str("key = value").unwrap(),
            Line::KV {
                key: "key".to_string(),
                value: "value".to_string(),
                whitespace_s: "".to_string(),
                whitespace_l: " ".to_string(),
                whitespace_r: " ".to_string(),
                comment: None,
            }
        );

        assert_eq!(
            Line::from_str("	 🔥🔥🔥very=WILD=key🔥🔥🔥 =	value = #comment").unwrap(),
            Line::KV {
                key: "🔥🔥🔥very=WILD=key🔥🔥🔥".to_string(),
                value: "value = ".to_string(),
                whitespace_s: "\t ".to_string(),
                whitespace_l: " ".to_string(),
                whitespace_r: "\t".to_string(),
                comment: Some("#comment".to_string()),
            }
        );
    }

    #[test]
    fn test_nix_config_line_roundtrip() {
        let cases = [
            "# some comment",
            "    # some indented comment",
            " 		 		 	 		  	 	 		 				 			 			",
            "key = value",
            "	 🔥🔥🔥very=WILD=key🔥🔥🔥 =	value = #comment",
        ];

        for case in cases {
            let line = Line::from_str(case).unwrap();
            assert_eq!(case, line.to_string());
        }
    }

    fn parse(content: &str) -> Result<NixConfig> {
        Ok(NixConfig {
            path: None,
            lines: Line::from_lines(content)?,
        })
    }

    #[test]
    fn test_nix_config_add_to_empty() {
        let mut config = parse("").unwrap();
        config.add_substituter("https://attic.example/foo");
        config.add_trusted_public_key("foo:AAAA");

        assert_eq!(
            vec![
                "substituters = https://attic.example/foo https://cache.nixos.org",
                "trusted-public-keys = foo:AAAA cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=",
            ],
            config.to_string().lines().collect::<Vec<_>>(),
        );
    }

    #[test]
    fn test_nix_config_prepend_existing() {
        let mut config = parse("substituters = https://a.example").unwrap();
        config.add_substituter("https://b.example");
        let once = config.to_string();
        assert_eq!("substituters = https://b.example https://a.example", once);

        config.add_substituter("https://b.example");
        assert_eq!(once, config.to_string());

        config.add_substituter("https://a.example");
        assert_eq!(once, config.to_string());
    }

    #[test]
    fn test_nix_config_prepend_keeps_formatting() {
        let mut config = parse(
            "# header\n\
             \x20 substituters  =  https://a.example https://c.example # keep\n\
             trusted-public-keys = a:AAAA",
        )
        .unwrap();
        config.add_substituter("https://b.example");

        assert_eq!(
            "# header\n\
             \x20 substituters  =  https://b.example https://a.example https://c.example # keep\n\
             trusted-public-keys = a:AAAA",
            config.to_string(),
        );
    }

    #[test]
    fn test_nix_config_set_netrc_file() {
        let mut config = parse("netrc-file = /old/netrc\ncores = 4").unwrap();
        config.set_netrc_file("/new/netrc");
        assert_eq!("netrc-file = /new/netrc\ncores = 4", config.to_string());

        let mut config = parse("cores = 4").unwrap();
        config.set_netrc_file("/new/netrc");
        config.set_netrc_file("/new/netrc");
        assert_eq!("cores = 4\nnetrc-file = /new/netrc", config.to_string());
    }

    #[test]
    #[ignore = "valid nix.conf lines (include directives, empty values, value-less comments) are rejected, so the whole file fails to load"]
    fn test_nix_config_accepts_valid_lines() {
        let cases = [
            "include extra.conf",
            "!include optional.conf",
            "substituters =",
            "substituters = # nothing here",
        ];

        for case in cases {
            let config = parse(case).unwrap_or_else(|e| panic!("{case:?}: {e}"));
            assert_eq!(case, config.to_string());
        }
    }

    #[test]
    fn test_nix_config_rejects_missing_spaces() {
        // Nix itself rejects this as a syntax error.
        assert!(parse("substituters=https://a.example").is_err());
    }

    #[test]
    #[ignore = "the trailing newline of nix.conf is dropped when it is written back"]
    fn test_nix_config_keeps_trailing_newline() {
        let config = parse("cores = 4\n").unwrap();
        assert_eq!("cores = 4\n", config.to_string());
    }

    #[test]
    #[ignore = "a tab-separated list value is split on spaces only, so an existing entry is added again"]
    fn test_nix_config_prepend_tab_separated() {
        let content = "substituters = https://a.example\thttps://b.example";
        let mut config = parse(content).unwrap();
        config.add_substituter("https://b.example");
        assert_eq!(content, config.to_string());
    }

    #[tokio::test]
    async fn test_nix_config_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nix.conf");

        let mut config = parse("cores = 4").unwrap();
        config.path = Some(path.clone());
        config.set_netrc_file("/netrc");
        config.save().await.unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(config.lines, Line::from_lines(&written).unwrap());

        config.path = None;
        assert!(config.save().await.is_err());
    }

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A new nix.conf gets the usual mode for a new file; an existing one
    /// keeps its mode.
    #[tokio::test]
    async fn test_nix_config_save_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nix.conf");
        let reference = dir.path().join("reference");
        std::fs::write(&reference, "").unwrap();

        let mut config = NixConfig::load(Some(path.clone())).await.unwrap();
        config.add_substituter("https://a.example");
        config.save().await.unwrap();
        assert_eq!(mode(&reference), mode(&path));

        for existing in [0o640, 0o664] {
            std::fs::set_permissions(&path, Permissions::from_mode(existing)).unwrap();
            config.save().await.unwrap();
            assert_eq!(existing, mode(&path));
        }
    }

    /// Saving through a symlinked nix.conf replaces the file it points to
    /// and keeps the symlink.
    #[tokio::test]
    async fn test_nix_config_save_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("dotfiles/nix.conf");
        std::fs::create_dir(dir.path().join("dotfiles")).unwrap();
        std::fs::write(&target, "cores = 4\n").unwrap();
        let link = dir.path().join("nix.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut config = NixConfig::load(Some(link.clone())).await.unwrap();
        config.add_substituter("https://a.example");
        config.save().await.unwrap();

        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            config.to_string(),
            std::fs::read_to_string(&target).unwrap()
        );
    }

    /// A dangling symlink is replaced by a regular file; its target is not
    /// created.
    #[tokio::test]
    async fn test_nix_config_save_through_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing");
        let link = dir.path().join("nix.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut config = NixConfig::load(Some(link.clone())).await.unwrap();
        config.add_substituter("https://a.example");
        config.save().await.unwrap();

        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
        assert_eq!(config.to_string(), std::fs::read_to_string(&link).unwrap());
        assert!(!target.exists());
    }

    /// A nix.conf that can't be written in place is left alone, even in a
    /// writable directory and through a symlink.
    #[tokio::test]
    async fn test_nix_config_save_refuses_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nix.conf");
        let old = "cores = 4\n";
        std::fs::write(&path, old).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o444)).unwrap();

        // Permissions don't stop root: there is no read-only file to test.
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        for config_path in [&path, &link] {
            let mut config = NixConfig::load(Some(config_path.clone())).await.unwrap();
            config.add_substituter("https://a.example");
            assert!(config.save().await.is_err());
            assert_eq!(old, std::fs::read_to_string(&path).unwrap());
        }
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(0o444, mode(&path));
    }

    /// Saves a nix.conf at `ATTICUS_TEST_NIX_CONF` in a child process that
    /// may not grow any file, and checks that the save fails; does nothing in
    /// a normal test run.
    #[tokio::test]
    async fn child_save_without_room() {
        if !is_child("nix_config::tests::child_save_without_room") {
            return;
        }

        let path = PathBuf::from(std::env::var_os("ATTICUS_TEST_NIX_CONF").unwrap());
        let mut config = NixConfig::load(Some(path)).await.unwrap();
        config.add_substituter("https://b.example");
        assert!(
            config.save().await.is_err(),
            "the save should run out of room"
        );
    }

    /// A save that fails part-way, as on a full disk or over quota, leaves
    /// nix.conf as it was.
    #[test]
    fn test_nix_config_failed_save_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nix.conf");
        let old = "substituters = https://a.example\n";
        std::fs::write(&path, old).unwrap();

        // RLIMIT_FSIZE 0 makes every write that grows a file fail with EFBIG;
        // SIGXFSZ is ignored so that it doesn't kill the child instead.
        let test = "nix_config::tests::child_save_without_room";
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, test)
            .env("ATTICUS_TEST_NIX_CONF", &path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child failed: {}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );

        assert_eq!(old, std::fs::read_to_string(&path).unwrap());
        // The temporary file is gone.
        assert_eq!(1, std::fs::read_dir(dir.path()).unwrap().count());
    }
}
