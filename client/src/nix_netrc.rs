//! Nix netrc files.
//!
//! We automatically edit the user's `netrc` to add cache server
//! tokens.
//!
//! This is a very naive implementation. The whole thing should be
//! refactored to be cleaner and operate on streams.

use std::collections::HashMap;
use std::fmt;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use xdg::BaseDirectories;

use crate::config::Redacted;

/// The permission the configuration file should have.
const FILE_MODE: u32 = 0o600;

#[derive(Debug)]
pub struct NixNetrc {
    /// Path to write the modified netrc back to.
    path: Option<PathBuf>,

    /// Machines in the netrc file.
    machines: HashMap<String, Machine>,
}

/// A machine entry. Its `Debug` output redacts the password.
#[derive(PartialEq, Eq)]
struct Machine {
    /// A password.
    password: Option<String>,

    /// Any other tokens that we must preserve.
    ///
    /// We output in pairs when reserializing. Curl allows the key
    /// and value to be on different lines, but who knows about other
    /// implementations?
    other: Vec<String>,
}

impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Machine")
            .field("password", &self.password.as_ref().map(|_| Redacted))
            .field("other", &self.other)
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
        let machines = match &path {
            Some(path) if path.exists() => {
                let content = fs::read_to_string(path).await?;
                parse_machines(&content)?
            }
            _ => HashMap::new(),
        };

        Ok(Self { path, machines })
    }

    /// Returns the path to the netrc file.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Saves the modified configuration file.
    pub async fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let mut content = String::new();
            serialize_machines(&mut content, &self.machines)?;

            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).await?;
            }

            // This isn't atomic, so some other process might chmod it
            // to something else before we write. We don't handle this case.
            if path.exists() {
                let permissions = Permissions::from_mode(FILE_MODE);
                fs::set_permissions(path, permissions).await?;
            }

            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(FILE_MODE)
                .open(path)
                .await?;

            file.write_all(content.as_bytes()).await?;
            // A tokio File completes writes in the background; without this
            // the write may still be pending when the file is dropped.
            file.flush().await?;
            Ok(())
        } else {
            Err(anyhow!("Don't know how to save the netrc"))
        }
    }

    /// Adds a token as a password.
    pub fn add_token(&mut self, machine: String, token: String) {
        if let Some(m) = self.machines.get_mut(&machine) {
            m.password = Some(token);
        } else {
            self.machines.insert(
                machine,
                Machine {
                    password: Some(token),
                    other: Vec::new(),
                },
            );
        }
    }
}

fn parse_machines(netrc: &str) -> Result<HashMap<String, Machine>> {
    let mut machines = HashMap::new();
    let mut cur_machine = None;

    let mut cur;
    let mut remaining = netrc;
    while !remaining.is_empty() {
        (cur, remaining) = get_next_token(remaining);

        match cur {
            "" => {
                break;
            }
            "default" => {
                if let Some((name, machine)) = cur_machine {
                    machines.insert(name, machine);
                }

                cur_machine = Some((
                    "".to_string(),
                    Machine {
                        password: None,
                        other: Vec::new(),
                    },
                ));
            }
            "machine" => {
                let (m_name, m_remaining) = get_next_token(remaining);
                remaining = m_remaining;

                if let Some((name, machine)) = cur_machine {
                    machines.insert(name, machine);
                }

                cur_machine = Some((
                    m_name.to_string(),
                    Machine {
                        password: None,
                        other: Vec::new(),
                    },
                ));
            }
            "password" => {
                let (m_password, m_remaining) = get_next_token(remaining);
                remaining = m_remaining;

                if let Some((_, machine)) = &mut cur_machine {
                    machine.password = Some(m_password.to_string());
                } else {
                    return Err(anyhow!("Password field outside a machine block"));
                }
            }
            tok => {
                if let Some((_, machine)) = &mut cur_machine {
                    machine.other.push(tok.to_string());
                } else {
                    return Err(anyhow!("Unknown token {} outside a machine block", tok));
                }
            }
        }
    }

    if let Some((name, machine)) = cur_machine {
        machines.insert(name, machine);
    }

    Ok(machines)
}

fn serialize_machines(w: &mut impl fmt::Write, machines: &HashMap<String, Machine>) -> Result<()> {
    for (name, machine) in machines.iter() {
        if name.is_empty() {
            writeln!(w, "default")?;
        } else {
            writeln!(w, "machine {}", name)?;
        }

        if let Some(password) = &machine.password {
            writeln!(w, "password {}", password)?;
        }

        for chunk in machine.other.chunks(2) {
            writeln!(w, "{}", chunk.join(" "))?;
        }
    }

    Ok(())
}

fn get_next_token(s: &str) -> (&str, &str) {
    let s = strip_leading_whitespace(s);
    if let Some(idx) = s.find(['\n', ' ', '\t']) {
        (&s[..idx], strip_leading_whitespace(&s[idx + 1..]))
    } else {
        (s, "")
    }
}

fn strip_leading_whitespace(s: &str) -> &str {
    if let Some(idx) = s.find(|c| c != '\n' && c != ' ' && c != '\t') {
        &s[idx..]
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_redacts_password() {
        let machines = parse_machines(
            "machine cache.example login atticus password NetrcT0kenRw5Lp\nmachine bare.example\n",
        )
        .unwrap();

        let debug = format!("{machines:?}");
        assert!(!debug.contains("NetrcT0kenRw5Lp"), "{debug}");
        assert!(debug.contains("password: Some(<redacted>)"), "{debug}");
        assert!(debug.contains("password: None"), "{debug}");
        assert!(debug.contains(r#"["login", "atticus"]"#), "{debug}");
    }

    #[test]
    fn test_netrc_strip() {
        assert_eq!("", strip_leading_whitespace("   "));
        assert_eq!("a", strip_leading_whitespace("   a"));
        assert_eq!("abc", strip_leading_whitespace("   \t\t\n\nabc"));
        assert_eq!("abc", strip_leading_whitespace("abc"));
    }

    #[test]
    fn test_netrc_tokenization() {
        assert_eq!(("", ""), get_next_token(""));
        assert_eq!(("", ""), get_next_token(" "));
        assert_eq!(("", ""), get_next_token("\n"));
        assert_eq!(("", ""), get_next_token("\t"));

        assert_eq!(("a", ""), get_next_token("a "));
        assert_eq!(("a", ""), get_next_token(" a"));
        assert_eq!(("a", ""), get_next_token("  a "));

        assert_eq!(("abc", ""), get_next_token("abc"));

        assert_eq!(("a", "b"), get_next_token("a b"));
        assert_eq!(("a", "b c"), get_next_token("a b c"));
        assert_eq!(("a", "b\nc"), get_next_token("a\nb\nc"));
        assert_eq!(("a", "b\nc"), get_next_token("a\tb\nc"));

        assert_eq!(("a", "b c"), get_next_token("a       b c"));
        assert_eq!(("a", "b\nc"), get_next_token("a\n\n\nb\nc"));
        assert_eq!(("a", "b\nc"), get_next_token("a\n\t\nb\nc"));
    }

    #[test]
    fn test_netrc_parse() {
        let machines = parse_machines(
            "default password hunter2 machine localhost login login password 114514",
        )
        .unwrap();
        eprintln!("{:#?}", machines);

        assert_eq!(Some("114514".to_string()), machines["localhost"].password);

        let mut serialized = String::new();
        serialize_machines(&mut serialized, &machines).unwrap();
        eprintln!("{}", serialized);

        let reparse = parse_machines(&serialized).unwrap();
        assert_eq!(machines, reparse);
    }

    #[tokio::test]
    async fn test_netrc_save_contents() {
        let path = std::env::temp_dir().join(format!(
            "attic-test-netrc-save-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));

        let mut netrc = NixNetrc {
            path: Some(path.clone()),
            machines: HashMap::new(),
        };

        // The write must be complete when save() returns; repeat so an
        // incomplete write shows up reliably.
        let mut results = Vec::new();
        for i in 0..20 {
            netrc.add_token("a.example".to_string(), format!("token{i}"));
            netrc.save().await.unwrap();
            let written = std::fs::read_to_string(&path).unwrap();
            results.push((netrc.machines["a.example"].password.clone(), written));
        }
        std::fs::remove_file(&path).unwrap();

        for (expected, written) in results {
            let machines = parse_machines(&written).unwrap();
            assert_eq!(1, machines.len(), "{written:?}");
            assert_eq!(expected, machines["a.example"].password);
        }
    }

    fn serialize(machines: &HashMap<String, Machine>) -> String {
        let mut out = String::new();
        serialize_machines(&mut out, machines).unwrap();
        out
    }

    #[test]
    fn test_netrc_add_token() {
        let mut netrc = NixNetrc {
            path: None,
            machines: parse_machines("machine a.example login alice password old\n").unwrap(),
        };

        netrc.add_token("a.example".to_string(), "new".to_string());
        assert_eq!(
            "machine a.example\npassword new\nlogin alice\n",
            serialize(&netrc.machines),
        );

        netrc.add_token("b.example".to_string(), "tok".to_string());
        assert_eq!(2, netrc.machines.len());
        assert_eq!(Some("tok"), netrc.machines["b.example"].password.as_deref());
        assert!(netrc.machines["b.example"].other.is_empty());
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
    #[ignore = "a comment line before the first machine is rejected as an unknown token"]
    fn test_netrc_parse_leading_comment() {
        let machines = parse_machines("# my credentials\nmachine a.example password p\n").unwrap();
        assert_eq!(Some("p"), machines["a.example"].password.as_deref());
    }

    #[test]
    #[ignore = "comment words inside a machine block are kept as tokens and written back as non-comment lines"]
    fn test_netrc_comment_in_block() {
        let machines =
            parse_machines("machine a.example password p\n# alpha beta gamma\n").unwrap();
        let out = serialize(&machines);

        for line in out.lines() {
            if ["alpha", "beta", "gamma"].iter().any(|w| line.contains(w)) {
                assert!(
                    line.starts_with('#'),
                    "comment text outside a comment: {out:?}"
                );
            }
        }
    }

    #[test]
    #[ignore = "a trailing `machine` keyword without a name is written back as `default`, which matches every host"]
    fn test_netrc_trailing_bare_machine() {
        let machines = parse_machines("machine a.example password p\nmachine\n").unwrap();
        let out = serialize(&machines);
        assert!(!out.contains("default"), "{out:?}");
    }

    #[test]
    #[ignore = "`default` can be written before `machine` entries, where it shadows them"]
    fn test_netrc_default_last() {
        // Machines live in a HashMap whose iteration order is randomised per
        // instance; repeat so an order-dependent writer is caught reliably.
        for _ in 0..20 {
            let machines = parse_machines(
                "machine a.example password a\nmachine b.example password b\ndefault password d\n",
            )
            .unwrap();
            let out = serialize(&machines);
            assert!(out.ends_with("default\npassword d\n"), "{out:?}");
        }
    }

    #[test]
    #[ignore = "`macdef` bodies are tokenized like credentials and lose their terminating blank line"]
    fn test_netrc_macdef() {
        let machines = parse_machines(
            "machine a.example password p macdef init\ncd /pub\npassword leak\n\nmachine b.example password q\n",
        )
        .unwrap();
        assert_eq!(Some("p"), machines["a.example"].password.as_deref());

        let out = serialize(&machines);
        assert!(
            out.contains("macdef init\ncd /pub\npassword leak\n\n"),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn test_netrc_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");

        let mut netrc = NixNetrc {
            path: Some(path.clone()),
            machines: HashMap::new(),
        };
        netrc.add_token("a.example".to_string(), "tok".to_string());
        netrc.save().await.unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(FILE_MODE, mode);
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(netrc.machines, parse_machines(&written).unwrap());

        std::fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        netrc.add_token("b.example".to_string(), "tok2".to_string());
        netrc.save().await.unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(FILE_MODE, mode);
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(netrc.machines, parse_machines(&written).unwrap());

        netrc.path = None;
        assert!(netrc.save().await.is_err());
    }
}
