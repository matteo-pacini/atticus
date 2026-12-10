use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];
const K3: [u8; 32] = [3; 32];

/// Kids of `K1` and `K2`, as pinned in the keyring tests.
const KID_1: &str = "a788d270";
const KID_2: &str = "99d12414";

/// A temporary directory, removed with its contents on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "atticus-kek-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Writes `contents` to `name` in this directory and returns its path.
    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    /// Writes the base64 of `key`, with a trailing newline, to `name`.
    fn write_key(&self, name: &str, key: [u8; 32]) -> PathBuf {
        self.write(name, &format!("{}\n", b64(key)))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn b64(key: impl AsRef<[u8]>) -> String {
    STANDARD.encode(key)
}

/// An environment of `vars` only.
fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let vars: HashMap<String, OsString> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), OsString::from(v)))
        .collect();
    move |key| vars.get(key).cloned()
}

fn kids(keyring: &CacheKeyring) -> (Option<&str>, Vec<&str>) {
    (
        keyring.current.as_ref().map(|k| k.id.as_str()),
        keyring.previous.iter().map(|k| k.id.as_str()).collect(),
    )
}

fn load_ok(config: &CacheKeyEncryptionConfig, vars: &[(&str, &str)]) -> CacheKeyring {
    CacheKeyring::load(config, env(vars))
        .unwrap()
        .expect("no keyring")
}

fn load_err(config: &CacheKeyEncryptionConfig, vars: &[(&str, &str)]) -> LoadError {
    match CacheKeyring::load(config, env(vars)) {
        Ok(keyring) => panic!("loaded {keyring:?}"),
        Err(e) => e,
    }
}

#[test]
fn test_parse_kek() {
    let encoded = b64(K1);

    for accepted in [
        encoded.clone(),
        format!("{encoded}\n"),
        format!("  {encoded} \r\n"),
        format!("\t{encoded}\n\n"),
    ] {
        assert_eq!(*parse_kek(&accepted).unwrap(), K1, "{accepted:?}");
    }

    for rejected in [
        String::new(),
        "\n".to_string(),
        b64([1; 31]),
        b64([1; 33]),
        b64([1; 64]),
        b64([1; 16]),
        "not base64!".to_string(),
        encoded.trim_end_matches('=').to_string(),
        encoded.replace('A', "-"),
        format!("{} {}", &encoded[..20], &encoded[20..]),
        hex::encode(K1),
    ] {
        assert!(parse_kek(&rejected).is_none(), "{rejected:?}");
    }
}

#[test]
fn test_no_kek() {
    let config = CacheKeyEncryptionConfig::default();
    let dir = TempDir::new();
    dir.write("unrelated", "x");
    let dir_str = dir.0.to_str().unwrap();

    assert!(CacheKeyring::load(&config, env(&[])).unwrap().is_none());
    assert!(
        CacheKeyring::load(&config, env(&[(ENV_CREDENTIALS_DIRECTORY, dir_str)]))
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_empty_env_counts_as_unset() {
    let config = CacheKeyEncryptionConfig {
        kek_base64: Some(Zeroizing::new(K1)),
        ..Default::default()
    };
    let vars = [
        (ENV_CACHE_KEK_BASE64, ""),
        (ENV_CACHE_KEK_FILE, ""),
        (ENV_CREDENTIALS_DIRECTORY, ""),
    ];

    assert_eq!(kids(&load_ok(&config, &vars)), (Some(KID_1), vec![]));
    assert!(
        CacheKeyring::load(&CacheKeyEncryptionConfig::default(), env(&vars))
            .unwrap()
            .is_none()
    );
}

/// The five sources of the current key, each set to `K1`.
struct CurrentSources {
    _dir: TempDir,
    creds: TempDir,
    file: PathBuf,
    encoded: String,
}

impl CurrentSources {
    fn new() -> Self {
        let dir = TempDir::new();
        let creds = TempDir::new();
        let file = dir.write_key("kek", K1);
        creds.write_key(CREDENTIAL_CURRENT, K1);
        Self {
            _dir: dir,
            creds,
            file,
            encoded: b64(K1),
        }
    }

    /// Returns the configuration and environment that set exactly the
    /// sources numbered in `which`, with the origin each one has in errors.
    fn set(&self, which: &[usize]) -> (CacheKeyEncryptionConfig, Vec<(&str, &str)>, Vec<String>) {
        let mut config = CacheKeyEncryptionConfig::default();
        let mut vars = Vec::new();
        let mut origins = Vec::new();
        for &i in which {
            match i {
                0 => {
                    config.kek_file = Some(self.file.clone());
                    origins.push("cache-key-encryption.kek-file".to_string());
                }
                1 => {
                    config.kek_base64 = Some(Zeroizing::new(K1));
                    origins.push("cache-key-encryption.kek-base64".to_string());
                }
                2 => {
                    vars.push((ENV_CACHE_KEK_BASE64, self.encoded.as_str()));
                    origins.push(ENV_CACHE_KEK_BASE64.to_string());
                }
                3 => {
                    vars.push((ENV_CACHE_KEK_FILE, self.file.to_str().unwrap()));
                    origins.push(ENV_CACHE_KEK_FILE.to_string());
                }
                4 => {
                    vars.push((ENV_CREDENTIALS_DIRECTORY, self.creds.0.to_str().unwrap()));
                    origins.push(format!(
                        "credential {}",
                        self.creds.0.join(CREDENTIAL_CURRENT).display()
                    ));
                }
                _ => unreachable!(),
            }
        }
        (config, vars, origins)
    }
}

#[test]
fn test_each_current_source() {
    let sources = CurrentSources::new();

    for i in 0..5 {
        let (config, vars, _) = sources.set(&[i]);
        assert_eq!(
            kids(&load_ok(&config, &vars)),
            (Some(KID_1), vec![]),
            "source {i}"
        );
    }
}

#[test]
fn test_two_current_sources_are_an_error() {
    let sources = CurrentSources::new();

    for i in 0..5 {
        for j in i + 1..5 {
            let (config, vars, origins) = sources.set(&[i, j]);
            let message = load_err(&config, &vars).to_string();
            assert!(
                message.starts_with("More than one source sets the current"),
                "{i},{j}: {message}"
            );
            for origin in &origins {
                assert!(message.contains(origin), "{i},{j}: {origin} in {message}");
            }
        }
    }
}

#[test]
fn test_two_previous_sources_are_an_error() {
    let dir = TempDir::new();
    let creds = TempDir::new();
    let config = CacheKeyEncryptionConfig {
        previous_kek_files: vec![dir.write_key("old", K2)],
        ..Default::default()
    };
    creds.write_key(&format!("{CREDENTIAL_PREVIOUS_PREFIX}0"), K3);

    let message = load_err(
        &config,
        &[(ENV_CREDENTIALS_DIRECTORY, creds.0.to_str().unwrap())],
    )
    .to_string();
    assert!(
        message.starts_with("More than one source sets the previous"),
        "{message}"
    );
    assert!(message.contains("cache-key-encryption.previous-kek-files"));
    assert!(message.contains(CREDENTIAL_PREVIOUS_PREFIX));
}

#[test]
fn test_current_and_previous_from_different_sources() {
    let dir = TempDir::new();
    let creds = TempDir::new();
    let previous_file = dir.write_key("old", K2);
    let current_file = dir.write_key("new", K1);
    let creds_str = creds.0.to_str().unwrap();
    let k1 = b64(K1);

    let config_previous = CacheKeyEncryptionConfig {
        previous_kek_files: vec![previous_file.clone()],
        ..Default::default()
    };

    // Current from the environment, previous from the configuration.
    let keyring = load_ok(&config_previous, &[(ENV_CACHE_KEK_BASE64, &k1)]);
    assert_eq!(kids(&keyring), (Some(KID_1), vec![KID_2]));

    let keyring = load_ok(
        &config_previous,
        &[(ENV_CACHE_KEK_FILE, current_file.to_str().unwrap())],
    );
    assert_eq!(kids(&keyring), (Some(KID_1), vec![KID_2]));

    // A table with only previous-kek-files, and the current key as a credential.
    creds.write_key(CREDENTIAL_CURRENT, K1);
    let keyring = load_ok(&config_previous, &[(ENV_CREDENTIALS_DIRECTORY, creds_str)]);
    assert_eq!(kids(&keyring), (Some(KID_1), vec![KID_2]));
    fs::remove_file(creds.0.join(CREDENTIAL_CURRENT)).unwrap();

    // Current from the configuration, previous from credentials.
    creds.write_key(&format!("{CREDENTIAL_PREVIOUS_PREFIX}b"), K3);
    creds.write_key(&format!("{CREDENTIAL_PREVIOUS_PREFIX}a"), K2);
    let config_current = CacheKeyEncryptionConfig {
        kek_file: Some(current_file),
        ..Default::default()
    };
    let keyring = load_ok(&config_current, &[(ENV_CREDENTIALS_DIRECTORY, creds_str)]);
    let k3 = CacheKeyring::from_keys(Some(K3), &[]).unwrap();
    let kid_3 = kids(&k3).0.unwrap();
    assert_eq!(kids(&keyring), (Some(KID_1), vec![KID_2, kid_3]));

    // Current from the environment, previous from credentials.
    let keyring = load_ok(
        &CacheKeyEncryptionConfig::default(),
        &[
            (ENV_CACHE_KEK_BASE64, &k1),
            (ENV_CREDENTIALS_DIRECTORY, creds_str),
        ],
    );
    assert_eq!(kids(&keyring), (Some(KID_1), vec![KID_2, kid_3]));
}

#[test]
fn test_decrypt_only() {
    let dir = TempDir::new();
    let creds = TempDir::new();
    creds.write_key(&format!("{CREDENTIAL_PREVIOUS_PREFIX}0"), K2);

    let config = CacheKeyEncryptionConfig {
        previous_kek_files: vec![dir.write_key("old1", K1), dir.write_key("old2", K2)],
        ..Default::default()
    };
    let keyring = load_ok(&config, &[]);
    assert_eq!(kids(&keyring), (None, vec![KID_1, KID_2]));

    let keyring = load_ok(
        &CacheKeyEncryptionConfig::default(),
        &[(ENV_CREDENTIALS_DIRECTORY, creds.0.to_str().unwrap())],
    );
    assert_eq!(kids(&keyring), (None, vec![KID_2]));

    let keypair = attic::signing::NixKeypair::generate("test-key").unwrap();
    let stored = CacheKeyring::seal_for_storage(Some(&keyring), "cache", &keypair).unwrap();
    assert_eq!(*stored, keypair.export_keypair());
}

#[test]
fn test_require_encrypted() {
    let dir = TempDir::new();
    let require = |previous_kek_files| CacheKeyEncryptionConfig {
        previous_kek_files,
        require_encrypted: true,
        ..Default::default()
    };

    for config in [require(vec![]), require(vec![dir.write_key("old", K2)])] {
        assert!(matches!(
            load_err(&config, &[]),
            LoadError::RequireEncryptedWithoutCurrent
        ));
    }

    let k1 = b64(K1);
    let keyring = load_ok(&require(vec![]), &[(ENV_CACHE_KEK_BASE64, &k1)]);
    assert_eq!(kids(&keyring), (Some(KID_1), vec![]));
}

#[test]
fn test_invalid_keys() {
    let dir = TempDir::new();
    let creds = TempDir::new();
    let secret = b64([7; 31]);
    let bad_file = dir.write("bad", &secret);
    let creds_str = creds.0.to_str().unwrap();
    creds.write(CREDENTIAL_CURRENT, &secret);

    let cases: Vec<(CacheKeyEncryptionConfig, Vec<(&str, &str)>)> = vec![
        (
            CacheKeyEncryptionConfig {
                kek_file: Some(bad_file.clone()),
                ..Default::default()
            },
            vec![],
        ),
        (
            CacheKeyEncryptionConfig {
                previous_kek_files: vec![bad_file.clone()],
                ..Default::default()
            },
            vec![],
        ),
        (
            CacheKeyEncryptionConfig::default(),
            vec![(ENV_CACHE_KEK_BASE64, secret.as_str())],
        ),
        (
            CacheKeyEncryptionConfig::default(),
            vec![(ENV_CACHE_KEK_FILE, bad_file.to_str().unwrap())],
        ),
        (
            CacheKeyEncryptionConfig::default(),
            vec![(ENV_CREDENTIALS_DIRECTORY, creds_str)],
        ),
    ];

    for (config, vars) in cases {
        let error = load_err(&config, &vars);
        let message = error.to_string();
        assert!(matches!(error, LoadError::Invalid { .. }), "{message}");
        assert!(!message.contains(&secret), "{message}");
        assert!(!format!("{error:?}").contains(&secret));
    }

    let non_utf8 = dir.0.join("binary");
    fs::write(&non_utf8, [0xff; 44]).unwrap();
    let config = CacheKeyEncryptionConfig {
        kek_file: Some(non_utf8),
        ..Default::default()
    };
    assert!(matches!(load_err(&config, &[]), LoadError::Invalid { .. }));
}

#[test]
fn test_missing_files() {
    let dir = TempDir::new();
    let missing = dir.0.join("missing");

    let error = load_err(
        &CacheKeyEncryptionConfig {
            previous_kek_files: vec![missing.clone()],
            ..Default::default()
        },
        &[],
    );
    assert!(matches!(error, LoadError::Read { .. }), "{error}");
    assert!(error.to_string().contains(missing.to_str().unwrap()));

    let error = load_err(
        &CacheKeyEncryptionConfig::default(),
        &[(ENV_CACHE_KEK_FILE, missing.to_str().unwrap())],
    );
    assert!(matches!(error, LoadError::Read { .. }), "{error}");

    let error = load_err(
        &CacheKeyEncryptionConfig::default(),
        &[(ENV_CREDENTIALS_DIRECTORY, missing.to_str().unwrap())],
    );
    assert!(matches!(error, LoadError::Read { .. }), "{error}");
}

#[test]
fn test_duplicate_keys() {
    let dir = TempDir::new();
    let config = CacheKeyEncryptionConfig {
        kek_base64: Some(Zeroizing::new(K1)),
        previous_kek_files: vec![dir.write_key("old", K1)],
        ..Default::default()
    };

    assert!(matches!(
        load_err(&config, &[]),
        LoadError::Keyring(Error::DuplicateKek { .. })
    ));
}

#[test]
fn test_non_unicode_env() {
    use std::os::unix::ffi::OsStringExt;

    let lookup =
        |key: &str| (key == ENV_CACHE_KEK_BASE64).then(|| OsString::from_vec(vec![0xff, 0xfe]));
    assert!(matches!(
        CacheKeyring::load(&CacheKeyEncryptionConfig::default(), lookup),
        Err(LoadError::NotUnicode { .. })
    ));
}
