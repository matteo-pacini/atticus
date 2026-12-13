use std::collections::HashMap;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::access::{HS256Key, RS256KeyPair, Token};

const NEW: &str = "ATTICUS_SERVER_TEST";
const OLD: &str = "ATTIC_SERVER_TEST";

fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |key| vars.get(key).cloned()
}

fn deprecated(old: &str, new: &str) -> Option<String> {
    Some(format!(
        "warning: {old} is deprecated and will be removed in a future version; use {new} instead"
    ))
}

fn ignored(old: &str, new: &str) -> Option<String> {
    Some(format!(
        "warning: ignoring {old} because {new} is set; {old} is deprecated and will be removed in a future version"
    ))
}

fn resolved(value: Option<&str>, warning: Option<String>) -> Resolved<String> {
    Resolved {
        value: value.map(str::to_string),
        warning,
    }
}

#[test]
fn test_resolve_env() {
    let resolve = |vars| resolve_env(NEW, OLD, lookup(vars));

    assert_eq!(resolve(&[(NEW, "new")]), resolved(Some("new"), None));
    assert_eq!(
        resolve(&[(OLD, "old")]),
        resolved(Some("old"), deprecated(OLD, NEW))
    );
    assert_eq!(
        resolve(&[(NEW, "new"), (OLD, "old")]),
        resolved(Some("new"), ignored(OLD, NEW))
    );
    assert_eq!(resolve(&[]), resolved(None, None));
    assert_eq!(resolve(&[(NEW, "")]), resolved(Some(""), None));
    assert_eq!(
        resolve(&[(NEW, ""), (OLD, "old")]),
        resolved(Some(""), ignored(OLD, NEW))
    );
}

#[test]
fn test_resolve_non_empty_env() {
    let resolve = |vars| resolve_non_empty_env(NEW, OLD, lookup(vars));

    assert_eq!(resolve(&[(NEW, "new")]), resolved(Some("new"), None));
    assert_eq!(
        resolve(&[(OLD, "old")]),
        resolved(Some("old"), deprecated(OLD, NEW))
    );
    assert_eq!(
        resolve(&[(NEW, "new"), (OLD, "old")]),
        resolved(Some("new"), ignored(OLD, NEW))
    );
    assert_eq!(resolve(&[]), resolved(None, None));
    assert_eq!(resolve(&[(NEW, "")]), resolved(None, None));
    assert_eq!(
        resolve(&[(NEW, ""), (OLD, "old")]),
        resolved(Some("old"), deprecated(OLD, NEW))
    );
}

#[test]
fn test_resolve_config_path() {
    let new = Path::new("/config/atticus/server.toml");
    let old = Path::new("/config/attic/server.toml");
    let resolve =
        |existing: &[&Path]| resolve_config_path(new, old, |path| existing.contains(&path));
    let path_resolved = |value: &Path, warning| Resolved {
        value: Some(value.to_owned()),
        warning,
    };
    let (new_str, old_str) = (new.to_str().unwrap(), old.to_str().unwrap());

    assert_eq!(resolve(&[new]), path_resolved(new, None));
    assert_eq!(
        resolve(&[old]),
        path_resolved(old, deprecated(old_str, new_str))
    );
    assert_eq!(
        resolve(&[new, old]),
        path_resolved(new, ignored(old_str, new_str))
    );
    assert_eq!(
        resolve(&[]),
        Resolved {
            value: None,
            warning: None
        }
    );
}

/// Set on the re-executed test binary to the name of the child test that should run for real.
const CHILD_ENV: &str = "ATTICUS_TEST_CONFIG_CHILD";

const HS256_SECRET_BASE64: &str = "dmVyeSBzZWN1cmUgc2VjcmV0";

/// A complete configuration, with `{storage}` replaced by the `[storage]` table body.
const BASE_CONFIG: &str = r#"
    [database]
    url = "sqlite::memory:"
    heartbeat = false

    [storage]
    {storage}

    [chunking]
    nar-size-threshold = 65536
    min-size = 16384
    avg-size = 65536
    max-size = 262144

    [compression]
    type = "zstd"
    level = 8

    [garbage-collection]
    interval = "12 hours"
    default-retention-period = "6 months"

    [jwt]
    token-bound-issuer = "issuer"
    token-bound-audiences = ["a", "b"]

    [jwt.signing]
    token-hs256-secret-base64 = "dmVyeSBzZWN1cmUgc2VjcmV0"
"#;

const LOCAL_STORAGE: &str = r#"
    type = "local"
    path = "/var/lib/atticus/storage"
"#;

const S3_STORAGE: &str = r#"
    type = "s3"
    region = "us-east-1"
    bucket = "bucket"
    endpoint = "http://127.0.0.1:9000"
    credentials = { access_key_id = "id", secret_access_key = "secret" }
"#;

const GCS_STORAGE: &str = r#"
    type = "gcs"
    bucket = "bucket"
    credentials-file = "/run/credentials/atticd.service/gcs.json"
    endpoint = "http://127.0.0.1"
    grpc-endpoint = "http://127.0.0.1:8888"
"#;

const AZURE_STORAGE: &str = r#"
    type = "azure"
    account = "account"
    container = "container"
    account-key-file = "/run/credentials/atticd.service/azure-account-key"
"#;

fn config_with_storage(storage: &str) -> String {
    BASE_CONFIG.replace("{storage}", storage)
}

/// Whether this process is the re-executed child for `test`.
fn is_child(test: &str) -> bool {
    env::var_os(CHILD_ENV).is_some_and(|v| v == test)
}

/// Re-executes this test binary to run only `test`, with every server environment
/// variable removed and `vars` set, and asserts that it passed.
fn run_child(test: &str, vars: &[(&str, &str)]) -> Output {
    let mut child = std::process::Command::new(env::current_exe().unwrap());
    child
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, test);
    for (key, _) in env::vars_os() {
        let key_str = key.to_string_lossy();
        if key_str.starts_with("ATTICUS_SERVER_") || key_str.starts_with("ATTIC_SERVER_") {
            child.env_remove(key);
        }
    }
    child.envs(vars.iter().copied());

    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {}\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "child did not run the test:\n{stdout}"
    );
    output
}

/// Asserts that `toml` is refused as [`load_config`] refuses it: by the parse, or then by
/// [`require_jwt_key`].
fn assert_rejected(toml: &str, expected: &str) {
    match load_config_from_str(toml).and_then(|config| require_jwt_key(&config)) {
        Ok(_) => panic!("config was accepted:\n{toml}"),
        Err(e) => {
            let message = format!("{e:#}");
            assert!(
                message.contains(expected),
                "expected {expected:?} in error: {message}"
            );
        }
    }
}

#[test]
fn test_valid_config() {
    let config = load_config_from_str(&config_with_storage(LOCAL_STORAGE)).unwrap();
    assert_eq!(config.database.url, "sqlite::memory:");
    assert!(matches!(config.storage, StorageConfig::Local(_)));
    assert_eq!(config.chunking.max_size, 262144);
    assert_eq!(config.compression.r#type, CompressionType::Zstd);
    assert_eq!(
        config.garbage_collection.interval,
        Duration::from_secs(12 * 3600)
    );
    assert_eq!(config.jwt.token_bound_issuer.as_deref(), Some("issuer"));
    assert_eq!(
        config.jwt.token_bound_audiences,
        Some(HashSet::from(["a".to_owned(), "b".to_owned()]))
    );
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));
    assert!(config.unknown_keys().is_empty());

    let config = load_config_from_str(&config_with_storage(S3_STORAGE)).unwrap();
    assert!(matches!(config.storage, StorageConfig::S3(_)));
    assert!(config.unknown_keys().is_empty());

    let config = load_config_from_str(&config_with_storage(GCS_STORAGE)).unwrap();
    assert!(matches!(config.storage, StorageConfig::Gcs(_)));
    assert!(config.unknown_keys().is_empty());

    let config = load_config_from_str(&config_with_storage(AZURE_STORAGE)).unwrap();
    assert!(matches!(config.storage, StorageConfig::Azure(_)));
    assert!(config.unknown_keys().is_empty());
}

#[test]
fn test_template_is_valid() {
    let template = include_str!("../config-template.toml")
        .replace("%database_url%", "sqlite::memory:")
        .replace("%storage_path%", "/var/lib/atticus/storage")
        .replace("%token_hs256_secret_base64%", HS256_SECRET_BASE64);

    let config = load_config_from_str(&template).unwrap();
    assert!(config.unknown_keys().is_empty());
}

#[test]
fn test_unknown_nested_keys_are_ignored() {
    let local = config_with_storage(LOCAL_STORAGE);
    let s3 = config_with_storage(S3_STORAGE);
    let gcs = config_with_storage(GCS_STORAGE);
    let azure = config_with_storage(AZURE_STORAGE);
    let cases = [
        (
            &local,
            "heartbeat = false",
            "hearbeat = true",
            "database.hearbeat",
        ),
        (&local, "type = \"local\"", "pth = \"/tmp\"", "storage.pth"),
        (
            &s3,
            "type = \"s3\"",
            "endpoint-url = \"x\"",
            "storage.endpoint-url",
        ),
        (
            &gcs,
            "type = \"gcs\"",
            "credentials_file = \"x\"",
            "storage.credentials_file",
        ),
        (
            &azure,
            "type = \"azure\"",
            "account_key_file = \"x\"",
            "storage.account_key_file",
        ),
        (
            &local,
            "min-size = 16384",
            "minimum-size = 1",
            "chunking.minimum-size",
        ),
        (&local, "level = 8", "levle = 3", "compression.levle"),
        (
            &local,
            "interval = \"12 hours\"",
            "retention-period = \"1d\"",
            "garbage-collection.retention-period",
        ),
        (
            &local,
            "token-bound-issuer = \"issuer\"",
            "token-bound-isuer = \"x\"",
            "jwt.token-bound-isuer",
        ),
    ];

    for (config, after, stray, path) in cases {
        assert!(
            config.contains(after),
            "{after:?} is not in the base config"
        );
        let config = config.replacen(after, &format!("{after}\n{stray}"), 1);
        let loaded = load_config_from_str(&config).unwrap();
        assert_eq!(loaded.unknown_keys(), [path], "{config}");
    }

    let config = s3.replacen(
        r#"secret_access_key = "secret""#,
        r#"secret_access_key = "secret", session_token = "token""#,
        1,
    );
    let loaded = load_config_from_str(&config).unwrap();
    assert_eq!(loaded.unknown_keys(), ["storage.credentials.session_token"]);
    assert!(!format!("{loaded:?}").contains(r#""token""#));
}

#[test]
fn test_unknown_key_warning_is_printed() {
    const TEST: &str = "config::tests::test_unknown_key_warning_is_printed";
    if !is_child(TEST) {
        let output = run_child(TEST, &[]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected = "warning: ignoring unknown key `chunking.minimum-size` in \
            the configuration from the environment; \
            unknown keys will be rejected in a future version\n";
        assert!(stderr.contains(expected), "{stderr}");
        assert_eq!(stderr.matches("warning:").count(), 1, "{stderr}");
        return;
    }

    let config = config_with_storage(LOCAL_STORAGE).replacen(
        "min-size = 16384",
        "min-size = 16384\nminimum-size = 1",
        1,
    );
    load_config_from_str(&config).unwrap();
}

#[test]
fn test_unknown_top_level_key_is_rejected() {
    let config = format!(
        "listne = \"[::]:8080\"\n{}",
        config_with_storage(LOCAL_STORAGE)
    );
    assert_rejected(&config, "unknown field `listne`");
}

#[test]
fn test_invalid_nested_values_are_rejected() {
    let local = config_with_storage(LOCAL_STORAGE);
    let s3 = config_with_storage(S3_STORAGE);
    let azure = config_with_storage(AZURE_STORAGE);
    let cases = [
        (
            &local,
            "heartbeat = false",
            "heartbeat = \"no\"",
            "invalid type",
        ),
        (&local, "path =", "pth =", "missing field `path`"),
        (&s3, "bucket =", "buckt =", "missing field `bucket`"),
        (
            &s3,
            "access_key_id",
            "access-key-id",
            "missing field `access_key_id`",
        ),
        (
            &azure,
            "account-key-file =",
            "client-secret-file = \"s\"\n    account-key-file =",
            "only one of `account-key-file`, `client-secret-file` and `federated-token-file` may be set",
        ),
        (
            &local,
            "min-size = 16384",
            "minimum-size = 16384",
            "missing field `min-size`",
        ),
        (&local, "level = 8", "level = \"high\"", "invalid type"),
        (
            &local,
            "type = \"zstd\"",
            "type = \"lz4\"",
            "unknown variant `lz4`",
        ),
        (
            &local,
            "interval = \"12 hours\"",
            "interval = \"often\"",
            "often",
        ),
        (
            &local,
            "token-bound-issuer = \"issuer\"",
            "token-bound-issuer = 1",
            "invalid type",
        ),
        (
            &local,
            "token-hs256-secret-base64 =",
            "token-hs256-secret =",
            "unknown field `token-hs256-secret`",
        ),
    ];

    for (config, from, to, expected) in cases {
        assert!(config.contains(from), "{from:?} is not in the base config");
        assert_rejected(&config.replacen(from, to, 1), expected);
    }
}

#[test]
fn test_missing_jwt_signing_is_an_error() {
    const TEST: &str = "config::tests::test_missing_jwt_signing_is_an_error";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let config = config_with_storage(LOCAL_STORAGE);
    let (without_signing, _) = config.split_once("[jwt.signing]").unwrap();
    assert_rejected(without_signing, "[jwt.signing]");

    let (without_jwt, _) = config.split_once("[jwt]").unwrap();
    assert_rejected(without_jwt, "[jwt.signing]");
}

#[test]
fn test_missing_database_url_is_an_error() {
    const TEST: &str = "config::tests::test_missing_database_url_is_an_error";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let config = config_with_storage(LOCAL_STORAGE).replace(r#"url = "sqlite::memory:""#, "");
    assert_rejected(&config, "database.url");
}

#[test]
fn test_jwt_signing_and_database_url_from_env() {
    const TEST: &str = "config::tests::test_jwt_signing_and_database_url_from_env";
    if !is_child(TEST) {
        run_child(
            TEST,
            &[
                (ENV_DATABASE_URL, "sqlite://from-env"),
                (ENV_TOKEN_HS256_SECRET_BASE64, HS256_SECRET_BASE64),
            ],
        );
        return;
    }

    let config = config_with_storage(LOCAL_STORAGE).replace(r#"url = "sqlite::memory:""#, "");
    let (without_jwt, _) = config.split_once("[jwt]").unwrap();
    let config = load_config_from_str(without_jwt).unwrap();
    assert_eq!(config.database.url, "sqlite://from-env");
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));

    let config = config_with_storage(LOCAL_STORAGE);
    let (without_signing, _) = config.split_once("[jwt.signing]").unwrap();
    let config = load_config_from_str(without_signing).unwrap();
    assert_eq!(config.jwt.token_bound_issuer.as_deref(), Some("issuer"));
}

#[test]
fn test_deprecated_env_names_are_used() {
    const TEST: &str = "config::tests::test_deprecated_env_names_are_used";
    if !is_child(TEST) {
        run_child(
            TEST,
            &[
                (ENV_DATABASE_URL_DEPRECATED, "sqlite://from-deprecated-env"),
                (
                    ENV_TOKEN_HS256_SECRET_BASE64_DEPRECATED,
                    HS256_SECRET_BASE64,
                ),
            ],
        );
        return;
    }

    let config = config_with_storage(LOCAL_STORAGE).replace(r#"url = "sqlite::memory:""#, "");
    let (without_jwt, _) = config.split_once("[jwt]").unwrap();
    let config = load_config_from_str(without_jwt).unwrap();
    assert_eq!(config.database.url, "sqlite://from-deprecated-env");
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));
}

#[test]
fn test_endpoints_end_with_slash() {
    let config = config_with_storage(LOCAL_STORAGE);
    let load = |api: &str, substituter: &str| {
        let toml =
            format!("api-endpoint = \"{api}\"\nsubstituter-endpoint = \"{substituter}\"\n{config}");
        let config = load_config_from_str(&toml).unwrap();
        (
            config.api_endpoint.unwrap(),
            config.substituter_endpoint.unwrap(),
        )
    };

    assert_eq!(
        load("https://host/prefix", "https://cdn.test"),
        (
            "https://host/prefix/".to_owned(),
            "https://cdn.test/".to_owned()
        )
    );
    assert_eq!(
        load("https://host/prefix/", "https://cdn.test/"),
        (
            "https://host/prefix/".to_owned(),
            "https://cdn.test/".to_owned()
        )
    );

    let config = load_config_from_str(&config).unwrap();
    assert_eq!(config.api_endpoint, None);
    assert_eq!(config.substituter_endpoint, None);
}

const RS256_PRIVATE_KEY_PEM: &str = include_str!("testdata/rs256-private.pem");
const RS256_PUBLIC_KEY_PEM: &str = include_str!("testdata/rs256-public.pem");

/// A temporary directory, removed with its contents on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "atticus-config-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn path_str(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base64(s: &str) -> String {
    BASE64_STANDARD.encode(s)
}

/// The base configuration without its `[jwt]` table (and so without `[jwt.signing]`).
fn config_without_jwt() -> String {
    let config = config_with_storage(LOCAL_STORAGE);
    config.split_once("[jwt]").unwrap().0.to_string()
}

/// The base configuration with `[jwt.signing]` replaced by `signing`.
fn config_with_signing(signing: &str) -> String {
    format!("{}[jwt.signing]\n{signing}\n", config_without_jwt())
}

/// The base configuration with `url` as `database.url`.
fn config_with_database_url(url: &str) -> String {
    config_with_storage(LOCAL_STORAGE).replace("sqlite::memory:", url)
}

/// Writes `contents` to `dir/name`, creating `dir`, and returns the path.
fn write_file(dir: &Path, name: &str, contents: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn test_defaults() {
    let config = load_config_from_str(
        r#"
        [database]
        url = "sqlite::memory:"

        [storage]
        type = "local"
        path = "/var/lib/atticus/storage"

        [chunking]
        nar-size-threshold = 65536
        min-size = 16384
        avg-size = 65536
        max-size = 262144

        [jwt.signing]
        token-hs256-secret-base64 = "dmVyeSBzZWN1cmUgc2VjcmV0"
        "#,
    )
    .unwrap();

    assert_eq!(config.listen, "[::]:8080".parse().unwrap());
    assert!(config.allowed_hosts.is_empty());
    assert_eq!(config.api_endpoint, None);
    assert_eq!(config.substituter_endpoint, None);
    assert!(!config.soft_delete_caches);
    assert!(config.require_proof_of_possession);
    assert_eq!(config.max_nar_info_size, 1024 * 1024);
    assert!(!config.database.heartbeat);
    assert_eq!(config.compression.r#type, CompressionType::Zstd);
    assert!(matches!(
        config.compression.level(),
        CompressionLevel::Precise(8)
    ));
    assert_eq!(
        config.garbage_collection.interval,
        Duration::from_secs(12 * 3600)
    );
    assert_eq!(
        config.garbage_collection.default_retention_period,
        Duration::ZERO
    );
    assert_eq!(config.jwt.token_bound_issuer, None);
    assert_eq!(config.jwt.token_bound_audiences, None);
}

#[test]
fn test_rs256_signing_configs() {
    let config = load_config_from_str(&config_with_signing(&format!(
        r#"token-rs256-secret-base64 = "{}""#,
        base64(RS256_PRIVATE_KEY_PEM)
    )))
    .unwrap();
    let JWTSigningConfig::SignAndVerify(SigningKey::Rs256(_)) = config.jwt.signing_config() else {
        panic!("expected an RS256 signing key");
    };
    let signer = config.jwt.signing_config().signer().unwrap().clone();

    let config = load_config_from_str(&config_with_signing(&format!(
        r#"token-rs256-pubkey-base64 = "{}""#,
        base64(RS256_PUBLIC_KEY_PEM)
    )))
    .unwrap();
    let JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(_)) = config.jwt.signing_config() else {
        panic!("expected an RS256 public key");
    };
    assert!(config.jwt.signing_config().signer().is_none());
    let verifier = config.jwt.verifier().unwrap().clone();
    assert!(matches!(verifier, VerifyingKey::Rs256(_)));

    // The two fixtures are one key pair.
    let token = Token::new(
        "tester".to_string(),
        &(chrono::Utc::now() + chrono::Duration::hours(1)),
    );
    let jwt = token.encode(&signer, &None, &None).unwrap();
    let decoded = Token::from_jwt(&jwt, &verifier, &None, &None).unwrap();
    assert_eq!(decoded.sub(), Some("tester"));

    let config = load_config_from_str(&config_with_storage(LOCAL_STORAGE)).unwrap();
    assert!(matches!(
        config.jwt.signing_config().signer(),
        Some(SigningKey::Hs256(_))
    ));
}

#[test]
fn test_invalid_signing_keys_are_rejected() {
    let private = base64(RS256_PRIVATE_KEY_PEM);
    let public = base64(RS256_PUBLIC_KEY_PEM);
    let cases = [
        (
            r#"token-hs256-secret-base64 = "not base64!""#.to_string(),
            "Base64",
        ),
        (
            r#"token-hs256-secret-base64 = """#.to_string(),
            "The HS256 secret is empty",
        ),
        (
            format!(r#"token-rs256-secret-base64 = "{}""#, base64("not a pem")),
            "JWT error",
        ),
        (
            format!(r#"token-rs256-secret-base64 = "{public}""#),
            "JWT error",
        ),
        (
            format!(r#"token-rs256-pubkey-base64 = "{private}""#),
            "JWT error",
        ),
        (
            format!(
                "token-hs256-secret-base64 = \"{HS256_SECRET_BASE64}\"\n\
                 token-rs256-pubkey-base64 = \"{public}\""
            ),
            "are both set in [jwt.signing]",
        ),
    ];

    for (signing, expected) in cases {
        assert_rejected(&config_with_signing(&signing), expected);
    }
}

#[test]
fn test_deprecated_top_level_hs256_secret_is_rejected() {
    let config = format!(
        "token-hs256-secret-base64 = \"{HS256_SECRET_BASE64}\"\n{}",
        config_with_storage(LOCAL_STORAGE)
    );
    assert_rejected(&config, "has been moved to [jwt.signing]");
}

#[test]
fn test_garbage_collection_durations() {
    let config = config_with_storage(LOCAL_STORAGE);
    let load = |interval: &str, retention: &str| {
        let toml = config
            .replace("\"12 hours\"", &format!("\"{interval}\""))
            .replace("\"6 months\"", &format!("\"{retention}\""));
        let gc = load_config_from_str(&toml).unwrap().garbage_collection;
        (gc.interval, gc.default_retention_period)
    };

    assert_eq!(
        load("1d", "30 days"),
        (Duration::from_secs(86400), Duration::from_secs(30 * 86400))
    );
    assert_eq!(
        load("0s", "0s"),
        (Duration::ZERO, Duration::ZERO),
        "zero disables GC"
    );
    assert_eq!(load("90m", "1h 30m").0, Duration::from_secs(5400));
}

/// The base configuration with `pool` added to `[database]` and `url` as `database.url`.
fn config_with_database_pool(url: &str, pool: &str) -> String {
    config_with_database_url(url)
        .replace("heartbeat = false", &format!("heartbeat = false\n{pool}"))
}

#[test]
fn test_database_pool_defaults() {
    let database = load_config_from_str(&config_with_storage(LOCAL_STORAGE))
        .unwrap()
        .database;
    assert_eq!(database.max_connections, None);
    assert_eq!(database.acquire_timeout, Duration::from_secs(30));

    let options = database.connect_options();
    assert_eq!(options.get_url(), "sqlite::memory:");
    assert_eq!(options.get_max_connections(), None, "driver default");
    assert_eq!(options.get_acquire_timeout(), Some(Duration::from_secs(30)));
}

#[test]
fn test_database_pool_settings() {
    let load = |url: &str, pool: &str| {
        load_config_from_str(&config_with_database_pool(url, pool))
            .unwrap()
            .database
    };

    let database = load(
        "postgresql:///attic",
        "max-connections = 50\nacquire-timeout = \"2m\"",
    );
    assert_eq!(database.max_connections, Some(50));
    assert_eq!(database.acquire_timeout, Duration::from_secs(120));
    let options = database.connect_options();
    assert_eq!(options.get_max_connections(), Some(50));
    assert_eq!(
        options.get_acquire_timeout(),
        Some(Duration::from_secs(120))
    );

    assert_eq!(
        load("postgres://db/attic", "acquire-timeout = \"1m 30s\"").acquire_timeout,
        Duration::from_secs(90)
    );
    assert_eq!(
        load("sqlite::memory:", "max-connections = 1").max_connections,
        Some(1)
    );
}

#[test]
fn test_invalid_database_pool_settings_are_rejected() {
    let sqlite_error = "a SQLite database must use 1 connection";
    let cases = [
        ("sqlite::memory:", "max-connections = 2", sqlite_error),
        (
            "sqlite:///var/lib/atticd/server.db?mode=rwc",
            "max-connections = 10",
            sqlite_error,
        ),
        ("SQLite::memory:", "max-connections = 2", sqlite_error),
        (
            "postgresql:///attic",
            "max-connections = 0",
            "max-connections must be at least 1",
        ),
        (
            "postgresql:///attic",
            "max-connections = -1",
            "invalid value",
        ),
        (
            "postgresql:///attic",
            "acquire-timeout = \"0s\"",
            "acquire-timeout must be greater than zero",
        ),
        ("postgresql:///attic", "acquire-timeout = \"soon\"", "soon"),
        (
            "postgresql:///attic",
            "acquire-timeout = 30",
            "invalid type",
        ),
    ];

    for (url, pool, expected) in cases {
        assert_rejected(&config_with_database_pool(url, pool), expected);
    }
}

/// `atticusd --mode check-config -f` loads the file through `load_config`.
#[tokio::test]
async fn test_check_config_rejects_a_sqlite_pool_above_one() {
    let dir = TempDir::new();

    let path = write_file(
        dir.path(),
        "server.toml",
        &config_with_database_pool("sqlite:///var/lib/atticd/server.db", "max-connections = 4"),
    );
    let error = load_config(Some(&path), false).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("a SQLite database must use 1 connection"),
        "{error:#}"
    );
}

#[tokio::test]
async fn test_connect_database_applies_the_pool_settings() {
    let config: DatabaseConfig = toml::from_str(
        r#"
        url = "sqlite::memory:"
        acquire-timeout = "7s"
        "#,
    )
    .unwrap();
    let db = crate::connect_database(&config).await.unwrap();
    let options = db.get_sqlite_connection_pool().options();

    assert_eq!(options.get_acquire_timeout(), Duration::from_secs(7));
    assert_eq!(options.get_max_connections(), 1);
}

#[test]
fn test_compression_level() {
    let level = |compression: &str| {
        load_config_from_str(
            &config_with_storage(LOCAL_STORAGE)
                .replace("type = \"zstd\"\n    level = 8", compression),
        )
        .unwrap()
        .compression
        .level()
    };

    assert!(matches!(
        level("type = \"zstd\"\nlevel = 3"),
        CompressionLevel::Precise(3)
    ));
    assert!(matches!(
        level("type = \"zstd\""),
        CompressionLevel::Precise(8)
    ));
    assert!(matches!(
        level("type = \"brotli\""),
        CompressionLevel::Precise(5)
    ));
    assert!(matches!(
        level("type = \"xz\""),
        CompressionLevel::Precise(2)
    ));
    assert!(matches!(
        level("type = \"none\""),
        CompressionLevel::Default
    ));
}

#[test]
fn test_storage_type_is_required() {
    assert_rejected(
        &config_with_storage("path = \"/var/lib/atticus/storage\""),
        "missing field `type`",
    );
    assert_rejected(
        &config_with_storage("type = \"ftp\"\nbucket = \"bucket\""),
        "unknown variant `ftp`",
    );

    let s3 = config_with_storage(S3_STORAGE);
    let (without_credentials, _) = s3.split_once("credentials").unwrap();
    let rest = s3.split_once("credentials").unwrap().1;
    let rest = rest.split_once('\n').unwrap().1;
    let config = load_config_from_str(&format!("{without_credentials}{rest}")).unwrap();
    assert!(matches!(config.storage, StorageConfig::S3(_)));
}

#[test]
fn test_env_signing_precedence_and_toml_over_env() {
    const TEST: &str = "config::tests::test_env_signing_precedence_and_toml_over_env";
    if !is_child(TEST) {
        let public = base64(RS256_PUBLIC_KEY_PEM);
        let private = base64(RS256_PRIVATE_KEY_PEM);
        run_child(
            TEST,
            &[
                (ENV_TOKEN_RS256_PUBKEY_BASE64, &public),
                (ENV_TOKEN_RS256_SECRET_BASE64, &private),
                (ENV_TOKEN_HS256_SECRET_BASE64, HS256_SECRET_BASE64),
                (ENV_DATABASE_URL, "sqlite://from-env"),
            ],
        );
        return;
    }

    // The public key wins over both secrets.
    let config = load_config_from_str(&config_without_jwt()).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(_))
    ));

    // Values in the configuration win over the environment.
    let config = load_config_from_str(&config_with_storage(LOCAL_STORAGE)).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));
    assert_eq!(config.database.url, "sqlite::memory:");
}

#[test]
fn test_env_rs256_secret_wins_over_hs256() {
    const TEST: &str = "config::tests::test_env_rs256_secret_wins_over_hs256";
    if !is_child(TEST) {
        let private = base64(RS256_PRIVATE_KEY_PEM);
        run_child(
            TEST,
            &[
                // Empty counts as unset.
                (ENV_TOKEN_RS256_PUBKEY_BASE64, ""),
                (ENV_TOKEN_RS256_SECRET_BASE64, &private),
                (ENV_TOKEN_HS256_SECRET_BASE64, HS256_SECRET_BASE64),
            ],
        );
        return;
    }

    let config = load_config_from_str(&config_without_jwt()).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Rs256(_))
    ));
}

#[test]
fn test_invalid_env_secret_is_an_error() {
    const TEST: &str = "config::tests::test_invalid_env_secret_is_an_error";
    if !is_child(TEST) {
        run_child(TEST, &[(ENV_TOKEN_HS256_SECRET_BASE64, "not base64!")]);
        return;
    }

    assert_rejected(&config_without_jwt(), "HS256 secret cannot be decoded");
}

#[tokio::test]
async fn test_load_config_from_path() {
    let dir = TempDir::new();

    let path = write_file(
        dir.path(),
        "server.toml",
        &config_with_database_url("sqlite://from-file"),
    );
    let config = load_config(Some(&path), false).await.unwrap();
    assert_eq!(config.database.url, "sqlite://from-file");

    let invalid = write_file(dir.path(), "invalid.toml", "[database\n");
    let error = load_config(Some(&invalid), false).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("TOML parse error"),
        "{error:#}"
    );

    let missing = dir.path().join("missing.toml");
    assert!(load_config(Some(&missing), false).await.is_err());
}

#[test]
fn test_permission_warning() {
    let path = Path::new("/etc/atticus/server.toml");
    let with_secret = config_with_storage(LOCAL_STORAGE);
    let without_secret = config_without_jwt();

    for mode in [0o100644, 0o100640, 0o100604] {
        let warning = permission_warning(path, mode, &with_secret).unwrap();
        assert_eq!(
            warning,
            format!(
                "warning: /etc/atticus/server.toml holds secrets but has mode {:04o}, \
                so other users can read it; run `chmod 600 /etc/atticus/server.toml`",
                mode & 0o777
            )
        );
        assert_eq!(permission_warning(path, mode, &without_secret), None);
    }

    for mode in [0o100600, 0o100400, 0o100700] {
        assert_eq!(permission_warning(path, mode, &with_secret), None);
    }

    let query_password =
        without_secret.replace("sqlite::memory:", "postgres://host/db?password=pw");
    assert!(permission_warning(path, 0o100644, &query_password).is_some());
    assert_eq!(permission_warning(path, 0o100600, &query_password), None);
}

#[test]
fn test_holds_secret() {
    let rs256 = config_with_signing(r#"token-rs256-secret-base64 = "secret""#);
    let pubkey = config_with_signing(r#"token-rs256-pubkey-base64 = "pubkey""#);
    let s3 = config_with_storage(S3_STORAGE).replace(
        r#"token-hs256-secret-base64 = "dmVyeSBzZWN1cmUgc2VjcmV0""#,
        "",
    );

    let secret =
        config_with_signing("token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"secret\"");
    let new_pubkey =
        config_with_signing("token-algorithm = \"ml-dsa-44\"\ntoken-pubkey-base64 = \"pubkey\"");

    assert!(holds_secret(&config_with_storage(LOCAL_STORAGE)));
    assert!(holds_secret(&rs256));
    assert!(holds_secret(&secret));
    assert!(!holds_secret(&new_pubkey));
    assert!(holds_secret(&s3));
    assert!(!holds_secret(&pubkey));
    assert!(!holds_secret(&config_without_jwt()));
    assert!(!holds_secret("[database\n"));

    let without_jwt = config_without_jwt();
    let with_url = |url: &str| without_jwt.replace("sqlite::memory:", url);
    assert!(holds_secret(&with_url("postgres://user:pw@host/db")));
    assert!(holds_secret(&with_url("postgres://user:p@ss@host")));
    assert!(!holds_secret(&with_url("postgres://user@host/db")));
    assert!(!holds_secret(&with_url("postgres://host/db?user=a:b@c")));
    assert!(!holds_secret(&with_url(
        "sqlite:///var/lib/atticus/server.db"
    )));
    assert!(holds_secret(&with_url("postgres://host/db?password=pw")));
}

#[test]
fn test_url_has_password() {
    // In the userinfo.
    assert!(url_has_password("postgres://user:pw@host/db"));
    assert!(url_has_password("postgres://user:p@ss@host"));
    assert!(!url_has_password("postgres://user@host/db"));

    // In the query, as the first or a later parameter, with any case.
    assert!(url_has_password("postgres://host/db?password=pw"));
    assert!(url_has_password("postgres://host/db?user=a&password=pw"));
    assert!(url_has_password(
        "postgres://host/db?sslmode=require&user=a&password=pw"
    ));
    assert!(url_has_password("postgres://host/db?PassWord=pw"));
    assert!(url_has_password("postgres://host?password=pw"));
    // A percent-encoded name.
    assert!(url_has_password("postgres://host/db?pass%77ord=pw"));
    assert!(url_has_password("postgres://host/db?%50ASSWORD=pw"));

    // An empty password holds no secret.
    assert!(!url_has_password("postgres://host/db?password="));
    assert!(!url_has_password("postgres://host/db?password"));
    assert!(url_has_password("postgres://host/db?password=&password=pw"));

    // A `?` outside the query.
    assert!(!url_has_password("postgres://host/db#frag?password=pw"));
    assert!(!url_has_password("postgres://host/db%3Fpassword=pw"));
    assert!(!url_has_password("postgres://host/db?user=a:b@c"));
    assert!(!url_has_password("postgres://host/db?user=password"));

    assert!(!url_has_password("sqlite:///var/lib/atticus/server.db"));
    assert!(!url_has_password("sqlite::memory:"));
}

#[test]
fn test_percent_decode() {
    assert_eq!(percent_decode("pass%77ord"), "password");
    assert_eq!(percent_decode("%50%41ss+word"), "PAss word");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(percent_decode("%7"), "%7");
    assert_eq!(percent_decode("%+1x"), "% 1x");
    assert_eq!(percent_decode("%zz"), "%zz");
}

#[test]
fn test_load_config_from_env() {
    const TEST: &str = "config::tests::test_load_config_from_env";
    if !is_child(TEST) {
        let encoded = base64(&config_with_database_url("sqlite://from-env"));
        run_child(TEST, &[(ENV_CONFIG_BASE64, &encoded)]);
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let config = runtime.block_on(load_config(None, false)).unwrap();
    assert_eq!(config.database.url, "sqlite://from-env");

    // An explicit path wins over the environment.
    let dir = TempDir::new();
    let path = write_file(
        dir.path(),
        "server.toml",
        &config_with_database_url("sqlite://from-file"),
    );
    let config = runtime.block_on(load_config(Some(&path), false)).unwrap();
    assert_eq!(config.database.url, "sqlite://from-file");
}

#[test]
fn test_load_config_from_deprecated_env() {
    const TEST: &str = "config::tests::test_load_config_from_deprecated_env";
    if !is_child(TEST) {
        let encoded = base64(&config_with_database_url("sqlite://from-deprecated-env"));
        let output = run_child(TEST, &[(ENV_CONFIG_BASE64_DEPRECATED, &encoded)]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "warning: {ENV_CONFIG_BASE64_DEPRECATED} is deprecated"
            )),
            "{stderr}"
        );
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let config = runtime.block_on(load_config(None, false)).unwrap();
    assert_eq!(config.database.url, "sqlite://from-deprecated-env");
}

#[test]
fn test_load_config_from_invalid_env() {
    const TEST: &str = "config::tests::test_load_config_from_invalid_env";
    if !is_child(TEST) {
        run_child(TEST, &[(ENV_CONFIG_BASE64, "not base64!")]);
        // Valid base64 of bytes that are not UTF-8.
        run_child(TEST, &[(ENV_CONFIG_BASE64, "wyg=")]);
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(load_config(None, false)).is_err());
}

#[test]
fn test_xdg_paths() {
    const TEST: &str = "config::tests::test_xdg_paths";
    if !is_child(TEST) {
        let config_home = TempDir::new();
        let data_home = TempDir::new();
        let output = run_child(
            TEST,
            &[
                ("XDG_CONFIG_HOME", config_home.path_str()),
                ("XDG_DATA_HOME", data_home.path_str()),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let new = config_home.path().join("atticus/server.toml");
        let old = config_home.path().join("attic/server.toml");
        assert!(
            stderr.contains(&format!(
                "warning: {} is deprecated and will be removed in a future version; use {} instead",
                old.display(),
                new.display()
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "warning: ignoring {} because {} is set",
                old.display(),
                new.display()
            )),
            "{stderr}"
        );
        return;
    }

    let config_home = PathBuf::from(env::var("XDG_CONFIG_HOME").unwrap());
    let data_home = PathBuf::from(env::var("XDG_DATA_HOME").unwrap());
    let new = config_home.join("atticus/server.toml");
    let old = config_home.join("attic/server.toml");

    // Neither exists: the new path, with its directory created.
    assert_eq!(get_xdg_config_path().unwrap(), new);
    assert!(new.parent().unwrap().is_dir());

    // Only the deprecated file exists: it is used.
    write_file(old.parent().unwrap(), "server.toml", "");
    assert_eq!(get_xdg_config_path().unwrap(), old);

    // Both exist: the new file wins.
    write_file(new.parent().unwrap(), "server.toml", "");
    assert_eq!(get_xdg_config_path().unwrap(), new);

    assert_eq!(get_xdg_data_path().unwrap(), data_home.join("atticus/"));
    assert!(data_home.join("atticus").is_dir());
    assert_eq!(
        get_deprecated_xdg_data_path(),
        Some(data_home.join("attic/"))
    );
    assert!(!data_home.join("attic").exists());

    // Without a path or environment, the XDG file is loaded.
    std::fs::write(&new, config_with_database_url("sqlite://from-xdg")).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let config = runtime.block_on(load_config(None, false)).unwrap();
    assert_eq!(config.database.url, "sqlite://from-xdg");
}

#[test]
fn test_template_algorithm_alternative_is_valid() {
    // Swap the active HS256 key for the commented `token-algorithm` form.
    let template = include_str!("../config-template.toml")
        .replace("%database_url%", "sqlite::memory:")
        .replace("%storage_path%", "/var/lib/atticus/storage")
        .replace(
            r#"token-hs256-secret-base64 = "%token_hs256_secret_base64%""#,
            "",
        )
        .replace(
            r#"#token-algorithm = "ml-dsa-44""#,
            r#"token-algorithm = "ml-dsa-44""#,
        );

    let signing = template.replace(
        r#"#token-secret-base64 = """#,
        &format!(r#"token-secret-base64 = "{TEST_ONLY_ML_DSA_44_SEED_BASE64}""#),
    );
    let config = load_config_from_str(&signing).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::MlDsa44(_))
    ));
    assert!(config.unknown_keys().is_empty());

    let verifying = template.replace(
        r#"#token-pubkey-base64 = """#,
        &format!(r#"token-pubkey-base64 = "{TEST_ONLY_ML_DSA_44_PUBKEY_BASE64}""#),
    );
    let config = load_config_from_str(&verifying).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::VerifyOnly(VerifyingKey::MlDsa44(_))
    ));
}

#[test]
fn test_oobe_template() {
    // The substitutions that the out-of-box setup makes.
    let template = include_str!("../config-template.toml")
        .replace("%database_url%", "sqlite:///var/lib/atticus/server.db")
        .replace("%storage_path%", "/var/lib/atticus/storage")
        .replace("%token_hs256_secret_base64%", HS256_SECRET_BASE64);

    let config = load_config_from_str(&template).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));
    assert!(matches!(config.storage, StorageConfig::Local(_)));
    assert_eq!(config.database.url, "sqlite:///var/lib/atticus/server.db");
    let chunking = &config.chunking;
    assert!(chunking.min_size <= chunking.avg_size && chunking.avg_size <= chunking.max_size);
    assert!(chunking.nar_size_threshold > 0, "chunking is enabled");
}

#[test]
fn test_oobe_first_run() {
    const TEST: &str = "config::tests::test_oobe_first_run";
    if !is_child(TEST) {
        let config_home = TempDir::new();
        let data_home = TempDir::new();
        let output = run_child(
            TEST,
            &[
                ("XDG_CONFIG_HOME", config_home.path_str()),
                ("XDG_DATA_HOME", data_home.path_str()),
            ],
        );

        // The generated key passes the key-strength check without a warning.
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("warning"), "warning printed:\n{stderr}");

        // The printed root token is signed with the key written to the configuration.
        let jwt = stderr
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("atticus login local http://localhost:8080 ")
            })
            .unwrap_or_else(|| panic!("no login command printed:\n{stderr}"));
        let written =
            std::fs::read_to_string(config_home.path().join("atticus/server.toml")).unwrap();
        let config = load_config_from_str(&written).unwrap();
        assert!(matches!(
            config.jwt.signing_config(),
            JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
        ));
        let token = Token::from_jwt(jwt, config.jwt.verifier().unwrap(), &None, &None).unwrap();
        assert_eq!(token.sub(), Some("root"));
        return;
    }

    let config_home = PathBuf::from(env::var("XDG_CONFIG_HOME").unwrap());
    let data_home = PathBuf::from(env::var("XDG_DATA_HOME").unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();

    let config = runtime.block_on(load_config(None, true)).unwrap();
    let db_path = data_home.join("atticus/server.db");
    assert_eq!(
        config.database.url,
        format!("sqlite://{}", db_path.display())
    );
    assert!(db_path.is_file());
    assert!(data_home.join("atticus/storage").is_dir());

    // A second run keeps the existing configuration.
    let config_path = config_home.join("atticus/server.toml");
    let written = std::fs::read_to_string(&config_path).unwrap();
    runtime.block_on(load_config(None, true)).unwrap();
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), written);
}

/// Test-only keys from the token crate's key-strength tests.
const TEST_ONLY_RSA_2048: &str = include_str!("../../../token/src/strength/test-keys/rsa-2048.pem");
const TEST_ONLY_RSA_3072: &str = include_str!("../../../token/src/strength/test-keys/rsa-3072.pem");

#[test]
fn test_check_jwt_key_strength_rs256() {
    for pem in [TEST_ONLY_RSA_2048, TEST_ONLY_RSA_3072] {
        let keypair = RS256KeyPair::from_pem(pem).unwrap();
        let pubkey = keypair.public_key();

        let configs = [
            JWTSigningConfig::SignAndVerify(SigningKey::Rs256(Box::new(keypair))),
            JWTSigningConfig::VerifyOnly(VerifyingKey::Rs256(pubkey)),
        ];
        for config in &configs {
            assert_eq!(check_jwt_key_strength(config).unwrap(), None);
        }
    }
}

#[test]
fn test_check_jwt_key_strength_hs256() {
    let config = |secret: &[u8]| {
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(HS256Key::from_bytes(secret)))
    };

    let warning = check_jwt_key_strength(&config(b"test secret")).unwrap();
    assert!(warning.unwrap().contains("11 bytes"));

    let warning = check_jwt_key_strength(&config(b"atticus-check-config-dummy-key!!")).unwrap();
    assert_eq!(warning, None);
}

const TEST_ONLY_RSA_2047: &str = include_str!("../../../token/src/strength/test-keys/rsa-2047.pem");

/// Test-only ML-DSA keys from the token crate's tests: a seed and its public key.
const TEST_ONLY_ML_DSA_44_SEED_BASE64: &str =
    include_str!("../../../token/src/test-keys/ml-dsa-44.seed.b64");
const TEST_ONLY_ML_DSA_44_PUBKEY_BASE64: &str =
    include_str!("../../../token/src/test-keys/ml-dsa-44.pub.b64");
const TEST_ONLY_ML_DSA_65_PUBKEY_BASE64: &str =
    include_str!("../../../token/src/test-keys/ml-dsa-65.pub.b64");

/// The base64 of a 32-byte HS256 secret, which passes the key-strength check without a warning.
fn hs256_secret_32() -> String {
    base64("0123456789abcdef0123456789abcdef")
}

/// Parses `toml` as a `[jwt.signing]` table and resolves it with `vars` as the environment.
///
/// The configuration must not fall through to the older environment variables, which are
/// read from the real environment.
fn resolve(toml: &str, vars: &[(&str, &str)]) -> Result<JWTSigningConfig> {
    let table: JWTSigningToml = toml::from_str(toml)?;
    let lookup = lookup(vars);
    resolve_jwt_signing(table, |key| Ok(lookup(key)))
}

/// Like [`resolve`], but expects an error and returns its message.
fn resolve_error(toml: &str, vars: &[(&str, &str)]) -> String {
    match resolve(toml, vars) {
        Ok(_) => panic!("accepted: {toml:?} with {vars:?}"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn test_signing_algorithm_form() {
    const TEST: &str = "config::tests::test_signing_algorithm_form";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let load = |algorithm: &str, field: &str, value: &str| {
        load_config_from_str(&config_with_signing(&format!(
            "token-algorithm = \"{algorithm}\"\n{field} = \"{value}\""
        )))
        .unwrap()
    };
    let rs256_private = base64(RS256_PRIVATE_KEY_PEM);
    let rs256_public = base64(RS256_PUBLIC_KEY_PEM);
    let hs256 = hs256_secret_32();

    let cases = [
        (
            load("hs256", "token-secret-base64", &hs256),
            Algorithm::Hs256,
            true,
        ),
        (
            load("rs256", "token-secret-base64", &rs256_private),
            Algorithm::Rs256,
            true,
        ),
        (
            load("rs256", "token-pubkey-base64", &rs256_public),
            Algorithm::Rs256,
            false,
        ),
        (
            load(
                "ml-dsa-44",
                "token-secret-base64",
                TEST_ONLY_ML_DSA_44_SEED_BASE64,
            ),
            Algorithm::MlDsa44,
            true,
        ),
        (
            load(
                "ml-dsa-44",
                "token-pubkey-base64",
                TEST_ONLY_ML_DSA_44_PUBKEY_BASE64,
            ),
            Algorithm::MlDsa44,
            false,
        ),
    ];
    for (config, algorithm, signs) in &cases {
        let signing = config.jwt.signing_config();
        assert_eq!(signing.algorithm(), Some(*algorithm));
        assert_eq!(signing.signer().is_some(), *signs, "{algorithm:?}");
        let verifier = config.jwt.verifier().unwrap();
        assert_eq!(verifier.algorithm(), *algorithm);
    }

    // Each verify-only configuration accepts the tokens of the key pair before it, through
    // the verifier built at load.
    let token = Token::new(
        "tester".to_string(),
        &(chrono::Utc::now() + chrono::Duration::hours(1)),
    );
    for pair in [&cases[1..3], &cases[3..5]] {
        let signer = pair[0].0.jwt.signing_config().signer().unwrap();
        let jwt = token.encode(signer, &None, &None).unwrap();
        let verifier = pair[1].0.jwt.verifier().unwrap();
        let decoded = Token::from_jwt(&jwt, verifier, &None, &None).unwrap();
        assert_eq!(decoded.sub(), Some("tester"));
    }
    let VerifyingKey::MlDsa44(_) = cases[4].0.jwt.verifier().unwrap() else {
        panic!("expected an ML-DSA-44 verifier");
    };
    assert!(cases[4].0.jwt.verifier().unwrap().key_id().is_some());
}

#[test]
fn test_resolve_algorithm_form_from_env() {
    let seed = TEST_ONLY_ML_DSA_44_SEED_BASE64;
    let pubkey = TEST_ONLY_ML_DSA_44_PUBKEY_BASE64;
    let hs256 = hs256_secret_32();

    // Only from the environment.
    let config = resolve(
        "",
        &[
            (ENV_TOKEN_ALGORITHM, "ml-dsa-44"),
            (ENV_TOKEN_SECRET_BASE64, seed),
        ],
    )
    .unwrap();
    assert!(matches!(
        config,
        JWTSigningConfig::SignAndVerify(SigningKey::MlDsa44(_))
    ));
    let config = resolve(
        "",
        &[
            (ENV_TOKEN_ALGORITHM, "ml-dsa-44"),
            (ENV_TOKEN_PUBKEY_BASE64, pubkey),
        ],
    )
    .unwrap();
    assert!(matches!(
        config,
        JWTSigningConfig::VerifyOnly(VerifyingKey::MlDsa44(_))
    ));

    // The file's algorithm wins over the environment's. Both read a 32-byte secret, so the
    // key type shows which one was used.
    let config = resolve(
        r#"token-algorithm = "hs256""#,
        &[
            (ENV_TOKEN_ALGORITHM, "ml-dsa-44"),
            (ENV_TOKEN_SECRET_BASE64, &hs256),
        ],
    )
    .unwrap();
    assert!(matches!(
        config,
        JWTSigningConfig::SignAndVerify(SigningKey::Hs256(_))
    ));

    // The file's key wins over the environment's.
    let config = resolve(
        &format!("token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"{seed}\""),
        &[(ENV_TOKEN_SECRET_BASE64, "not base64!")],
    )
    .unwrap();
    assert!(matches!(
        config,
        JWTSigningConfig::SignAndVerify(SigningKey::MlDsa44(_))
    ));

    // Fields combine across the two sources.
    let config = resolve(
        r#"token-algorithm = "ml-dsa-44""#,
        &[(ENV_TOKEN_PUBKEY_BASE64, pubkey)],
    )
    .unwrap();
    assert!(matches!(
        config,
        JWTSigningConfig::VerifyOnly(VerifyingKey::MlDsa44(_))
    ));

    // Only the names `token-algorithm` takes, in either source.
    let message = resolve_error(
        "",
        &[
            (ENV_TOKEN_ALGORITHM, "ML-DSA-44"),
            (ENV_TOKEN_SECRET_BASE64, seed),
        ],
    );
    assert!(
        message.contains("ATTICUS_SERVER_TOKEN_ALGORITHM is invalid"),
        "{message}"
    );
    assert!(message.contains("unknown variant `ML-DSA-44`"), "{message}");
    let message = resolve_error(r#"token-algorithm = "RS256""#, &[]);
    assert!(message.contains("unknown variant `RS256`"), "{message}");
}

/// A `[jwt.signing]` table, the environment, and the fragments of the error they cause.
type ConflictCase<'a> = (String, Vec<(&'a str, &'a str)>, Vec<&'a str>);

#[test]
fn test_resolve_signing_conflicts() {
    let seed = TEST_ONLY_ML_DSA_44_SEED_BASE64;
    let pubkey = TEST_ONLY_ML_DSA_44_PUBKEY_BASE64;
    let hs256 = hs256_secret_32();
    let rs256_private = base64(RS256_PRIVATE_KEY_PEM);
    let rs256_public = base64(RS256_PUBLIC_KEY_PEM);
    let rs256_2047 = base64(TEST_ONLY_RSA_2047);
    let new_hs256 = format!("token-algorithm = \"hs256\"\ntoken-secret-base64 = \"{hs256}\"");

    let cases: Vec<ConflictCase> = vec![
        // The older keys and the token-algorithm form, in any mix of file and environment.
        (
            format!("token-hs256-secret-base64 = \"{hs256}\"\ntoken-algorithm = \"hs256\""),
            vec![],
            vec![
                "configured in two forms: token-hs256-secret-base64 (the older form) and \
                 token-algorithm",
            ],
        ),
        (
            format!("token-rs256-pubkey-base64 = \"{rs256_public}\""),
            vec![(ENV_TOKEN_ALGORITHM, "rs256")],
            vec!["token-rs256-pubkey-base64", ENV_TOKEN_ALGORITHM],
        ),
        (
            new_hs256.clone(),
            vec![(ENV_TOKEN_RS256_SECRET_BASE64, &rs256_private)],
            vec![
                "remove ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 from the configuration file \
                 and the environment",
            ],
        ),
        (
            String::new(),
            vec![
                (ENV_TOKEN_HS256_SECRET_BASE64_DEPRECATED, &hs256),
                (ENV_TOKEN_ALGORITHM, "hs256"),
                (ENV_TOKEN_SECRET_BASE64, &hs256),
            ],
            vec![
                "ATTIC_SERVER_TOKEN_HS256_SECRET_BASE64 (the older form)",
                "ATTICUS_SERVER_TOKEN_ALGORITHM, ATTICUS_SERVER_TOKEN_SECRET_BASE64",
            ],
        ),
        // Two older keys.
        (
            format!(
                "token-hs256-secret-base64 = \"{hs256}\"\n\
                 token-rs256-pubkey-base64 = \"{rs256_public}\""
            ),
            vec![],
            vec![
                "token-hs256-secret-base64 and token-rs256-pubkey-base64 are both set in \
                 [jwt.signing]",
            ],
        ),
        // A key without its algorithm.
        (
            format!("token-secret-base64 = \"{hs256}\""),
            vec![],
            vec!["token-secret-base64 is set, but token-algorithm is not"],
        ),
        (
            String::new(),
            vec![(ENV_TOKEN_PUBKEY_BASE64, pubkey)],
            vec!["ATTICUS_SERVER_TOKEN_PUBKEY_BASE64 is set, but token-algorithm is not"],
        ),
        // Two keys, or none.
        (
            format!("token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"{seed}\""),
            vec![(ENV_TOKEN_PUBKEY_BASE64, pubkey)],
            vec!["token-secret-base64 and ATTICUS_SERVER_TOKEN_PUBKEY_BASE64 are both set"],
        ),
        // Keys that don't fit the algorithm.
        (
            format!("token-algorithm = \"hs256\"\ntoken-pubkey-base64 = \"{hs256}\""),
            vec![],
            vec!["token-pubkey-base64: HS256 has no public key"],
        ),
        (
            format!("token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"{rs256_private}\""),
            vec![],
            vec!["token-secret-base64: This is a PEM key"],
        ),
        (
            String::new(),
            vec![
                (ENV_TOKEN_ALGORITHM, "rs256"),
                (ENV_TOKEN_SECRET_BASE64, seed),
            ],
            vec!["ATTICUS_SERVER_TOKEN_SECRET_BASE64: This RS256 key is not a PEM key"],
        ),
        (
            format!(
                "token-algorithm = \"ml-dsa-44\"\n\
                 token-pubkey-base64 = \"{TEST_ONLY_ML_DSA_65_PUBKEY_BASE64}\""
            ),
            vec![],
            vec!["public key is 1952 bytes"],
        ),
        // The RSA key policy is an error.
        (
            format!("token-algorithm = \"rs256\"\ntoken-secret-base64 = \"{rs256_2047}\""),
            vec![],
            vec!["2047 bits; keys shorter than 2048 bits are refused"],
        ),
        // A mistyped key.
        (
            format!("token-secret-base46 = \"{hs256}\""),
            vec![],
            vec!["unknown field `token-secret-base46`"],
        ),
    ];

    for (toml, vars, expected) in &cases {
        let message = resolve_error(toml, vars);
        for expected in expected {
            assert!(message.contains(expected), "{expected:?} not in: {message}");
        }
    }
}

#[test]
fn test_resolve_without_key() {
    let missing = |toml: &str, vars: &[(&str, &str)]| match resolve(toml, vars).unwrap() {
        JWTSigningConfig::Missing(algorithm) => algorithm,
        _ => panic!("expected no key: {toml:?} with {vars:?}"),
    };

    assert_eq!(missing("", &[]), None);
    assert_eq!(
        missing(r#"token-algorithm = "rs256""#, &[]),
        Some(Algorithm::Rs256)
    );
    assert_eq!(
        missing("", &[(ENV_TOKEN_ALGORITHM, "ml-dsa-44")]),
        Some(Algorithm::MlDsa44)
    );

    // A key that is set is still decoded.
    let message = resolve_error(
        "token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"not base64!\"",
        &[],
    );
    assert!(message.contains("token-secret-base64: Base64"), "{message}");
}

#[test]
fn test_check_config_without_key() {
    const TEST: &str = "config::tests::test_check_config_without_key";
    if !is_child(TEST) {
        let output = run_child(TEST, &[]);
        // One deprecation warning, for the one RS256 configuration.
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.matches("RS256 JWT keys are deprecated").count(),
            1,
            "{stderr}"
        );
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = TempDir::new();
    let without_jwt = write_file(dir.path(), "server.toml", &config_without_jwt());

    let config = runtime.block_on(check_config(Some(&without_jwt))).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::Missing(None)
    ));
    assert!(config.jwt.verifier().is_none());
    assert!(config.jwt.signing_config().signer().is_none());

    let error = runtime
        .block_on(load_config(Some(&without_jwt), false))
        .unwrap_err();
    assert!(format!("{error:#}").contains("[jwt.signing]"), "{error:#}");

    // The parse yields no key, and require_jwt_key refuses it, with the text for each case.
    let config = load_config_from_str(&config_without_jwt()).unwrap();
    assert!(config.jwt.verifier().is_none());
    assert_rejected(&config_without_jwt(), "You must configure JWT signing");
    assert_rejected(
        &config_with_signing(r#"token-algorithm = "rs256""#),
        "token-algorithm is set, but no key is",
    );

    let rs256 = write_file(
        dir.path(),
        "rs256.toml",
        &config_with_signing(r#"token-algorithm = "rs256""#),
    );
    let config = runtime.block_on(check_config(Some(&rs256))).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::Missing(Some(Algorithm::Rs256))
    ));
}

#[test]
fn test_config_warnings() {
    const TEST: &str = "config::tests::test_config_warnings";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let warnings = |signing: &str| {
        let config = load_config_from_str(&config_with_signing(signing)).unwrap();
        config_warnings(&config).unwrap()
    };
    let rs256 = vec![RS256_DEPRECATION_WARNING.to_string()];

    // RS256, through the older keys and the token-algorithm form, with no key-size advice.
    let rs256_2048 = base64(TEST_ONLY_RSA_2048);
    let rs256_3072 = base64(TEST_ONLY_RSA_3072);
    let rs256_public = base64(RS256_PUBLIC_KEY_PEM);
    for signing in [
        format!("token-rs256-secret-base64 = \"{rs256_2048}\""),
        format!("token-rs256-pubkey-base64 = \"{rs256_public}\""),
        format!("token-algorithm = \"rs256\"\ntoken-secret-base64 = \"{rs256_3072}\""),
        format!("token-algorithm = \"rs256\"\ntoken-pubkey-base64 = \"{rs256_public}\""),
    ] {
        let warnings = warnings(&signing);
        assert_eq!(warnings, rs256, "{signing}");
        assert!(!warnings[0].contains("3072"));
    }

    // HS256 and ML-DSA-44 print nothing.
    let hs256 = hs256_secret_32();
    for signing in [
        format!("token-hs256-secret-base64 = \"{hs256}\""),
        format!("token-algorithm = \"hs256\"\ntoken-secret-base64 = \"{hs256}\""),
        format!(
            "token-algorithm = \"ml-dsa-44\"\n\
             token-secret-base64 = \"{TEST_ONLY_ML_DSA_44_SEED_BASE64}\""
        ),
        format!(
            "token-algorithm = \"ml-dsa-44\"\n\
             token-pubkey-base64 = \"{TEST_ONLY_ML_DSA_44_PUBKEY_BASE64}\""
        ),
    ] {
        assert_eq!(warnings(&signing), Vec::<String>::new(), "{signing}");
    }

    // A short HS256 secret warns about its length only.
    let warnings = warnings(&format!(
        "token-hs256-secret-base64 = \"{HS256_SECRET_BASE64}\""
    ));
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("18 bytes long"), "{warnings:?}");

    // Without a key, the configured algorithm decides.
    let keyless = |signing: &str| {
        let config = load_config_from_str(&config_with_signing(signing)).unwrap();
        config_warnings(&config).unwrap()
    };
    assert_eq!(keyless(r#"token-algorithm = "rs256""#), rs256);
    assert_eq!(
        keyless(r#"token-algorithm = "ml-dsa-44""#),
        Vec::<String>::new()
    );
    assert_eq!(keyless(""), Vec::<String>::new());

    // A deprecated compression type.
    let mut config = load_config_from_str(&config_with_signing(&format!(
        "token-hs256-secret-base64 = \"{hs256}\""
    )))
    .unwrap();
    config.compression.r#type = CompressionType::Brotli;
    let brotli = config.compression.deprecation_warning().unwrap();
    assert_eq!(config_warnings(&config).unwrap(), vec![brotli.to_string()]);
}

#[test]
fn test_rs256_deprecation_is_printed_once() {
    const TEST: &str = "config::tests::test_rs256_deprecation_is_printed_once";
    let private = base64(RS256_PRIVATE_KEY_PEM);
    if !is_child(TEST) {
        let output = run_child(TEST, &[(ENV_TOKEN_RS256_SECRET_BASE64, &private)]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr
                .matches(&format!("warning: {RS256_DEPRECATION_WARNING}"))
                .count(),
            1,
            "{stderr}"
        );
        // No key material, in base64 or in PEM.
        assert!(!stderr.contains(&private[..40]), "{stderr}");
        assert!(!stderr.contains("BEGIN"), "{stderr}");
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = TempDir::new();
    let path = write_file(dir.path(), "server.toml", &config_without_jwt());
    let config = runtime.block_on(load_config(Some(&path), false)).unwrap();
    assert_eq!(
        config.jwt.signing_config().algorithm(),
        Some(Algorithm::Rs256)
    );
}

#[test]
fn test_signing_algorithm_form_from_env() {
    const TEST: &str = "config::tests::test_signing_algorithm_form_from_env";
    if !is_child(TEST) {
        run_child(
            TEST,
            &[
                (ENV_TOKEN_ALGORITHM, "hs256"),
                (ENV_TOKEN_PUBKEY_BASE64, TEST_ONLY_ML_DSA_44_PUBKEY_BASE64),
                (ENV_TOKEN_SECRET_BASE64, ""),
            ],
        );
        return;
    }

    // Empty counts as unset, so the environment sets HS256 with a public key.
    assert_rejected(&config_without_jwt(), "HS256 has no public key");

    // The file's algorithm wins over the environment's.
    let config =
        load_config_from_str(&config_with_signing(r#"token-algorithm = "ml-dsa-44""#)).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::VerifyOnly(VerifyingKey::MlDsa44(_))
    ));

    // The environment's form and an older key in the file are not combined.
    assert_rejected(
        &config_with_storage(LOCAL_STORAGE),
        "configured in two forms",
    );
}

#[test]
fn test_debug_has_no_secret() {
    const TEST: &str = "config::tests::test_debug_has_no_secret";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let hs256 = hs256_secret_32();
    let rs256 = base64(RS256_PRIVATE_KEY_PEM);
    let cases = [
        (
            format!("token-hs256-secret-base64 = \"{hs256}\""),
            hs256.clone(),
        ),
        (
            format!("token-algorithm = \"hs256\"\ntoken-secret-base64 = \"{hs256}\""),
            hs256.clone(),
        ),
        (
            format!(
                "token-algorithm = \"ml-dsa-44\"\n\
                 token-secret-base64 = \"{TEST_ONLY_ML_DSA_44_SEED_BASE64}\""
            ),
            TEST_ONLY_ML_DSA_44_SEED_BASE64.to_string(),
        ),
        (
            format!("token-algorithm = \"rs256\"\ntoken-secret-base64 = \"{rs256}\""),
            rs256.clone(),
        ),
    ];

    for (signing, secret) in cases {
        let config = load_config_from_str(&config_with_signing(&signing)).unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("token_bound_issuer"), "{debug}");
        for fragment in secret.as_bytes().chunks(12) {
            let fragment = std::str::from_utf8(fragment).unwrap();
            assert!(!debug.contains(fragment), "{fragment:?} in {debug}");
        }
    }
}

/// Every source [`load_config`] reads refuses a configuration without a JWT key, and
/// [`check_config`] accepts it from each.
#[test]
fn test_every_load_path_refuses_missing_key() {
    const TEST: &str = "config::tests::test_every_load_path_refuses_missing_key";
    if !is_child(TEST) {
        // The environment's configuration, then the XDG one, with the out-of-box setup enabled.
        let encoded = base64(&config_without_jwt());
        run_child(TEST, &[(ENV_CONFIG_BASE64, &encoded)]);
        let config_home = TempDir::new();
        let data_home = TempDir::new();
        write_file(
            &config_home.path().join("atticus"),
            "server.toml",
            &config_without_jwt(),
        );
        run_child(
            TEST,
            &[
                ("XDG_CONFIG_HOME", config_home.path_str()),
                ("XDG_DATA_HOME", data_home.path_str()),
            ],
        );
        return;
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    for allow_oobe in [false, true] {
        let error = runtime.block_on(load_config(None, allow_oobe)).unwrap_err();
        assert!(
            format!("{error:#}").contains("You must configure JWT signing"),
            "{error:#}"
        );
    }
    let config = runtime.block_on(check_config(None)).unwrap();
    assert!(matches!(
        config.jwt.signing_config(),
        JWTSigningConfig::Missing(None)
    ));
}

#[test]
fn test_database_url_debug_masks_password() {
    let cases: &[(&str, Option<&str>, &[&str])] = &[
        (
            "postgresql://atticus:Hunter2Zq9xWv@db.example:5432/atticus",
            Some("postgresql://atticus:***@db.example:5432/atticus"),
            &["Hunter2Zq9xWv"],
        ),
        (
            "postgres://atticus@db.example/atticus?password=Fr5Gt8Hy2&sslmode=require",
            Some("postgres://atticus@db.example/atticus?password=***&sslmode=require"),
            &["Fr5Gt8Hy2"],
        ),
        (
            "postgres://atticus@db.example/atticus?sslmode=require&password=QpL7mN3vR8",
            Some("postgres://atticus@db.example/atticus?sslmode=require&password=***"),
            &["QpL7mN3vR8"],
        ),
        // sqlx percent-decodes query keys, so this is `password` too.
        (
            "postgres://atticus@db.example/atticus?pass%77ord=Bv3Nm6Kj9",
            Some("postgres://atticus@db.example/atticus?password=***"),
            &["Bv3Nm6Kj9"],
        ),
        (
            "postgresql://atticus:UserPw7Lk2@db.example/atticus?password=QueryPw3Mn8&sslmode=require",
            Some("postgresql://atticus:***@db.example/atticus?password=***&sslmode=require"),
            &["UserPw7Lk2", "QueryPw3Mn8"],
        ),
        (
            "postgres://atticus@db.example/atticus?sslpassword=Ks8Wq2Ld5",
            Some("postgres://atticus@db.example/atticus?sslpassword=***"),
            &["Ks8Wq2Ld5"],
        ),
        // Not a URL the server connects to, but it parses as one.
        ("db.example:5432 password=Vn4Jc7Rx2", None, &["Vn4Jc7Rx2"]),
        // The `/` in the password ends the port, leaving `Tz6Hy3@db.example` as the path.
        (
            "postgres://atticus:12/Tz6Hy3@db.example/atticus",
            None,
            &["Tz6Hy3"],
        ),
        ("not a url Gm5Bd8Ws1", None, &["Gm5Bd8Ws1"]),
    ];

    for &(url, masked, secrets) in cases {
        let config = load_config_from_str(&config_with_database_url(url)).unwrap();
        let debug = format!("{:?}", config.database);
        for secret in secrets {
            assert!(!debug.contains(secret), "{debug}");
        }
        match masked {
            Some(masked) => assert!(debug.contains(&format!("url: {masked:?}")), "{debug}"),
            None => assert!(debug.contains("url: <redacted>"), "{debug}"),
        }
        assert!(debug.contains("heartbeat: false"), "{debug}");
    }

    let config = load_config_from_str(&config_with_storage(LOCAL_STORAGE)).unwrap();
    let debug = format!("{:?}", config.database);
    assert!(debug.contains(r#"url: "sqlite::memory:""#), "{debug}");
}

#[test]
fn test_config_debug_redacts_secrets() {
    let storage = S3_STORAGE.replace(
        r#"secret_access_key = "secret""#,
        r#"secret_access_key = "S3cretAcc3ssKeyXq7""#,
    );
    let config = config_with_storage(&storage).replace(
        "sqlite::memory:",
        "postgresql://atticus:DbPassw0rdTk4@db.example/atticus",
    );
    let config = load_config_from_str(&config).unwrap();

    let debug = format!("{config:#?}");
    for secret in ["S3cretAcc3ssKeyXq7", "DbPassw0rdTk4", HS256_SECRET_BASE64] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("access_key_id: \"id\""), "{debug}");
    assert!(debug.contains("secret_access_key: <redacted>"), "{debug}");
    assert!(
        debug.contains(r#"url: "postgresql://atticus:***@db.example/atticus""#),
        "{debug}"
    );
}

/// The verifier that [`JWTConfig`] caches accepts and rejects the same tokens as the verifying
/// key of the configuration's [`SigningKey`], if it has one.
#[test]
fn test_verifier_matches_signing_key() {
    const TEST: &str = "config::tests::test_verifier_matches_signing_key";
    if !is_child(TEST) {
        run_child(TEST, &[]);
        return;
    }

    let hs256 = config_with_storage(LOCAL_STORAGE);
    let rs256_secret = config_with_signing(&format!(
        r#"token-rs256-secret-base64 = "{}""#,
        base64(RS256_PRIVATE_KEY_PEM)
    ));
    let rs256_pubkey = config_with_signing(&format!(
        r#"token-rs256-pubkey-base64 = "{}""#,
        base64(RS256_PUBLIC_KEY_PEM)
    ));
    let ml_dsa_44_secret = config_with_signing(&format!(
        "token-algorithm = \"ml-dsa-44\"\ntoken-secret-base64 = \"{TEST_ONLY_ML_DSA_44_SEED_BASE64}\""
    ));
    let ml_dsa_44_pubkey = config_with_signing(&format!(
        "token-algorithm = \"ml-dsa-44\"\ntoken-pubkey-base64 = \"{TEST_ONLY_ML_DSA_44_PUBKEY_BASE64}\""
    ));
    let other_hs256 = config_with_signing(&format!(
        r#"token-hs256-secret-base64 = "{}""#,
        base64("another secret of at least 32 bytes")
    ));

    let token = Token::new(
        "tester".to_string(),
        &(chrono::Utc::now() + chrono::Duration::hours(1)),
    );
    let issuer = Some("issuer".to_string());
    let audiences = Some(HashSet::from(["a".to_string()]));
    let other_issuer = Some("other".to_string());

    let signer = |config: &str| {
        load_config_from_str(config)
            .unwrap()
            .jwt
            .signing_config()
            .signer()
            .unwrap()
            .clone()
    };
    let hs256_signer = signer(&hs256);
    let rs256_signer = signer(&rs256_secret);
    let ml_dsa_44_signer = signer(&ml_dsa_44_secret);
    let other_signer = signer(&other_hs256);
    let jwts = [
        token.encode(&hs256_signer, &issuer, &audiences).unwrap(),
        token.encode(&rs256_signer, &issuer, &audiences).unwrap(),
        token
            .encode(&rs256_signer, &other_issuer, &audiences)
            .unwrap(),
        token
            .encode(&ml_dsa_44_signer, &issuer, &audiences)
            .unwrap(),
        token.encode(&other_signer, &issuer, &audiences).unwrap(),
        "not a jwt".to_string(),
    ];

    for (config, algorithm, expected) in [
        (
            &hs256,
            Algorithm::Hs256,
            [true, false, false, false, false, false],
        ),
        (
            &rs256_secret,
            Algorithm::Rs256,
            [false, true, false, false, false, false],
        ),
        (
            &rs256_pubkey,
            Algorithm::Rs256,
            [false, true, false, false, false, false],
        ),
        (
            &ml_dsa_44_secret,
            Algorithm::MlDsa44,
            [false, false, false, true, false, false],
        ),
        (
            &ml_dsa_44_pubkey,
            Algorithm::MlDsa44,
            [false, false, false, true, false, false],
        ),
    ] {
        let jwt_config = load_config_from_str(config).unwrap().jwt;
        let verifier = jwt_config.verifier().unwrap();
        assert_eq!(verifier.algorithm(), algorithm);
        let signing_config = jwt_config.signing_config();
        let full = signing_config.signer().map(|key| key.verifying_key());
        assert_eq!(
            full.is_none(),
            matches!(signing_config, JWTSigningConfig::VerifyOnly(_)),
            "{algorithm:?}"
        );

        for (jwt, expected) in jwts.iter().zip(expected) {
            let by_verifier = Token::from_jwt(jwt, verifier, &issuer, &audiences);
            assert_eq!(by_verifier.is_ok(), expected, "{algorithm:?}: {jwt}");
            if let Some(full) = &full {
                let by_full = Token::from_jwt(jwt, full, &issuer, &audiences);
                assert_eq!(by_full.is_ok(), expected, "{algorithm:?}: {jwt}");
            }
            if let Ok(decoded) = by_verifier {
                assert_eq!(decoded.sub(), Some("tester"));
            }
        }
    }
}

/// The base64 of 32 bytes of 0x01.
const KEK_BASE64: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

/// The base configuration with `table` as its `[cache-key-encryption]` table.
fn config_with_cache_key_encryption(table: &str) -> String {
    format!(
        "{}\n[cache-key-encryption]\n{table}\n",
        config_with_storage(LOCAL_STORAGE)
    )
}

#[test]
fn test_cache_key_encryption() {
    let config = load_config_from_str(&config_with_storage(LOCAL_STORAGE)).unwrap();
    let cke = config.cache_key_encryption;
    assert!(cke.kek_file.is_none() && cke.kek_base64.is_none());
    assert!(cke.previous_kek_files.is_empty());
    assert!(!cke.require_encrypted && !cke.allow_plaintext);

    let config = load_config_from_str(&config_with_cache_key_encryption(
        r#"
        kek-file = "/run/keys/kek"
        previous-kek-files = ["/run/keys/old1", "/run/keys/old2"]
        require-encrypted = true
        "#,
    ))
    .unwrap();
    let cke = config.cache_key_encryption;
    assert_eq!(cke.kek_file.as_deref(), Some(Path::new("/run/keys/kek")));
    assert!(cke.kek_base64.is_none());
    assert_eq!(
        cke.previous_kek_files,
        [PathBuf::from("/run/keys/old1"), "/run/keys/old2".into()]
    );
    assert!(cke.require_encrypted && !cke.allow_plaintext);

    let config = load_config_from_str(&config_with_cache_key_encryption(&format!(
        "kek-base64 = \"  {KEK_BASE64}\\n\"\nallow-plaintext = true"
    )))
    .unwrap();
    let cke = config.cache_key_encryption;
    assert_eq!(cke.kek_base64.as_deref(), Some(&[1u8; 32]));
    assert!(!cke.require_encrypted && cke.allow_plaintext);

    // Only previous keys, with the current one expected from elsewhere.
    let config = load_config_from_str(&config_with_cache_key_encryption(
        r#"previous-kek-files = ["/run/keys/old"]"#,
    ))
    .unwrap();
    assert!(config.cache_key_encryption.kek_file.is_none());

    let config = load_config_from_str(&config_with_cache_key_encryption("")).unwrap();
    assert!(config.cache_key_encryption.previous_kek_files.is_empty());
}

#[test]
fn test_cache_key_encryption_debug_hides_the_key() {
    let config = load_config_from_str(&config_with_cache_key_encryption(&format!(
        "kek-base64 = \"{KEK_BASE64}\""
    )))
    .unwrap();

    for debug in [
        format!("{:?}", config.cache_key_encryption),
        format!("{config:?}"),
    ] {
        assert!(!debug.contains(KEK_BASE64), "{debug}");
        assert!(!debug.contains("1, 1, 1"), "{debug}");
    }
}

#[test]
fn test_inline_kek_is_a_secret() {
    let path = Path::new("/etc/atticus/server.toml");
    let with_table =
        |table: &str| format!("{}[cache-key-encryption]\n{table}\n", config_without_jwt());
    let inline = with_table(&format!("kek-base64 = \"{KEK_BASE64}\""));
    let files = with_table(
        r#"
        kek-file = "/run/keys/kek"
        previous-kek-files = ["/run/keys/old"]
        "#,
    );

    assert!(holds_secret(&inline));
    assert!(!holds_secret(&files));
    assert!(permission_warning(path, 0o100640, &inline).is_some());
    assert_eq!(permission_warning(path, 0o100640, &files), None);
    assert_eq!(permission_warning(path, 0o100600, &inline), None);
}

#[test]
fn test_invalid_cache_key_encryption_is_rejected() {
    let short = BASE64_STANDARD.encode([1; 31]);
    let cases = [
        (
            format!("kek-file = \"/run/keys/kek\"\nkek-base64 = \"{KEK_BASE64}\""),
            "kek-file and kek-base64 are both set",
        ),
        (
            r#"kek-file = "keys/kek""#.to_string(),
            r#"absolute paths, but "keys/kek""#,
        ),
        (r#"kek-file = """#.to_string(), "absolute paths"),
        (
            r#"previous-kek-files = ["/run/keys/old", "old2"]"#.to_string(),
            r#"absolute paths, but "old2""#,
        ),
        (
            format!("kek-base64 = \"{short}\""),
            "kek-base64 is not the base64 encoding of exactly 32 bytes",
        ),
        (
            r#"kek-base64 = "not base64!""#.to_string(),
            "kek-base64 is not the base64 encoding of exactly 32 bytes",
        ),
        (
            r#"kek-base64 = """#.to_string(),
            "kek-base64 is not the base64 encoding of exactly 32 bytes",
        ),
        (r#"kek_file = "/run/keys/kek""#.to_string(), "unknown field"),
        (
            r#"previous-kek-file = "/run/keys/old""#.to_string(),
            "unknown field",
        ),
        (r#"require-encrypted = "yes""#.to_string(), "invalid type"),
        (r#"allow-plaintext = 1"#.to_string(), "invalid type"),
    ];

    for (table, expected) in cases {
        let toml = config_with_cache_key_encryption(&table);
        assert_rejected(&toml, expected);
        if let Err(e) = load_config_from_str(&toml) {
            assert!(!format!("{e:#}").contains(&short));
        }
    }
}

#[test]
fn test_template_cache_key_encryption_block_is_valid() {
    let template = include_str!("../config-template.toml")
        .replace("%database_url%", "sqlite::memory:")
        .replace("%storage_path%", "/var/lib/atticus/storage")
        .replace("%token_hs256_secret_base64%", HS256_SECRET_BASE64);

    let uncommented = [
        "[cache-key-encryption]",
        "kek-file",
        "previous-kek-files",
        "require-encrypted",
        "allow-plaintext",
    ];
    let template: String = template
        .lines()
        .map(|line| match line.strip_prefix('#') {
            Some(rest) if uncommented.iter().any(|key| rest.starts_with(key)) => rest,
            _ => line,
        })
        .flat_map(|line| [line, "\n"])
        .collect();
    assert!(template.contains("\n[cache-key-encryption]\n"));

    let config = load_config_from_str(&template).unwrap();
    assert!(config.cache_key_encryption.kek_file.is_some());
}

#[test]
fn test_compression_deprecation_warning() {
    let warning = |r#type| {
        CompressionConfig {
            r#type,
            ..Default::default()
        }
        .deprecation_warning()
    };

    assert_eq!(
        warning(CompressionType::Brotli),
        Some(
            "compression type \"brotli\" is deprecated and will be refused in a \
            future version; it disables chunking. Use \"zstd\" instead"
        )
    );
    for r#type in [
        CompressionType::None,
        CompressionType::Zstd,
        CompressionType::Xz,
    ] {
        assert_eq!(warning(r#type), None);
    }
}

/// While chunking is enabled, a zero chunk size, sizes not ordered
/// min <= avg <= max, or a min equal to the max (on which the chunker never
/// makes progress) are refused when the configuration is loaded, so that
/// `--mode check-config` catches them instead of chunked uploads failing or
/// hanging. With chunking disabled the sizes are unused and not checked.
#[test]
fn test_invalid_chunk_sizes_are_rejected() {
    let local = config_with_storage(LOCAL_STORAGE);
    load_config_from_str(&local).unwrap();
    load_config_from_str(&local.replacen("avg-size = 65536", "avg-size = 16384", 1)).unwrap();

    let cases = [
        ("min-size = 16384", "min-size = 0"),
        ("avg-size = 65536", "avg-size = 0"),
        ("max-size = 262144", "max-size = 0"),
        ("min-size = 16384", "min-size = 1048576"),
        ("avg-size = 65536", "avg-size = 8192"),
        ("avg-size = 65536", "avg-size = 524288"),
    ];

    for (from, to) in cases {
        assert!(local.contains(from), "{from:?} is not in the base config");
        let toml = local.replacen(from, to, 1);
        assert!(
            load_config_from_str(&toml).is_err(),
            "chunking with {to:?} was accepted"
        );
    }

    let equal = local
        .replacen("avg-size = 65536", "avg-size = 16384", 1)
        .replacen("max-size = 262144", "max-size = 16384", 1);
    assert!(
        load_config_from_str(&equal).is_err(),
        "chunking with min-size == max-size was accepted"
    );

    let disabled = local
        .replacen("nar-size-threshold = 65536", "nar-size-threshold = 0", 1)
        .replacen("min-size = 16384", "min-size = 0", 1)
        .replacen("max-size = 262144", "max-size = 0", 1);
    assert!(disabled.contains("nar-size-threshold = 0"));
    load_config_from_str(&disabled).unwrap();
}

/// An S3 or GCS endpoint with a username or password is refused when the
/// configuration is loaded, so that `--mode check-config` catches it.
#[test]
fn test_storage_endpoint_with_userinfo_is_rejected() {
    let cases = [
        (S3_STORAGE, "http://127.0.0.1:9000"),
        (GCS_STORAGE, "endpoint = \"http://127.0.0.1\""),
    ];
    for (storage, endpoint) in cases {
        assert!(
            storage.contains(endpoint),
            "{endpoint:?} is not in {storage}"
        );
        let with_userinfo = endpoint.replacen("http://", "http://user:secret@", 1);
        let toml = config_with_storage(&storage.replacen(endpoint, &with_userinfo, 1));
        let err = format!("{:#}", load_config_from_str(&toml).unwrap_err());
        assert!(err.contains("username or password"), "{err}");
    }
}
