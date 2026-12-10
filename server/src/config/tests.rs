use std::collections::HashMap;

use super::*;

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

fn config_with_storage(storage: &str) -> String {
    BASE_CONFIG.replace("{storage}", storage)
}

/// Whether this process is the re-executed child for `test`.
fn is_child(test: &str) -> bool {
    env::var_os(CHILD_ENV).is_some_and(|v| v == test)
}

/// Re-executes this test binary to run only `test`, with every server environment
/// variable removed and `vars` set, and asserts that it passed.
fn run_child(test: &str, vars: &[(&str, &str)]) -> std::process::Output {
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

fn assert_rejected(toml: &str, expected: &str) {
    match load_config_from_str(toml) {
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
        config.jwt.signing_config,
        JWTSigningConfig::HS256SignAndVerify(_)
    ));
    assert!(config.unknown_keys().is_empty());

    let config = load_config_from_str(&config_with_storage(S3_STORAGE)).unwrap();
    assert!(matches!(config.storage, StorageConfig::S3(_)));
    assert!(config.unknown_keys().is_empty());
}

#[test]
fn test_template_is_valid() {
    let template = include_str!("../config-template.toml")
        .replace("%database_url%", "sqlite::memory:")
        .replace("%storage_path%", "/var/lib/atticus/storage")
        .replace(
            r#"token-rs256-secret-base64 = "%token_rs256_secret_base64%""#,
            &format!(r#"token-hs256-secret-base64 = "{HS256_SECRET_BASE64}""#),
        );

    let config = load_config_from_str(&template).unwrap();
    assert!(config.unknown_keys().is_empty());
}

#[test]
fn test_unknown_nested_keys_are_ignored() {
    let local = config_with_storage(LOCAL_STORAGE);
    let s3 = config_with_storage(S3_STORAGE);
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
            "unknown variant",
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
        config.jwt.signing_config,
        JWTSigningConfig::HS256SignAndVerify(_)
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
        config.jwt.signing_config,
        JWTSigningConfig::HS256SignAndVerify(_)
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
