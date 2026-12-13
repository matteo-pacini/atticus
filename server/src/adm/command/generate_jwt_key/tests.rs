use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use chrono::{Duration, Utc};
use clap::Parser;

use super::{GenerateJwtKey, GeneratedKey, emit, generate};
use crate::{Command, Opts};
use attic_server::access::{Algorithm, Token, decode_secret_base64};
use attic_server::config::Config;
use attic_server::testing::HS256_SECRET_BASE64;

/// The comment between the `[jwt.signing]` and `[[jwt.also-verify]]` forms of
/// the public configuration.
const ALSO_VERIFY_COMMENT: &str =
    "# or, to keep accepting this key's tokens after you move to another key:\n";

/// Parses `atticusadm generate-jwt-key` with `args`.
fn parse(args: &[&str]) -> Result<GenerateJwtKey, clap::Error> {
    let opts = Opts::try_parse_from(["atticusadm", "generate-jwt-key"].iter().chain(args))?;
    let Command::GenerateJwtKey(sub) = opts.command else {
        panic!("not generate-jwt-key");
    };
    Ok(sub)
}

/// Returns the algorithm and secret of the lines in a secret file.
fn parse_secret_env(secret_env: &str) -> (&str, &str) {
    let lines: Vec<&str> = secret_env.lines().collect();
    assert_eq!(lines.len(), 2, "{} lines", lines.len());
    let algorithm = lines[0]
        .strip_prefix("ATTICUS_SERVER_TOKEN_ALGORITHM=")
        .expect("first line is the algorithm");
    let secret = lines[1]
        .strip_prefix("ATTICUS_SERVER_TOKEN_SECRET_BASE64=")
        .expect("second line is the secret");
    (algorithm, secret)
}

/// Returns the base64 secret of `key`.
fn secret_of(key: &GeneratedKey) -> &str {
    parse_secret_env(&key.secret_env).1
}

/// Parses a configuration whose `[jwt.signing]` is `signing`.
fn config_with_signing(signing: &str) -> Config {
    toml::from_str(&format!(
        r#"
        [database]
        url = "sqlite::memory:"

        [storage]
        type = "local"
        path = "/nonexistent"

        [chunking]
        nar-size-threshold = 0
        min-size = 1024
        avg-size = 4096
        max-size = 16384

        {signing}
        "#
    ))
    .unwrap()
}

/// Runs [`emit`], returning its result and what it wrote to stdout and stderr.
fn emit_captured(key: &GeneratedKey, secret_file: &Path) -> (anyhow::Result<()>, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = emit(key, secret_file, &mut stdout, &mut stderr);
    (
        result,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn generated_keys_load_and_sign() {
    for (alg, name) in [
        (Algorithm::Hs256, "hs256"),
        (Algorithm::MlDsa44, "ml-dsa-44"),
    ] {
        let key = generate(alg).unwrap();
        let (algorithm, secret) = parse_secret_env(&key.secret_env);
        assert_eq!(algorithm, name);
        assert!(!key.public.contains(secret), "{name}: secret in public");
        assert!(!key.notes.contains(secret), "{name}: secret in notes");

        // The secret file's values, as `[jwt.signing]`, sign tokens.
        let config = config_with_signing(&format!(
            "[jwt.signing]\ntoken-algorithm = \"{algorithm}\"\ntoken-secret-base64 = \"{secret}\"\n"
        ));
        let signer = config.jwt.signing_config().signer().unwrap();
        assert_eq!(signer.algorithm(), alg);
        let jwt = Token::new("alice".to_string(), &(Utc::now() + Duration::hours(1)))
            .encode(signer, &None, &None)
            .unwrap();

        match alg {
            Algorithm::Hs256 => {
                assert!(
                    key.public.contains("HS256 has no public key"),
                    "{}",
                    key.public
                );
                assert!(!key.public.contains("also-verify"), "{}", key.public);
                assert!(key.notes.is_empty(), "{}", key.notes);
            }
            _ => {
                let (signing, also_verify) = key.public.split_once(ALSO_VERIFY_COMMENT).unwrap();
                let entry = also_verify.strip_prefix("[[jwt.also-verify]]\n").unwrap();
                assert!(
                    signing.ends_with(&format!("\n[jwt.signing]\n{entry}")),
                    "{signing}"
                );

                // The [jwt.signing] form verifies the token on its own.
                let verify_only = config_with_signing(signing);
                let verifier = verify_only.jwt.verifier().unwrap();
                assert!(verify_only.jwt.signing_config().signer().is_none());
                let token = Token::from_jwt(&jwt, verifier, &None, &None).unwrap();
                assert_eq!(token.sub(), Some("alice"));

                let kid = verifier.key_id().unwrap();
                assert!(
                    key.public
                        .starts_with(&format!("# kid (RFC 7638 thumbprint): {kid}\n")),
                    "{}",
                    key.public
                );
                assert!(key.notes.contains("4096 bytes"), "{}", key.notes);

                // The [[jwt.also-verify]] form, next to another signing key, verifies it too.
                let rotated = config_with_signing(&format!(
                    "[jwt.signing]\ntoken-algorithm = \"hs256\"\n\
                     token-secret-base64 = \"{HS256_SECRET_BASE64}\"\n{also_verify}"
                ));
                assert_eq!(
                    rotated.jwt.verifier().unwrap().algorithm(),
                    Algorithm::Hs256
                );
                let verifiers = rotated.jwt.verifiers().unwrap();
                assert_eq!(verifiers.keys().len(), 2);
                let token = verifiers.verify(&jwt, &None, &None).unwrap();
                assert_eq!(token.sub(), Some("alice"));
            }
        }
    }
}

#[test]
fn generated_keys_are_random() {
    for alg in [Algorithm::Hs256, Algorithm::MlDsa44] {
        let a = generate(alg).unwrap();
        let b = generate(alg).unwrap();
        assert_ne!(secret_of(&a), secret_of(&b));
        let decoded = decode_secret_base64(alg, secret_of(&a)).unwrap();
        assert_eq!(decoded.algorithm(), alg);
    }
}

#[test]
fn secret_file_is_private_and_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("atticusd.env");

    for alg in [Algorithm::Hs256, Algorithm::MlDsa44] {
        let key = generate(alg).unwrap();
        let secret = secret_of(&key);
        let (result, stdout, stderr) = emit_captured(&key, &path);
        result.unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), key.secret_env);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");

        assert_eq!(stdout, key.public);
        assert!(!stdout.contains(secret), "secret on stdout");
        assert!(!stderr.contains(secret), "secret on stderr");
        assert!(stderr.contains("(mode 0600)"), "{stderr}");

        // A second run refuses the existing file and leaves it alone.
        let other = generate(alg).unwrap();
        let (result, stdout, stderr) = emit_captured(&other, &path);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("File exists"), "{error}");
        assert!(stdout.is_empty() && stderr.is_empty(), "{stdout}{stderr}");
        assert_eq!(fs::read_to_string(&path).unwrap(), key.secret_env);

        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn dash_prints_only_the_secret_to_stdout() {
    for alg in [Algorithm::Hs256, Algorithm::MlDsa44] {
        let key = generate(alg).unwrap();
        let (result, stdout, stderr) = emit_captured(&key, Path::new("-"));
        result.unwrap();

        assert_eq!(stdout, key.secret_env);
        assert!(!stderr.contains(secret_of(&key)), "secret on stderr");
        assert!(stderr.starts_with(&key.public), "{stderr}");
        assert!(!Path::new("-").exists());
    }
}

#[test]
fn rs256_is_refused_with_advice() {
    let error = parse(&["--algorithm", "rs256", "--secret-file", "x"]).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("RS256 is deprecated") && message.contains("use ml-dsa-44 or hs256"),
        "{message}"
    );

    let message = parse(&["--algorithm", "ML-DSA-44", "--secret-file", "x"])
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("possible values: hs256, ml-dsa-44"),
        "{message}"
    );
}

#[test]
fn arguments() {
    for (value, alg) in [
        ("hs256", Algorithm::Hs256),
        ("ml-dsa-44", Algorithm::MlDsa44),
    ] {
        let sub = parse(&["--algorithm", value, "--secret-file", "-"]).unwrap();
        assert_eq!(sub.algorithm, alg);
        assert_eq!(sub.secret_file, Path::new("-"));
    }
    assert!(parse(&["--algorithm", "hs256"]).is_err());
    assert!(parse(&["--secret-file", "x"]).is_err());
}
