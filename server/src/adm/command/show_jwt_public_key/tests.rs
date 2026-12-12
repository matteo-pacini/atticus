use std::fs;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{Duration, Utc};
use clap::Parser;

use super::{ShowJwtPublicKey, output};
use crate::{Command, Opts};
use attic_server::access::{Algorithm, SigningKey, Token, decode_pubkey_base64};
use attic_server::config::Config;
use attic_server::testing::{
    HS256_SECRET_BASE64, ML_DSA_44_SEED_BASE64, RS256_PRIVATE_KEY_PEM, Signing, TestServer,
    ml_dsa_44_signing_key, rs256_keypair,
};

/// The public key of [`ML_DSA_44_SEED_BASE64`].
const ML_DSA_44_PUBKEY_BASE64: &str =
    include_str!("../../../../../token/src/test-keys/ml-dsa-44.pub.b64");

/// Parses `atticusadm show-jwt-public-key` with `args`.
fn parse(args: &[&str]) -> Result<ShowJwtPublicKey, clap::Error> {
    let opts = Opts::try_parse_from(["atticusadm", "show-jwt-public-key"].iter().chain(args))?;
    let Command::ShowJwtPublicKey(sub) = opts.command else {
        panic!("not show-jwt-public-key");
    };
    Ok(sub)
}

/// Returns the `token-algorithm` and `token-pubkey-base64` values in `config`.
fn public_values(config: &str) -> (&str, &str) {
    let value = |key: &str| {
        config
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key} = \"")))
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or_else(|| panic!("no {key} in {config}"))
    };
    (value("token-algorithm"), value("token-pubkey-base64"))
}

/// Returns a token for `alice`, signed by `signer`.
fn token_of(signer: &SigningKey) -> String {
    Token::new("alice".to_string(), &(Utc::now() + Duration::hours(1)))
        .encode(signer, &None, &None)
        .unwrap()
}

/// Asserts that `config` is the key as [jwt.signing], then as an
/// `[[jwt.also-verify]]` entry, and that the entry, next to an HS256 signing
/// key, verifies `signer`'s tokens. Returns what precedes [jwt.signing].
fn assert_also_verify_entry<'a>(config: &'a str, signer: &SigningKey) -> &'a str {
    let (head, entry) = config.split_once("[jwt.signing]\n").unwrap();
    let (entry, also_verify) = entry
        .split_once(
            "# or, to keep accepting this key's tokens after you move to another key:\n\
             [[jwt.also-verify]]\n",
        )
        .unwrap_or_else(|| panic!("no [[jwt.also-verify]] form in {config}"));
    assert_eq!(entry, also_verify, "the two forms differ");

    let rotated: Config = toml::from_str(&format!(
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

        [jwt.signing]
        token-algorithm = "hs256"
        token-secret-base64 = "{HS256_SECRET_BASE64}"

        [[jwt.also-verify]]
        {also_verify}
        "#
    ))
    .unwrap();
    assert_eq!(
        rotated.jwt.verifier().unwrap().algorithm(),
        Algorithm::Hs256
    );
    let verifiers = rotated.jwt.verifiers().unwrap();
    assert_eq!(verifiers.keys().len(), 2);
    let token = verifiers.verify(&token_of(signer), &None, &None).unwrap();
    assert_eq!(token.sub(), Some("alice"));
    head
}

/// Asserts that `config` holds the public key that verifies `signer`'s tokens.
fn assert_verifies(config: &str, alg: Algorithm, signer: &SigningKey) {
    let (algorithm, pubkey) = public_values(config);
    let expected = match alg {
        Algorithm::Rs256 => "rs256",
        Algorithm::MlDsa44 => "ml-dsa-44",
        Algorithm::Hs256 => unreachable!(),
    };
    assert_eq!(algorithm, expected);

    let verifier = decode_pubkey_base64(alg, pubkey).unwrap();
    let token = Token::from_jwt(&token_of(signer), &verifier, &None, &None).unwrap();
    assert_eq!(token.sub(), Some("alice"));
}

#[tokio::test]
async fn shows_the_configured_ml_dsa_44_key() {
    for signing in [Signing::MlDsa44, Signing::MlDsa44VerifyOnly] {
        let server = TestServer::builder().signing(signing).build().await;
        let sub = parse(&[]).unwrap();
        assert!(sub.needs_config());
        let config = output(&sub, Some(server.config())).unwrap();

        assert_eq!(public_values(&config).1, ML_DSA_44_PUBKEY_BASE64.trim());
        let kid = ml_dsa_44_signing_key()
            .verifying_key()
            .key_id()
            .unwrap()
            .to_owned();
        assert_eq!(
            assert_also_verify_entry(&config, &ml_dsa_44_signing_key()),
            format!("# kid (RFC 7638 thumbprint): {kid}\n"),
        );
        assert_verifies(&config, Algorithm::MlDsa44, &ml_dsa_44_signing_key());
        assert!(!config.contains(ML_DSA_44_SEED_BASE64), "seed in output");
    }
}

#[tokio::test]
async fn shows_the_configured_rs256_key() {
    let rs256 = SigningKey::Rs256(Box::new(rs256_keypair().clone()));
    for signing in [Signing::Rs256, Signing::Rs256VerifyOnly] {
        let server = TestServer::builder().signing(signing).build().await;
        let config = output(&parse(&[]).unwrap(), Some(server.config())).unwrap();

        assert_eq!(assert_also_verify_entry(&config, &rs256), "");
        assert_verifies(&config, Algorithm::Rs256, &rs256);
        let pem = BASE64_STANDARD.decode(public_values(&config).1).unwrap();
        assert!(
            pem.starts_with(b"-----BEGIN PUBLIC KEY-----"),
            "{}",
            String::from_utf8_lossy(&pem)
        );
    }
}

#[test]
fn shows_a_key_from_a_file_without_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let path_str = path.to_str().unwrap();
    let rs256 = SigningKey::Rs256(Box::new(rs256_keypair().clone()));

    for (alg, name, secret, signer) in [
        (
            Algorithm::MlDsa44,
            "ml-dsa-44",
            ML_DSA_44_SEED_BASE64.to_string(),
            ml_dsa_44_signing_key(),
        ),
        (
            Algorithm::Rs256,
            "rs256",
            BASE64_STANDARD.encode(RS256_PRIVATE_KEY_PEM),
            rs256.clone(),
        ),
    ] {
        // With a trailing newline, as `base64 -w0 >` or an editor leaves it.
        fs::write(&path, format!("{secret}\n")).unwrap();
        let sub = parse(&["--key-file", path_str, "--algorithm", name]).unwrap();
        assert!(!sub.needs_config());
        let config = output(&sub, None).unwrap();
        assert_verifies(&config, alg, &signer);
        assert_also_verify_entry(&config, &signer);
        assert!(!config.contains(secret.trim()), "secret in output");
    }

    // The wrong algorithm for the key says so.
    fs::write(&path, BASE64_STANDARD.encode(RS256_PRIVATE_KEY_PEM)).unwrap();
    let sub = parse(&["--key-file", path_str, "--algorithm", "ml-dsa-44"]).unwrap();
    let error = format!("{:#}", output(&sub, None).unwrap_err());
    assert!(error.contains("This is a PEM key"), "{error}");
}

#[tokio::test]
async fn hs256_is_refused() {
    let message = "HS256 has no public key";

    let server = TestServer::new().await;
    let error = output(&parse(&[]).unwrap(), Some(server.config())).unwrap_err();
    assert!(error.to_string().contains(message), "{error}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    fs::write(&path, HS256_SECRET_BASE64).unwrap();
    let sub = parse(&["--key-file", path.to_str().unwrap(), "--algorithm", "hs256"]).unwrap();
    let error = output(&sub, None).unwrap_err().to_string();
    assert!(error.contains(message), "{error}");
    assert!(!error.contains(HS256_SECRET_BASE64), "secret in error");
}

#[test]
fn key_file_and_algorithm_go_together() {
    assert!(parse(&["--key-file", "k"]).is_err());
    assert!(parse(&["--algorithm", "ml-dsa-44"]).is_err());
    let message = parse(&["--key-file", "k", "--algorithm", "ML-DSA-44"])
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("possible values: hs256, ml-dsa-44, rs256"),
        "{message}"
    );
}
