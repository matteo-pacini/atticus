use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use sea_orm::ActiveValue::Set;

use super::{Check, check};
use crate::StateInner;
use crate::cache_keyring::CacheKeyring;
use crate::testing::TestServer;
use attic::signing::NixKeypair;

const KEK: [u8; 32] = [7; 32];
const OTHER_KEK: [u8; 32] = [8; 32];

/// A database URL that cannot be opened.
const BAD_DATABASE_URL: &str = "sqlite:///nonexistent-atticus-test-dir/server.db?mode=ro";

const ENCRYPT_ADVICE: &str =
    "run \"atticusadm cache-keys encrypt\" (on NixOS: \"atticusd-atticusadm cache-keys encrypt\")";

fn kek_config(extra: &str) -> String {
    format!(
        "[cache-key-encryption]\nkek-base64 = \"{}\"\n{extra}",
        STANDARD.encode(KEK)
    )
}

fn keyring(kek: [u8; 32]) -> CacheKeyring {
    CacheKeyring::from_keys(Some(kek), &[]).unwrap()
}

fn kid(kek: [u8; 32]) -> String {
    keyring(kek).current.unwrap().id
}

/// Seeds a cache whose keypair is sealed under `kek` for the cache `aad_name`.
async fn seed_envelope(
    server: &TestServer,
    name: &str,
    kek: [u8; 32],
    aad_name: &str,
    deleted: bool,
) {
    let sealed = keyring(kek)
        .seal(aad_name, &NixKeypair::generate(name).unwrap())
        .unwrap();
    server
        .seed_cache(name, |m| {
            m.keypair = Set(sealed);
            if deleted {
                m.deleted_at = Set(Some(Utc::now()));
            }
        })
        .await;
}

async fn seed_plaintext(server: &TestServer, name: &str, deleted: bool) {
    server
        .seed_cache(name, |m| {
            if deleted {
                m.deleted_at = Set(Some(Utc::now()));
            }
        })
        .await;
}

async fn run(server: &TestServer) -> Check {
    check(server.state()).await
}

/// Without a keyring, the check warns and does not open the database.
#[tokio::test]
async fn no_keyring_warns_without_the_database() {
    let server = TestServer::new().await;
    for url in [server.config().database.url.as_str(), BAD_DATABASE_URL] {
        let mut config = server.config().clone();
        config.database.url = url.to_string();
        let state = StateInner::new(config, None).await;

        let result = check(&state).await;
        assert!(result.refusal.is_none());
        assert_eq!(result.lines.len(), 1, "{:?}", result.lines);
        let line = &result.lines[0];
        assert!(
            line.starts_with("warning: cache signing keys are stored unencrypted"),
            "{line}"
        );
        assert!(line.contains("refused in a future version"), "{line}");
        assert!(line.contains("allow-plaintext"), "{line}");
        assert!(state.database.get().is_none(), "{url}");
    }
}

/// allow-plaintext silences the warning.
#[tokio::test]
async fn no_keyring_with_allow_plaintext_is_silent() {
    let server = TestServer::with_config("[cache-key-encryption]\nallow-plaintext = true\n").await;
    seed_plaintext(&server, "plain", false).await;

    let result = run(&server).await;
    assert!(result.lines.is_empty(), "{:?}", result.lines);
    assert!(result.refusal.is_none());
}

/// Envelopes under the current key need no message.
#[tokio::test]
async fn encrypted_rows_are_quiet() {
    let server = TestServer::with_config(&kek_config("")).await;
    server.create_cache("sealed", false).await;
    seed_envelope(&server, "deleted", KEK, "deleted", true).await;

    let result = run(&server).await;
    assert!(result.lines.is_empty(), "{:?}", result.lines);
    assert!(result.refusal.is_none());
}

/// With a keyring, live plaintext rows warn and name the encrypt commands.
#[tokio::test]
async fn plaintext_rows_with_a_keyring_warn() {
    let server = TestServer::with_config(&kek_config("")).await;
    seed_plaintext(&server, "plain", false).await;
    seed_plaintext(&server, "deleted", true).await;
    server.create_cache("sealed", false).await;

    let result = run(&server).await;
    assert!(result.refusal.is_none());
    assert_eq!(
        result.lines,
        vec![format!(
            "warning: 1 cache signing keys are stored unencrypted; {ENCRYPT_ADVICE}"
        )]
    );
}

/// require-encrypted refuses live plaintext rows, but not soft-deleted ones.
#[tokio::test]
async fn require_encrypted_refuses_live_plaintext() {
    let server = TestServer::with_config(&kek_config("require-encrypted = true")).await;
    seed_plaintext(&server, "deleted", true).await;
    assert!(run(&server).await.refusal.is_none());

    seed_plaintext(&server, "plain", false).await;
    let result = run(&server).await;
    let refusal = result.refusal.as_deref().expect("the check refuses");
    assert!(refusal.contains("require-encrypted"), "{refusal}");
    assert!(refusal.contains(ENCRYPT_ADVICE), "{refusal}");
    assert!(result.report().is_err());
}

/// An unknown key id on a live row refuses, naming the key id.
#[tokio::test]
async fn unknown_kid_on_a_live_row_refuses() {
    let server = TestServer::with_config(&kek_config("")).await;
    server.create_cache("sealed", false).await;
    seed_envelope(&server, "foreign", OTHER_KEK, "foreign", false).await;

    let result = run(&server).await;
    let refusal = result.refusal.as_deref().expect("the check refuses");
    assert_eq!(
        refusal,
        format!(
            "1 cache signing keys are encrypted with key id(s) {}, which are not configured",
            kid(OTHER_KEK)
        )
    );
    assert!(result.report().is_err());
}

/// An unknown key id on a soft-deleted row only warns.
#[tokio::test]
async fn unknown_kid_on_a_soft_deleted_row_warns() {
    let server = TestServer::with_config(&kek_config("")).await;
    seed_envelope(&server, "foreign", OTHER_KEK, "foreign", true).await;

    let result = run(&server).await;
    assert!(result.refusal.is_none(), "{:?}", result.refusal);
    assert_eq!(result.lines.len(), 1, "{:?}", result.lines);
    let line = &result.lines[0];
    assert!(line.starts_with("warning:"), "{line}");
    assert!(line.contains("\"foreign\""), "{line}");
    assert!(line.contains(&kid(OTHER_KEK)), "{line}");
    assert!(result.report().is_ok());
}

/// An envelope that does not open with a known key reports an error for its
/// cache, and the server still starts.
#[tokio::test]
async fn envelope_that_does_not_open_reports_its_cache() {
    let server = TestServer::with_config(&kek_config("")).await;
    seed_envelope(&server, "moved", KEK, "elsewhere", false).await;
    server.create_cache("sealed", false).await;

    let result = run(&server).await;
    assert!(result.refusal.is_none(), "{:?}", result.refusal);
    assert_eq!(result.lines.len(), 1, "{:?}", result.lines);
    let line = &result.lines[0];
    assert!(line.starts_with("error:"), "{line}");
    assert!(line.contains("\"moved\""), "{line}");
}

/// A database that cannot be opened skips the check with a warning.
#[tokio::test]
async fn database_failure_skips_the_check() {
    let server = TestServer::with_config(&kek_config("require-encrypted = true")).await;
    let mut config = server.config().clone();
    config.database.url = BAD_DATABASE_URL.to_string();
    let state = StateInner::new(config, Some(keyring(KEK).into())).await;

    let result = check(&state).await;
    assert!(result.refusal.is_none(), "{:?}", result.refusal);
    assert_eq!(result.lines.len(), 1, "{:?}", result.lines);
    assert!(
        result.lines[0].starts_with("warning: skipping the check of stored cache signing keys"),
        "{}",
        result.lines[0]
    );
}

/// A decrypt-only keyring warns that new keys are stored unencrypted, and
/// does not advise encrypting existing ones.
#[tokio::test]
async fn decrypt_only_keyring_warns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kek");
    std::fs::write(&path, STANDARD.encode(KEK)).unwrap();
    let server = TestServer::with_config(&format!(
        "[cache-key-encryption]\nprevious-kek-files = [{:?}]\n",
        path.display().to_string()
    ))
    .await;
    seed_plaintext(&server, "plain", false).await;

    let result = run(&server).await;
    assert!(result.refusal.is_none());
    assert_eq!(result.lines.len(), 1, "{:?}", result.lines);
    assert!(
        result.lines[0].contains("new cache signing keys are stored unencrypted"),
        "{}",
        result.lines[0]
    );
}
