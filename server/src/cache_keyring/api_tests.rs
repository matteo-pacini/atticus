//! Tests of the API paths that write and read cache keypairs, with and
//! without a cache key encryption key.

use axum::body::Body;
use axum::http::Method;
use base64::{Engine, engine::general_purpose::STANDARD};
use sea_orm::ActiveValue::Set;
use serde_json::Value;

use super::{CacheKeyring, StoredKeypair, classify};
use crate::database::entity::Json as DbJson;
use crate::narinfo::NarInfo;
use crate::testing::{TestServer, body_json, body_string};
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};
use attic::signing::{NixKeypair, NixPublicKey};

/// The KEK the servers in these tests are configured with.
const KEK: [u8; 32] = [7; 32];

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// The body of every sanitised internal error.
const SANITISED: &str = r#"{"code":500,"error":"InternalServerError","message":"The server encountered an internal error or misconfiguration."}"#;

/// A way to write a cache's keypair through the API.
#[derive(Debug, Clone, Copy)]
enum Write {
    CreateGenerate,
    CreateKeypair,
    ConfigureGenerate,
    ConfigureKeypair,
}

const WRITES: [Write; 4] = [
    Write::CreateGenerate,
    Write::CreateKeypair,
    Write::ConfigureGenerate,
    Write::ConfigureKeypair,
];

fn kek_config(extra: &str) -> String {
    format!(
        "[cache-key-encryption]\nkek-base64 = \"{}\"\n{extra}",
        STANDARD.encode(KEK)
    )
}

fn keyring() -> CacheKeyring {
    CacheKeyring::from_keys(Some(KEK), &[]).unwrap()
}

fn kek_id() -> String {
    keyring().current.unwrap().id
}

/// Writes the keypair of the new cache `name` as `write` says, and returns the
/// keypair the client supplied, if any.
async fn write_keypair(server: &TestServer, name: &str, write: Write) -> Option<NixKeypair> {
    let supplied = match write {
        Write::CreateKeypair | Write::ConfigureKeypair => {
            Some(NixKeypair::generate("client-supplied").unwrap())
        }
        Write::CreateGenerate | Write::ConfigureGenerate => None,
    };
    let keypair_config = || match &supplied {
        Some(keypair) => KeypairConfig::Keypair(keypair.export_keypair().parse().unwrap()),
        None => KeypairConfig::Generate,
    };

    let mut before = None;
    let (method, body) = match write {
        Write::CreateGenerate | Write::CreateKeypair => (
            Method::POST,
            serde_json::to_vec(&CreateCacheRequest {
                keypair: keypair_config(),
                is_public: false,
                store_dir: "/nix/store".to_string(),
                priority: 41,
                upstream_cache_key_names: vec![],
            })
            .unwrap(),
        ),
        Write::ConfigureGenerate | Write::ConfigureKeypair => {
            server.create_cache(name, false).await;
            before = Some(server.find_cache(name).await.unwrap().keypair);
            (
                Method::PATCH,
                serde_json::to_vec(&CacheConfig {
                    keypair: Some(keypair_config()),
                    ..CacheConfig::blank()
                })
                .unwrap(),
            )
        }
    };

    let req = TestServer::req(
        method,
        &format!("/_api/v1/cache-config/{name}"),
        Some(&server.admin_token()),
    )
    .header("Content-Type", "application/json")
    .body(Body::from(body))
    .unwrap();
    let res = server.send(req).await;
    let status = res.status();
    assert_eq!(status, 200, "{write:?}: {}", body_string(res).await);
    if let Some(before) = before {
        assert_ne!(server.find_cache(name).await.unwrap().keypair, before);
    }

    supplied
}

/// Seeds an object in `cache` and returns the narinfo GET response.
///
/// The object has a reference: the narinfo parser does not read the line
/// after an empty `References:`.
async fn get_narinfo(server: &TestServer, cache: &str) -> axum::http::Response<Body> {
    let cache_id = server.find_cache(cache).await.unwrap().id;
    let nar = server.seed_nar(|_| {}).await;
    server
        .seed_object(cache_id, nar.id, STORE_PATH_HASH, |o| {
            o.references = Set(DbJson(vec![format!("{STORE_PATH_HASH}-dep")]))
        })
        .await;
    server
        .get(
            &format!("/{cache}/{STORE_PATH_HASH}.narinfo"),
            Some(&server.admin_token()),
        )
        .await
}

async fn get_cache_config(server: &TestServer, cache: &str) -> axum::http::Response<Body> {
    server
        .get(
            &format!("/_api/v1/cache-config/{cache}"),
            Some(&server.admin_token()),
        )
        .await
}

/// Checks the stored row of `cache`, the public key the API returns, and the
/// signature of a narinfo.
async fn check_cache(server: &TestServer, cache: &str, encrypted: bool, write: Write) {
    let row = server.find_cache(cache).await.unwrap();
    let stored = if encrypted {
        assert_eq!(
            classify(&row.keypair),
            StoredKeypair::Envelope {
                kid: kek_id().as_str()
            },
            "{write:?}"
        );
        keyring().open(cache, &row.keypair).unwrap()
    } else {
        assert_eq!(
            classify(&row.keypair),
            StoredKeypair::Plaintext,
            "{write:?}"
        );
        row.keypair.parse::<NixKeypair>().unwrap()
    };

    let res = get_cache_config(server, cache).await;
    assert_eq!(res.status(), 200, "{write:?}");
    let config: CacheConfig = body_json(res).await;
    let public_key = config.public_key.unwrap();
    assert_eq!(public_key, stored.export_public_key(), "{write:?}");

    let res = get_narinfo(server, cache).await;
    assert_eq!(res.status(), 200, "{write:?}");
    let body = body_string(res).await;
    let narinfo = NarInfo::from_str(&body).unwrap();
    let signature = narinfo
        .signature()
        .unwrap_or_else(|| panic!("{write:?}: the narinfo is not signed: {body}"));
    public_key
        .parse::<NixPublicKey>()
        .unwrap()
        .verify(&narinfo.fingerprint(), signature)
        .unwrap_or_else(|e| panic!("{write:?}: the narinfo signature does not verify: {e}"));
}

async fn check_writes(server: &TestServer, encrypted: bool) {
    for (i, write) in WRITES.into_iter().enumerate() {
        let name = format!("cache-{i}");
        let supplied = write_keypair(server, &name, write).await;
        check_cache(server, &name, encrypted, write).await;

        let row = server.find_cache(&name).await.unwrap();
        let stored = keyring().open(&name, &row.keypair).unwrap();
        match supplied {
            Some(supplied) => assert_eq!(stored.export_keypair(), supplied.export_keypair()),
            None => assert!(stored.export_keypair().starts_with(&format!("{name}:"))),
        }
    }
}

/// With a KEK, every write stores an envelope that the read paths open.
#[tokio::test]
async fn writes_are_encrypted_with_a_kek() {
    let server = TestServer::with_config(&kek_config("")).await;
    check_writes(&server, true).await;
}

/// Without a KEK, every write stores a plaintext keypair, as before.
#[tokio::test]
async fn writes_are_plaintext_without_a_kek() {
    let server = TestServer::new().await;
    check_writes(&server, false).await;
}

/// With a decrypt-only keyring, writes store plaintext.
#[tokio::test]
async fn writes_are_plaintext_with_a_decrypt_only_keyring() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kek");
    std::fs::write(&path, STANDARD.encode(KEK)).unwrap();
    let config = format!(
        "[cache-key-encryption]\nprevious-kek-files = [{:?}]\n",
        path.display().to_string()
    );

    let server = TestServer::with_config(&config).await;
    assert!(!server.state().keyring().unwrap().has_current());
    check_writes(&server, false).await;
}

/// Sends the read requests for `cache` and checks that both fail with the
/// sanitised body.
async fn assert_reads_fail_sanitised(server: &TestServer, cache: &str) {
    for res in [
        get_cache_config(server, cache).await,
        get_narinfo(server, cache).await,
    ] {
        assert_eq!(res.status(), 500);
        let body = body_string(res).await;
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            serde_json::from_str::<Value>(SANITISED).unwrap(),
            "{body}"
        );
    }
}

/// require-encrypted rejects a plaintext row, and still serves envelopes.
#[tokio::test]
async fn require_encrypted_rejects_plaintext() {
    let server = TestServer::with_config(&kek_config("require-encrypted = true")).await;
    server.seed_cache("plain", |_| {}).await;
    assert_reads_fail_sanitised(&server, "plain").await;

    server.create_cache("sealed", false).await;
    check_cache(&server, "sealed", true, Write::CreateGenerate).await;
}

/// Without require-encrypted, a plaintext row is still served next to
/// envelopes.
#[tokio::test]
async fn plaintext_is_served_with_a_kek() {
    let server = TestServer::with_config(&kek_config("")).await;
    server.seed_cache("plain", |_| {}).await;
    check_cache(&server, "plain", false, Write::CreateGenerate).await;
}

/// An envelope on a server with no KEK fails with a sanitised 500 that names
/// neither the key id nor the cryptography.
#[tokio::test]
async fn envelope_without_a_keyring_is_sanitised() {
    let server = TestServer::new().await;
    let sealed = keyring()
        .seal("sealed", &NixKeypair::generate("sealed").unwrap())
        .unwrap();
    server
        .seed_cache("sealed", |m| m.keypair = Set(sealed))
        .await;
    assert_reads_fail_sanitised(&server, "sealed").await;
}

/// An envelope sealed for another cache, or under another key, fails with a
/// sanitised 500.
#[tokio::test]
async fn envelope_that_does_not_open_is_sanitised() {
    let server = TestServer::with_config(&kek_config("")).await;
    let kp = NixKeypair::generate("moved").unwrap();
    let moved = keyring().seal("elsewhere", &kp).unwrap();
    server.seed_cache("moved", |m| m.keypair = Set(moved)).await;
    assert_reads_fail_sanitised(&server, "moved").await;

    let other = CacheKeyring::from_keys(Some([8; 32]), &[])
        .unwrap()
        .seal("other", &kp)
        .unwrap();
    server.seed_cache("other", |m| m.keypair = Set(other)).await;
    assert_reads_fail_sanitised(&server, "other").await;
}

/// A corrupt plaintext row fails with a sanitised 500, not a signing error.
#[tokio::test]
async fn corrupt_plaintext_is_sanitised() {
    let server = TestServer::new().await;
    server
        .seed_cache("corrupt", |m| m.keypair = Set("corrupt:AAAA".to_string()))
        .await;
    assert_reads_fail_sanitised(&server, "corrupt").await;
}

/// The `Debug` output of a cache row and of the server state contains no key
/// material.
#[tokio::test]
async fn debug_output_has_no_key_material() {
    let server = TestServer::with_config(&kek_config("")).await;
    let row = server.seed_cache("plain", |_| {}).await;
    let secret = row.keypair.split_once(':').unwrap().1.to_string();

    let row_debug = format!("{row:?}");
    assert!(!row_debug.contains(&secret), "{row_debug}");
    assert!(row_debug.contains("plain"), "{row_debug}");

    let state_debug = format!("{:?}", server.state());
    assert!(
        !state_debug.contains(&STANDARD.encode(KEK)),
        "{state_debug}"
    );
    assert!(!state_debug.contains("7, 7, 7"), "{state_debug}");
    assert!(state_debug.contains(&kek_id()), "{state_debug}");
}
