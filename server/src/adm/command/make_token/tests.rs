use axum::body::Body;
use axum::http::{Method, StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use clap::Parser;
use clap::error::ErrorKind;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::{Uuid, Version};

use super::{MakeToken, build_token, output};
use crate::{Command, Opts};
use attic::api::v1::upload_path::ATTIC_NAR_INFO;
use attic_server::access::Token;
use attic_server::testing::{TestServer, fake_nar_info};

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// Parses `atticusadm make-token` with `args`.
fn parse(args: &[&str]) -> Result<MakeToken, clap::Error> {
    let opts = Opts::try_parse_from(["atticusadm", "make-token"].iter().chain(args))?;
    let Command::MakeToken(make_token) = opts.command;
    Ok(make_token)
}

/// Decodes the claims of a signed token without verifying it.
fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// Sends `PUT /_api/v1/upload-path` for a small NAR in `cache`.
async fn upload(server: &TestServer, cache: &str, token: &str) -> StatusCode {
    let nar = b"not a real NAR; the server only hashes it\n".repeat(20);
    let info = serde_json::to_string(&fake_nar_info(cache, &nar, STORE_PATH_HASH)).unwrap();
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", Some(token))
        .header(ATTIC_NAR_INFO, info)
        .body(Body::from(nar))
        .unwrap();
    server.router().oneshot(req).await.unwrap().status()
}

/// A configuration for code paths that don't sign.
fn dummy_config() -> attic_server::config::Config {
    toml::from_str(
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
        token-hs256-secret-base64 = "dGVzdC1zZWNyZXQta2V5"
        "#,
    )
    .unwrap()
}

#[test]
fn dump_claims_lists_each_pattern_once() {
    let sub = parse(&[
        "--sub",
        "alice",
        "--validity",
        "30d",
        "--dump-claims",
        "--pull",
        "dev-*",
        "--push",
        "dev-*",
        "--pull",
        "prod",
        "--destroy-cache",
        "x",
    ])
    .unwrap();
    let before = Utc::now().timestamp();
    let claims: Value = serde_json::from_str(&output(&sub, &dummy_config()).unwrap()).unwrap();
    let after = Utc::now().timestamp();

    assert_eq!(claims["sub"], "alice");
    assert_eq!(
        claims["https://jwt.attic.rs/v1"],
        json!({
            "caches": {
                "dev-*": { "r": 1, "w": 1 },
                "prod": { "r": 1 },
                "x": { "cd": 1 },
            }
        })
    );

    let validity = 30 * 86400;
    let exp = claims["exp"].as_i64().unwrap();
    assert!(
        (before + validity..=after + validity).contains(&exp),
        "{exp}"
    );
    for claim in ["iat", "nbf"] {
        let at = claims[claim].as_i64().unwrap();
        assert!((before..=after).contains(&at), "{claim} = {at}");
    }
    for claim in ["iss", "aud"] {
        assert!(claims.get(claim).is_none(), "unexpected {claim}");
    }
}

#[tokio::test]
async fn minted_token_is_accepted_by_the_server() {
    let server = TestServer::new().await;
    server.seed_cache("dev-x", |_| {}).await;
    server.seed_cache("prod", |_| {}).await;

    let sub = parse(&[
        "--sub",
        "alice",
        "--validity",
        "1h",
        "--pull",
        "dev-*",
        "--push",
        "dev-*",
        "--pull",
        "prod",
    ])
    .unwrap();
    let jwt = output(&sub, server.config()).unwrap();

    assert_eq!(upload(&server, "dev-x", &jwt).await, StatusCode::OK);
    assert_eq!(upload(&server, "prod", &jwt).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn minted_token_carries_bound_issuer_and_audiences() {
    let server = TestServer::with_config(
        r#"
        [jwt]
        token-bound-issuer = "https://issuer.test"
        token-bound-audiences = ["aud-a"]
        "#,
    )
    .await;
    server.seed_cache("dev-x", |_| {}).await;

    let sub = parse(&["--sub", "alice", "--validity", "1h", "--push", "dev-*"]).unwrap();
    let jwt = output(&sub, server.config()).unwrap();

    let claims = claims(&jwt);
    assert_eq!(claims["iss"], "https://issuer.test");
    assert_eq!(claims["aud"], json!(["aud-a"]));

    let jwt_config = &server.config().jwt;
    let token = Token::from_jwt(
        &jwt,
        &jwt_config.signing_config.clone().into(),
        &jwt_config.token_bound_issuer,
        &jwt_config.token_bound_audiences,
    )
    .unwrap();
    assert_eq!(token.sub(), Some("alice"));
    assert_eq!(upload(&server, "dev-x", &jwt).await, StatusCode::OK);
}

#[test]
fn invalid_cache_pattern_is_a_usage_error() {
    let error = parse(&["--sub", "alice", "--validity", "1h", "--pull", "bad name!"])
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
    assert!(error.to_string().contains("bad name!"), "{error}");
}

#[test]
fn overflowing_validity_is_an_error() {
    let sub = parse(&["--sub", "alice", "--validity", "1000000000y"]).unwrap();
    assert!(build_token(&sub).is_err());
    assert!(output(&sub, &dummy_config()).is_err());
}

#[test]
fn tokens_get_a_random_uuid_jti() {
    let args = parse(&["--sub", "alice", "--validity", "1h", "--pull", "prod"]).unwrap();

    let first = build_token(&args).unwrap();
    let second = build_token(&args).unwrap();

    let jti = first.jwt_id().unwrap();
    assert_eq!(
        Uuid::parse_str(jti).unwrap().get_version(),
        Some(Version::Random)
    );
    assert_ne!(Some(jti), second.jwt_id());
}

#[test]
fn dumped_claims_show_the_jti() {
    let args = parse(&["--sub", "alice", "--validity", "1h", "--dump-claims"]).unwrap();
    let token = build_token(&args).unwrap();

    let claims = serde_json::to_value(token.opaque_claims()).unwrap();
    assert_eq!(claims["jti"].as_str(), token.jwt_id());
    assert_eq!(claims["sub"], "alice");
}
