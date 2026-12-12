use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{Duration, Utc};
use sea_orm::EntityTrait;

use super::{HS256Key, MAX_TOKEN_LENGTH, MLDSA44KeyPair, SigningKey, Token};
use crate::database::entity::object::Entity as Object;
use crate::database::revocation::Revocation;
use crate::testing::{
    ML_DSA_44_SEED_BASE64, Signing, TestServer, TokenSpec, ml_dsa_44_signing_key, rs256_keypair,
};
use attic::api::v1::upload_path::ATTIC_NAR_INFO;
use attic::cache::CacheNamePattern;

mod revocation;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// Mints a token granting pull on `cache`, signed with `key`.
fn pull_token_signed_with(cache: &str, key: &SigningKey) -> String {
    let mut token = Token::new("intruder".to_string(), &(Utc::now() + Duration::hours(1)));
    token
        .get_or_insert_permission_mut(CacheNamePattern::new(cache.to_string()).unwrap())
        .pull = true;
    token.encode(key, &None, &None).unwrap()
}

async fn status_with_authorization(
    server: &TestServer,
    uri: &str,
    authorization: HeaderValue,
) -> StatusCode {
    let req = TestServer::req(Method::GET, uri, None)
        .header("Authorization", authorization)
        .body(Body::empty())
        .unwrap();
    server.send(req).await.status()
}

/// Two caches: `private` and `public`.
async fn server_with_caches() -> TestServer {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.create_cache("public", true).await;
    server
}

#[tokio::test]
async fn bearer_token_grants_access() {
    let server = server_with_caches().await;
    let token = server.token("private", |p| p.pull = true);

    let res = server.get("/private/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// Nix sends netrc credentials as Basic auth; the password is the JWT.
#[tokio::test]
async fn basic_auth_password_is_the_token() {
    let server = server_with_caches().await;
    let token = server.token("private", |p| p.pull = true);
    let credentials = BASE64_STANDARD.encode(format!("anything:{token}"));

    let status = status_with_authorization(
        &server,
        "/private/nix-cache-info",
        HeaderValue::from_str(&format!("Basic {credentials}")).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A token that fails verification is ignored: the request continues as
/// anonymous instead of being rejected.
#[tokio::test]
async fn foreign_signature_is_treated_as_anonymous() {
    let server = server_with_caches().await;
    let other_key = SigningKey::Hs256(HS256Key::from_bytes(b"some other secret"));
    let token = pull_token_signed_with("*", &other_key);

    let res = server.get("/private/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = server.get("/public/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn expired_token_is_treated_as_anonymous() {
    let server = server_with_caches().await;
    let token = server.token_with(
        TokenSpec {
            expires_at: Utc::now() - Duration::days(1),
            ..TokenSpec::default()
        }
        .grant("private", |p| p.pull = true),
    );

    let res = server.get("/private/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bound_issuer_and_audience_are_enforced() {
    let server = TestServer::with_config(
        r#"
        [jwt]
        token-bound-issuer = "https://issuer.test"
        token-bound-audiences = ["cache-a", "cache-b"]
        "#,
    )
    .await;
    server.create_cache("private", false).await;

    let audiences = |names: &[&str]| Some(names.iter().map(|n| n.to_string()).collect());
    let issuer = Some("https://issuer.test".to_string());
    let cases = [
        (
            "matching",
            issuer.clone(),
            audiences(&["cache-b"]),
            StatusCode::OK,
        ),
        (
            "no issuer",
            None,
            audiences(&["cache-a"]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "wrong issuer",
            Some("https://evil.test".to_string()),
            audiences(&["cache-a"]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "no audience",
            issuer.clone(),
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "wrong audience",
            issuer.clone(),
            audiences(&["other"]),
            StatusCode::UNAUTHORIZED,
        ),
    ];

    for (name, issuer, audiences, expected) in cases {
        let token = server.token_with(
            TokenSpec {
                issuer,
                audiences,
                ..TokenSpec::default()
            }
            .grant("private", |p| p.pull = true),
        );
        let res = server.get("/private/nix-cache-info", Some(&token)).await;
        assert_eq!(res.status(), expected, "{name}");
    }
}

/// Malformed credentials never cause a server error; the request is simply
/// anonymous.
#[tokio::test]
async fn malformed_authorization_is_anonymous() {
    let server = server_with_caches().await;
    let no_colon = BASE64_STANDARD.encode("no colon here");
    let headers = [
        HeaderValue::from_static("Bearer "),
        HeaderValue::from_static("Bearer not-a-jwt"),
        HeaderValue::from_static("Token abc"),
        HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
        HeaderValue::from_str(&format!("Basic {no_colon}")).unwrap(),
        HeaderValue::from_static("Basic !!!not-base64!!!"),
    ];

    for header in headers {
        let status =
            status_with_authorization(&server, "/private/nix-cache-info", header.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{header:?}");
        let status =
            status_with_authorization(&server, "/public/nix-cache-info", header.clone()).await;
        assert_eq!(status, StatusCode::OK, "{header:?}");
    }
}

/// An RS256 server must not accept HS256 tokens, including ones keyed with
/// its own public key (algorithm confusion).
#[tokio::test]
async fn rs256_server_rejects_hs256_tokens() {
    let server = TestServer::builder().signing(Signing::Rs256).build().await;
    server.create_cache("private", false).await;

    let rs256 = server.token("private", |p| p.pull = true);
    let res = server.get("/private/nix-cache-info", Some(&rs256)).await;
    assert_eq!(res.status(), StatusCode::OK);

    let public_pem = rs256_keypair().public_key().to_pem().unwrap();
    for key in [
        HS256Key::from_bytes(b"any attacker secret"),
        HS256Key::from_bytes(public_pem.as_bytes()),
    ] {
        let token = pull_token_signed_with("private", &SigningKey::Hs256(key));
        let res = server.get("/private/nix-cache-info", Some(&token)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn upload_records_token_subject() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token_with(
        TokenSpec {
            sub: "alice".to_string(),
            ..TokenSpec::default()
        }
        .grant("demo", |p| p.push = true),
    );

    let nar = b"contents".to_vec();
    let info = crate::testing::fake_nar_info("demo", &nar, STORE_PATH_HASH);
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", Some(&token))
        .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
        .body(Body::from(nar))
        .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::OK);

    let objects = Object::find().all(server.db()).await.unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].created_by.as_deref(), Some("alice"));
}

/// When several patterns match, the first one in the token wins; grants are
/// not merged.
#[tokio::test]
async fn first_matching_pattern_wins() {
    let server = TestServer::new().await;
    server.create_cache("team-x", false).await;
    let token = server.token_with(
        TokenSpec::default()
            .grant("team-*", |p| p.pull = true)
            .grant("*", |p| {
                p.pull = true;
                p.push = true;
            }),
    );

    let nar = b"contents".to_vec();
    let info = crate::testing::fake_nar_info("team-x", &nar, STORE_PATH_HASH);
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", Some(&token))
        .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
        .body(Body::from(nar))
        .unwrap();
    assert_eq!(server.send(req).await.status(), StatusCode::FORBIDDEN);

    let res = server.get("/team-x/nix-cache-info", Some(&token)).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// Every signing mode authenticates a token sent as Bearer and as Basic, the
/// way Nix sends netrc credentials.
#[tokio::test]
async fn every_signing_mode_accepts_bearer_and_basic() {
    for signing in [
        Signing::Hs256,
        Signing::Rs256,
        Signing::Rs256VerifyOnly,
        Signing::MlDsa44,
        Signing::MlDsa44VerifyOnly,
    ] {
        let server = TestServer::builder().signing(signing).build().await;
        server.create_cache("private", false).await;
        let token = server.token("private", |p| p.pull = true);

        let res = server.get("/private/nix-cache-info", Some(&token)).await;
        assert_eq!(res.status(), StatusCode::OK, "{signing:?}, Bearer");

        let credentials = BASE64_STANDARD.encode(format!(":{token}"));
        let status = status_with_authorization(
            &server,
            "/private/nix-cache-info",
            HeaderValue::from_str(&format!("Basic {credentials}")).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{signing:?}, Basic");
    }
}

/// A token longer than [`MAX_TOKEN_LENGTH`] is ignored, even with a valid
/// signature.
#[tokio::test]
async fn oversized_token_is_treated_as_anonymous() {
    for signing in [Signing::Hs256, Signing::MlDsa44] {
        let server = TestServer::builder().signing(signing).build().await;
        server.create_cache("private", false).await;
        let token_with_patterns = |count: usize| {
            let spec = (0..count).fold(
                TokenSpec::default().grant("private", |p| p.pull = true),
                |spec, i| spec.grant(&format!("filler-{i:04}-*"), |p| p.pull = true),
            );
            server.token_with(spec)
        };

        let fits = token_with_patterns(250);
        assert!(fits.len() <= MAX_TOKEN_LENGTH, "{}", fits.len());
        let res = server.get("/private/nix-cache-info", Some(&fits)).await;
        assert_eq!(res.status(), StatusCode::OK, "{signing:?}");

        let oversized = token_with_patterns(600);
        assert!(oversized.len() > 17 * 1024, "{}", oversized.len());
        let res = server
            .get("/private/nix-cache-info", Some(&oversized))
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{signing:?}");
    }
}

/// An ML-DSA-44 server accepts no HS256 token, including ones keyed with its
/// own public key (algorithm confusion).
#[tokio::test]
async fn ml_dsa_44_server_rejects_hs256_tokens() {
    let server = TestServer::builder()
        .signing(Signing::MlDsa44VerifyOnly)
        .build()
        .await;
    server.create_cache("private", false).await;

    let public_key = BASE64_STANDARD
        .decode(include_str!(
            "../../../token/src/test-keys/ml-dsa-44.pub.b64"
        ))
        .unwrap();
    for key in [
        HS256Key::from_bytes(b"any attacker secret"),
        HS256Key::from_bytes(&public_key),
    ] {
        let token = pull_token_signed_with("private", &SigningKey::Hs256(key));
        let res = server.get("/private/nix-cache-info", Some(&token)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}

/// An ML-DSA-44 token whose jti is revoked is treated as anonymous, through the
/// revocation check that follows verification; a token with another jti still
/// grants access.
#[tokio::test]
async fn ml_dsa_44_token_with_revoked_jti_is_treated_as_anonymous() {
    let server = TestServer::builder()
        .signing(Signing::MlDsa44)
        .build()
        .await;
    server.create_cache("private", false).await;
    let token_with_jti = |jti: &str| {
        let mut token = Token::new("alice".to_string(), &(Utc::now() + Duration::hours(1)));
        token
            .get_or_insert_permission_mut(CacheNamePattern::new("private".to_string()).unwrap())
            .pull = true;
        token.set_jwt_id(jti.to_string());
        token
            .encode(&ml_dsa_44_signing_key(), &None, &None)
            .unwrap()
    };
    let revoked = token_with_jti("ml-dsa-revoked");
    let kept = token_with_jti("ml-dsa-kept");

    for token in [&revoked, &kept] {
        let res = server.get("/private/nix-cache-info", Some(token)).await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    let revocation = Revocation::JwtId {
        jti: "ml-dsa-revoked".to_string(),
        expires_at: None,
    };
    server.revoke(revocation).await;
    server.refresh_revocations().await.unwrap();

    let res = server.get("/private/nix-cache-info", Some(&revoked)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = server.get("/private/nix-cache-info", Some(&kept)).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// A server signing with ML-DSA-44 also accepts the tokens of its
/// `[[jwt.also-verify]]` keys, and stops once they are removed.
#[tokio::test]
async fn also_verify_keys_are_accepted() {
    let rs256_public = BASE64_STANDARD.encode(rs256_keypair().public_key().to_pem().unwrap());
    let hs256_secret = b"an older HS256 secret, retired";
    let also_verify = format!(
        "[[jwt.also-verify]]\n\
         token-algorithm = \"rs256\"\n\
         token-pubkey-base64 = \"{rs256_public}\"\n\
         [[jwt.also-verify]]\n\
         token-algorithm = \"hs256\"\n\
         token-secret-base64 = \"{}\"\n",
        BASE64_STANDARD.encode(hs256_secret)
    );
    let with_also_verify = TestServer::builder()
        .signing(Signing::MlDsa44)
        .config(&also_verify)
        .build()
        .await;
    let without = TestServer::builder()
        .signing(Signing::MlDsa44)
        .build()
        .await;

    let rs256 = pull_token_signed_with(
        "private",
        &SigningKey::Rs256(Box::new(rs256_keypair().clone())),
    );
    let hs256 = pull_token_signed_with(
        "private",
        &SigningKey::Hs256(HS256Key::from_bytes(hs256_secret)),
    );
    let ml_dsa_44 = with_also_verify.token("private", |p| p.pull = true);
    // The server's own key, but built without its key ID, so the token has no `kid`.
    let seed = BASE64_STANDARD.decode(ML_DSA_44_SEED_BASE64).unwrap();
    let kidless = pull_token_signed_with(
        "private",
        &SigningKey::MlDsa44(Box::new(MLDSA44KeyPair::from_bytes(&seed).unwrap())),
    );

    for (server, accepted) in [
        (&with_also_verify, [true, true, true, false]),
        (&without, [true, false, false, false]),
    ] {
        server.create_cache("private", false).await;
        for ((name, token), accepted) in [
            ("ML-DSA-44", &ml_dsa_44),
            ("RS256", &rs256),
            ("HS256", &hs256),
            ("ML-DSA-44 without kid", &kidless),
        ]
        .into_iter()
        .zip(accepted)
        {
            let expected = if accepted {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            };
            let res = server.get("/private/nix-cache-info", Some(token)).await;
            assert_eq!(res.status(), expected, "{name}");
        }
    }
}

/// A token accepted through a `[[jwt.also-verify]]` key is still checked against the
/// revocation list.
#[tokio::test]
async fn also_verify_token_with_revoked_jti_is_treated_as_anonymous() {
    let hs256_secret = b"an older HS256 secret, retired";
    let server = TestServer::builder()
        .signing(Signing::MlDsa44)
        .config(&format!(
            "[[jwt.also-verify]]\n\
             token-algorithm = \"hs256\"\n\
             token-secret-base64 = \"{}\"\n",
            BASE64_STANDARD.encode(hs256_secret)
        ))
        .build()
        .await;
    server.create_cache("private", false).await;
    let token_with_jti = |jti: &str| {
        let mut token = Token::new("bob".to_string(), &(Utc::now() + Duration::hours(1)));
        token
            .get_or_insert_permission_mut(CacheNamePattern::new("private".to_string()).unwrap())
            .pull = true;
        token.set_jwt_id(jti.to_string());
        let key = SigningKey::Hs256(HS256Key::from_bytes(hs256_secret));
        token.encode(&key, &None, &None).unwrap()
    };
    let revoked = token_with_jti("also-verify-revoked");
    let kept = token_with_jti("also-verify-kept");

    for token in [&revoked, &kept] {
        let res = server.get("/private/nix-cache-info", Some(token)).await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    let revocation = Revocation::JwtId {
        jti: "also-verify-revoked".to_string(),
        expires_at: None,
    };
    server.revoke(revocation).await;
    server.refresh_revocations().await.unwrap();

    let res = server.get("/private/nix-cache-info", Some(&revoked)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = server.get("/private/nix-cache-info", Some(&kept)).await;
    assert_eq!(res.status(), StatusCode::OK);
}
