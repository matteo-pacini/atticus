use super::*;

use std::sync::LazyLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::TimeDelta;
use jwt_simple::JWTError;
use jwt_simple::prelude::Clock;
use jwt_simple::reexports::serde_json::{self, Value, json};

use attic::cache::CacheName;

// nix shell nixpkgs#jwt-cli
// openssl genpkey -out rs256 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform der
// BASE64_SECRET=$(openssl rsa -in rs256 -outform PEM -traditional | base64 -w0)
const RS256_SECRET_BASE64: &str = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBNUZranRMRzV5eS9pMFlnYkQxeUJBK21GckNmLzZiQ2F0TDFFQ3ppNG1tZWhSZTcwCkFEL0dSSHhTVUErc0pZeCtZNjlyL0RqQWs2OFJlQ1c4b2FQWXhtc21RNG5VM2ZwZ2E3WWFqZ3ZoWmVsa3JtaC8KZ1ZURWtFTG1IZlJtQkwvOWlsT20yRHNtYTVhUFo0SFl6ellpdjJvcFF5UGRndXcyWXFtbzE3Nk5MdllCMmpJTwovR3FkdE55K3NPV296NktVSVlJa0hWWU5HMENVcFNzdXBqUTJ6VTVZMFc2UXlNQWFWd1BONElJT3lXWUNwZXRECjFJbWxYekhROXM4NXFSWnlLa21iZFhtTVBVWmUvekRxc2FFd3lscFlpT0RjbDdRYU5QTzEzZnk3UGtQMmVwdUkKTk5tZ1E0WEF0MkF4ZXNKck5ibUs4aG1iM3doRXZkNjRFMGdEV1FJREFRQUJBb0lCQUJEemNRd2IyVi8wK1JCMgoyeE5qMll2eHpPTi93S2FYWHBTbUxDUHRIUDhSVEU2RnM0VkZOckdrelBOMmhsL3ZNdjZ4YWdHNk1NbUZ5SFV6CnovSHIyTTY1NjRnOTloaFlXc29FSmFwL3hVYXNjYlhrdWZwZTBZeW4rcThra21JdDRtTmZYRlpXNWI0ODJmNWsKRERVdG5weTVBOEVoSzNOcGw0dnhia0E5dS90TlVlT1NHTkhPYVZjcHdERVhDNXJ4bmFxTm5wMkMwa1A4ODRINgpSb2lZVkF4bytHaVpNVzhIOFRmSXVsenh3c04yQnVNcUNmOGVhNG1EM0pRVHZ2REhhUHM4eVJTUlB3UmlHYUkzCnVybFRmdjg4U20va09oL0N2SkpoRnhCVkVNVjIydWRNUmU3L3NpTWtlbVlvUnhaTWJjRGVQK2h1RktJWTRSMEoKNnRJUHQ3VUNnWUVBOTlhL2IzeFBsQWh0ck02dUlUUXNQd0FYQUg3Q1NXL1FSdVJUTWVhYXVIMk9sRitjZmpMNApJS1Nsdy9QaUtaUEk1TFRWM2ZVZk5WNTVsOFZHTytsT2ViTFhnaXBYM3BqSDBma3AyY3Q2Smk3aGw0aUlXK0h0ClpJNE9KYkYwTTBETHdySkd3T25QL2trRHNxSW9IbC9MdTBRM2FxSm1RVCsvcG54R083R21kbDhDZ1lFQTY5NFcKZHF2NnF4VjF5V0Z4QWZOOE1hZStpTC9xY1VhTm85ZzMva2YvOXZ3VXdtcERvR0xnaVVLMWZKb3BUYlBjcWgwRwptbUZEQ3V2M1Q0OS9yU2k5dU4zYm82cmlXRUl4VFg1YUtFSjlpSEFMWDJGWDdGSDJRdUZGWEwzQ2c0ckdvL1pDCmdjUkxuS3dma3JUVnRxeEdaNjN4YmsvcFpHWjZtTW01VkNDck1VY0NnWUVBc3JUT1pQMG1CSC92VldQU2UyNjcKV05JZncrT2pCSUR6bGFxZHNxV3Rlc3BPUFA2VVFRdFBqM29wYlJvMlFmU21Md09XRXUzbEN2Nk1mcnRvNFZwaAprNjg1WmtwU0FkZjRmWmRFYmg4aWZOWGhKUHIyR0FyWXVtRVVJbW5LZUFxSTRtTGFVZEJHZ2Z6MEJhS1hldzlvClFDZjRMWlBjVjhBMzJUeFRDRWdZMTlFQ2dZQU04U2F5WkVWZzFkQ2N1Q2dIUDJEMUtJc2YzY2Z6WnplbVlkclEKclFxeWRxcDg4Rys5Z1M5bzJLdzBwaERXSHFSaEFTNjNrZGFuNXNLdkx1U0dqOUc1THhNNks4bzNwWW9uQW1QWQpDYTN4cXBRMUs1WXpkVnZaMTVxQ3VEYlFHUEZGVmVIWVZQa0JJOENud0J4cDVaSUhabGYxQVpXQTJNNnBTNGhMCndXOGpTUUtCZ1FDQmNJbjU4Y0lmZkhmMjM4SUJvZnR1UVVzREZGcnkzaUVpaWpTYmJ1WnB1Vm8zL2pWbUsyaEYKS2xUL2xoRDdWdGJ1V3phMG9WQmZDaWZqMnZ2S2pmZ0l6NnF3Um1UbC9DSjlWdUNHTUI1VG55cGl3OEtodXorSAo0L2twdDdNcW9WQ0dRSjd1WVQyQzY1K0JqNklnUnBQT09za3VKNW1RZ0FlbTQ3eDBrVnRSemc9PQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo=";

static RS256_KEYPAIR: LazyLock<RS256KeyPair> =
    LazyLock::new(|| decode_token_rs256_secret_base64(RS256_SECRET_BASE64).unwrap());

macro_rules! cache {
    ($n:expr) => {
        CacheName::new($n.to_string()).unwrap()
    };
}

#[test]
fn test_basic() {
    /*
    $ cat json
      {
        "sub": "meow",
        "exp": 4102324986,
        "nbf": 0,
        "https://jwt.attic.rs/v1": {
          "caches": {
            "all-*": {"r":1},
            "all-ci-*": {"w":1},
            "cache-rw": {"r":1,"w":1},
            "cache-ro": {"r":1},
            "team-*": {"r":1,"w":1,"cc":1}
          }
        }
      }
    */

    type MakeToken = Box<dyn Fn() -> Token>;

    let tokens: &[(&str, MakeToken)] = &[
        (
            "hs256",
            Box::new(|| {
                // printf '\xc3\x28 <- invalid utf8' | base64
                let base64_secret = "wyggPC0gaW52YWxpZCB1dGY4";
                let dec_key = decode_token_hs256_secret_base64(base64_secret).unwrap();

                let token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJleHAiOjQxMDIzMjQ5ODYsImh0dHBzOi8vand0LmF0dGljLnJzL3YxIjp7ImNhY2hlcyI6eyJhbGwtKiI6eyJyIjoxfSwiYWxsLWNpLSoiOnsidyI6MX0sImNhY2hlLXJvIjp7InIiOjF9LCJjYWNoZS1ydyI6eyJyIjoxLCJ3IjoxfSwidGVhbS0qIjp7ImNjIjoxLCJyIjoxLCJ3IjoxfX19LCJpYXQiOjE3MjgyMzI5OTYsIm5iZiI6MCwic3ViIjoibWVvdyJ9.wESluTI5K5v2W1WISGwAjazKMMUZBD-zSUYN-_XFN9I";

                Token::from_jwt(token, &SignatureType::HS256(dec_key), &None, &None).unwrap()
            }),
        ),
        (
            "rs256",
            Box::new(|| {
                let dec_key = decode_token_rs256_secret_base64(RS256_SECRET_BASE64).unwrap();

                // TOKEN=$(jq -c < json | jwt encode --alg RS256 --secret @./rs256 -)
                let token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDIzMjQ5ODYsImh0dHBzOi8vand0LmF0dGljLnJzL3YxIjp7ImNhY2hlcyI6eyJhbGwtKiI6eyJyIjoxfSwiYWxsLWNpLSoiOnsidyI6MX0sImNhY2hlLXJvIjp7InIiOjF9LCJjYWNoZS1ydyI6eyJyIjoxLCJ3IjoxfSwidGVhbS0qIjp7ImNjIjoxLCJyIjoxLCJ3IjoxfX19LCJpYXQiOjE3MjIwMDUwNzksIm5iZiI6MCwic3ViIjoibWVvdyJ9.Zs24IUbQOpOjhEe0sfsoSSJhDrzf4v-_wX_ceKqHeb2MERY8XSIQ1RPTNVeOW4LfJHumJj_rxh8Wv2BRGZSMldrTt0Ab_N7FnkhA37_jnRvgvEjSG3V4fC8aA4KoOa-43NRpg4HmPxiXte5-6LneBOR94Wss868wC1b_2yX2zCc1wQoZA3LNo-CRLnL4Yp5wY4Bbgyguv_9mfqXVYZykZnxumyGwVFD-Rub3KQ9d53Rf9tKcvRk9qxO2q8F2PKjeaUBG2xZtGwkWTMvSmwR1dKtkPUyPggOzbLoUG-6fxfo7D3NyL5qWCSN_7CkI-xlsRSLY1gTq-FqXvcpHeZbc8w";

                Token::from_jwt(
                    token,
                    &SignatureType::RS256(Box::new(dec_key)),
                    &None,
                    &None,
                )
                .unwrap()
            }),
        ),
    ];

    for (name, decode) in tokens {
        eprintln!("Testing {name}");

        // NOTE(cole-h): check that we get a consistent iteration order when getting permissions for
        // caches -- this depends on the order of the fields in the token, but should otherwise be
        // consistent between iterations
        let mut was_ever_wrong = false;
        for _ in 0..=1_000 {
            // NOTE(cole-h): we construct a new Token every iteration in order to get different "random
            // state"
            let decoded = decode();
            let perm_all_ci = decoded.get_permission_for_cache(&cache! { "all-ci-abc" });

            // NOTE(cole-h): if the iteration order of the token is inconsistent, the permissions may be
            // retrieved from the `all-ci-*` pattern (which only allows writing/pushing), even though
            // the `all-*` pattern (which only allows reading/pulling) is specified first
            if perm_all_ci.require_pull().is_err() || perm_all_ci.require_push().is_ok() {
                was_ever_wrong = true;
            }
        }
        assert!(
            !was_ever_wrong,
            "Iteration order should be consistent to prevent random auth failures (and successes)"
        );

        let decoded = decode();

        let perm_rw = decoded.get_permission_for_cache(&cache! { "cache-rw" });

        assert!(perm_rw.pull);
        assert!(perm_rw.push);
        assert!(!perm_rw.delete);
        assert!(!perm_rw.create_cache);

        assert!(perm_rw.require_pull().is_ok());
        assert!(perm_rw.require_push().is_ok());
        assert!(perm_rw.require_delete().is_err());
        assert!(perm_rw.require_create_cache().is_err());

        let perm_ro = decoded.get_permission_for_cache(&cache! { "cache-ro" });

        assert!(perm_ro.pull);
        assert!(!perm_ro.push);
        assert!(!perm_ro.delete);
        assert!(!perm_ro.create_cache);

        assert!(perm_ro.require_pull().is_ok());
        assert!(perm_ro.require_push().is_err());
        assert!(perm_ro.require_delete().is_err());
        assert!(perm_ro.require_create_cache().is_err());

        let perm_team = decoded.get_permission_for_cache(&cache! { "team-xyz" });

        assert!(perm_team.pull);
        assert!(perm_team.push);
        assert!(!perm_team.delete);
        assert!(perm_team.create_cache);

        assert!(perm_team.require_pull().is_ok());
        assert!(perm_team.require_push().is_ok());
        assert!(perm_team.require_delete().is_err());
        assert!(perm_team.require_create_cache().is_ok());

        assert!(
            !decoded
                .get_permission_for_cache(&cache! { "forbidden-cache" })
                .can_discover()
        );
    }
}

#[test]
fn test_decode_hs256_secret_rejects_empty_key() {
    assert!(matches!(
        decode_token_hs256_secret_base64(""),
        Err(Error::EmptyHs256Secret)
    ));
}

macro_rules! pattern {
    ($n:expr) => {
        CacheNamePattern::new($n.to_string()).unwrap()
    };
}

/// Asserts that a result is a `TokenError` wrapping the given `JWTError`.
macro_rules! assert_jwt_error {
    ($result:expr, $expected:pat) => {
        match $result {
            Err(Error::TokenError(e)) => assert!(
                matches!(e.downcast_ref::<JWTError>(), Some($expected)),
                "unexpected JWT error: {e:?}"
            ),
            other => panic!("expected a JWT error, got {other:?}"),
        }
    };
}

fn hs256(secret: &[u8]) -> SignatureType {
    SignatureType::HS256(HS256Key::from_bytes(secret))
}

fn rs256() -> SignatureType {
    SignatureType::RS256(Box::new(RS256_KEYPAIR.clone()))
}

fn rs256_pubkey_only() -> SignatureType {
    SignatureType::RS256PubkeyOnly(RS256_KEYPAIR.public_key())
}

fn in_one_hour() -> DateTime<Utc> {
    Utc::now() + TimeDelta::hours(1)
}

/// A token for `sub` with pull and push on `team-*`.
fn team_token(sub: &str) -> Token {
    let mut token = Token::new(sub.to_string(), &in_one_hour());
    let perm = token.get_or_insert_permission_mut(pattern!("team-*"));
    perm.pull = true;
    perm.push = true;
    token
}

/// Signs arbitrary custom claims with HS256, bypassing `Token`.
fn sign_raw_claims(secret: &[u8], custom: Value) -> String {
    let claims = Claims::with_custom_claims(custom, Duration::from_hours(1));
    HS256Key::from_bytes(secret).authenticate(claims).unwrap()
}

fn verify(token: &str, signature_type: &SignatureType) -> Result<Token> {
    Token::from_jwt(token, signature_type, &None, &None)
}

#[test]
fn test_hs256_round_trip() {
    let key = hs256(b"test secret key");
    let mut token = team_token("alice");

    // A second lookup of the same pattern returns the existing entry.
    token
        .get_or_insert_permission_mut(pattern!("team-*"))
        .delete = true;

    let encoded = token.encode(&key, &None, &None).unwrap();
    let decoded = verify(&encoded, &key).unwrap();

    assert_eq!(decoded.sub(), Some("alice"));
    let perm = decoded.get_permission_for_cache(&cache!("team-a"));
    assert!(perm.pull && perm.push && perm.delete);
    assert!(!perm.create_cache && !perm.configure_cache);
    assert!(!perm.configure_cache_retention && !perm.destroy_cache);
}

#[test]
fn test_rs256_round_trip() {
    let encoded = team_token("bob").encode(&rs256(), &None, &None).unwrap();

    for verifier in [rs256(), rs256_pubkey_only()] {
        let decoded = verify(&encoded, &verifier).unwrap();
        assert_eq!(decoded.sub(), Some("bob"));
        assert!(
            decoded
                .get_permission_for_cache(&cache!("team-a"))
                .require_push()
                .is_ok()
        );
    }
}

#[test]
fn test_pubkey_only_cannot_encode() {
    assert!(matches!(
        team_token("bob").encode(&rs256_pubkey_only(), &None, &None),
        Err(Error::PubkeyOnlyCannotCreateToken)
    ));
}

#[test]
fn test_hs256_wrong_secret() {
    let encoded = team_token("alice")
        .encode(&hs256(b"test secret key"), &None, &None)
        .unwrap();

    assert_jwt_error!(
        verify(&encoded, &hs256(b"other secret")),
        JWTError::InvalidAuthenticationTag
    );
}

#[test]
fn test_algorithm_confusion() {
    let hs256_token = team_token("alice")
        .encode(&hs256(b"test secret key"), &None, &None)
        .unwrap();
    assert_jwt_error!(verify(&hs256_token, &rs256()), JWTError::AlgorithmMismatch);
    assert_jwt_error!(
        verify(&hs256_token, &rs256_pubkey_only()),
        JWTError::AlgorithmMismatch
    );

    // An HS256 verifier keyed with the RSA public key must not accept RS256 tokens.
    let rs256_token = team_token("alice").encode(&rs256(), &None, &None).unwrap();
    let public_pem = RS256_KEYPAIR.public_key().to_pem().unwrap();
    assert_jwt_error!(
        verify(&rs256_token, &hs256(public_pem.as_bytes())),
        JWTError::AlgorithmMismatch
    );
}

#[test]
fn test_unsigned_tokens_rejected() {
    let key = hs256(b"test secret key");
    let encoded = team_token("alice").encode(&key, &None, &None).unwrap();
    let mut parts = encoded.split('.');
    let (_header, claims) = (parts.next().unwrap(), parts.next().unwrap());

    let none_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let alg_none = format!("{none_header}.{claims}.");
    assert_jwt_error!(verify(&alg_none, &key), JWTError::AlgorithmMismatch);
    assert_jwt_error!(verify(&alg_none, &rs256()), JWTError::AlgorithmMismatch);

    let stripped = encoded.rsplit_once('.').unwrap().0.to_string() + ".";
    assert_jwt_error!(verify(&stripped, &key), JWTError::InvalidAuthenticationTag);
}

#[test]
fn test_validity_period() {
    let key = hs256(b"test secret key");

    let fresh = Token::new("alice".to_string(), &in_one_hour())
        .encode(&key, &None, &None)
        .unwrap();
    assert!(verify(&fresh, &key).is_ok());

    let expired = Token::new("alice".to_string(), &(Utc::now() - TimeDelta::hours(1)))
        .encode(&key, &None, &None)
        .unwrap();
    assert_jwt_error!(verify(&expired, &key), JWTError::TokenHasExpired);

    let mut not_yet_valid = Token::new("alice".to_string(), &(Utc::now() + TimeDelta::hours(2)));
    not_yet_valid.0.invalid_before = Some(Clock::now_since_epoch() + Duration::from_hours(1));
    let not_yet_valid = not_yet_valid.encode(&key, &None, &None).unwrap();
    assert_jwt_error!(verify(&not_yet_valid, &key), JWTError::TokenNotValidYet);
}

#[test]
fn test_time_claims() {
    let key = hs256(b"test secret key");
    let before = Utc::now().timestamp() as u64;
    let exp = in_one_hour();
    let token = Token::new("alice".to_string(), &exp);
    let after = Utc::now().timestamp() as u64;

    let iat = token.issued_at().unwrap();
    assert!((before..=after).contains(&iat));
    assert_eq!(token.not_before(), Some(iat));
    assert_eq!(token.expires_at(), Some(exp.timestamp() as u64));

    let decoded = verify(&token.encode(&key, &None, &None).unwrap(), &key).unwrap();
    assert_eq!(decoded.issued_at(), Some(iat));
    assert_eq!(decoded.not_before(), Some(iat));
    assert_eq!(decoded.expires_at(), Some(exp.timestamp() as u64));
}

#[test]
fn test_jwt_id() {
    let key = hs256(b"test secret key");

    let without = verify(
        &team_token("alice").encode(&key, &None, &None).unwrap(),
        &key,
    )
    .unwrap();
    assert_eq!(without.jwt_id(), None);

    let mut token = team_token("alice");
    token.set_jwt_id("id-1".to_string());
    assert_eq!(token.jwt_id(), Some("id-1"));
    let decoded = verify(&token.encode(&key, &None, &None).unwrap(), &key).unwrap();
    assert_eq!(decoded.jwt_id(), Some("id-1"));
}

#[test]
fn test_token_without_iat() {
    let mut claims = Claims::with_custom_claims(
        json!({ CLAIM_NAMESPACE: { "caches": {} } }),
        Duration::from_hours(1),
    );
    claims.issued_at = None;
    let encoded = HS256Key::from_bytes(b"test secret key")
        .authenticate(claims)
        .unwrap();

    let token = verify(&encoded, &hs256(b"test secret key")).unwrap();
    assert_eq!(token.issued_at(), None);
    assert!(token.not_before().is_some());
}

#[test]
fn test_bound_issuer() {
    let key = hs256(b"test secret key");
    let issuer = Some("issuer-x".to_string());
    let other_issuer = Some("issuer-y".to_string());

    let with_issuer = team_token("alice").encode(&key, &issuer, &None).unwrap();
    let without_issuer = team_token("alice").encode(&key, &None, &None).unwrap();

    assert!(Token::from_jwt(&with_issuer, &key, &issuer, &None).is_ok());
    assert_jwt_error!(
        Token::from_jwt(&with_issuer, &key, &other_issuer, &None),
        JWTError::RequiredIssuerMismatch
    );
    assert_jwt_error!(
        Token::from_jwt(&without_issuer, &key, &issuer, &None),
        JWTError::RequiredIssuerMissing
    );
    // A verifier without a bound issuer accepts any issuer.
    assert!(verify(&with_issuer, &key).is_ok());
}

#[test]
fn test_bound_audiences() {
    let key = hs256(b"test secret key");
    let audiences = |names: &[&str]| Some(names.iter().map(|s| s.to_string()).collect());

    let with_audience = team_token("alice")
        .encode(&key, &None, &audiences(&["aud-a"]))
        .unwrap();
    let without_audience = team_token("alice").encode(&key, &None, &None).unwrap();

    assert!(Token::from_jwt(&with_audience, &key, &None, &audiences(&["aud-a", "aud-b"])).is_ok());
    assert_jwt_error!(
        Token::from_jwt(&with_audience, &key, &None, &audiences(&["aud-c"])),
        JWTError::RequiredAudienceMismatch
    );
    assert_jwt_error!(
        Token::from_jwt(&without_audience, &key, &None, &audiences(&["aud-a"])),
        JWTError::RequiredAudienceMissing
    );
    assert!(verify(&with_audience, &key).is_ok());
}

/// Asserts that a validly signed token is rejected because its claims don't parse.
fn assert_claims_rejected(custom: Value) {
    let encoded = sign_raw_claims(b"test secret key", custom.clone());
    match verify(&encoded, &hs256(b"test secret key")) {
        Err(Error::TokenError(e)) => assert!(
            e.downcast_ref::<serde_json::Error>().is_some(),
            "unexpected error for {custom}: {e:?}"
        ),
        other => panic!("claims {custom} were not rejected: {other:?}"),
    }
}

#[test]
fn test_missing_attic_claim_rejected() {
    assert_claims_rejected(json!({ "other": 1 }));
}

#[test]
fn test_non_integer_permission_rejected() {
    assert_claims_rejected(json!({ CLAIM_NAMESPACE: { "caches": { "cache": { "r": 2 } } } }));
    assert_claims_rejected(json!({ CLAIM_NAMESPACE: { "caches": { "cache": { "r": true } } } }));
}

#[test]
fn test_invalid_cache_pattern_rejected() {
    assert_claims_rejected(json!({ CLAIM_NAMESPACE: { "caches": { "bad name": { "r": 1 } } } }));
}

#[test]
fn test_permission_lookup_precedence() {
    let key = hs256(b"test secret key");
    let mut token = Token::new("alice".to_string(), &in_one_hour());
    token.get_or_insert_permission_mut(pattern!("*")).pull = true;
    token.get_or_insert_permission_mut(pattern!("exact")).push = true;
    token
        .get_or_insert_permission_mut(pattern!("team-*"))
        .delete = true;

    // The encoded order of patterns must survive a round trip.
    let encoded = token.encode(&key, &None, &None).unwrap();
    let token = verify(&encoded, &key).unwrap();

    // An exact match wins over a wildcard listed before it.
    let exact = token.get_permission_for_cache(&cache!("exact"));
    assert!(exact.push && !exact.pull);

    // Among wildcards, the first matching one in token order wins.
    let team = token.get_permission_for_cache(&cache!("team-a"));
    assert!(team.pull && !team.delete);

    let mut token = Token::new("alice".to_string(), &in_one_hour());
    token.get_or_insert_permission_mut(pattern!("team-*")).pull = true;
    assert!(
        !token
            .get_permission_for_cache(&cache!("other"))
            .can_discover()
    );
}

type Setter = fn(&mut CachePermission);
type Requirement = fn(&CachePermission) -> Result<()>;

const PERMISSIONS: [(&str, Setter, Requirement); 7] = [
    ("pull", |p| p.pull = true, CachePermission::require_pull),
    ("push", |p| p.push = true, CachePermission::require_push),
    (
        "delete",
        |p| p.delete = true,
        CachePermission::require_delete,
    ),
    (
        "create_cache",
        |p| p.create_cache = true,
        CachePermission::require_create_cache,
    ),
    (
        "configure_cache",
        |p| p.configure_cache = true,
        CachePermission::require_configure_cache,
    ),
    (
        "configure_cache_retention",
        |p| p.configure_cache_retention = true,
        CachePermission::require_configure_cache_retention,
    ),
    (
        "destroy_cache",
        |p| p.destroy_cache = true,
        CachePermission::require_destroy_cache,
    ),
];

#[test]
fn test_require_permissions() {
    let none = CachePermission::default();
    assert!(matches!(
        none.require_discover(),
        Err(Error::NoDiscoveryPermission)
    ));
    for (name, _, require) in PERMISSIONS {
        assert!(
            matches!(require(&none), Err(Error::NoDiscoveryPermission)),
            "{name} without any permission"
        );
    }

    for (granted, set, _) in PERMISSIONS {
        let mut perm = CachePermission::default();
        set(&mut perm);
        assert!(
            perm.require_discover().is_ok(),
            "{granted} allows discovery"
        );

        for (name, _, require) in PERMISSIONS {
            let result = require(&perm);
            if name == granted {
                assert!(result.is_ok(), "{name} with {granted}");
            } else {
                assert!(
                    matches!(result, Err(Error::PermissionDenied)),
                    "{name} with only {granted}"
                );
            }
        }
    }
}

#[test]
fn test_public_permissions() {
    let mut perm = CachePermission::default();
    perm.add_public_permissions();

    assert!(perm.require_pull().is_ok());
    assert!(matches!(perm.require_push(), Err(Error::PermissionDenied)));
}

#[test]
fn test_encoded_claims_format() {
    let key = HS256Key::from_bytes(b"test secret key");
    let mut token = team_token("alice");
    token
        .get_or_insert_permission_mut(pattern!("cache-ro"))
        .pull = true;

    let encoded = token
        .encode(&SignatureType::HS256(key.clone()), &None, &None)
        .unwrap();
    let claims = key.verify_token::<Value>(&encoded, None).unwrap();

    // Only granted permissions are present, as the integer 1.
    assert_eq!(
        claims.custom,
        json!({
            CLAIM_NAMESPACE: {
                "caches": {
                    "team-*": { "r": 1, "w": 1 },
                    "cache-ro": { "r": 1 },
                }
            }
        })
    );
    assert_eq!(claims.subject.as_deref(), Some("alice"));
}

#[test]
fn test_decode_key_errors() {
    let not_utf8 = BASE64_STANDARD.encode(b"\xc3\x28");
    let not_pem = BASE64_STANDARD.encode("not a pem");

    assert!(matches!(
        decode_token_hs256_secret_base64("!!!"),
        Err(Error::Base64Error(_))
    ));
    assert!(matches!(
        decode_token_rs256_secret_base64("!!!"),
        Err(Error::Base64Error(_))
    ));
    assert!(matches!(
        decode_token_rs256_pubkey_base64("!!!"),
        Err(Error::Base64Error(_))
    ));

    assert!(matches!(
        decode_token_rs256_secret_base64(&not_utf8),
        Err(Error::Utf8Error(_))
    ));
    assert!(matches!(
        decode_token_rs256_pubkey_base64(&not_utf8),
        Err(Error::Utf8Error(_))
    ));

    assert!(matches!(
        decode_token_rs256_secret_base64(&not_pem),
        Err(Error::TokenError(_))
    ));
    assert!(matches!(
        decode_token_rs256_pubkey_base64(&not_pem),
        Err(Error::TokenError(_))
    ));
}

#[test]
fn test_decode_rs256_pubkey() {
    let public_pem = RS256_KEYPAIR.public_key().to_pem().unwrap();
    let pubkey = decode_token_rs256_pubkey_base64(&BASE64_STANDARD.encode(public_pem)).unwrap();

    let encoded = team_token("bob").encode(&rs256(), &None, &None).unwrap();
    let decoded = verify(&encoded, &SignatureType::RS256PubkeyOnly(pubkey)).unwrap();
    assert_eq!(decoded.sub(), Some("bob"));
}

#[test]
fn test_new_with_expiry_before_epoch() {
    let key = hs256(b"test secret key");
    let exp = DateTime::from_timestamp(-3600, 0).unwrap();

    let encoded = Token::new("alice".to_string(), &exp)
        .encode(&key, &None, &None)
        .unwrap();
    assert_jwt_error!(verify(&encoded, &key), JWTError::TokenHasExpired);
}

/// Throwaway 2048-bit RS256 key for the compatibility fixtures, from
/// `openssl genrsa -traditional 2048 | base64 -w0`. Never use it to sign real tokens.
const COMPAT_RS256_SECRET_BASE64: &str = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBa0RaQUFoSUJYVXRSdEpmYjRObWFBN2tlcVZDcmpkM2h5Uy9pR2pCQi9BaENabzB4CkkxQmhOSmlPN1cvT0xXUVJUcUZxU0JjUmV6eEdzdk5yNjV3dENBVHFTeTNLWEVEbktzNHNvTGR3bDQxK0hDYXgKRXArWno2S0xBTFQwL24vMG5PdkhXS2FyTm9IYytlL01IQUFvYzE2RXdMMlJtY1RVUENyQkI5UXowN3l3YXRxUgo2NFNrVk1yZ0sxVWRiTm82bTdaaUNwMDJQZ2RWWFB4aFhVa1BFRnZObjZiZmdJY0lXM0xsQkFRcFRsSjVOQUF2CnFuU0xjTWpyUXVCbVNyVlBIcmZrMThLQ3h1bUo2QVRaRkZkZjVDWGNJQmVSRHZCbFpUemRmV0pqbndnVXZjZTUKTlpsclpEMGZYL2Y1ejhISFhxcnJKbFN2TzNBei9PYWptblczeVFJREFRQUJBb0lCQUFDTC9CMGw1VlJ0dXk4VQpubFJSYnVpUnRLQ091ai9NOWhTMXRrVkVKcFBta2gzaWJpdkVtOEcvekZieEpCWisrU1BUcjl2N0htbFp0cWpxCkRHQTExT1BoWk9RSkZlbllveWZCNVdCc29hUXBlSzl4cEIwK2RxNVhYdkNQUHhpUjhxTC9yOTlScm5lRDhZc1AKRWphTzk1aE1aUE40Skl1eE45N01pTFBYWmFUcFlrckF6bFlYTEJ2Y1Y2TmlLbCtoNlc0b0g4bHg0V3NMV2FMRQpROTJRU1N6R2xxWkpxamlTWmdScUtxR1JDMGhEcTQwTWRTakxicmR3MVl3Y1dkSEkvaXZ5OWQxbmtYNVFKNDBxCjhWU0FYTC9rSUllVjZqQ0JRdkdLTVBXZ0YxbnhSYmFkWmV1SzVCUXpwRlZwRkVkc08ySW95eDhmeC93Z1ltOWoKa0p4bDF1c0NnWUVBeEZvTHRicjVZZHc3WW5uamFmRVpXYzJNb1M1alh2NWNGODF3YWRnVUk2ZmRpaGc3WEFSNQp5TDN2Q3FjVmdKa3BmY05xbW1qVFFsV1Rkd2tMUGpJdG9mSGhvVDQxa1JKNWwzTnNLZGxjaWt5dVY5YnQxZW9OCnBxayttMitER3ZWMzMrTkhxVVpHeWxXUGVqZ1ArOEtFalhtcExybUcxcW93VGhGNTZoL1JoMmNDZ1lFQXZBVmcKQmdUQW42c1c5ZjNoTmdKcHcxL2dxeWZGa2szUXFCQnI1U2RONmN5cUg1bWpwa1JNZzBqWjAyMDhGQXM2cjM3LwplalkwRXljQTdWUTFDUXpnVVFpbEFjNnNlRVAreEVmS0lxc1NSUnJ4S09WSzdiU2xnSnp5N1VEUVhzYkx5K1FzCkVRYXlUNVBiOTRReWZEOHhFRWpBaTVPSk9nTzcrTEkvNld2Qk9VOENnWUFieGZqZURjSjBteWd6TjdaNUo4ZEUKTXBUdnY1WUN1OHZlK2dvcWpvdmF0MFhZNExDVXhYVk1kY0U0S29ZYUdKQUwzL1pXUFBtVTZuSGZab0lXbkJaawpUOGh3ZkZJcllRZWQ2bytrSThDNU56dDU1VWJpK1NaUktxTldiU0dJVUt4U0dOM3NEYXE1dC95QmR5aWJuZG9PCkFPVnpYSDY4SW5xT3NGNGtSYmZuaFFLQmdRQ0xXanlDR1hHZXBaS2QvVzIydHZFbVllQkZXblBmYkpjU2lTRSsKdFBQVkxlQ0ZEVDB5VlBxVWJ5RXF4NUk0bE40SkJrcFpqT1Rwc1FYSjRKaHlQYjNmc1ZXQzBtZ1h0dVdUR2xZaApmY05MdnAwd24wajZodUlIUWN2MnRndjV3c04zT1lURGxjQUFwT2pxT1d1bGxMeExnbkJhd3AxNWh4MEJSVE9EClVGN2tsd0tCZ1FDK2RwMGtUVExVUzUwMmNFN3lBZHBaN3d5clpzaEZtMUdaZEdLdUc0WCsrZi9vcXQxY1B5b1gKak4xSDlscmJKVG91dkYrb1krN3IvVjNXTzE4b0J2VEpRZXNxWkJZMzZwdi9kMmN6SEhlbDJRVkNxYnZqcjdSKwpTeTBHbU9ESFZvY0Y0NnpZV3JBNnV4dENqcmlTNEl4cGtMK3VZQ25DSEd6Y3hIS3ZCYVFtRUE9PQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo=";

/// Throwaway HS256 secret for the compatibility fixtures, from `openssl rand -base64 32`.
const COMPAT_HS256_SECRET_BASE64: &str = "hxgI8KLDOOq7UPbm1hxD3fGnyzt9pUZBePUobSz2lgg=";

/// Tokens issued by jwt-simple 0.11.9 through `Token::new` and `Token::encode`,
/// as `atticusadm make-token` does, with the keys above: subject `compat`, expiry
/// 4102444800 (2100-01-01), and the permissions checked in
/// [`test_tokens_from_jwt_simple_0_11`]. The `*_BOUND` tokens carry the issuer
/// [`COMPAT_ISSUER`] and the audience [`COMPAT_AUDIENCE`].
const COMPAT_RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3OTY5NzYyNDcsImV4cCI6NDEwMjQ0NDgwMCwibmJmIjoxNzk2OTc2MjQ3LCJzdWIiOiJjb21wYXQiLCJodHRwczovL2p3dC5hdHRpYy5ycy92MSI6eyJjYWNoZXMiOnsiY2FjaGUtcnciOnsiciI6MSwidyI6MX0sImNhY2hlLXJvIjp7InIiOjF9LCJ0ZWFtLSoiOnsiciI6MSwidyI6MSwiZCI6MSwiY2MiOjF9LCJhZG1pbi0qIjp7ImNyIjoxLCJjcSI6MSwiY2QiOjF9fX19.hV2iqEeH1DVgni6e_dx1paGIHiIunGOu5gRWV_tKBGLPenq6g5Og4j0Bl4S83Hfs7NSW6iCh0hqHHav8sOBrYwyd10DzyjK6cddl78vdRFkzdHAe-CQLjHikV6fSga9B2PpGS7QiKcXUMwqzigX8QjYTfbqbYGEu50qXhx8PLY2tX4fOesXDYAL3OHsPHZF_kzCoT-WCS2wd03-4Ygj-6sql1Sba1dz3mhvKAcwOgmExFNrLGEhdUw1EIXSgDV1UhZ9xBY2ZuAciQNcwIFMObxMBMBa1JLBWFdXkxFZ968Gnyr8h1ask6N7qagx1A1y4LqTQR7wp1Q8-FtRsN4qLuQ";
const COMPAT_RS256_TOKEN_BOUND: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3OTY5NzYyNDgsImV4cCI6NDEwMjQ0NDgwMCwibmJmIjoxNzk2OTc2MjQ4LCJpc3MiOiJodHRwczovL2NhY2hlLmV4YW1wbGUuY29tIiwic3ViIjoiY29tcGF0IiwiYXVkIjpbImF0dGljdXMiXSwiaHR0cHM6Ly9qd3QuYXR0aWMucnMvdjEiOnsiY2FjaGVzIjp7ImNhY2hlLXJ3Ijp7InIiOjEsInciOjF9LCJjYWNoZS1ybyI6eyJyIjoxfSwidGVhbS0qIjp7InIiOjEsInciOjEsImQiOjEsImNjIjoxfSwiYWRtaW4tKiI6eyJjciI6MSwiY3EiOjEsImNkIjoxfX19fQ.Rxlmj1mU8z5DX56vh_n-bZdHYR_M907pqszdb_XXlSP-AyMAHRRyggdXlaiIJ-tliF_HQioCNBf2vYwt7vyWKInjRezzQaCT4HUsfxyt2opp7YtZZVD8an4Z5-VfLUeT_19SYUSfKLlsF0KeOAQPxDyplRCIeESNNv3ophgQ5RD_63iuZow0y53ekJgv6b7XLNYfyPTuKbiB2r5QWNATu1eCoEYn3VrJN2lT41SvkwKY5y-SCt4vYX-qKz54IsecRzP2i9k0u2PirCEbatXo6ah7mLnINx2jskhyb6YuJDaix_c_OpqRXfiBhxB_IYgQIttFcs_yBuIfaCywX6BWTA";
const COMPAT_HS256_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3OTY5NzYyNDgsImV4cCI6NDEwMjQ0NDgwMCwibmJmIjoxNzk2OTc2MjQ4LCJzdWIiOiJjb21wYXQiLCJodHRwczovL2p3dC5hdHRpYy5ycy92MSI6eyJjYWNoZXMiOnsiY2FjaGUtcnciOnsiciI6MSwidyI6MX0sImNhY2hlLXJvIjp7InIiOjF9LCJ0ZWFtLSoiOnsiciI6MSwidyI6MSwiZCI6MSwiY2MiOjF9LCJhZG1pbi0qIjp7ImNyIjoxLCJjcSI6MSwiY2QiOjF9fX19.MlMqczP2m2WhQHNr7Jf77WOO2ySN0KQ-VtblgN4mUn0";
const COMPAT_HS256_TOKEN_BOUND: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3OTY5NzYyNDgsImV4cCI6NDEwMjQ0NDgwMCwibmJmIjoxNzk2OTc2MjQ4LCJpc3MiOiJodHRwczovL2NhY2hlLmV4YW1wbGUuY29tIiwic3ViIjoiY29tcGF0IiwiYXVkIjpbImF0dGljdXMiXSwiaHR0cHM6Ly9qd3QuYXR0aWMucnMvdjEiOnsiY2FjaGVzIjp7ImNhY2hlLXJ3Ijp7InIiOjEsInciOjF9LCJjYWNoZS1ybyI6eyJyIjoxfSwidGVhbS0qIjp7InIiOjEsInciOjEsImQiOjEsImNjIjoxfSwiYWRtaW4tKiI6eyJjciI6MSwiY3EiOjEsImNkIjoxfX19fQ.y8TJ-MzL1XUYM_yeBb9zQkPwhxefCvE3g_2rBGk-hLM";

const COMPAT_ISSUER: &str = "https://cache.example.com";
const COMPAT_AUDIENCE: &str = "atticus";

/// Tokens issued by an earlier jwt-simple must stay valid across upgrades.
#[test]
fn test_tokens_from_jwt_simple_0_11() {
    let rs256_key = decode_token_rs256_secret_base64(COMPAT_RS256_SECRET_BASE64).unwrap();
    let rs256_pubkey = rs256_key.public_key();
    let hs256_key = decode_token_hs256_secret_base64(COMPAT_HS256_SECRET_BASE64).unwrap();
    let issuer = Some(COMPAT_ISSUER.to_string());
    let audiences = Some([COMPAT_AUDIENCE.to_string()].into());

    let cases = [
        (
            COMPAT_RS256_TOKEN,
            SignatureType::RS256(Box::new(rs256_key.clone())),
            false,
        ),
        (
            COMPAT_RS256_TOKEN,
            SignatureType::RS256PubkeyOnly(rs256_pubkey.clone()),
            false,
        ),
        (
            COMPAT_RS256_TOKEN_BOUND,
            SignatureType::RS256(Box::new(rs256_key)),
            true,
        ),
        (
            COMPAT_RS256_TOKEN_BOUND,
            SignatureType::RS256PubkeyOnly(rs256_pubkey),
            true,
        ),
        (
            COMPAT_HS256_TOKEN,
            SignatureType::HS256(hs256_key.clone()),
            false,
        ),
        (
            COMPAT_HS256_TOKEN_BOUND,
            SignatureType::HS256(hs256_key),
            true,
        ),
    ];

    for (i, (encoded, key, bound)) in cases.iter().enumerate() {
        let token = if *bound {
            Token::from_jwt(encoded, key, &issuer, &audiences).unwrap()
        } else {
            verify(encoded, key).unwrap()
        };

        assert_eq!(token.sub(), Some("compat"), "case {i}");
        assert_eq!(token.expires_at(), Some(4102444800), "case {i}");
        assert!(token.issued_at().is_some(), "case {i}");
        assert_eq!(token.not_before(), token.issued_at(), "case {i}");
        assert_eq!(token.jwt_id(), None, "case {i}");
        assert_eq!(
            token.0.issuer,
            bound.then(|| COMPAT_ISSUER.to_string()),
            "case {i}"
        );

        let perm = |name: &str| token.get_permission_for_cache(&cache!(name));
        let rw = perm("cache-rw");
        assert!(
            rw.pull && rw.push && !rw.delete && !rw.create_cache,
            "case {i}"
        );
        let ro = perm("cache-ro");
        assert!(ro.pull && !ro.push && !ro.delete, "case {i}");
        let team = perm("team-a");
        assert!(
            team.pull && team.push && team.delete && team.create_cache,
            "case {i}"
        );
        assert!(!team.configure_cache && !team.destroy_cache, "case {i}");
        let admin = perm("admin-a");
        assert!(
            admin.configure_cache && admin.configure_cache_retention,
            "case {i}"
        );
        assert!(
            admin.destroy_cache && !admin.pull && !admin.push,
            "case {i}"
        );
        assert!(!perm("other").can_discover(), "case {i}");
    }

    // The bound tokens are still checked against the issuer and audience.
    let hs256_key =
        SignatureType::HS256(decode_token_hs256_secret_base64(COMPAT_HS256_SECRET_BASE64).unwrap());
    assert_jwt_error!(
        Token::from_jwt(COMPAT_HS256_TOKEN, &hs256_key, &issuer, &None),
        JWTError::RequiredIssuerMissing
    );
    assert_jwt_error!(
        Token::from_jwt(
            COMPAT_HS256_TOKEN_BOUND,
            &hs256_key,
            &None,
            &Some(["other".to_string()].into())
        ),
        JWTError::RequiredAudienceMismatch
    );
}
