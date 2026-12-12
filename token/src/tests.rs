use super::*;

use std::sync::LazyLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::TimeDelta;
use jwt_simple::JWTError;
use jwt_simple::prelude::Clock;
use jwt_simple::reexports::serde_json::{self, Value, json};

use attic::cache::{CacheName, CacheNamePattern};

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

                Token::from_jwt(token, &VerifyingKey::Hs256(dec_key), &None, &None).unwrap()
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
                    &VerifyingKey::Rs256(dec_key.public_key()),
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

fn hs256(secret: &[u8]) -> SigningKey {
    SigningKey::Hs256(HS256Key::from_bytes(secret))
}

fn rs256() -> SigningKey {
    SigningKey::Rs256(Box::new(RS256_KEYPAIR.clone()))
}

fn rs256_pubkey_only() -> VerifyingKey {
    VerifyingKey::Rs256(RS256_KEYPAIR.public_key())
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

/// A key that verifies tokens in tests: a verifying key, or a signing key's
/// verifying half.
trait Verifier {
    fn verifier(&self) -> VerifyingKey;
}

impl Verifier for SigningKey {
    fn verifier(&self) -> VerifyingKey {
        self.verifying_key()
    }
}

impl Verifier for VerifyingKey {
    fn verifier(&self) -> VerifyingKey {
        self.clone()
    }
}

fn verify(token: &str, key: &impl Verifier) -> Result<Token> {
    Token::from_jwt(token, &key.verifier(), &None, &None)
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

    for verifier in [rs256().verifying_key(), rs256_pubkey_only()] {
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
    let key = key.verifying_key();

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
    let key = key.verifying_key();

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
        .encode(&SigningKey::Hs256(key.clone()), &None, &None)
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
    let decoded = verify(&encoded, &VerifyingKey::Rs256(pubkey)).unwrap();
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
            VerifyingKey::Rs256(rs256_key.public_key()),
            false,
        ),
        (
            COMPAT_RS256_TOKEN,
            VerifyingKey::Rs256(rs256_pubkey.clone()),
            false,
        ),
        (
            COMPAT_RS256_TOKEN_BOUND,
            VerifyingKey::Rs256(rs256_key.public_key()),
            true,
        ),
        (
            COMPAT_RS256_TOKEN_BOUND,
            VerifyingKey::Rs256(rs256_pubkey),
            true,
        ),
        (
            COMPAT_HS256_TOKEN,
            VerifyingKey::Hs256(hs256_key.clone()),
            false,
        ),
        (
            COMPAT_HS256_TOKEN_BOUND,
            VerifyingKey::Hs256(hs256_key),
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
        VerifyingKey::Hs256(decode_token_hs256_secret_base64(COMPAT_HS256_SECRET_BASE64).unwrap());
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

/// A throwaway ML-DSA-44 key for tests only: the base64 of its raw 32-byte
/// seed and of its raw 1312-byte public key. Never use it to sign real tokens.
///
/// Generated with OpenSSL 3.6.2:
///
/// ```text
/// openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only \
///   -outform DER -out k44.der
/// tail -c 32 k44.der | base64 -w0 > ml-dsa-44.seed.b64
/// openssl pkey -inform DER -in k44.der -pubout -outform DER | tail -c 1312 > pk44.bin
/// base64 -w0 < pk44.bin > ml-dsa-44.pub.b64
/// ```
const TEST_ONLY_ML_DSA_44_SEED_BASE64: &str = include_str!("test-keys/ml-dsa-44.seed.b64");
const TEST_ONLY_ML_DSA_44_PUBKEY_BASE64: &str = include_str!("test-keys/ml-dsa-44.pub.b64");

/// A token signed by OpenSSL 3.6.2 with the ML-DSA-44 key above: subject
/// `openssl`, expiry 4102444800 (2100-01-01), pull on `cache-ro`, and the
/// key's RFC 7638 thumbprint as `kid`. The header and claims were written by
/// hand, then:
///
/// ```text
/// printf '%s.%s' "$header_b64url" "$claims_b64url" > input
/// openssl pkeyutl -sign -rawin -keyform DER -inkey k44.der -in input -out sig.bin
/// ```
///
/// with `kid` from
/// `printf '{"alg":"ML-DSA-44","kty":"AKP","pub":"%s"}' "$pub_b64url" | openssl dgst -sha256 -binary`.
const OPENSSL_ML_DSA_44_TOKEN: &str = include_str!("test-keys/openssl-ml-dsa-44.jwt");

/// A token signed the same way with a throwaway ML-DSA-65 key, `alg:
/// ML-DSA-65`, and that key's raw 1952-byte public key, in base64.
const OPENSSL_ML_DSA_65_TOKEN: &str = include_str!("test-keys/openssl-ml-dsa-65.jwt");
const ML_DSA_65_PUBKEY_BASE64: &str = include_str!("test-keys/ml-dsa-65.pub.b64");

/// RFC 9964 Appendix A.1: the ML-DSA-44 public key of the all-zero seed, in
/// base64url, its `kid`, and a JWS it signed, whose payload is not JSON.
const RFC9964_A1_PUB: &str = include_str!("test-keys/rfc9964-a1-ml-dsa-44.pub");
const RFC9964_A1_KID: &str = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o";
const RFC9964_A1_JWS: &str = include_str!("test-keys/rfc9964-a1-ml-dsa-44.jws");

fn ml_dsa_44() -> SigningKey {
    decode_secret_base64(Algorithm::MlDsa44, TEST_ONLY_ML_DSA_44_SEED_BASE64).unwrap()
}

fn ml_dsa_44_pubkey_only() -> VerifyingKey {
    decode_pubkey_base64(Algorithm::MlDsa44, TEST_ONLY_ML_DSA_44_PUBKEY_BASE64).unwrap()
}

/// The jwt-simple key pair of the test seed, without a key ID.
fn ml_dsa_44_without_kid() -> MLDSA44KeyPair {
    MLDSA44KeyPair::from_bytes(
        &BASE64_STANDARD
            .decode(TEST_ONLY_ML_DSA_44_SEED_BASE64)
            .unwrap(),
    )
    .unwrap()
}

/// The `kid` header of a token, read without verifying it.
fn header_kid(token: &str) -> Option<String> {
    jwt_simple::token::Token::decode_metadata(token)
        .unwrap()
        .key_id()
        .map(str::to_string)
}

/// Replaces the header of a token.
fn with_header(token: &str, header: &str) -> String {
    let (_, rest) = token.split_once('.').unwrap();
    format!("{}.{rest}", URL_SAFE_NO_PAD.encode(header))
}

#[test]
fn test_ml_dsa_44_rfc9964_vector() {
    let key = decode_secret_base64(Algorithm::MlDsa44, &BASE64_STANDARD.encode([0u8; 32])).unwrap();
    let verifier = key.verifying_key();
    let VerifyingKey::MlDsa44(public) = &verifier else {
        panic!("not an ML-DSA-44 key");
    };
    assert_eq!(URL_SAFE_NO_PAD.encode(public.to_bytes()), RFC9964_A1_PUB);
    assert_eq!(verifier.key_id(), Some(RFC9964_A1_KID));

    let raw_pub = URL_SAFE_NO_PAD.decode(RFC9964_A1_PUB).unwrap();
    let pubkey_only =
        decode_pubkey_base64(Algorithm::MlDsa44, &BASE64_STANDARD.encode(raw_pub)).unwrap();
    assert_eq!(pubkey_only.key_id(), Some(RFC9964_A1_KID));

    // The RFC's JWS verifies, then fails only because its payload is not a JWT.
    for verifier in [&verifier, &pubkey_only] {
        match verify(RFC9964_A1_JWS, verifier) {
            Err(Error::TokenError(e)) => assert!(
                e.downcast_ref::<serde_json::Error>().is_some(),
                "unexpected error: {e:?}"
            ),
            other => panic!("expected a claims error, got {other:?}"),
        }
    }
    let (signed, signature) = RFC9964_A1_JWS.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 1;
    let tampered = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature));
    assert_jwt_error!(verify(&tampered, &verifier), JWTError::InvalidSignature);
}

#[test]
fn test_ml_dsa_44_round_trip() {
    let key = ml_dsa_44();
    let encoded = team_token("carol").encode(&key, &None, &None).unwrap();

    for verifier in [key.verifying_key(), ml_dsa_44_pubkey_only()] {
        let decoded = verify(&encoded, &verifier).unwrap();
        assert_eq!(decoded.sub(), Some("carol"));
        assert!(
            decoded
                .get_permission_for_cache(&cache!("team-a"))
                .require_push()
                .is_ok()
        );
    }

    // With a bound issuer and audience.
    let issuer = Some("issuer-x".to_string());
    let audiences = Some(["aud-a".to_string()].into());
    let bound = team_token("carol")
        .encode(&key, &issuer, &audiences)
        .unwrap();
    assert!(Token::from_jwt(&bound, &ml_dsa_44_pubkey_only(), &issuer, &audiences).is_ok());
    assert_jwt_error!(
        Token::from_jwt(&bound, &ml_dsa_44_pubkey_only(), &Some("y".into()), &None),
        JWTError::RequiredIssuerMismatch
    );

    // Signing is hedged, so the signature changes but the claims do not.
    let again = team_token("carol").encode(&key, &None, &None).unwrap();
    assert_ne!(
        again.rsplit_once('.').unwrap().1,
        encoded.rsplit_once('.').unwrap().1
    );
}

#[test]
fn test_ml_dsa_44_jti_round_trip() {
    let key = ml_dsa_44();
    let mut token = team_token("carol");
    token.set_jwt_id("0b6f6e4c-3333".to_string());
    let encoded = token.encode(&key, &None, &None).unwrap();

    for verifier in [key.verifying_key(), ml_dsa_44_pubkey_only()] {
        let decoded = verify(&encoded, &verifier).unwrap();
        assert_eq!(decoded.jwt_id(), Some("0b6f6e4c-3333"));
    }
}

#[test]
fn test_ml_dsa_44_wrong_key() {
    let other =
        decode_secret_base64(Algorithm::MlDsa44, &BASE64_STANDARD.encode([7u8; 32])).unwrap();
    let encoded = team_token("carol").encode(&other, &None, &None).unwrap();
    assert_jwt_error!(
        verify(&encoded, &ml_dsa_44_pubkey_only()),
        JWTError::KeyIdentifierMismatch
    );

    // The signature is checked even when the kid matches.
    let forged = with_header(
        &encoded,
        &format!(
            r#"{{"alg":"ML-DSA-44","typ":"JWT","kid":"{}"}}"#,
            ml_dsa_44_pubkey_only().key_id().unwrap()
        ),
    );
    assert_jwt_error!(
        verify(&forged, &ml_dsa_44_pubkey_only()),
        JWTError::InvalidSignature
    );
}

#[test]
fn test_kid_only_on_ml_dsa_44() {
    let ml_dsa = team_token("carol")
        .encode(&ml_dsa_44(), &None, &None)
        .unwrap();
    let kid = header_kid(&ml_dsa).expect("an ML-DSA-44 token has a kid");
    assert_eq!(Some(kid.as_str()), ml_dsa_44_pubkey_only().key_id());
    assert_eq!(Some(kid.as_str()), ml_dsa_44().verifying_key().key_id());
    let VerifyingKey::MlDsa44(public) = ml_dsa_44_pubkey_only() else {
        panic!("not an ML-DSA-44 key");
    };
    assert_eq!(kid, public.jwk_thumbprint());

    let hs256_key = hs256(b"test secret key");
    for (key, name) in [(hs256_key, "HS256"), (rs256(), "RS256")] {
        let encoded = team_token("carol").encode(&key, &None, &None).unwrap();
        assert_eq!(header_kid(&encoded), None, "{name}");
        assert_eq!(key.verifying_key().key_id(), None, "{name}");
    }
}

#[test]
fn test_ml_dsa_44_kid_required() {
    let claims = || Claims::with_custom_claims(json!({}), Duration::from_hours(1));

    let without_kid = ml_dsa_44_without_kid().sign(claims()).unwrap();
    assert_eq!(header_kid(&without_kid), None);
    assert_jwt_error!(
        verify(&without_kid, &ml_dsa_44_pubkey_only()),
        JWTError::MissingJWTKeyIdentifier
    );

    let other_kid = ml_dsa_44_without_kid()
        .with_key_id("other")
        .sign(claims())
        .unwrap();
    assert_jwt_error!(
        verify(&other_kid, &ml_dsa_44_pubkey_only()),
        JWTError::KeyIdentifierMismatch
    );

    // A verifying key built without a key ID still requires the thumbprint.
    let bare = VerifyingKey::MlDsa44(ml_dsa_44_without_kid().public_key());
    assert_eq!(bare.key_id(), None);
    assert_jwt_error!(
        verify(&without_kid, &bare),
        JWTError::MissingJWTKeyIdentifier
    );
    let encoded = team_token("carol")
        .encode(&ml_dsa_44(), &None, &None)
        .unwrap();
    assert!(verify(&encoded, &bare).is_ok());
}

#[test]
fn test_openssl_ml_dsa_44_token() {
    for verifier in [ml_dsa_44_pubkey_only(), ml_dsa_44().verifying_key()] {
        let token = verify(OPENSSL_ML_DSA_44_TOKEN.trim(), &verifier).unwrap();
        assert_eq!(token.sub(), Some("openssl"));
        assert_eq!(token.expires_at(), Some(4102444800));
        let perm = token.get_permission_for_cache(&cache!("cache-ro"));
        assert!(perm.pull && !perm.push);
    }
}

#[test]
fn test_ml_dsa_65_token_refused() {
    let token = OPENSSL_ML_DSA_65_TOKEN.trim();
    assert_eq!(
        jwt_simple::token::Token::decode_metadata(token)
            .unwrap()
            .algorithm(),
        "ML-DSA-65"
    );
    assert_jwt_error!(
        verify(token, &ml_dsa_44_pubkey_only()),
        JWTError::AlgorithmMismatch
    );

    assert!(matches!(
        decode_pubkey_base64(Algorithm::MlDsa44, ML_DSA_65_PUBKEY_BASE64),
        Err(Error::MlDsaPublicKeyLength { len: 1952 })
    ));
}

/// No key verifies a token of another algorithm, even when the HS256 secret
/// is the ML-DSA-44 seed or public key.
#[test]
fn test_algorithm_confusion_ml_dsa_44() {
    let seed = BASE64_STANDARD
        .decode(TEST_ONLY_ML_DSA_44_SEED_BASE64)
        .unwrap();
    let public = BASE64_STANDARD
        .decode(TEST_ONLY_ML_DSA_44_PUBKEY_BASE64)
        .unwrap();
    let hs256_seed = hs256(&seed);
    let hs256_public = hs256(&public);

    let ml_dsa_token = team_token("carol")
        .encode(&ml_dsa_44(), &None, &None)
        .unwrap();
    for verifier in [
        hs256_seed.verifying_key(),
        hs256_public.verifying_key(),
        rs256_pubkey_only(),
    ] {
        assert_jwt_error!(
            verify(&ml_dsa_token, &verifier),
            JWTError::AlgorithmMismatch
        );
    }

    for signer in [hs256_seed, hs256_public, rs256()] {
        let encoded = team_token("carol").encode(&signer, &None, &None).unwrap();
        assert_jwt_error!(
            verify(&encoded, &ml_dsa_44_pubkey_only()),
            JWTError::AlgorithmMismatch
        );
    }
}

/// Every key refuses `alg: none` and every algorithm Atticus does not offer,
/// before checking the signature.
#[test]
fn test_unsupported_algorithms_refused() {
    let encoded = team_token("carol")
        .encode(&ml_dsa_44(), &None, &None)
        .unwrap();
    let kid = ml_dsa_44_pubkey_only().key_id().unwrap().to_string();
    let verifiers = [
        hs256(b"test secret key").verifying_key(),
        rs256_pubkey_only(),
        ml_dsa_44_pubkey_only(),
    ];

    for alg in [
        "none",
        "None",
        "HS384",
        "HS512",
        "RS384",
        "PS256",
        "ES256",
        "EdDSA",
        "ML-DSA-65",
        "ML-DSA-87",
        "ml-dsa-44",
        "hs256",
    ] {
        let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"{kid}"}}"#);
        let forged = with_header(&encoded, &header);
        let unsigned = format!("{}.", forged.rsplit_once('.').unwrap().0);
        for verifier in &verifiers {
            for token in [&forged, &unsigned] {
                assert_jwt_error!(verify(token, verifier), JWTError::AlgorithmMismatch);
            }
        }
    }
}

#[test]
fn test_decode_ml_dsa_44_key_errors() {
    let b64 = |bytes: &[u8]| BASE64_STANDARD.encode(bytes);
    let rsa_pem = b64(RS256_KEYPAIR.to_pem().unwrap().as_bytes());
    let rsa_public_pem = b64(RS256_KEYPAIR.public_key().to_pem().unwrap().as_bytes());

    assert!(matches!(
        decode_secret_base64(Algorithm::MlDsa44, &rsa_pem),
        Err(Error::MlDsaKeyIsPem)
    ));
    assert!(matches!(
        decode_pubkey_base64(Algorithm::MlDsa44, &rsa_public_pem),
        Err(Error::MlDsaKeyIsPem)
    ));

    // 54 bytes is OpenSSL's seed-only PKCS#8 DER, 1334 its public key DER.
    for len in [0, 31, 33, 54] {
        match decode_secret_base64(Algorithm::MlDsa44, &b64(&vec![1; len])) {
            Err(Error::MlDsaSeedLength { len: l }) if l == len => (),
            other => panic!("{len} bytes: {other:?}"),
        }
    }
    for len in [32, 1311, 1313, 1334, 1952] {
        match decode_pubkey_base64(Algorithm::MlDsa44, &b64(&vec![1; len])) {
            Err(Error::MlDsaPublicKeyLength { len: l }) if l == len => (),
            other => panic!("{len} bytes: {other:?}"),
        }
    }

    for alg in [Algorithm::Hs256, Algorithm::Rs256, Algorithm::MlDsa44] {
        assert!(matches!(
            decode_secret_base64(alg, "!!!"),
            Err(Error::Base64Error(_))
        ));
    }
    for alg in [Algorithm::Rs256, Algorithm::MlDsa44] {
        assert!(matches!(
            decode_pubkey_base64(alg, "!!!"),
            Err(Error::Base64Error(_))
        ));
    }
}

#[test]
fn test_decode_rs256_and_hs256_key_errors() {
    let b64 = |bytes: &[u8]| BASE64_STANDARD.encode(bytes);

    // An ML-DSA-44 seed or public key, or an HS256 secret, is not an RSA key.
    for raw in [vec![1; 32], vec![1; 1312]] {
        assert!(matches!(
            decode_secret_base64(Algorithm::Rs256, &b64(&raw)),
            Err(Error::Rs256KeyNotPem)
        ));
        assert!(matches!(
            decode_pubkey_base64(Algorithm::Rs256, &b64(&raw)),
            Err(Error::Rs256KeyNotPem)
        ));
    }

    assert!(matches!(
        decode_pubkey_base64(Algorithm::Hs256, &b64(b"test secret key")),
        Err(Error::Hs256HasNoPublicKey)
    ));
    assert!(matches!(
        decode_secret_base64(Algorithm::Hs256, &b64(&[1; 11])),
        Err(Error::ShortHs256Secret { len: 11 })
    ));

    // The RSA key policy applies.
    let weak = b64(include_str!("strength/test-keys/rsa-2047.pem").as_bytes());
    assert!(matches!(
        decode_secret_base64(Algorithm::Rs256, &weak),
        Err(Error::WeakRs256Key { bits: 2047 })
    ));
}

#[test]
fn test_key_error_messages_say_what_to_do() {
    let seed = Error::MlDsaSeedLength { len: 54 }.to_string();
    assert!(seed.contains("32-byte seed"), "{seed}");
    assert!(seed.contains("openssl rand -base64 32"), "{seed}");
    assert!(seed.contains("tail -c 32"), "{seed}");

    let public = Error::MlDsaPublicKeyLength { len: 1952 }.to_string();
    assert!(public.contains("1312 bytes"), "{public}");
    assert!(public.contains("ML-DSA-65"), "{public}");
    assert!(public.contains("tail -c 1312"), "{public}");

    let pem = Error::MlDsaKeyIsPem.to_string();
    assert!(pem.contains("32-byte seed"), "{pem}");
    assert!(pem.contains("not PEM"), "{pem}");

    assert!(Error::Rs256KeyNotPem.to_string().contains("PEM"));
    assert!(Error::Hs256HasNoPublicKey.to_string().contains("HS256"));
}

/// The new decoders give the same keys as the legacy ones.
#[test]
fn test_decoders_match_legacy() {
    let hs256_secret = COMPAT_HS256_SECRET_BASE64;
    let SigningKey::Hs256(key) = decode_secret_base64(Algorithm::Hs256, hs256_secret).unwrap()
    else {
        panic!("not an HS256 key");
    };
    assert_eq!(
        key.to_bytes(),
        decode_token_hs256_secret_base64(hs256_secret)
            .unwrap()
            .to_bytes()
    );

    let SigningKey::Rs256(key) =
        decode_secret_base64(Algorithm::Rs256, COMPAT_RS256_SECRET_BASE64).unwrap()
    else {
        panic!("not an RS256 key");
    };
    let legacy = decode_token_rs256_secret_base64(COMPAT_RS256_SECRET_BASE64).unwrap();
    assert_eq!(key.to_der().unwrap(), legacy.to_der().unwrap());

    let public_pem = BASE64_STANDARD.encode(legacy.public_key().to_pem().unwrap());
    let VerifyingKey::Rs256(key) = decode_pubkey_base64(Algorithm::Rs256, &public_pem).unwrap()
    else {
        panic!("not an RS256 key");
    };
    assert_eq!(
        key.to_der().unwrap(),
        decode_token_rs256_pubkey_base64(&public_pem)
            .unwrap()
            .to_der()
            .unwrap()
    );

    // Tokens issued before ML-DSA-44 verify under the new decoders.
    assert!(verify(COMPAT_RS256_TOKEN, &VerifyingKey::Rs256(key)).is_ok());
    let hs256 = decode_secret_base64(Algorithm::Hs256, hs256_secret).unwrap();
    assert!(verify(COMPAT_HS256_TOKEN, &hs256).is_ok());
}

#[test]
fn test_algorithm() {
    let cases = [
        (Algorithm::Hs256, "hs256", "HS256", false),
        (Algorithm::Rs256, "rs256", "RS256", true),
        (Algorithm::MlDsa44, "ml-dsa-44", "ML-DSA-44", false),
    ];
    for (alg, config_name, jose_name, deprecated) in cases {
        assert_eq!(alg.jose_name(), jose_name);
        assert_eq!(alg.is_deprecated(), deprecated);
        let parsed: Algorithm = serde_json::from_value(json!(config_name)).unwrap();
        assert_eq!(parsed, alg);
        assert!(serde_json::from_value::<Algorithm>(json!(jose_name)).is_err());
    }

    for key in [hs256(b"test secret key"), rs256(), ml_dsa_44()] {
        let encoded = team_token("carol").encode(&key, &None, &None).unwrap();
        let header_alg = jwt_simple::token::Token::decode_metadata(&encoded)
            .unwrap()
            .algorithm()
            .to_string();
        assert_eq!(key.algorithm().jose_name(), header_alg);
        assert_eq!(key.verifying_key().algorithm(), key.algorithm());
    }
}

#[test]
fn test_max_token_length() {
    let key = hs256(b"test secret key");
    let encode = |sub_len: usize| {
        Token::new("a".repeat(sub_len), &in_one_hour())
            .encode(&key, &None, &None)
            .unwrap()
    };

    // The longest token that fits, and the next one up. Base64 encodes every
    // 3 bytes of subject as 4, so start one block below the limit.
    let mut sub_len = (MAX_TOKEN_LENGTH - encode(0).len()) / 4 * 3 - 3;
    while encode(sub_len + 1).len() <= MAX_TOKEN_LENGTH {
        sub_len += 1;
    }
    let longest = encode(sub_len);
    let too_long = encode(sub_len + 1);
    assert!(longest.len() <= MAX_TOKEN_LENGTH && longest.len() > MAX_TOKEN_LENGTH - 4);
    assert!(too_long.len() > MAX_TOKEN_LENGTH);

    assert!(verify(&longest, &key).is_ok());
    assert_jwt_error!(verify(&too_long, &key), JWTError::TokenTooLong);
}

#[test]
fn test_grants_push_anywhere() {
    let pattern = |p: &str| CacheNamePattern::new(p.to_string()).unwrap();

    let mut token = Token::new("alice".to_string(), &in_one_hour());
    assert!(!token.grants_push_anywhere());

    let permission = token.get_or_insert_permission_mut(pattern("team-*"));
    permission.pull = true;
    permission.configure_cache = true;
    assert!(!token.grants_push_anywhere());

    token.get_or_insert_permission_mut(pattern("prod")).push = true;
    assert!(token.grants_push_anywhere());
}

/// A second RS256 key pair, besides [`RS256_KEYPAIR`], parsed once.
static OTHER_RS256_KEYPAIR: LazyLock<RS256KeyPair> = LazyLock::new(|| {
    RS256KeyPair::from_pem(include_str!("strength/test-keys/rsa-3072.pem")).unwrap()
});

/// A second ML-DSA-44 key, besides [`ml_dsa_44`]: the RFC 9964 all-zero seed.
fn other_ml_dsa_44() -> SigningKey {
    decode_secret_base64(Algorithm::MlDsa44, &BASE64_STANDARD.encode([0u8; 32])).unwrap()
}

fn other_rs256() -> SigningKey {
    SigningKey::Rs256(Box::new(OTHER_RS256_KEYPAIR.clone()))
}

/// A token for `sub` that expired an hour ago.
fn expired_token(sub: &str) -> Token {
    Token::new(sub.to_string(), &(Utc::now() - TimeDelta::hours(1)))
}

fn verifier_set(keys: &[&SigningKey]) -> VerifierSet {
    VerifierSet::new(keys.iter().map(|k| k.verifying_key()).collect()).unwrap()
}

/// Flips a bit in the signature of a token.
fn with_bad_signature(token: &str) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 1;
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The errors that move [`VerifierSet::verify`] on to the next key are exactly the
/// signature failures, as jwt-simple reports them for each algorithm.
#[test]
fn test_bad_signature_errors() {
    let cases = [
        (hs256(b"test secret key"), "InvalidAuthenticationTag"),
        (rs256(), "InvalidSignature"),
        (ml_dsa_44(), "InvalidSignature"),
    ];
    for (key, variant) in cases {
        let encoded = team_token("alice").encode(&key, &None, &None).unwrap();
        let Err(Error::TokenError(e)) = verify(&with_bad_signature(&encoded), &key) else {
            panic!("a bad signature verified");
        };
        assert_eq!(
            format!("{:?}", e.downcast_ref::<JWTError>().unwrap()),
            variant
        );
        assert!(is_bad_signature(&e), "{e:?}");

        let expired = expired_token("alice").encode(&key, &None, &None).unwrap();
        let Err(Error::TokenError(e)) = verify(&expired, &key) else {
            panic!("an expired token verified");
        };
        assert!(!is_bad_signature(&e), "{e:?}");
    }
}

/// A token verifies under any key of the set with its algorithm, and under no
/// key of another algorithm.
#[test]
fn test_verifier_set_selects_by_algorithm() {
    let (hs_a, hs_b) = (hs256(b"first secret key"), hs256(b"second secret key"));
    let (rs_a, rs_b) = (rs256(), other_rs256());
    let (ml_a, ml_b) = (ml_dsa_44(), other_ml_dsa_44());
    let set = verifier_set(&[&ml_a, &rs_a, &hs_a, &rs_b, &hs_b]);
    assert_eq!(set.keys().len(), 5);

    for key in [&hs_a, &hs_b, &rs_a, &rs_b, &ml_a] {
        let encoded = team_token("alice").encode(key, &None, &None).unwrap();
        let token = set.verify(&encoded, &None, &None).unwrap();
        assert_eq!(token.sub(), Some("alice"));
    }

    // Keys outside the set: their algorithm's keys are tried and fail.
    for (key, variant) in [
        (hs256(b"another secret key"), "InvalidAuthenticationTag"),
        (ml_b, "NoMatchingKey"),
    ] {
        let encoded = team_token("alice").encode(&key, &None, &None).unwrap();
        let error = set.verify(&encoded, &None, &None).unwrap_err();
        let name = match &error {
            Error::TokenError(e) => format!("{:?}", e.downcast_ref::<JWTError>().unwrap()),
            Error::NoMatchingKey { .. } => "NoMatchingKey".to_string(),
            e => panic!("unexpected error {e:?}"),
        };
        assert_eq!(name, variant);
    }

    // An algorithm with no key in the set is refused without a signature check.
    let only_hs256 = verifier_set(&[&hs_a]);
    for key in [&rs_a, &ml_a] {
        let encoded = team_token("alice").encode(key, &None, &None).unwrap();
        assert!(matches!(
            only_hs256.verify(&encoded, &None, &None),
            Err(Error::NoMatchingKey { .. })
        ));
    }

    // So is every algorithm Atticus does not offer, and a token that is not a JWT.
    let encoded = team_token("alice").encode(&hs_a, &None, &None).unwrap();
    for alg in ["none", "HS512", "hs256", "ES256", "ML-DSA-65"] {
        let forged = with_header(&encoded, &format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#));
        let error = set.verify(&forged, &None, &None).unwrap_err();
        assert!(
            matches!(&error, Error::NoMatchingKey { alg: a } if a == alg),
            "{alg}: {error:?}"
        );
    }
    assert!(matches!(
        set.verify("not a token", &None, &None),
        Err(Error::TokenError(_))
    ));
}

/// An ML-DSA-44 token is checked only against the key its `kid` names; one
/// without `kid`, or with a `kid` of no key, is refused without a check.
/// HS256 and RS256 tokens are checked whatever their `kid`.
#[test]
fn test_verifier_set_selects_ml_dsa_44_by_kid() {
    let (ml_a, ml_b) = (ml_dsa_44(), other_ml_dsa_44());
    let set = verifier_set(&[&ml_a, &ml_b]);

    let encoded = team_token("alice").encode(&ml_b, &None, &None).unwrap();
    assert!(set.verify(&encoded, &None, &None).is_ok());

    // The kid of the other key: only that key is tried, and fails.
    let kid_a = ml_a.verifying_key().key_id().unwrap().to_string();
    let header = format!(r#"{{"alg":"ML-DSA-44","typ":"JWT","kid":"{kid_a}"}}"#);
    let error = set
        .verify(&with_header(&encoded, &header), &None, &None)
        .unwrap_err();
    assert!(
        matches!(&error, Error::TokenError(e) if is_bad_signature(e)),
        "{error:?}"
    );

    for header in [
        r#"{"alg":"ML-DSA-44","typ":"JWT"}"#.to_string(),
        r#"{"alg":"ML-DSA-44","typ":"JWT","kid":"unknown"}"#.to_string(),
    ] {
        assert!(matches!(
            set.verify(&with_header(&encoded, &header), &None, &None),
            Err(Error::NoMatchingKey { .. })
        ));
    }

    // A kid-less token signed by a key of the set is still refused.
    let without_kid = team_token("alice")
        .encode(
            &SigningKey::MlDsa44(Box::new(ml_dsa_44_without_kid())),
            &None,
            &None,
        )
        .unwrap();
    assert_eq!(header_kid(&without_kid), None);
    assert!(matches!(
        set.verify(&without_kid, &None, &None),
        Err(Error::NoMatchingKey { .. })
    ));

    // A kid on an HS256 or RS256 token is ignored.
    let (hs, rs) = (hs256(b"test secret key"), rs256());
    let set = verifier_set(&[&hs, &rs]);
    let claims = team_token("alice").0;
    let with_kid = [
        HS256Key::from_bytes(b"test secret key")
            .with_key_id("anything")
            .authenticate(claims.clone())
            .unwrap(),
        RS256_KEYPAIR
            .clone()
            .with_key_id("anything")
            .sign(claims)
            .unwrap(),
    ];
    for token in with_kid {
        assert_eq!(header_kid(&token).as_deref(), Some("anything"));
        assert_eq!(
            set.verify(&token, &None, &None).unwrap().sub(),
            Some("alice")
        );
    }
}

/// The first key whose signature verifies decides, even if the claims then
/// fail; keys whose signature fails are skipped.
#[test]
fn test_verifier_set_stops_at_first_signature_match() {
    let (first, second) = (hs256(b"first secret key"), hs256(b"second secret key"));
    let set = verifier_set(&[&first, &second]);
    assert!(matches!(set.keys()[0], VerifyingKey::Hs256(_)));

    for key in [&first, &second] {
        let expired = expired_token("alice").encode(key, &None, &None).unwrap();
        assert_jwt_error!(
            set.verify(&expired, &None, &None),
            JWTError::TokenHasExpired
        );
    }

    // The claims are checked as from_jwt checks them, under every key.
    let bound = team_token("alice")
        .encode(&second, &Some("issuer".to_string()), &None)
        .unwrap();
    assert!(
        set.verify(&bound, &Some("issuer".to_string()), &None)
            .is_ok()
    );
    assert_jwt_error!(
        set.verify(&bound, &Some("other".to_string()), &None),
        JWTError::RequiredIssuerMismatch
    );
}

#[test]
fn test_verifier_set_limits() {
    let keys: Vec<SigningKey> = (0..6)
        .map(|i| hs256(format!("secret key number {i}").as_bytes()))
        .collect();
    let verifying: Vec<VerifyingKey> = keys.iter().map(SigningKey::verifying_key).collect();

    assert!(matches!(
        VerifierSet::new(Vec::new()),
        Err(Error::VerifyingKeyCount { count: 0 })
    ));
    assert_eq!(
        VerifierSet::new(verifying[..1 + MAX_ALSO_VERIFY].to_vec())
            .unwrap()
            .keys()
            .len(),
        5
    );
    assert!(matches!(
        VerifierSet::new(verifying.clone()),
        Err(Error::VerifyingKeyCount { count: 6 })
    ));

    // The same key twice, by value, for each algorithm.
    let rs_public = rs256().verifying_key();
    let rs_from_pem = decode_pubkey_base64(
        Algorithm::Rs256,
        &BASE64_STANDARD.encode(RS256_KEYPAIR.public_key().to_pem().unwrap()),
    )
    .unwrap();
    for (a, b) in [
        (
            hs256(b"same secret key").verifying_key(),
            hs256(b"same secret key").verifying_key(),
        ),
        (rs_public, rs_from_pem),
        (ml_dsa_44().verifying_key(), ml_dsa_44_pubkey_only()),
    ] {
        let other = hs256(b"unrelated secret").verifying_key();
        assert!(matches!(
            VerifierSet::new(vec![a, other, b]),
            Err(Error::DuplicateVerifyingKey {
                first: 0,
                second: 2
            })
        ));
    }

    // Different keys, and keys of different algorithms, are not duplicates.
    let seed = BASE64_STANDARD
        .decode(TEST_ONLY_ML_DSA_44_SEED_BASE64)
        .unwrap();
    assert!(
        VerifierSet::new(vec![
            hs256(&seed).verifying_key(),
            ml_dsa_44().verifying_key(),
            other_ml_dsa_44().verifying_key(),
            rs256().verifying_key(),
            other_rs256().verifying_key(),
        ])
        .is_ok()
    );
}

/// An HS256 secret that is the bytes of an RS256 public key's PEM never
/// verifies an RS256 token: the classic algorithm-confusion attack.
#[test]
fn test_verifier_set_algorithm_confusion() {
    let pem = RS256_KEYPAIR.public_key().to_pem().unwrap();
    let confused = hs256(pem.as_bytes());
    let set = verifier_set(&[&other_rs256(), &confused]);

    // An RS256 header with an HMAC of the PEM as the signature.
    let encoded = team_token("mallory")
        .encode(&confused, &None, &None)
        .unwrap();
    let forged = with_header(&encoded, r#"{"alg":"RS256","typ":"JWT"}"#);
    let signed = forged.rsplit_once('.').unwrap().0;
    let SigningKey::Hs256(key) = &confused else {
        unreachable!()
    };
    let tag = key.authentication_tag(signed.as_bytes());
    let forged = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag));
    assert_jwt_error!(
        set.verify(&forged, &None, &None),
        JWTError::InvalidSignature
    );

    // The same against a set with only the HS256 secret: no candidate at all.
    assert!(matches!(
        verifier_set(&[&confused]).verify(&forged, &None, &None),
        Err(Error::NoMatchingKey { .. })
    ));
}
