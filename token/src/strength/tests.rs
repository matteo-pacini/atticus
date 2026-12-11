use super::*;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use rsa::pkcs1::der::Encode;
use rsa::pkcs1::{DecodeRsaPrivateKey, LineEnding};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

use crate::{
    decode_token_hs256_secret_base64, decode_token_rs256_pubkey_base64,
    decode_token_rs256_secret_base64,
};

/// Throwaway RSA keys for tests only. Never use them to sign real tokens.
///
/// Generated with `openssl genrsa -traditional <bits>`, except the 3071- and
/// 4097-bit keys: OpenSSL 3.5 rounds those sizes down, so they were built
/// from a 1536-bit and a 1535-bit prime, and from a 2049-bit and a 2048-bit
/// prime.
const TEST_ONLY_RSA_KEYS: &[(usize, &str)] = &[
    (1023, include_str!("test-keys/rsa-1023.pem")),
    (1024, include_str!("test-keys/rsa-1024.pem")),
    (2047, include_str!("test-keys/rsa-2047.pem")),
    (2048, include_str!("test-keys/rsa-2048.pem")),
    (3071, include_str!("test-keys/rsa-3071.pem")),
    (3072, include_str!("test-keys/rsa-3072.pem")),
    (4096, include_str!("test-keys/rsa-4096.pem")),
    (4097, include_str!("test-keys/rsa-4097.pem")),
];

/// A throwaway 2048-bit test key with public exponent 3, from
/// `openssl genrsa -traditional -3 2048`.
const TEST_ONLY_RSA_2048_E3: &str = include_str!("test-keys/rsa-2048-e3.pem");

fn test_pem(bits: usize) -> &'static str {
    let (_, pem) = TEST_ONLY_RSA_KEYS
        .iter()
        .find(|(b, _)| *b == bits)
        .expect("no test key of that size");
    pem
}

fn decode_secret(pem: &str) -> Result<RS256KeyPair> {
    decode_token_rs256_secret_base64(&BASE64_STANDARD.encode(pem))
}

fn decode_pubkey(pem: &str) -> Result<RS256PublicKey> {
    decode_token_rs256_pubkey_base64(&BASE64_STANDARD.encode(pem))
}

/// The PKCS#1 public key of a PKCS#1 private key, built from its components
/// so that it works for keys jwt-simple refuses to load.
fn pkcs1_public_pem(private_pem: &str) -> String {
    let (_, der) = pem::decode_vec(private_pem.as_bytes()).unwrap();
    let public_der = RsaPrivateKeyRef::from_der(&der)
        .unwrap()
        .public_key()
        .to_der()
        .unwrap();
    pem::encode_string("RSA PUBLIC KEY", LineEnding::LF, &public_der).unwrap()
}

#[test]
fn test_modulus_bits() {
    assert_eq!(modulus_bits(&[]), 0);
    assert_eq!(modulus_bits(&[0, 0]), 0);
    assert_eq!(modulus_bits(&[1]), 1);
    assert_eq!(modulus_bits(&[0x80]), 8);
    assert_eq!(modulus_bits(&[0, 0x7f, 0xff]), 15);
    assert_eq!(modulus_bits(&[0x01, 0x00, 0x00]), 17);
}

#[test]
fn test_rs256_measures_test_keys() {
    for bits in [2048, 3071, 3072, 4096] {
        let keypair = decode_secret(test_pem(bits)).unwrap();
        assert_eq!(
            KeyStrength::of_rs256_keypair(&keypair),
            KeyStrength::Rs256 { bits },
            "key pair"
        );
        let pubkey = decode_pubkey(&keypair.public_key().to_pem().unwrap()).unwrap();
        assert_eq!(
            KeyStrength::of_rs256_pubkey(&pubkey),
            KeyStrength::Rs256 { bits },
            "public key"
        );
    }
}

/// The outcome of the policy, without the message text.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Silent,
    TooShort,
    TooLong,
    BadExponent,
}

/// Maps a policy error to its outcome, checking the reported size.
fn error_outcome(error: Error, bits: usize) -> Outcome {
    match error {
        Error::WeakRs256Key { bits: b } if b == bits => Outcome::TooShort,
        Error::UnsupportedRs256KeySize { bits: b } if b == bits => Outcome::TooLong,
        Error::UnsupportedRs256Exponent => Outcome::BadExponent,
        e => panic!("unexpected error for a {bits}-bit key: {e:?}"),
    }
}

fn outcome(strength: KeyStrength) -> Outcome {
    let KeyStrength::Rs256 { bits } = strength else {
        panic!("not an RS256 key: {strength:?}");
    };
    match check_key_strength(strength) {
        Ok(None) => Outcome::Silent,
        Ok(Some(msg)) => panic!("unexpected warning: {msg}"),
        Err(e) => error_outcome(e, bits),
    }
}

/// Loads a key pair, then applies [`check_key_strength`] as the server does.
fn load_outcome(pem: &str, bits: usize) -> Outcome {
    match decode_secret(pem) {
        Ok(key) => outcome(KeyStrength::of_rs256_keypair(&key)),
        Err(e) => error_outcome(e, bits),
    }
}

/// Loads a public key, then applies [`check_key_strength`] as the server does.
fn load_pubkey_outcome(pem: &str, bits: usize) -> Outcome {
    match decode_pubkey(pem) {
        Ok(key) => outcome(KeyStrength::of_rs256_pubkey(&key)),
        Err(e) => error_outcome(e, bits),
    }
}

/// An accepted RS256 key gets no size warning: its advice would be a new RSA
/// key, and RS256 is deprecated.
#[test]
fn test_rs256_policy_boundaries() {
    let expected = [
        (1023, Outcome::TooShort),
        (1024, Outcome::TooShort),
        (2047, Outcome::TooShort),
        (2048, Outcome::Silent),
        (3071, Outcome::Silent),
        (3072, Outcome::Silent),
        (4096, Outcome::Silent),
        (4097, Outcome::TooLong),
    ];

    for (bits, want) in expected {
        let pem = test_pem(bits);
        assert_eq!(outcome(KeyStrength::Rs256 { bits }), want, "{bits} bits");
        assert_eq!(load_outcome(pem, bits), want, "{bits}-bit key pair");
        assert_eq!(
            load_pubkey_outcome(&pkcs1_public_pem(pem), bits),
            want,
            "{bits}-bit public key"
        );
    }
}

#[test]
fn test_rs256_exponent() {
    let pem = TEST_ONLY_RSA_2048_E3;
    assert_eq!(load_outcome(pem, 2048), Outcome::BadExponent);
    assert_eq!(
        load_pubkey_outcome(&pkcs1_public_pem(pem), 2048),
        Outcome::BadExponent
    );
}

/// The policy applies to every PEM format jwt-simple loads, before
/// jwt-simple's own checks.
#[test]
fn test_rs256_policy_pem_formats() {
    for (pem, bits, want) in [
        (test_pem(2047), 2047, Outcome::TooShort),
        (TEST_ONLY_RSA_2048_E3, 2048, Outcome::BadExponent),
    ] {
        let key = rsa::PrivateKey::from_pkcs1_pem(pem).unwrap();
        let pkcs8 = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let spki = key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        assert!(pkcs8.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(spki.starts_with("-----BEGIN PUBLIC KEY-----"));

        assert_eq!(load_outcome(pem, bits), want, "PKCS#1 private");
        assert_eq!(load_outcome(&pkcs8, bits), want, "PKCS#8 private");
        assert_eq!(
            load_pubkey_outcome(&pkcs1_public_pem(pem), bits),
            want,
            "PKCS#1 public"
        );
        assert_eq!(load_pubkey_outcome(&spki, bits), want, "SPKI public");
    }
}

#[test]
fn test_rs256_unparsable_pem_left_to_jwt_simple() {
    assert!(check_rs256_pem("not a pem").is_ok());
    assert!(matches!(
        decode_secret("not a pem"),
        Err(Error::TokenError(_))
    ));
}

/// The advice every refused RS256 key gets. RS256 is deprecated, so it
/// points away from RSA rather than to a new RSA key.
const RS256_ADVICE: &str = "RS256 is deprecated: instead of a new RSA key, switch to \
    ML-DSA-44 or HS256. Replacing the key invalidates every token issued with the old one.";

#[test]
fn test_rs256_messages_say_what_to_do() {
    let messages = [
        check_key_strength(KeyStrength::Rs256 { bits: 2047 }).unwrap_err(),
        check_key_strength(KeyStrength::Rs256 { bits: 4097 }).unwrap_err(),
        Error::UnsupportedRs256Exponent,
    ];
    for msg in messages.map(|e| e.to_string()) {
        assert!(msg.ends_with(RS256_ADVICE), "{msg}");
        assert!(!msg.contains("openssl genrsa"), "{msg}");
    }
}

#[test]
fn test_fixed_size_keys_do_not_warn() {
    let strength = KeyStrength::Fixed {
        alg: Algorithm::MlDsa44,
    };
    assert!(check_key_strength(strength).unwrap().is_none());
}

fn hs256_effective_len(secret: &[u8]) -> usize {
    match KeyStrength::of_hs256(&HS256Key::from_bytes(secret)) {
        KeyStrength::Hs256 { effective_len } => effective_len,
        other => panic!("unexpected {other:?}"),
    }
}

fn hs256_warns(secret: &[u8]) -> bool {
    check_key_strength(KeyStrength::Hs256 {
        effective_len: hs256_effective_len(secret),
    })
    .unwrap()
    .is_some()
}

/// `len` bytes of 0x61 followed by `zeros` zero bytes.
fn padded(len: usize, zeros: usize) -> Vec<u8> {
    let mut secret = vec![0x61; len];
    secret.resize(len + zeros, 0);
    secret
}

#[test]
fn test_hs256_effective_len() {
    assert_eq!(hs256_effective_len(&padded(1, 0)), 1);
    assert_eq!(hs256_effective_len(&padded(32, 0)), 32);
    assert_eq!(hs256_effective_len(&padded(11, 21)), 11);
    assert_eq!(hs256_effective_len(&padded(31, 33)), 31);
    assert_eq!(hs256_effective_len(&padded(64, 1)), 65);
    assert_eq!(hs256_effective_len(&[0, 0x61, 0]), 2);
    assert_eq!(hs256_effective_len(&[0; 32]), 0);
}

#[test]
fn test_hs256_policy() {
    assert!(hs256_warns(&padded(1, 0)), "1 byte");
    assert!(hs256_warns(&padded(31, 0)), "31 bytes");
    assert!(!hs256_warns(&padded(32, 0)), "32 bytes");
    assert!(hs256_warns(&padded(11, 21)), "11 bytes + 21 zeros (32 raw)");
    assert!(hs256_warns(&padded(31, 33)), "31 bytes + 33 zeros (64 raw)");
    assert!(
        !hs256_warns(&padded(64, 1)),
        "65 bytes ending in zero (hashed)"
    );
    assert!(
        !hs256_warns(&padded(31, 34)),
        "31 bytes + 34 zeros (65 raw, hashed)"
    );

    assert!(matches!(
        decode_token_hs256_secret_base64(""),
        Err(Error::EmptyHs256Secret)
    ));
}

#[test]
fn test_hs256_message_says_what_to_do() {
    let msg = check_key_strength(KeyStrength::Hs256 { effective_len: 11 })
        .unwrap()
        .unwrap();
    assert!(msg.contains("openssl rand -base64 32"), "{msg}");
    assert!(
        msg.contains("padding the existing secret does not count"),
        "{msg}"
    );
    assert!(msg.contains("invalidates every token"), "{msg}");
}

fn decode_hs256(secret: &[u8]) -> Result<HS256Key> {
    decode_token_hs256_secret_base64(&BASE64_STANDARD.encode(secret))
}

#[test]
fn test_hs256_minimum_length() {
    assert!(matches!(
        decode_hs256(&padded(11, 0)),
        Err(Error::ShortHs256Secret { len: 11 })
    ));

    // The minimum counts raw bytes, as jwt-simple does; the warning still
    // applies to the effective length.
    for (secret, effective_len) in [(padded(12, 0), 12), (padded(11, 1), 11)] {
        let key = decode_hs256(&secret).unwrap();
        assert_eq!(
            KeyStrength::of_hs256(&key),
            KeyStrength::Hs256 { effective_len }
        );
        assert!(hs256_warns(&secret));
    }
}

/// jwt-simple refuses keys shorter than the minimum only when one is used,
/// so the minimum must match its own.
#[test]
fn test_hs256_minimum_matches_jwt_simple() {
    use jwt_simple::prelude::{Claims, Duration, MACLike, NoCustomClaims};

    let claims = || Claims::create(Duration::from_hours(1));
    let key = decode_hs256(&padded(12, 0)).unwrap();
    let token = key.authenticate(claims()).unwrap();
    assert!(key.verify_token::<NoCustomClaims>(&token, None).is_ok());

    assert!(
        HS256Key::from_bytes(&padded(11, 0))
            .authenticate(claims())
            .is_err()
    );
}

#[test]
fn test_hs256_short_secret_message_says_what_to_do() {
    let msg = Error::ShortHs256Secret { len: 11 }.to_string();
    assert!(msg.contains("openssl rand -base64 32"), "{msg}");
    assert!(msg.contains("invalidates every token"), "{msg}");
}
