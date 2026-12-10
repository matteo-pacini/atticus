use super::*;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};

use crate::{decode_token_rs256_pubkey_base64, decode_token_rs256_secret_base64};

/// Throwaway RSA keys for tests only. Never use them to sign real tokens.
///
/// Generated with `openssl genrsa -traditional <bits>`, except the 3071-bit
/// key: OpenSSL 3.5 rounds that size down to 3070, so it was built from a
/// 1536-bit and a 1535-bit prime.
const TEST_ONLY_RSA_KEYS: &[(usize, &str)] = &[
    (1023, include_str!("test-keys/rsa-1023.pem")),
    (1024, include_str!("test-keys/rsa-1024.pem")),
    (2047, include_str!("test-keys/rsa-2047.pem")),
    (2048, include_str!("test-keys/rsa-2048.pem")),
    (3071, include_str!("test-keys/rsa-3071.pem")),
    (3072, include_str!("test-keys/rsa-3072.pem")),
];

fn test_keypair(bits: usize) -> RS256KeyPair {
    let (_, pem) = TEST_ONLY_RSA_KEYS
        .iter()
        .find(|(b, _)| *b == bits)
        .expect("no test key of that size");
    decode_token_rs256_secret_base64(&BASE64_STANDARD.encode(pem)).unwrap()
}

fn test_pubkey(bits: usize) -> RS256PublicKey {
    let pem = test_keypair(bits).public_key().to_pem().unwrap();
    decode_token_rs256_pubkey_base64(&BASE64_STANDARD.encode(pem)).unwrap()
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
    for &(bits, _) in TEST_ONLY_RSA_KEYS {
        assert_eq!(
            KeyStrength::of_rs256_keypair(&test_keypair(bits)),
            KeyStrength::Rs256 { bits },
            "key pair"
        );
        assert_eq!(
            KeyStrength::of_rs256_pubkey(&test_pubkey(bits)),
            KeyStrength::Rs256 { bits },
            "public key"
        );
    }
}

/// The outcome of the policy, without the message text.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Silent,
    WarnInsecure,
    WarnBelow3072,
    Refused,
}

fn outcome(strength: KeyStrength) -> Outcome {
    match check_key_strength(strength) {
        Ok(None) => Outcome::Silent,
        Ok(Some(msg)) if msg.contains("will be refused in a future version") => {
            Outcome::WarnInsecure
        }
        Ok(Some(msg)) if msg.contains("at least 3072 bits") => Outcome::WarnBelow3072,
        Ok(Some(msg)) => panic!("unexpected warning: {msg}"),
        Err(Error::WeakRs256Key { bits }) => {
            assert_eq!(strength, KeyStrength::Rs256 { bits });
            Outcome::Refused
        }
        Err(e) => panic!("unexpected error: {e}"),
    }
}

#[test]
fn test_rs256_policy_boundaries() {
    let expected = [
        (1023, Outcome::Refused),
        (1024, Outcome::WarnInsecure),
        (2047, Outcome::WarnInsecure),
        (2048, Outcome::WarnBelow3072),
        (3071, Outcome::WarnBelow3072),
        (3072, Outcome::Silent),
    ];

    for (bits, want) in expected {
        let keypair = KeyStrength::of_rs256_keypair(&test_keypair(bits));
        assert_eq!(outcome(keypair), want, "{bits}-bit key pair");

        let pubkey = KeyStrength::of_rs256_pubkey(&test_pubkey(bits));
        assert_eq!(outcome(pubkey), want, "{bits}-bit public key");
    }
}

#[test]
fn test_rs256_messages_say_what_to_do() {
    let error = check_key_strength(KeyStrength::Rs256 { bits: 512 })
        .unwrap_err()
        .to_string();
    for bits in [1024, 2048] {
        let warning = check_key_strength(KeyStrength::Rs256 { bits })
            .unwrap()
            .unwrap();
        for msg in [&error, &warning] {
            assert!(msg.contains("openssl genrsa -traditional 4096"), "{msg}");
            assert!(msg.contains("invalidates every token"), "{msg}");
        }
    }
}
