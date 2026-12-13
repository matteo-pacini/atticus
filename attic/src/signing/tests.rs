use super::*;
use crate::api::v1::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig};

const KEYPAIR: &str = "attic-test:x326WFy/JUl+MQnN1u9NPdWQPBbcVn2mwoIqSLS3DmQqZ8qT8rBSxxEnyhtl3jDouBqodlyfq6F+HsVhbTYPMA==";

#[test]
fn test_generate_key() {
    let keypair = NixKeypair::generate("attic-test").expect("Could not generate key");

    let export_priv = keypair.export_keypair();
    let export_pub = keypair.export_public_key();

    eprintln!("Private key: {}", export_priv);
    eprintln!(" Public key: {}", export_pub);

    // re-import keypair
    let import = export_priv
        .parse::<NixKeypair>()
        .expect("Could not re-import generated key");

    assert_eq!(keypair.name, import.name);
    assert_eq!(keypair.keypair, import.keypair);

    // re-import public key
    let import_pub = export_pub
        .parse::<NixPublicKey>()
        .expect("Could not re-import public key");

    assert_eq!(keypair.name, import_pub.name);
    assert_eq!(keypair.keypair.pk, import_pub.public);

    // test the export functionality of NixPublicKey as well
    let export_pub2 = import_pub.export();
    let import_pub2 = export_pub2
        .parse::<NixPublicKey>()
        .expect("Could not re-import public key");

    assert_eq!(keypair.name, import_pub2.name);
    assert_eq!(keypair.keypair.pk, import_pub2.public);
}

#[test]
fn test_serde() {
    let json = "\"attic-test:x326WFy/JUl+MQnN1u9NPdWQPBbcVn2mwoIqSLS3DmQqZ8qT8rBSxxEnyhtl3jDouBqodlyfq6F+HsVhbTYPMA==\"";

    let keypair: NixKeypair = serde_json::from_str(json).expect("Could not deserialize keypair");

    let export = serde_json::to_string(&keypair).expect("Could not serialize keypair");

    eprintln!("Public Key: {}", keypair.export_public_key());

    assert_eq!(json, &export);
}

#[test]
fn test_import_public_key() {
    let cache_nixos_org = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";
    let import = cache_nixos_org
        .parse::<NixPublicKey>()
        .expect("Could not import public key");

    assert_eq!(cache_nixos_org, import.export());
}

#[test]
fn test_signing() {
    let keypair = NixKeypair::generate("attic-test").expect("Could not generate key");

    let public = keypair.to_public_key();

    let message = b"hello world";

    let signature = keypair.sign(message);

    keypair.verify(message, &signature).unwrap();
    public.verify(message, &signature).unwrap();

    keypair.verify(message, "attic-test:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==").unwrap_err();
}

/// Returns the signing error of a failed operation.
fn signing_error<T: std::fmt::Debug>(result: AtticResult<T>) -> Error {
    match result.unwrap_err() {
        crate::AtticError::SigningError(e) => e,
        e => panic!("Expected a signing error, got {e:?}"),
    }
}

#[test]
fn test_decode_errors() {
    assert!(matches!(
        signing_error("no-colon".parse::<NixPublicKey>()),
        Error::NoColonSeparator
    ));

    assert!(matches!(
        signing_error(":6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".parse::<NixPublicKey>()),
        Error::InvalidSigningKeyName(name) if name.is_empty()
    ));

    assert!(matches!(
        signing_error("attic-test:!!!".parse::<NixPublicKey>()),
        Error::Base64DecodeError(_)
    ));

    // A public key is not a keypair.
    assert!(matches!(
        signing_error(
            "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".parse::<NixKeypair>()
        ),
        Error::InvalidPayloadLength {
            expected: 64,
            actual: 32,
            usage: "keypair",
        }
    ));

    assert!(matches!(
        signing_error("attic-test:".parse::<NixPublicKey>()),
        Error::InvalidPayloadLength {
            expected: 32,
            actual: 0,
            usage: "public key",
        }
    ));
}

#[test]
fn test_verify_rejects_foreign_signatures() {
    let keypair = NixKeypair::generate("attic-test").unwrap();
    let public = keypair.to_public_key();
    let message = b"hello world";
    let signature = keypair.sign(message);

    let renamed = signature.replacen("attic-test:", "other-key:", 1);
    for result in [
        keypair.verify(message, &renamed),
        public.verify(message, &renamed),
    ] {
        assert!(matches!(
            signing_error(result),
            Error::WrongKeyName { our_name, string_name }
                if our_name == "attic-test" && string_name == "other-key"
        ));
    }

    let impostor = NixKeypair::generate("attic-test").unwrap();
    let forged = impostor.sign(message);
    for result in [
        keypair.verify(message, &forged),
        public.verify(message, &forged),
    ] {
        assert!(matches!(signing_error(result), Error::SignatureError(_)));
    }

    assert!(matches!(
        signing_error(public.verify(b"hello world!", &signature)),
        Error::SignatureError(_)
    ));
}

#[test]
fn test_generate_rejects_invalid_names() {
    for name in ["", "attic:test"] {
        assert!(matches!(
            signing_error(NixKeypair::generate(name)),
            Error::InvalidSigningKeyName(n) if n == name
        ));
    }
}

/// Asserts that `debug` names `KEYPAIR` and shows its public key, but holds
/// none of its secret bytes.
fn assert_debug_redacted(debug: &str) {
    let keypair: NixKeypair = KEYPAIR.parse().unwrap();
    let (_, payload) = KEYPAIR.split_once(':').unwrap();
    let bytes = BASE64_STANDARD.decode(payload).unwrap();
    // The payload is the 32-byte seed followed by the public key.
    let seed = &bytes[..32];
    let seed_bytes = seed
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    assert!(debug.contains("attic-test"), "{debug}");
    assert!(debug.contains(&keypair.export_public_key()), "{debug}");

    for secret in [
        payload.to_string(),
        BASE64_STANDARD.encode(seed),
        hex::encode(seed),
        seed_bytes,
    ] {
        assert!(!debug.contains(&secret), "{debug} contains {secret}");
    }
}

#[test]
fn test_keypair_debug_redacts_secret() {
    let keypair: NixKeypair = KEYPAIR.parse().unwrap();
    assert_debug_redacted(&format!("{keypair:?}"));
}

#[test]
fn test_keypair_config_debug_redacts_secret() {
    let config = KeypairConfig::Keypair(KEYPAIR.parse().unwrap());
    assert_debug_redacted(&format!("{config:?}"));

    let request = CreateCacheRequest {
        keypair: KeypairConfig::Keypair(KEYPAIR.parse().unwrap()),
        is_public: false,
        store_dir: "/nix/store".to_string(),
        priority: 41,
        upstream_cache_key_names: Vec::new(),
    };
    assert_debug_redacted(&format!("{request:?}"));

    let mut config = CacheConfig::blank();
    config.keypair = Some(KeypairConfig::Keypair(KEYPAIR.parse().unwrap()));
    assert_debug_redacted(&format!("{config:?}"));
}

/// A keypair whose public half doesn't belong to its secret half is refused:
/// it would export one public key and sign with another.
#[test]
fn test_import_keypair_with_foreign_public_key() {
    let ours = BASE64_STANDARD
        .decode(KEYPAIR.split_once(':').unwrap().1)
        .unwrap();
    let theirs = NixKeypair::generate("attic-test").unwrap();
    let mut spliced = ours[..32].to_vec();
    spliced.extend_from_slice(&theirs.keypair.pk[..]);
    let spliced = format!("attic-test:{}", BASE64_STANDARD.encode(&spliced));

    assert!(matches!(
        signing_error(spliced.parse::<NixKeypair>()),
        Error::SignatureError(_)
    ));
}
