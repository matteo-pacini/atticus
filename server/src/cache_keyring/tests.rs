use super::*;

use base64::engine::general_purpose::STANDARD;
use regex::Regex;

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];

/// Kids of `[0; 32]`, `[1; 32]` and `[2; 32]`, computed with Python's
/// `hmac`/`hashlib` (RFC 5869, empty salt).
const KID_0: &str = "3eb6e949";
const KID_1: &str = "a788d270";
const KID_2: &str = "99d12414";

/// An envelope of [`KAT_PLAINTEXT`] for the cache "kat-cache" under `K1`,
/// sealed with Python's `cryptography` AES-GCM and a fixed nonce.
const KAT_ENVELOPE: &str = "atticus-enc-v1.a788d270.ZGVmZ2hpamtsbW5vmY43zeV9aM6HTOatP5SWTwkmEHnuIuONkDV6g3J9vhqycgTvItEzXPApcP6-LfEZ_GMWi4nHVZVf6-oNwE4sCUi46sgHXvyaAP48ET26NPQbrDTgejdKzgEaPMLryribhBwpZFMVM4ZYmvpDtwOaug";
const KAT_PLAINTEXT: &str = "kat-key:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8DoQe/884Qvh1w3RjnS8CZZ+TWMJulDV8d3IZkElUxuA==";

fn keyring(current: [u8; 32]) -> CacheKeyring {
    CacheKeyring::from_keys(Some(current), &[]).unwrap()
}

fn keypair() -> NixKeypair {
    NixKeypair::generate("test-key").unwrap()
}

/// Returns the base64 of the secret half of a keypair's canonical form.
fn secret_base64(keypair: &NixKeypair) -> String {
    let exported = keypair.export_keypair();
    let bytes = STANDARD
        .decode(exported.split_once(':').unwrap().1)
        .unwrap();
    STANDARD.encode(&bytes[..32])
}

fn kid_of(stored: &str) -> &str {
    match classify(stored) {
        StoredKeypair::Envelope { kid } => kid,
        other => panic!("not an envelope: {other:?}"),
    }
}

#[test]
fn test_round_trip() {
    let ring = keyring(K1);
    let kp = keypair();

    let sealed = ring.seal("my-cache", &kp).unwrap();
    let opened = ring.open("my-cache", &sealed).unwrap();

    assert_eq!(opened.export_keypair(), kp.export_keypair());
}

#[test]
fn test_envelope_shape() {
    let ring = keyring(K1);
    let kp = keypair();

    let sealed = ring.seal("my-cache", &kp).unwrap();

    let re = Regex::new(r"^atticus-enc-v1\.[0-9a-f]{8}\.[A-Za-z0-9_-]+$").unwrap();
    assert!(re.is_match(&sealed), "{sealed}");
    assert!(!sealed.contains(':'));
    assert!(!sealed.contains(&secret_base64(&kp)));
    assert!(!sealed.contains(&kp.export_keypair()[9..29]));
    assert_eq!(kid_of(&sealed), KID_1);
}

#[test]
fn test_nonces_differ() {
    let ring = keyring(K1);
    let kp = keypair();

    assert_ne!(
        ring.seal("my-cache", &kp).unwrap(),
        ring.seal("my-cache", &kp).unwrap()
    );
}

#[test]
fn test_aad_binds_cache_name() {
    let ring = keyring(K1);
    let sealed = ring.seal("a", &keypair()).unwrap();

    let err = ring.open("b", &sealed).unwrap_err();
    assert!(
        matches!(err, Error::Decrypt { ref kid } if kid == KID_1),
        "{err:?}"
    );
}

#[test]
fn test_wrong_kek_with_matching_kid() {
    let sealed = keyring(K1).seal("my-cache", &keypair()).unwrap();

    let impostor = CacheKeyring {
        current: Some(Kek {
            id: KID_1.to_string(),
            key: Kek::derive(&K2).unwrap().key,
        }),
        previous: Vec::new(),
    };

    let err = impostor.open("my-cache", &sealed).unwrap_err();
    assert!(matches!(err, Error::Decrypt { .. }), "{err:?}");
}

#[test]
fn test_unknown_kid() {
    let sealed = keyring(K1).seal("my-cache", &keypair()).unwrap();

    let err = keyring(K2).open("my-cache", &sealed).unwrap_err();
    assert!(
        matches!(err, Error::UnknownKek { ref kid } if kid == KID_1),
        "{err:?}"
    );
    assert!(err.to_string().contains(KID_1));
}

#[test]
fn test_tamper() {
    let ring = keyring(K1);
    let sealed = ring.seal("my-cache", &keypair()).unwrap();
    let (header, payload) = sealed.rsplit_once('.').unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
    let reencode = |p: &[u8]| format!("{header}.{}", URL_SAFE_NO_PAD.encode(p));

    // A byte in the nonce, in the ciphertext and in the tag.
    for index in [0, NONCE_LEN + 1, payload.len() - 1] {
        let mut tampered = payload.clone();
        tampered[index] ^= 0x01;
        let err = ring.open("my-cache", &reencode(&tampered)).unwrap_err();
        assert!(matches!(err, Error::Decrypt { .. }), "{index}: {err:?}");
    }

    for len in 0..payload.len() {
        assert!(ring.open("my-cache", &reencode(&payload[..len])).is_err());
    }
    for len in 0..sealed.len() {
        assert!(ring.open("my-cache", &sealed[..len]).is_err());
    }

    let err = ring
        .open("my-cache", &format!("{header}.not*base64"))
        .unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err:?}");
}

#[test]
fn test_rotation() {
    let kp = keypair();
    let old = keyring(K1).seal("my-cache", &kp).unwrap();

    let rotated = CacheKeyring::from_keys(Some(K2), &[K1]).unwrap();
    assert_eq!(
        rotated.open("my-cache", &old).unwrap().export_keypair(),
        kp.export_keypair()
    );

    let rewrapped = rotated
        .seal("my-cache", &rotated.open("my-cache", &old).unwrap())
        .unwrap();
    assert_eq!(kid_of(&rewrapped), KID_2);
    assert_eq!(
        rotated
            .open("my-cache", &rewrapped)
            .unwrap()
            .export_keypair(),
        kp.export_keypair()
    );

    let only_new = keyring(K2);
    assert!(only_new.open("my-cache", &rewrapped).is_ok());
    let err = only_new.open("my-cache", &old).unwrap_err();
    assert!(
        matches!(err, Error::UnknownKek { ref kid } if kid == KID_1),
        "{err:?}"
    );
}

#[test]
fn test_plaintext_passthrough() {
    let kp = keypair();
    let plain = kp.export_keypair();

    let with = keyring(K1).open("my-cache", &plain).unwrap();
    let without = CacheKeyring::open_stored(None, "my-cache", &plain).unwrap();
    assert_eq!(with.export_keypair(), plain);
    assert_eq!(without.export_keypair(), plain);

    let sealed = keyring(K1).seal("my-cache", &kp).unwrap();
    let err = CacheKeyring::open_stored(None, "my-cache", &sealed).unwrap_err();
    assert!(matches!(err, Error::NoKek), "{err:?}");
}

#[test]
fn test_corrupt_plaintext() {
    let err = keyring(K1).open("my-cache", "test-key:AAAA").unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err:?}");
}

#[test]
fn test_decrypt_only_keyring() {
    let kp = keypair();
    let sealed = keyring(K1).seal("my-cache", &kp).unwrap();

    let decrypt_only = CacheKeyring::from_keys(None, &[K1]).unwrap();
    assert_eq!(
        decrypt_only
            .open("my-cache", &sealed)
            .unwrap()
            .export_keypair(),
        kp.export_keypair()
    );

    let err = decrypt_only.seal("my-cache", &kp).unwrap_err();
    assert!(matches!(err, Error::NoCurrentKey), "{err:?}");

    let stored = CacheKeyring::seal_for_storage(Some(&decrypt_only), "my-cache", &kp).unwrap();
    assert_eq!(classify(&stored), StoredKeypair::Plaintext);
    assert_eq!(*stored, kp.export_keypair());
}

#[test]
fn test_seal_for_storage() {
    let kp = keypair();

    let stored = CacheKeyring::seal_for_storage(None, "my-cache", &kp).unwrap();
    assert_eq!(*stored, kp.export_keypair());

    let ring = keyring(K1);
    let stored = CacheKeyring::seal_for_storage(Some(&ring), "my-cache", &kp).unwrap();
    assert_eq!(kid_of(&stored), KID_1);
    assert_eq!(
        ring.open("my-cache", &stored).unwrap().export_keypair(),
        kp.export_keypair()
    );
}

#[test]
fn test_classify() {
    let sealed = keyring(K1).seal("my-cache", &keypair()).unwrap();
    assert_eq!(classify(&sealed), StoredKeypair::Envelope { kid: KID_1 });
    assert_eq!(
        classify(&keypair().export_keypair()),
        StoredKeypair::Plaintext
    );

    assert_eq!(
        classify("atticus-enc-v2.a788d270.AAAA"),
        StoredKeypair::UnsupportedVersion { version: "2" }
    );
    assert_eq!(
        classify("atticus-enc-v12.a788d270.AAAA"),
        StoredKeypair::UnsupportedVersion { version: "12" }
    );
    assert_eq!(classify("no-colon-no-prefix"), StoredKeypair::Corrupt);
    assert_eq!(classify(""), StoredKeypair::Corrupt);
    assert_eq!(classify("atticus-enc-v1"), StoredKeypair::Corrupt);
    assert_eq!(classify("atticus-enc-v1.a788d270"), StoredKeypair::Corrupt);

    let err = keyring(K1)
        .open("my-cache", "atticus-enc-v2.a788d270.AAAA")
        .unwrap_err();
    assert!(
        matches!(err, Error::UnsupportedVersion { ref version } if version == "2"),
        "{err:?}"
    );
    let err = keyring(K1)
        .open("my-cache", "no-colon-no-prefix")
        .unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err:?}");
}

#[test]
fn test_key_named_like_an_envelope_is_plaintext() {
    let kp = NixKeypair::generate("atticus-enc-v1.abcd1234.x").unwrap();
    let plain = kp.export_keypair();

    assert_eq!(classify(&plain), StoredKeypair::Plaintext);
    assert_eq!(
        keyring(K1)
            .open("my-cache", &plain)
            .unwrap()
            .export_keypair(),
        plain
    );
}

#[test]
fn test_invalid_kid_rejected_before_lookup() {
    // Each would name a configured key if the kid were only compared, not
    // validated: the keyring holds a key under the matching id.
    let sealed = keyring(K1).seal("my-cache", &keypair()).unwrap();
    let payload = sealed.rsplit_once('.').unwrap().1;

    for kid in ["A788D270", "a788d27", "a788d2700", "a788d27g", ""] {
        let stored = format!("atticus-enc-v1.{kid}.{payload}");
        assert_eq!(classify(&stored), StoredKeypair::Corrupt, "{kid}");

        let ring = CacheKeyring {
            current: Some(Kek {
                id: kid.to_string(),
                key: Kek::derive(&K1).unwrap().key,
            }),
            previous: Vec::new(),
        };
        let err = ring.open("my-cache", &stored).unwrap_err();
        assert!(matches!(err, Error::Corrupt { .. }), "{kid}: {err:?}");
    }
}

#[test]
fn test_unsupported_version_is_bounded() {
    let long = format!("atticus-enc-v{}", "9".repeat(10_000));

    let StoredKeypair::UnsupportedVersion { version } = classify(&long) else {
        panic!("not an unsupported version");
    };
    assert_eq!(version.chars().count(), MAX_ECHOED_VERSION_CHARS);

    let err = keyring(K1).open("my-cache", &long).unwrap_err();
    assert!(err.to_string().len() < 100, "{err}");

    // Truncation must not split a multi-byte character.
    let wide = format!("atticus-enc-v{}", "é".repeat(100));
    let StoredKeypair::UnsupportedVersion { version } = classify(&wide) else {
        panic!("not an unsupported version");
    };
    assert_eq!(version, "é".repeat(MAX_ECHOED_VERSION_CHARS));
}

#[test]
fn test_kid_vectors() {
    assert_eq!(Kek::derive(&[0; 32]).unwrap().id, KID_0);
    assert_eq!(Kek::derive(&K1).unwrap().id, KID_1);
    assert_eq!(Kek::derive(&K2).unwrap().id, KID_2);
}

#[test]
fn test_known_answer_envelope() {
    let ring = keyring(K1);

    let opened = ring.open("kat-cache", KAT_ENVELOPE).unwrap();
    assert_eq!(opened.export_keypair(), KAT_PLAINTEXT);
    assert_eq!(
        opened.export_public_key(),
        "kat-key:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
    );
}

#[test]
fn test_from_keys_errors() {
    let err = CacheKeyring::from_keys(None, &[]).unwrap_err();
    assert!(matches!(err, Error::NoKek), "{err:?}");

    let err = CacheKeyring::from_keys(Some(K1), &[K2, K1]).unwrap_err();
    assert!(
        matches!(err, Error::DuplicateKek { ref kid } if kid == KID_1),
        "{err:?}"
    );

    let err = CacheKeyring::from_keys(None, &[K2, K2]).unwrap_err();
    assert!(
        matches!(err, Error::DuplicateKek { ref kid } if kid == KID_2),
        "{err:?}"
    );
}

#[test]
fn test_debug_prints_kids_only() {
    let ring = CacheKeyring::from_keys(Some(K1), &[K2]).unwrap();
    let debug = format!("{ring:?}");
    assert_eq!(
        debug,
        format!("CacheKeyring {{ current: Some({KID_1:?}), previous: [{KID_2:?}] }}")
    );

    let decrypt_only = CacheKeyring::from_keys(None, &[K2]).unwrap();
    assert_eq!(
        format!("{decrypt_only:?}"),
        format!("CacheKeyring {{ current: None, previous: [{KID_2:?}] }}")
    );

    let kp = keypair();
    let debug = format!("{kp:?}");
    assert!(!debug.contains(&secret_base64(&kp)), "{debug}");
    assert!(!debug.contains(&kp.export_keypair()), "{debug}");
}
