use super::*;

use std::path::Path;

use http_body_util::BodyExt;

use attic::signing::NixPublicKey;

#[test]
fn test_basic() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv
Sig: cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==
    "#;

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    fn verify_narinfo(narinfo: &NarInfo) {
        assert_eq!(
            Path::new("/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10"),
            narinfo.store_path
        );
        assert_eq!(Path::new("/nix/store"), narinfo.store_dir());
        assert_eq!(
            "nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz",
            narinfo.url
        );
        assert_eq!(Compression::Xz, narinfo.compression);
        assert_eq!(
            "sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9",
            narinfo.file_hash.as_ref().unwrap().to_typed_base32()
        );
        assert_eq!(Some(41104), narinfo.file_size);
        assert_eq!(
            "sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci",
            narinfo.nar_hash.to_typed_base32()
        );
        assert_eq!(206104, narinfo.nar_size);
        assert_eq!(
            vec![
                "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56",
                "xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
            ],
            narinfo.references
        );
        assert_eq!(
            Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv".to_string()),
            narinfo.deriver
        );
        assert_eq!(Some("cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==".to_string()), narinfo.signature);
    }

    verify_narinfo(&narinfo);

    let round_trip = narinfo.to_string().expect("Could not serialize narinfo");

    eprintln!("{}", round_trip);

    let reparse = NarInfo::from_str(&round_trip).expect("Could not re-parse serialized narinfo");

    verify_narinfo(&reparse);
}

#[test]
fn test_deriver() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: unknown-deriver
    "#;

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    assert_eq!(None, narinfo.deriver);
}

#[test]
fn test_fingerprint() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv
Sig: cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==
    "#;

    let correct_fingerprint = b"1;/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10;sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci;206104;/nix/store/563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56,/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10";

    let public_key = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
        .parse::<NixPublicKey>()
        .expect("Could not import cache.nixos.org public key");

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    let fingerprint = narinfo.fingerprint();

    eprintln!(
        "Expected: {}",
        String::from_utf8(correct_fingerprint.to_vec()).unwrap()
    );
    eprintln!(
        "  Actual: {}",
        String::from_utf8(fingerprint.clone()).unwrap()
    );

    assert_eq!(correct_fingerprint, fingerprint.as_slice());

    public_key
        .verify(&narinfo.fingerprint(), narinfo.signature().unwrap())
        .expect("Could not verify signature");
}

fn leaf_narinfo(store_path: &str, references: Vec<String>) -> NarInfo {
    NarInfo {
        store_path: PathBuf::from(store_path),
        url: "nar/xcp9cav49dmsjbwdjlmkjxj10gkpx553.nar".to_string(),
        compression: Compression::Zstd,
        file_hash: None,
        file_size: None,
        nar_hash: Hash::from_typed(
            "sha256:91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a",
        )
        .unwrap(),
        nar_size: 206104,
        references,
        system: None,
        deriver: None,
        signature: None,
        ca: None,
    }
}

#[test]
fn test_fingerprint_without_references() {
    let narinfo = leaf_narinfo(
        "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec![],
    );

    assert_eq!(
        b"1;/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10;sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci;206104;".as_slice(),
        narinfo.fingerprint().as_slice(),
    );
}

#[test]
fn test_fingerprint_uses_store_dir_of_store_path() {
    let narinfo = leaf_narinfo(
        "/tmp/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec![
            "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56".to_string(),
            "xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10".to_string(),
        ],
    );

    let fingerprint = String::from_utf8(narinfo.fingerprint()).unwrap();
    assert!(
        fingerprint.ends_with(";/tmp/store/563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56,/tmp/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10"),
        "{fingerprint}"
    );
}

#[test]
fn test_sign() {
    let keypair = NixKeypair::generate("test-cache-1").unwrap();
    let public_key = keypair.to_public_key();

    let mut narinfo = leaf_narinfo(
        "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec!["563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56".to_string()],
    );
    narinfo.signature = Some("other-cache-1:c2lnbmF0dXJl".to_string());
    narinfo.sign(&keypair);

    let signature = narinfo.signature().unwrap().clone();
    assert!(signature.starts_with("test-cache-1:"), "{signature}");
    public_key
        .verify(&narinfo.fingerprint(), &signature)
        .expect("Signature does not verify");

    // The signature covers the NAR size.
    narinfo.nar_size += 1;
    assert!(
        public_key
            .verify(&narinfo.fingerprint(), &signature)
            .is_err()
    );
}

#[test]
fn test_serialize_omits_absent_fields() {
    let narinfo = leaf_narinfo(
        "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec![],
    );

    assert_eq!(
        "StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10\n\
         URL: nar/xcp9cav49dmsjbwdjlmkjxj10gkpx553.nar\n\
         Compression: zstd\n\
         NarHash: sha256:91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a\n\
         NarSize: 206104\n\
         References: \n",
        narinfo.to_string().unwrap(),
    );
}

#[test]
fn test_compression_names() {
    for compression in [
        Compression::None,
        Compression::Xz,
        Compression::Bzip2,
        Compression::Brotli,
        Compression::Zstd,
    ] {
        assert_eq!(
            compression,
            Compression::from_str(compression.as_str()).unwrap()
        );
    }

    let error = Compression::from_str("gzip").unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, error.into_response().status());
}

#[tokio::test]
async fn test_into_response() {
    let narinfo = leaf_narinfo(
        "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec![],
    );
    let expected = narinfo.to_string().unwrap();

    let response = narinfo.into_response();
    assert_eq!(StatusCode::OK, response.status());
    assert_eq!(
        "text/x-nix-narinfo",
        response.headers().get("Content-Type").unwrap()
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(expected.as_bytes(), body.as_ref());
}

#[test]
#[ignore = "NarInfo::store_dir panics when store_path has no parent (\"/\" or \"\")"]
fn test_fingerprint_without_store_dir_does_not_panic() {
    for store_path in ["/", ""] {
        let narinfo = leaf_narinfo(store_path, vec!["a-b".to_string()]);
        let fingerprint = narinfo.fingerprint();
        assert!(fingerprint.starts_with(b"1;"));
    }
}

#[test]
fn test_round_trip_without_references() {
    let keypair = NixKeypair::generate("test-cache-1").unwrap();
    let mut narinfo = leaf_narinfo(
        "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        vec![],
    );
    narinfo.deriver = Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv".to_string());
    narinfo.sign(&keypair);

    let serialized = narinfo.to_string().unwrap();
    assert!(serialized.contains("\nReferences: \n"), "{serialized}");

    let reparsed = NarInfo::from_str(&serialized).expect("Could not re-parse serialized narinfo");
    assert!(reparsed.references.is_empty(), "{:?}", reparsed.references);
    assert_eq!(narinfo.deriver, reparsed.deriver);
    assert_eq!(narinfo.signature(), reparsed.signature());
    keypair
        .to_public_key()
        .verify(&reparsed.fingerprint(), reparsed.signature().unwrap())
        .expect("Signature does not verify after a round trip");
}
