use serde_json::json;

use super::cache_config::{CacheConfig, CreateCacheRequest, KeypairConfig, RetentionPeriodConfig};
use super::get_missing_paths::{GetMissingPathsRequest, GetMissingPathsResponse};
use super::upload_path::{UploadPathNarInfo, UploadPathResult, UploadPathResultKind};
use crate::cache::CacheName;
use crate::hash::Hash;
use crate::nix_store::StorePathHash;
use crate::signing::NixKeypair;

const STORE_PATH_HASH: &str = "xcp9cav49dmsjbwdjlmkjxj10gkpx553";
const NAR_HASH_BASE16: &str =
    "sha256:91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a";
const NAR_HASH_BASE32: &str = "sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci";

fn nar_info_json() -> serde_json::Value {
    json!({
        "cache": "demo",
        "store_path_hash": STORE_PATH_HASH,
        "store_path": "/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
        "references": ["563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56"],
        "system": "x86_64-linux",
        "deriver": "vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv",
        "sigs": [],
        "ca": null,
        "nar_hash": NAR_HASH_BASE16,
        "nar_size": 206104,
    })
}

#[test]
fn test_upload_path_nar_info_wire_format() {
    let info: UploadPathNarInfo = serde_json::from_value(nar_info_json()).unwrap();
    assert_eq!("demo", info.cache.as_str());
    assert_eq!(STORE_PATH_HASH, info.store_path_hash.as_str());
    assert_eq!(Hash::from_typed(NAR_HASH_BASE16).unwrap(), info.nar_hash);
    assert_eq!(206104, info.nar_size);

    assert_eq!(nar_info_json(), serde_json::to_value(&info).unwrap());

    // Base32 hashes are accepted and re-serialised as base16.
    let mut base32 = nar_info_json();
    base32["nar_hash"] = json!(NAR_HASH_BASE32);
    let info: UploadPathNarInfo = serde_json::from_value(base32).unwrap();
    assert_eq!(
        NAR_HASH_BASE16,
        serde_json::to_value(&info).unwrap()["nar_hash"]
    );
}

#[test]
fn test_upload_path_nar_info_rejects_invalid_fields() {
    let invalid = [
        ("cache", json!("-not-a-cache")),
        ("store_path_hash", json!("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")),
        (
            "nar_hash",
            json!("91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a"),
        ),
        ("nar_hash", json!("md5:91e129ac1959d062ad093d2b1f8b65af")),
    ];

    for (field, value) in invalid {
        let mut info = nar_info_json();
        info[field] = value.clone();
        assert!(
            serde_json::from_value::<UploadPathNarInfo>(info).is_err(),
            "{field}: {value} was accepted"
        );
    }
}

#[test]
fn test_upload_path_result_wire_format() {
    let result = UploadPathResult {
        kind: UploadPathResultKind::Deduplicated,
        file_size: None,
        frac_deduplicated: None,
    };
    assert_eq!(
        json!({ "kind": "Deduplicated", "frac_deduplicated": null }),
        serde_json::to_value(&result).unwrap()
    );

    let result: UploadPathResult = serde_json::from_value(
        json!({ "kind": "Uploaded", "file_size": 1234, "frac_deduplicated": 0.25 }),
    )
    .unwrap();
    assert_eq!(UploadPathResultKind::Uploaded, result.kind);
    assert_eq!(Some(1234), result.file_size);
    assert_eq!(Some(0.25), result.frac_deduplicated);
}

#[test]
fn test_upload_path_result_unknown_kind_is_uploaded() {
    let result: UploadPathResult =
        serde_json::from_value(json!({ "kind": "Frobnicated", "frac_deduplicated": null }))
            .unwrap();
    assert_eq!(UploadPathResultKind::Uploaded, result.kind);
}

#[test]
fn test_cache_config_wire_format() {
    assert_eq!("{}", serde_json::to_string(&CacheConfig::blank()).unwrap());

    let blank: CacheConfig = serde_json::from_str("{}").unwrap();
    assert!(blank.keypair.is_none());
    assert!(blank.retention_period.is_none());

    let keypair = NixKeypair::generate("demo").unwrap();
    let config = CacheConfig {
        keypair: Some(KeypairConfig::Keypair(
            keypair.export_keypair().parse().unwrap(),
        )),
        substituter_endpoint: Some("https://cache.example/demo".to_string()),
        api_endpoint: Some("https://cache.example/".to_string()),
        public_key: Some(keypair.export_public_key()),
        is_public: Some(true),
        store_dir: Some("/nix/store".to_string()),
        priority: Some(41),
        upstream_cache_key_names: Some(vec!["cache.nixos.org-1".to_string()]),
        retention_period: Some(RetentionPeriodConfig::Period(3600)),
    };
    assert_eq!(
        json!({
            "keypair": { "Keypair": keypair.export_keypair() },
            "substituter_endpoint": "https://cache.example/demo",
            "api_endpoint": "https://cache.example/",
            "public_key": keypair.export_public_key(),
            "is_public": true,
            "store_dir": "/nix/store",
            "priority": 41,
            "upstream_cache_key_names": ["cache.nixos.org-1"],
            "retention_period": { "Period": 3600 },
        }),
        serde_json::to_value(&config).unwrap()
    );

    let patch = CacheConfig {
        keypair: Some(KeypairConfig::Generate),
        retention_period: Some(RetentionPeriodConfig::Global),
        ..CacheConfig::blank()
    };
    assert_eq!(
        json!({ "keypair": "Generate", "retention_period": "Global" }),
        serde_json::to_value(&patch).unwrap()
    );

    let parsed: CacheConfig =
        serde_json::from_value(json!({ "keypair": { "Keypair": keypair.export_keypair() } }))
            .unwrap();
    match parsed.keypair {
        Some(KeypairConfig::Keypair(k)) => {
            assert_eq!(keypair.export_keypair(), k.export_keypair())
        }
        other => panic!("unexpected keypair config: {other:?}"),
    }
}

#[test]
fn test_create_cache_request_wire_format() {
    let request = CreateCacheRequest {
        keypair: KeypairConfig::Generate,
        is_public: false,
        store_dir: "/nix/store".to_string(),
        priority: 41,
        upstream_cache_key_names: vec!["cache.nixos.org-1".to_string()],
    };
    let expected = json!({
        "keypair": "Generate",
        "is_public": false,
        "store_dir": "/nix/store",
        "priority": 41,
        "upstream_cache_key_names": ["cache.nixos.org-1"],
    });
    assert_eq!(expected, serde_json::to_value(&request).unwrap());

    let mut missing = expected;
    missing.as_object_mut().unwrap().remove("priority");
    assert!(serde_json::from_value::<CreateCacheRequest>(missing).is_err());
}

#[test]
fn test_get_missing_paths_wire_format() {
    let request = GetMissingPathsRequest {
        cache: CacheName::new("demo".to_string()).unwrap(),
        store_path_hashes: vec![StorePathHash::new(STORE_PATH_HASH.to_string()).unwrap()],
    };
    assert_eq!(
        json!({ "cache": "demo", "store_path_hashes": [STORE_PATH_HASH] }),
        serde_json::to_value(&request).unwrap()
    );

    let response: GetMissingPathsResponse =
        serde_json::from_value(json!({ "missing_paths": [STORE_PATH_HASH] })).unwrap();
    assert_eq!(STORE_PATH_HASH, response.missing_paths[0].as_str());
}
