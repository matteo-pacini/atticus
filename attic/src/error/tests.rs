use super::*;

use crate::hash::Hash;
use crate::signing::NixPublicKey;

/// `name()` is sent to API clients as the `error` field of error responses,
/// so it must stay stable for every variant, including converted errors.
#[test]
fn test_error_names() {
    let io_error: AtticError = io::Error::other("disk on fire").into();
    let signing_error = "no-colon".parse::<NixPublicKey>().unwrap_err();
    let hash_error = Hash::from_typed("md5:abc").unwrap_err();

    let cases = [
        (
            AtticError::InvalidStorePath {
                path: PathBuf::from("/nix/store"),
                reason: "reason",
            },
            "InvalidStorePath",
        ),
        (
            AtticError::InvalidStorePathName {
                base_name: PathBuf::from("x"),
                reason: "reason",
            },
            "InvalidStorePathName",
        ),
        (
            AtticError::InvalidStorePathHash {
                hash: "x".to_string(),
                reason: "reason",
            },
            "InvalidStorePathHash",
        ),
        (
            AtticError::InvalidCacheName {
                name: "x".to_string(),
            },
            "InvalidCacheName",
        ),
        (
            AtticError::InvalidPinName {
                name: "x".to_string(),
            },
            "InvalidPinName",
        ),
        (signing_error, "SigningError"),
        (hash_error, "HashError"),
        (io_error, "IoError"),
        (
            AtticError::CxxError {
                exception: "x".to_string(),
            },
            "CxxError",
        ),
    ];

    for (error, name) in cases {
        assert_eq!(name, error.name(), "{error:?}");
    }
}
