use super::*;

use anyhow::anyhow;
use axum::http::header::CONTENT_TYPE;
use http_body_util::BodyExt;
use serde_json::{Value, json};

use crate::access::Error as AccessError;
use crate::nix_manifest::Error as ManifestError;

const INTERNAL_MESSAGE: &str = "The server encountered an internal error or misconfiguration.";

/// Converts an error into a response and returns its status and JSON body.
async fn respond(error: ServerError) -> (StatusCode, Value) {
    let response = error.into_response();
    let status = response.status();
    assert_eq!(
        response.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

fn without_discovery(kind: ErrorKind) -> ServerError {
    let mut error = ServerError::from(kind);
    error.set_discovery_permission(false);
    error
}

#[tokio::test]
async fn test_status_and_body_per_kind() {
    let cases: Vec<(ErrorKind, u16, &str, &str)> = vec![
        (
            ErrorKind::NotFound,
            404,
            "NotFound",
            "The URL you requested was not found.",
        ),
        (
            ErrorKind::Unauthorized,
            401,
            "Unauthorized",
            "Unauthorized.",
        ),
        (
            ErrorKind::InternalServerError,
            500,
            "InternalServerError",
            INTERNAL_MESSAGE,
        ),
        (
            ErrorKind::NoSuchCache,
            404,
            "NoSuchCache",
            "The requested cache does not exist.",
        ),
        (
            ErrorKind::CacheAlreadyExists,
            400,
            "CacheAlreadyExists",
            "The cache already exists.",
        ),
        (
            ErrorKind::NoSuchObject,
            404,
            "NoSuchObject",
            "The requested object does not exist.",
        ),
        (
            ErrorKind::NoSuchPin,
            404,
            "NoSuchPin",
            "The requested pin does not exist.",
        ),
        (
            ErrorKind::InvalidCompressionType {
                name: "gzip".to_string(),
            },
            400,
            "InvalidCompressionType",
            "Invalid compression type \"gzip\".",
        ),
        (
            ErrorKind::IncompleteNar,
            503,
            "IncompleteNar",
            "The requested NAR has missing chunks and needs to be repaired.",
        ),
        (
            ErrorKind::AccessError(AccessError::PermissionDenied),
            403,
            "AccessError",
            "Access error: User does not have permission to complete this action.",
        ),
        (
            ErrorKind::RequestError(anyhow!("Upload info is too large")),
            400,
            "RequestError",
            "General request error: Upload info is too large",
        ),
        (
            ErrorKind::UploadInterrupted,
            408,
            "UploadInterrupted",
            "The upload was cut off before all of it arrived",
        ),
    ];

    for (kind, code, name, message) in cases {
        let (status, body) = respond(kind.into()).await;
        assert_eq!(status.as_u16(), code, "{name}");
        assert_eq!(
            body,
            json!({ "code": code, "error": name, "message": message }),
            "{name}"
        );
    }
}

#[tokio::test]
async fn test_internal_errors_are_sanitized() {
    let cases = vec![
        ErrorKind::DatabaseError(anyhow!("password=hunter2 at db.internal")),
        ErrorKind::StorageError(anyhow!("password=hunter2 at s3.internal")),
        ErrorKind::ManifestSerializationError(ManifestError::Custom(
            "password=hunter2".to_string(),
        )),
    ];

    for kind in cases {
        let (status, body) = respond(kind.into()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            json!({ "code": 500, "error": "InternalServerError", "message": INTERNAL_MESSAGE })
        );
    }
}

#[tokio::test]
async fn test_existence_is_masked_without_discovery_permission() {
    let masked = vec![
        ErrorKind::NoSuchCache,
        ErrorKind::NoSuchObject,
        ErrorKind::NoSuchPin,
        ErrorKind::AccessError(AccessError::PermissionDenied),
        ErrorKind::AccessError(AccessError::NoDiscoveryPermission),
    ];

    for kind in masked {
        let (status, body) = respond(without_discovery(kind)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            body,
            json!({ "code": 401, "error": "Unauthorized", "message": "Unauthorized." })
        );
    }
}

#[tokio::test]
async fn test_other_errors_are_unchanged_without_discovery_permission() {
    let cases: Vec<(ErrorKind, StatusCode, &str)> = vec![
        (
            ErrorKind::RequestError(anyhow!("bad")),
            StatusCode::BAD_REQUEST,
            "RequestError",
        ),
        (
            ErrorKind::IncompleteNar,
            StatusCode::SERVICE_UNAVAILABLE,
            "IncompleteNar",
        ),
        (
            ErrorKind::CacheAlreadyExists,
            StatusCode::BAD_REQUEST,
            "CacheAlreadyExists",
        ),
        (
            ErrorKind::DatabaseError(anyhow!("secret")),
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
        ),
    ];

    for (kind, expected_status, expected_name) in cases {
        let (status, body) = respond(without_discovery(kind)).await;
        assert_eq!(status, expected_status, "{expected_name}");
        assert_eq!(body["error"], expected_name);
    }
}

#[tokio::test]
async fn test_access_errors_with_discovery_permission() {
    let (status, body) =
        respond(ErrorKind::AccessError(AccessError::NoDiscoveryPermission).into()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "Unauthorized");

    let (status, body) =
        respond(ErrorKind::AccessError(AccessError::PermissionDenied).into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "AccessError");
}

#[tokio::test]
async fn test_invalid_store_path_hash_is_client_error() {
    let error = AtticError::InvalidStorePathHash {
        hash: "!!!!".to_string(),
        reason: "Hash is of invalid length",
    };
    let (status, body) = respond(error.into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidStorePathHash");
}
