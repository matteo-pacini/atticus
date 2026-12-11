use axum::body::Body;
use axum::http::{Method, StatusCode};
use sea_orm::{EntityTrait, PaginatorTrait};

use crate::database::entity::object::Entity as Object;
use crate::testing::{TestServer, body_string, fake_nar_info};
use attic::api::v1::upload_path::{ATTIC_NAR_INFO, UploadPathNarInfo};

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// A change to otherwise valid upload info.
type Mutation = fn(&mut UploadPathNarInfo);

/// Uploads `nar` with `info` in the `X-Attic-Nar-Info` header using an admin
/// token, returning the status and body.
async fn put(server: &TestServer, info: &UploadPathNarInfo, nar: &[u8]) -> (StatusCode, String) {
    let req = TestServer::req(
        Method::PUT,
        "/_api/v1/upload-path",
        Some(&server.admin_token()),
    )
    .header(ATTIC_NAR_INFO, serde_json::to_string(info).unwrap())
    .body(Body::from(nar.to_vec()))
    .unwrap();
    let res = server.send(req).await;
    (res.status(), body_string(res).await)
}

#[tokio::test]
async fn test_rejects_upload_info_that_corrupts_narinfo() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    let cases: [(&str, Mutation); 10] = [
        (
            "store path without parent",
            (|i| i.store_path = "/".to_string()),
        ),
        ("empty store path", (|i| i.store_path = String::new())),
        (
            "store path in no directory",
            (|i| i.store_path = format!("{STORE_PATH_HASH}-test")),
        ),
        (
            "store path with another hash",
            (|i| i.store_path = "/nix/store/1n58xw4373jp0ljirf06d8077j15pc4j-test".to_string()),
        ),
        (
            "store path hash without name",
            (|i| i.store_path = format!("/nix/store/{STORE_PATH_HASH}")),
        ),
        (
            "newline in store path",
            (|i| i.store_path = format!("/nix/store/{STORE_PATH_HASH}-test\nCA: x")),
        ),
        (
            "newline in deriver",
            (|i| i.deriver = Some("x.drv\nURL: http://example.com/x.nar".to_string())),
        ),
        (
            "carriage return in ca",
            (|i| i.ca = Some("fixed:r:sha256:abc\rSig: k:x".to_string())),
        ),
        (
            "space in reference",
            (|i| i.references = vec!["a-b c-d".to_string()]),
        ),
        (
            "newline in reference",
            (|i| i.references = vec!["a-b\nURL: x".to_string()]),
        ),
    ];

    for (label, mutate) in cases {
        let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
        mutate(&mut info);
        let (status, body) = put(&server, &info, &nar).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert!(body.contains("RequestError"), "{label}: {body}");
        assert_eq!(
            Object::find().count(server.db()).await.unwrap(),
            0,
            "{label}: object was created"
        );
    }
}

#[tokio::test]
async fn test_accepts_well_formed_upload_info() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let nar = b"contents".to_vec();

    let mut info = fake_nar_info("demo", &nar, STORE_PATH_HASH);
    info.references = vec![
        "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56".to_string(),
        format!("{STORE_PATH_HASH}-test"),
    ];
    info.deriver = Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv".to_string());
    info.ca =
        Some("fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy".to_string());
    let (status, body) = put(&server, &info, &nar).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let res = server
        .get(
            &format!("/demo/{STORE_PATH_HASH}.narinfo"),
            Some(&server.admin_token()),
        )
        .await;
    let narinfo = body_string(res).await;
    for line in [
        format!(
            "References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 {STORE_PATH_HASH}-test\n"
        ),
        "Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-test.drv\n".to_string(),
        "CA: fixed:r:sha256:1i1hnqcwsplzq1y8qc9sbk0ahmmgnad2xlf3jrq2hxpp1ylsc4cy\n".to_string(),
    ] {
        assert!(narinfo.contains(&line), "missing {line:?} in:\n{narinfo}");
    }
}
