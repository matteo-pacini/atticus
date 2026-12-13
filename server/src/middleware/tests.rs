use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode};
use serde_json::Value;

use super::claims_https;
use crate::testing::{TestServer, body_json};
use attic::api::binary_cache::ATTIC_CACHE_VISIBILITY;

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// Sends `GET uri` with the given `Host` header value, or none.
async fn get_with_host(
    server: &TestServer,
    uri: &str,
    host: Option<HeaderValue>,
    token: Option<&str>,
) -> axum::http::Response<Body> {
    let mut req = TestServer::req_raw(Method::GET, uri, token);
    if let Some(host) = host {
        req = req.header("Host", host);
    }
    server.send(req.body(Body::empty()).unwrap()).await
}

/// Returns `(api_endpoint, substituter_endpoint)` from the cache config of
/// `demo`, requested with `Host: host` and the extra headers.
async fn endpoints(server: &TestServer, host: &str, headers: &[(&str, &str)]) -> (String, String) {
    let token = server.admin_token();
    let mut req = TestServer::req_raw(Method::GET, "/_api/v1/cache-config/demo", Some(&token))
        .header("Host", host);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let res = server.send(req.body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::OK);
    let config: Value = body_json(res).await;
    (
        config["api_endpoint"].as_str().unwrap().to_string(),
        config["substituter_endpoint"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn allowed_hosts_rejects_other_hosts() {
    let server = TestServer::with_config(r#"allowed-hosts = ["cache.test"]"#).await;

    let res = get_with_host(
        &server,
        "/",
        Some(HeaderValue::from_static("evil.test")),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = body_json(res).await;
    assert_eq!(body["code"], 400);
    assert_eq!(body["error"], "RequestError");

    let res = get_with_host(
        &server,
        "/",
        Some(HeaderValue::from_static("cache.test")),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// `allowed-hosts` lists `Host` header values, so the port is part of the
/// match.
#[tokio::test]
async fn allowed_hosts_match_includes_port() {
    let server = TestServer::with_config(r#"allowed-hosts = ["cache.test"]"#).await;

    let res = get_with_host(
        &server,
        "/",
        Some(HeaderValue::from_static("cache.test:8080")),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn empty_allowed_hosts_accepts_any_host() {
    let server = TestServer::new().await;

    let res = get_with_host(
        &server,
        "/",
        Some(HeaderValue::from_static("anything.test")),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn missing_or_non_ascii_host_is_rejected() {
    let server = TestServer::new().await;

    let res = get_with_host(&server, "/", None, None).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let non_ascii = HeaderValue::from_bytes(b"cache\x80.test").unwrap();
    let res = get_with_host(&server, "/", Some(non_ascii), None).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn visibility_header_marks_public_cache_responses() {
    let server = TestServer::new().await;
    server.create_cache("public", true).await;
    server.create_cache("private", false).await;
    let nar = b"contents".to_vec();
    server.upload("public", &nar, STORE_PATH_HASH).await;
    server.upload("private", &nar, STORE_PATH_HASH).await;
    let reader = server.token("private", |p| p.pull = true);

    for path in [
        "nix-cache-info".to_string(),
        format!("{STORE_PATH_HASH}.narinfo"),
        format!("nar/{STORE_PATH_HASH}.nar"),
    ] {
        let res = server.get(&format!("/public/{path}"), None).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert_eq!(res.headers()[ATTIC_CACHE_VISIBILITY], "public", "{path}");

        let res = server.get(&format!("/private/{path}"), Some(&reader)).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert!(
            !res.headers().contains_key(ATTIC_CACHE_VISIBILITY),
            "{path}"
        );
    }

    // Errors carry no visibility header, even for a public cache.
    let res = server
        .get("/public/00000000000000000000000000000000.narinfo", None)
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(!res.headers().contains_key(ATTIC_CACHE_VISIBILITY));
}

/// Without `api-endpoint`, endpoints are synthesized from `Host` and
/// `X-Forwarded-Proto`.
#[tokio::test]
async fn endpoints_are_synthesized_from_request() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    assert_eq!(
        endpoints(&server, "cache.test:8080", &[]).await,
        (
            "http://cache.test:8080/".to_string(),
            "http://cache.test:8080/demo".to_string()
        )
    );
    assert_eq!(
        endpoints(&server, "cache.test", &[("X-Forwarded-Proto", "https")]).await,
        (
            "https://cache.test/".to_string(),
            "https://cache.test/demo".to_string()
        )
    );
}

/// End to end: an uppercase `X-Forwarded-Proto: HTTPS` yields https:// endpoints.
#[tokio::test]
async fn forwarded_proto_is_case_insensitive() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;

    let (api, _) = endpoints(&server, "cache.test", &[("X-Forwarded-Proto", "HTTPS")]).await;
    assert_eq!(api, "https://cache.test/");
}

#[tokio::test]
async fn configured_endpoints_ignore_request_host() {
    let server = TestServer::with_config(
        r#"
        api-endpoint = "https://api.test/attic/"
        substituter-endpoint = "https://cdn.test/"
        "#,
    )
    .await;
    server.create_cache("demo", false).await;

    assert_eq!(
        endpoints(&server, "spoofed.test", &[("X-Forwarded-Proto", "http")]).await,
        (
            "https://api.test/attic/".to_string(),
            "https://cdn.test/demo".to_string()
        )
    );
}

/// The configured substituter endpoint gains the missing trailing slash, so the
/// cache name is a separate path segment.
#[tokio::test]
async fn substituter_endpoint_without_trailing_slash() {
    let server = TestServer::with_config(r#"substituter-endpoint = "https://cdn.test""#).await;
    server.create_cache("demo", false).await;

    let (_, substituter) = endpoints(&server, "cache.test", &[]).await;
    assert_eq!(substituter, "https://cdn.test/demo");
}

/// A `Host` that is not a valid URI authority is a client error.
#[tokio::test]
async fn invalid_host_authority_is_a_bad_request() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.admin_token();

    let res = get_with_host(
        &server,
        "/_api/v1/cache-config/demo",
        Some(HeaderValue::from_static("a/b")),
        Some(&token),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

/// URI schemes are case-insensitive (RFC 3986, section 3.1), so any casing of
/// `https` counts, and anything else, including no header, does not.
#[test]
fn forwarded_proto_scheme_is_case_insensitive() {
    for value in ["https", "HTTPS", "Https"] {
        assert!(
            claims_https(Some(&HeaderValue::from_static(value))),
            "{value}"
        );
    }

    for value in ["http", "HTTP", "", "https,http", " https"] {
        assert!(
            !claims_https(Some(&HeaderValue::from_static(value))),
            "{value}"
        );
    }
    let not_utf8 = HeaderValue::from_bytes(b"https\xff").unwrap();
    assert!(!claims_https(Some(&not_utf8)));
    assert!(!claims_https(None));
}

/// Host names are case-insensitive (RFC 9110, section 4.2.3), so a Host header
/// that differs from an allowed host only in case is allowed, whichever side
/// has the capitals.
#[tokio::test]
async fn allowed_hosts_ignores_case() {
    for (allowed, host) in [("cache.test", "Cache.Test"), ("CACHE.test", "cache.TEST")] {
        let server = TestServer::with_config(&format!(r#"allowed-hosts = ["{allowed}"]"#)).await;

        let res = get_with_host(&server, "/", Some(HeaderValue::from_static(host)), None).await;
        assert_eq!(res.status(), StatusCode::OK, "{host} for {allowed}");
    }
}
