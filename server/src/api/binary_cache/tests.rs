use axum::http::StatusCode;

use crate::testing::{TestServer, body_string};

const PRESENT: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";
const ABSENT: &str = "1n58xw4373jp0ljirf06d8077j15pc4j";

/// Returns the narinfo and NAR URIs of `hash` in `cache`.
fn uris(cache: &str, hash: &str) -> [String; 2] {
    [
        format!("/{cache}/{hash}.narinfo"),
        format!("/{cache}/nar/{hash}.nar"),
    ]
}

/// A caller who may not pull from a private cache gets the same response
/// whether the path, or the cache itself, exists or not.
#[tokio::test]
async fn test_private_cache_hides_path_existence() {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.upload("private", b"contents", PRESENT).await;
    let other_cache = server.token("other", |p| p.pull = true);
    let push_only = server.token("private", |p| p.push = true);

    for token in [None, Some(other_cache.as_str())] {
        let mut responses = Vec::new();
        for uri in uris("private", PRESENT)
            .into_iter()
            .chain(uris("private", ABSENT))
            .chain(uris("nonexistent", PRESENT))
        {
            let res = server.get(&uri, token).await;
            responses.push((uri, res.status(), body_string(res).await));
        }

        for (uri, status, body) in &responses {
            assert_eq!(*status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
            assert_eq!(body, &responses[0].2, "{uri}");
        }
    }

    // A caller who can discover the cache but not pull learns nothing more
    // than that: 403 for present and absent paths alike.
    for uri in uris("private", PRESENT)
        .into_iter()
        .chain(uris("private", ABSENT))
    {
        let res = server.get(&uri, Some(&push_only)).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn test_pull_permission_sees_present_and_absent_paths() {
    let server = TestServer::new().await;
    server.create_cache("private", false).await;
    server.create_cache("public", true).await;
    server.upload("private", b"contents", PRESENT).await;
    server.upload("public", b"contents", PRESENT).await;
    let reader = server.token("private", |p| p.pull = true);

    for (cache, token) in [("private", Some(reader.as_str())), ("public", None)] {
        let public = cache == "public";
        for uri in uris(cache, PRESENT) {
            let res = server.get(&uri, token).await;
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            assert_eq!(visibility(&res), public.then_some("public"), "{uri}");
        }
        for uri in uris(cache, ABSENT) {
            let res = server.get(&uri, token).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
            // A 404 must not be marked public: proxies could cache it and
            // hide a path pushed later.
            assert_eq!(visibility(&res), None, "{uri}");
            assert!(body_string(res).await.contains("NoSuchObject"), "{uri}");
        }
    }
}

/// Returns the response's cache visibility header, if any.
fn visibility(res: &axum::http::Response<axum::body::Body>) -> Option<&str> {
    res.headers()
        .get(attic::api::binary_cache::ATTIC_CACHE_VISIBILITY)
        .map(|v| v.to_str().unwrap())
}
