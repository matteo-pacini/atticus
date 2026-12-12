//! Tests for token revocation through the router.
//!
//! A revoked token, a token that fails verification and no token must be
//! indistinguishable to the client, so most tests compare whole responses
//! with those of an anonymous request instead of asserting status codes.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
use chrono::Utc;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::access::revocation::MAX_STALENESS;
use crate::access::{HS256Key, MACLike, UnixTimeStamp};
use crate::database::entity::object::{self, Entity as Object};
use crate::database::revocation::{Revocation, RevocationTarget};
use crate::testing::{TestServer, TokenSpec, body_bytes, eventually, fake_nar_info};
use attic::api::v1::cache_config::{
    CacheConfig, CreateCacheRequest, KeypairConfig, ListCachesResponse,
};
use attic::api::v1::get_missing_paths::GetMissingPathsRequest;
use attic::api::v1::upload_path::ATTIC_NAR_INFO;
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;

/// The store path uploaded to every cache by [`server_with_caches`].
const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// A store path that no cache has.
const MISSING_STORE_PATH_HASH: &str = "ffffffffffffffffffffffffffffffff";

/// The store path that upload requests push.
const PUSHED_STORE_PATH_HASH: &str = "0000000000000000000000000000000a";

/// Two caches, `private` and `public`, each holding [`STORE_PATH_HASH`].
async fn server_with_caches() -> TestServer {
    server_with_caches_from(TestServer::builder()).await
}

async fn server_with_caches_from(builder: crate::testing::TestServerBuilder) -> TestServer {
    let server = builder.build().await;
    for (name, is_public) in [("private", false), ("public", true)] {
        server.create_cache(name, is_public).await;
        server.upload(name, b"contents", STORE_PATH_HASH).await;
    }
    server
}

/// A server whose revocation list is not loaded, with a `private` cache.
///
/// The cache is inserted directly: the API would refuse the admin token.
async fn unloaded_server() -> TestServer {
    let server = TestServer::builder()
        .without_revocation_list()
        .build()
        .await;
    server.seed_cache("private", |_| {}).await;
    server
}

/// A token spec for `sub` with every permission on every cache.
fn all_permissions(sub: &str) -> TokenSpec {
    TokenSpec {
        sub: sub.to_string(),
        ..TokenSpec::default()
    }
    .grant("*", |p| {
        p.pull = true;
        p.push = true;
        p.delete = true;
        p.create_cache = true;
        p.configure_cache = true;
        p.configure_cache_retention = true;
        p.destroy_cache = true;
    })
}

/// A cutoff a minute in the past, so that tokens issued at or after it are
/// already valid.
fn past_cutoff() -> i64 {
    Utc::now().timestamp() - 60
}

/// A token spec for `sub` with every permission, issued at `issued_at`.
fn issued_at(sub: &str, issued_at: i64) -> TokenSpec {
    TokenSpec {
        not_before: chrono::DateTime::from_timestamp(issued_at, 0),
        ..all_permissions(sub)
    }
}

fn revoke_subject(sub: &str, revoked_before: i64) -> Revocation {
    Revocation::Subject {
        sub: sub.to_string(),
        revoked_before,
    }
}

fn bearer(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("Bearer {token}")).unwrap()
}

/// The `Authorization` header that Nix sends for a netrc entry.
fn basic(token: &str) -> HeaderValue {
    let credentials = BASE64_STANDARD.encode(format!("anything:{token}"));
    HeaderValue::from_str(&format!("Basic {credentials}")).unwrap()
}

/// Every endpoint whose response depends on the caller's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    NixCacheInfo,
    NarInfo,
    MissingNarInfo,
    Nar,
    MissingNar,
    GetMissingPaths,
    UploadPath,
    GetCacheConfig,
    CreateCache,
    ConfigureCache,
    DestroyCache,
}

impl Endpoint {
    /// Every endpoint, with the destructive one last.
    const ALL: [Self; 11] = [
        Self::NixCacheInfo,
        Self::NarInfo,
        Self::MissingNarInfo,
        Self::Nar,
        Self::MissingNar,
        Self::GetMissingPaths,
        Self::UploadPath,
        Self::GetCacheConfig,
        Self::CreateCache,
        Self::ConfigureCache,
        Self::DestroyCache,
    ];

    /// Whether an anonymous request succeeds on a public cache.
    fn is_public_read(self) -> bool {
        matches!(
            self,
            Self::NixCacheInfo | Self::NarInfo | Self::Nar | Self::GetCacheConfig
        )
    }

    /// Whether a caller with every permission gets a success.
    fn succeeds_with_permission(self) -> bool {
        !matches!(self, Self::MissingNarInfo | Self::MissingNar)
    }

    /// Builds the request to this endpoint for `cache`.
    fn request(self, cache: &str, authorization: Option<&HeaderValue>) -> Request<Body> {
        let (method, uri, body) = match self {
            Self::NixCacheInfo => (Method::GET, format!("/{cache}/nix-cache-info"), None),
            Self::NarInfo => (
                Method::GET,
                format!("/{cache}/{STORE_PATH_HASH}.narinfo"),
                None,
            ),
            Self::MissingNarInfo => (
                Method::GET,
                format!("/{cache}/{MISSING_STORE_PATH_HASH}.narinfo"),
                None,
            ),
            Self::Nar => (
                Method::GET,
                format!("/{cache}/nar/{STORE_PATH_HASH}.nar"),
                None,
            ),
            Self::MissingNar => (
                Method::GET,
                format!("/{cache}/nar/{MISSING_STORE_PATH_HASH}.nar"),
                None,
            ),
            Self::GetMissingPaths => (
                Method::POST,
                "/_api/v1/get-missing-paths".to_string(),
                Some(serde_json::to_vec(&GetMissingPathsRequest {
                    cache: CacheName::new(cache.to_string()).unwrap(),
                    store_path_hashes: vec![
                        StorePathHash::new(STORE_PATH_HASH.to_string()).unwrap(),
                    ],
                })),
            ),
            Self::UploadPath => (Method::PUT, "/_api/v1/upload-path".to_string(), None),
            Self::GetCacheConfig => (Method::GET, format!("/_api/v1/cache-config/{cache}"), None),
            Self::CreateCache => (
                Method::POST,
                format!("/_api/v1/cache-config/{cache}-new"),
                Some(serde_json::to_vec(&CreateCacheRequest {
                    keypair: KeypairConfig::Generate,
                    is_public: false,
                    store_dir: "/nix/store".to_string(),
                    priority: 41,
                    upstream_cache_key_names: vec![],
                })),
            ),
            Self::ConfigureCache => (
                Method::PATCH,
                format!("/_api/v1/cache-config/{cache}"),
                Some(serde_json::to_vec(&CacheConfig {
                    priority: Some(42),
                    ..CacheConfig::blank()
                })),
            ),
            Self::DestroyCache => (
                Method::DELETE,
                format!("/_api/v1/cache-config/{cache}"),
                None,
            ),
        };

        let mut req = TestServer::req(method, &uri, None);
        if let Some(authorization) = authorization {
            req = req.header("Authorization", authorization);
        }
        if self == Self::UploadPath {
            let nar = b"pushed".to_vec();
            let info = fake_nar_info(cache, &nar, PUSHED_STORE_PATH_HASH);
            return req
                .header(ATTIC_NAR_INFO, serde_json::to_string(&info).unwrap())
                .body(Body::from(nar))
                .unwrap();
        }
        match body {
            Some(body) => req
                .header("Content-Type", "application/json")
                .body(Body::from(body.unwrap()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        }
    }
}

/// Everything a client sees of a response.
#[derive(Debug, PartialEq)]
struct Seen {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

async fn send(
    server: &TestServer,
    endpoint: Endpoint,
    cache: &str,
    authorization: Option<&HeaderValue>,
) -> Seen {
    let res = server.send(endpoint.request(cache, authorization)).await;
    Seen {
        status: res.status(),
        headers: res.headers().clone(),
        body: body_bytes(res).await,
    }
}

async fn status(server: &TestServer, cache: &str, token: &str) -> StatusCode {
    send(server, Endpoint::NixCacheInfo, cache, Some(&bearer(token)))
        .await
        .status
}

/// Asserts that `token` is accepted on the private cache.
async fn assert_accepted(server: &TestServer, token: &str, what: &str) {
    assert_eq!(
        status(server, "private", token).await,
        StatusCode::OK,
        "{what}"
    );
}

/// Asserts that `token` is treated as no token on the private cache.
async fn assert_anonymous(server: &TestServer, token: &str, what: &str) {
    let anonymous = send(server, Endpoint::NixCacheInfo, "private", None).await;
    let seen = send(
        server,
        Endpoint::NixCacheInfo,
        "private",
        Some(&bearer(token)),
    )
    .await;
    assert_ne!(anonymous.status, StatusCode::OK);
    assert_eq!(seen, anonymous, "{what}");
}

async fn rename_table(server: &TestServer, from: &str, to: &str) {
    server
        .db()
        .execute_unprepared(&format!("ALTER TABLE {from} RENAME TO {to}"))
        .await
        .unwrap();
}

/// A token revoked by subject, as a bearer token or as netrc Basic auth, gets
/// exactly the response of a request without a token, or with a token that
/// fails verification, on every endpoint of a private and a public cache.
/// A token of another subject with the same permissions is unaffected.
#[tokio::test]
async fn revoked_token_is_indistinguishable_from_no_token() {
    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    let bob = server.token_with(all_permissions("bob"));
    let forged = HS256Key::from_bytes(b"some other secret")
        .authenticate(server.claims(all_permissions("alice")))
        .unwrap();

    assert_accepted(&server, &alice, "alice before the revocation").await;
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    server.refresh_revocations().await.unwrap();

    let revoked = [
        ("revoked bearer", bearer(&alice)),
        ("revoked netrc", basic(&alice)),
        ("foreign signature", bearer(&forged)),
    ];
    for cache in ["private", "public"] {
        for endpoint in Endpoint::ALL {
            let anonymous = send(&server, endpoint, cache, None).await;
            let public_read = cache == "public" && endpoint.is_public_read();
            assert_eq!(
                anonymous.status.is_success(),
                public_read,
                "{endpoint:?} on {cache} without a token: {anonymous:?}"
            );
            for (what, authorization) in &revoked {
                let seen = send(&server, endpoint, cache, Some(authorization)).await;
                assert_eq!(seen, anonymous, "{what}: {endpoint:?} on {cache}");
            }
        }
    }

    for cache in ["private", "public"] {
        for endpoint in Endpoint::ALL {
            let seen = send(&server, endpoint, cache, Some(&bearer(&bob))).await;
            assert_eq!(
                seen.status.is_success(),
                endpoint.succeeds_with_permission(),
                "bob: {endpoint:?} on {cache}: {seen:?}"
            );
        }
    }
}

/// The cache list shows a token revoked by subject, or a token that fails
/// verification, exactly what it shows a request without a token: the public
/// cache only. A token of another subject with the same permissions also
/// sees the private cache.
#[tokio::test]
async fn revoked_token_lists_only_public_caches() {
    async fn list(server: &TestServer, authorization: Option<&HeaderValue>) -> Seen {
        let mut req = TestServer::req(Method::GET, "/_api/v1/cache-config", None);
        if let Some(authorization) = authorization {
            req = req.header("Authorization", authorization);
        }
        let res = server.send(req.body(Body::empty()).unwrap()).await;
        Seen {
            status: res.status(),
            headers: res.headers().clone(),
            body: body_bytes(res).await,
        }
    }

    fn caches(seen: &Seen) -> Vec<String> {
        assert_eq!(seen.status, StatusCode::OK, "{seen:?}");
        serde_json::from_slice::<ListCachesResponse>(&seen.body)
            .unwrap()
            .caches
    }

    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    let bob = server.token_with(all_permissions("bob"));
    let forged = HS256Key::from_bytes(b"some other secret")
        .authenticate(server.claims(all_permissions("alice")))
        .unwrap();

    assert_eq!(
        caches(&list(&server, Some(&bearer(&alice))).await),
        ["private", "public"],
        "alice before the revocation"
    );
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    server.refresh_revocations().await.unwrap();

    let anonymous = list(&server, None).await;
    assert_eq!(caches(&anonymous), ["public"]);
    for (what, authorization) in [
        ("revoked bearer", bearer(&alice)),
        ("revoked netrc", basic(&alice)),
        ("foreign signature", bearer(&forged)),
    ] {
        let seen = list(&server, Some(&authorization)).await;
        assert_eq!(seen, anonymous, "{what}");
    }

    assert_eq!(
        caches(&list(&server, Some(&bearer(&bob))).await),
        ["private", "public"],
        "bob"
    );
}

/// A revoked token behaves exactly like no token: it still reads a public
/// cache, and its push to it is refused as unauthenticated (401), before the
/// cache is known.
#[tokio::test]
async fn revoked_token_reads_public_cache_but_cannot_push() {
    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    server.refresh_revocations().await.unwrap();

    let read = send(
        &server,
        Endpoint::NixCacheInfo,
        "public",
        Some(&bearer(&alice)),
    )
    .await;
    assert_eq!(read.status, StatusCode::OK);
    let push = send(
        &server,
        Endpoint::UploadPath,
        "public",
        Some(&bearer(&alice)),
    )
    .await;
    assert_eq!(push.status, StatusCode::UNAUTHORIZED);
}

/// A push with a revoked token is refused and stores nothing.
#[tokio::test]
async fn revoked_push_is_refused() {
    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    server.refresh_revocations().await.unwrap();

    for cache in ["private", "public"] {
        let push = send(&server, Endpoint::UploadPath, cache, Some(&bearer(&alice))).await;
        assert!(!push.status.is_success(), "{cache}: {push:?}");
    }
    let pushed = Object::find()
        .filter(object::Column::StorePathHash.eq(PUSHED_STORE_PATH_HASH))
        .count(server.db())
        .await
        .unwrap();
    assert_eq!(pushed, 0);
}

/// A subject cutoff revokes tokens issued before it and spares tokens issued
/// at it. A token's issue time is the earlier of `iat` and `nbf`, and a token
/// with neither is revoked by any cutoff for its subject.
#[tokio::test]
async fn reissued_token_at_the_cutoff_is_accepted() {
    let server = server_with_caches().await;
    let cutoff = past_cutoff();
    server.revoke(revoke_subject("alice", cutoff)).await;
    server.refresh_revocations().await.unwrap();

    let at_cutoff = server.token_with(issued_at("alice", cutoff));
    assert_accepted(&server, &at_cutoff, "nbf = cutoff").await;

    let before_cutoff = server.token_with(issued_at("alice", cutoff - 1));
    assert_anonymous(&server, &before_cutoff, "nbf = cutoff - 1").await;

    let mut claims = server.claims(issued_at("alice", cutoff));
    claims.issued_at = Some(UnixTimeStamp::from_secs((cutoff - 1) as u64));
    let iat_before_cutoff = server.sign_claims(claims);
    assert_anonymous(&server, &iat_before_cutoff, "iat < cutoff <= nbf").await;

    let mut claims = server.claims(all_permissions("alice"));
    claims.issued_at = None;
    claims.invalid_before = None;
    let timeless = server.sign_claims(claims);
    assert_anonymous(&server, &timeless, "no iat or nbf").await;
}

/// A cutoff for all tokens revokes every subject's older tokens, and tokens
/// issued at the cutoff work.
#[tokio::test]
async fn all_tokens_cutoff_then_new_tokens_work() {
    let server = server_with_caches().await;
    let cutoff = past_cutoff();
    server
        .revoke(Revocation::All {
            revoked_before: cutoff,
        })
        .await;
    server.refresh_revocations().await.unwrap();

    for sub in ["alice", "bob"] {
        let old = server.token_with(issued_at(sub, cutoff - 1));
        assert_anonymous(&server, &old, sub).await;
        let new = server.token_with(issued_at(sub, cutoff));
        assert_accepted(&server, &new, sub).await;
    }
}

/// Revoking one JWT ID spares the other tokens of its subject.
#[tokio::test]
async fn jwt_id_revocation_spares_other_tokens_of_the_subject() {
    let server = server_with_caches().await;
    let with_jti = |jti: &str| {
        let mut claims = server.claims(all_permissions("alice"));
        claims.jwt_id = Some(jti.to_string());
        server.sign_claims(claims)
    };
    let first = with_jti("first");
    let second = with_jti("second");

    server
        .revoke(Revocation::JwtId {
            jti: "first".to_string(),
            expires_at: None,
        })
        .await;
    server.refresh_revocations().await.unwrap();

    assert_anonymous(&server, &first, "revoked jti").await;
    assert_accepted(&server, &second, "other jti").await;
}

/// A revocation applies only once the list is refreshed, and so does its
/// removal.
#[tokio::test]
async fn revocation_and_unrevocation_apply_after_refresh() {
    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    assert_accepted(&server, &alice, "revoked, not refreshed").await;

    server.refresh_revocations().await.unwrap();
    assert_anonymous(&server, &alice, "revoked, refreshed").await;

    assert!(
        server
            .unrevoke(RevocationTarget::Subject("alice".to_string()))
            .await
    );
    assert_anonymous(&server, &alice, "unrevoked, not refreshed").await;

    server.refresh_revocations().await.unwrap();
    assert_accepted(&server, &alice, "unrevoked, refreshed").await;
}

/// A failed refresh keeps the last list: revoked tokens stay revoked and
/// other tokens keep working.
#[tokio::test]
async fn failed_refresh_keeps_the_last_list() {
    let server = server_with_caches().await;
    let alice = server.token_with(all_permissions("alice"));
    let bob = server.token_with(all_permissions("bob"));
    server
        .revoke(revoke_subject("alice", Utc::now().timestamp() + 1))
        .await;
    server.refresh_revocations().await.unwrap();

    rename_table(&server, "token_revocation_state", "moved_state").await;
    server.refresh_revocations().await.unwrap_err();

    assert_anonymous(&server, &alice, "revoked").await;
    assert_accepted(&server, &bob, "not revoked").await;
}

/// Once the list has not been confirmed current for longer than
/// `MAX_STALENESS`, every token is anonymous until a refresh succeeds.
#[tokio::test]
async fn stale_list_fails_closed_then_recovers() {
    let server = server_with_caches().await;
    let bob = server.token_with(all_permissions("bob"));
    let long_ago = Instant::now()
        .checked_sub(MAX_STALENESS + Duration::from_secs(1))
        .expect("the monotonic clock is too close to its origin");

    server.refresh_revocations_at(long_ago).await.unwrap();
    assert_anonymous(&server, &bob, "stale").await;
    let public = send(
        &server,
        Endpoint::NixCacheInfo,
        "public",
        Some(&bearer(&bob)),
    )
    .await;
    assert_eq!(public.status, StatusCode::OK);

    server.refresh_revocations().await.unwrap();
    assert_accepted(&server, &bob, "refreshed").await;
}

/// Before the list is first loaded, every token is anonymous.
#[tokio::test]
async fn unloaded_list_fails_closed_until_loaded() {
    let server = unloaded_server().await;
    let bob = server.token_with(all_permissions("bob"));

    assert_anonymous(&server, &bob, "never loaded").await;

    server.refresh_revocations().await.unwrap();
    assert_accepted(&server, &bob, "loaded").await;
}

/// With no revocations, every token is accepted, including one with neither
/// `iat` nor `nbf`.
#[tokio::test]
async fn empty_list_accepts_every_token() {
    let server = server_with_caches().await;
    let mut claims = server.claims(all_permissions("alice"));
    claims.issued_at = None;
    claims.invalid_before = None;
    let timeless = server.sign_claims(claims);

    assert_accepted(
        &server,
        &server.token_with(all_permissions("alice")),
        "alice",
    )
    .await;
    assert_accepted(&server, &timeless, "no iat or nbf").await;
}

/// If the revocation table is missing, as before the migrations ran, loading
/// the list fails and every token is anonymous until it loads.
#[tokio::test]
async fn missing_table_is_an_error_and_fails_closed() {
    let server = unloaded_server().await;
    let bob = server.token_with(all_permissions("bob"));

    rename_table(&server, "token_revocation", "moved_revocation").await;
    let error = server.refresh_revocations().await.unwrap_err();
    assert!(
        format!("{error:?}").contains("token_revocation"),
        "the error does not name the table: {error:?}"
    );
    assert_anonymous(&server, &bob, "missing table").await;

    rename_table(&server, "moved_revocation", "token_revocation").await;
    server.refresh_revocations().await.unwrap();
    assert_accepted(&server, &bob, "table restored").await;
}

/// `run_api_server` loads the list before it answers the first request, and
/// returns once shutdown is requested, which requires its refresh task to
/// stop.
#[tokio::test]
async fn api_server_loads_the_list_first_and_stops_on_shutdown() {
    let server = server_with_caches_from(TestServer::builder().file_db()).await;
    let bob = server.token_with(all_permissions("bob"));

    let addr: SocketAddr = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(crate::run_api_server(
        Some(addr),
        crate::StateInner::new(server.config().clone(), server.state().keyring.clone()).await,
        shutdown.clone(),
    ));

    eventually("the API server to listen", || async {
        TcpStream::connect(addr).await.is_ok()
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!(
                "GET /private/nix-cache-info HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer {bob}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 "),
        "first response: {response}"
    );

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("the API server did not stop")
        .unwrap()
        .unwrap();
}
