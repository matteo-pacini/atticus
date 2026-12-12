use axum::body::Body;
use axum::http::{Method, StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use clap::Parser;
use clap::error::ErrorKind;
use sea_orm::DatabaseConnection;
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::{Uuid, Version};

use super::{MakeToken, build_token, make, netrc_warning, output};
use crate::Opts;
use crate::command::SchemaError;
use crate::command::tests::{TempDb, sqlite_connection};
use attic::api::v1::upload_path::ATTIC_NAR_INFO;
use attic::netrc::NETRC_TOKEN_LIMIT;
use attic_server::access::{CachePermission, Token};
use attic_server::config::Config;
use attic_server::database::migration::Migrator;
use attic_server::database::registry;
use attic_server::testing::{
    Signing, TEST_DATABASE_ACQUIRE_TIMEOUT, TEST_DATABASE_BUSY_TIMEOUT, TestServer, fake_nar_info,
};

const STORE_PATH_HASH: &str = "3n58xw4373jp0ljirf06d8077j15pc4j";

/// Parses `atticusadm make-token` with `args`.
fn parse(args: &[&str]) -> Result<MakeToken, clap::Error> {
    let opts = Opts::try_parse_from(["atticusadm", "make-token"].iter().chain(args))?;
    let make_token = opts.command.into_make_token().unwrap();
    Ok(make_token)
}

/// Decodes the claims of a signed token without verifying it.
fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// Sends `PUT /_api/v1/upload-path` for a small NAR in `cache`.
async fn upload(server: &TestServer, cache: &str, token: &str) -> StatusCode {
    let nar = b"not a real NAR; the server only hashes it\n".repeat(20);
    let info = serde_json::to_string(&fake_nar_info(cache, &nar, STORE_PATH_HASH)).unwrap();
    let req = TestServer::req(Method::PUT, "/_api/v1/upload-path", Some(token))
        .header(ATTIC_NAR_INFO, info)
        .body(Body::from(nar))
        .unwrap();
    server.router().oneshot(req).await.unwrap().status()
}

/// A configuration for code paths that don't sign.
fn dummy_config() -> attic_server::config::Config {
    toml::from_str(
        r#"
        [database]
        url = "sqlite::memory:"

        [storage]
        type = "local"
        path = "/nonexistent"

        [chunking]
        nar-size-threshold = 0
        min-size = 1024
        avg-size = 4096
        max-size = 16384

        [jwt.signing]
        token-hs256-secret-base64 = "dGVzdC1zZWNyZXQta2V5"
        "#,
    )
    .unwrap()
}

#[test]
fn dump_claims_lists_each_pattern_once() {
    let sub = parse(&[
        "--sub",
        "alice",
        "--validity",
        "30d",
        "--dump-claims",
        "--pull",
        "dev-*",
        "--push",
        "dev-*",
        "--pull",
        "prod",
        "--destroy-cache",
        "x",
    ])
    .unwrap();
    let before = Utc::now().timestamp();
    let claims: Value = serde_json::from_str(&output(&sub, &dummy_config()).unwrap()).unwrap();
    let after = Utc::now().timestamp();

    assert_eq!(claims["sub"], "alice");
    assert_eq!(
        claims["https://jwt.attic.rs/v1"],
        json!({
            "caches": {
                "dev-*": { "r": 1, "w": 1 },
                "prod": { "r": 1 },
                "x": { "cd": 1 },
            }
        })
    );

    let validity = 30 * 86400;
    let exp = claims["exp"].as_i64().unwrap();
    assert!(
        (before + validity..=after + validity).contains(&exp),
        "{exp}"
    );
    for claim in ["iat", "nbf"] {
        let at = claims[claim].as_i64().unwrap();
        assert!((before..=after).contains(&at), "{claim} = {at}");
    }
    for claim in ["iss", "aud"] {
        assert!(claims.get(claim).is_none(), "unexpected {claim}");
    }
}

#[tokio::test]
async fn minted_token_is_accepted_by_the_server() {
    let server = TestServer::new().await;
    server.seed_cache("dev-x", |_| {}).await;
    server.seed_cache("prod", |_| {}).await;

    let sub = parse(&[
        "--sub",
        "alice",
        "--validity",
        "1h",
        "--pull",
        "dev-*",
        "--push",
        "dev-*",
        "--pull",
        "prod",
    ])
    .unwrap();
    let jwt = output(&sub, server.config()).unwrap();

    assert_eq!(upload(&server, "dev-x", &jwt).await, StatusCode::OK);
    assert_eq!(upload(&server, "prod", &jwt).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn minted_token_carries_bound_issuer_and_audiences() {
    let server = TestServer::with_config(
        r#"
        [jwt]
        token-bound-issuer = "https://issuer.test"
        token-bound-audiences = ["aud-a"]
        "#,
    )
    .await;
    server.seed_cache("dev-x", |_| {}).await;

    let sub = parse(&["--sub", "alice", "--validity", "1h", "--push", "dev-*"]).unwrap();
    let jwt = output(&sub, server.config()).unwrap();

    let claims = claims(&jwt);
    assert_eq!(claims["iss"], "https://issuer.test");
    assert_eq!(claims["aud"], json!(["aud-a"]));

    let jwt_config = &server.config().jwt;
    let token = Token::from_jwt(
        &jwt,
        jwt_config.verifier().unwrap(),
        &jwt_config.token_bound_issuer,
        &jwt_config.token_bound_audiences,
    )
    .unwrap();
    assert_eq!(token.sub(), Some("alice"));
    assert_eq!(upload(&server, "dev-x", &jwt).await, StatusCode::OK);
}

#[test]
fn invalid_cache_pattern_is_a_usage_error() {
    let error = parse(&["--sub", "alice", "--validity", "1h", "--pull", "bad name!"])
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
    assert!(error.to_string().contains("bad name!"), "{error}");
}

#[test]
fn overflowing_validity_is_an_error() {
    let sub = parse(&["--sub", "alice", "--validity", "1000000000y"]).unwrap();
    assert!(build_token(&sub).is_err());
    assert!(output(&sub, &dummy_config()).is_err());
}

#[test]
fn tokens_get_a_random_uuid_jti() {
    let args = parse(&["--sub", "alice", "--validity", "1h", "--pull", "prod"]).unwrap();

    let first = build_token(&args).unwrap();
    let second = build_token(&args).unwrap();

    let jti = first.jwt_id().unwrap();
    assert_eq!(
        Uuid::parse_str(jti).unwrap().get_version(),
        Some(Version::Random)
    );
    assert_ne!(Some(jti), second.jwt_id());
}

#[test]
fn dumped_claims_show_the_jti() {
    let args = parse(&["--sub", "alice", "--validity", "1h", "--dump-claims"]).unwrap();
    let token = build_token(&args).unwrap();

    let claims = serde_json::to_value(token.opaque_claims()).unwrap();
    assert_eq!(claims["jti"].as_str(), token.jwt_id());
    assert_eq!(claims["sub"], "alice");
}

/// Loads a config whose database is at `url`, with
/// [`TEST_DATABASE_ACQUIRE_TIMEOUT`].
async fn config(url: &str) -> Config {
    let file = std::env::temp_dir().join(format!(
        "atticusadm-make-token-{}-{}.toml",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::write(
        &file,
        format!(
            r#"
            [database]
            url = "{url}"

            [storage]
            type = "local"
            path = "/var/lib/atticus/storage"

            [chunking]
            nar-size-threshold = 65536
            min-size = 16384
            avg-size = 65536
            max-size = 262144

            [jwt]
            token-bound-issuer = "issuer"
            token-bound-audiences = ["b", "a"]

            [jwt.signing]
            token-hs256-secret-base64 = "dmVyeSBzZWN1cmUgc2VjcmV0"
            "#
        ),
    )
    .unwrap();
    let mut config = attic_server::config::load_config(Some(&file), false)
        .await
        .unwrap();
    std::fs::remove_file(&file).unwrap();
    config.database.acquire_timeout = TEST_DATABASE_ACQUIRE_TIMEOUT;
    config
}

/// A SQLite database migrated up to all but the last `pending` migrations.
async fn database(pending: u32) -> (TempDb, DatabaseConnection) {
    let file = TempDb::new();
    let db = sqlite_connection(&file, TEST_DATABASE_BUSY_TIMEOUT).await;
    let steps = Migrator::migrations().len() as u32 - pending;
    Migrator::up(&db, Some(steps)).await.unwrap();
    (file, db)
}

const MISSING_DB: &str = "sqlite:///nonexistent/atticusadm-test.db";

const ARGS: &[&str] = &[
    "--sub",
    "alice",
    "--validity",
    "1h",
    "--pull",
    "prod",
    "--push",
    "dev-*",
    "--pull",
    "dev-*",
];

fn args_with(extra: &[&str]) -> MakeToken {
    let args: Vec<&str> = ARGS.iter().chain(extra).copied().collect();
    parse(&args).unwrap()
}

#[tokio::test]
async fn records_exactly_one_entry_with_nothing_derived_from_the_token() {
    let (file, db) = database(0).await;
    let config = config(&file.url()).await;
    let verifier = config.jwt.verifier().unwrap();

    let jwt = make(&args_with(&["--note", "ci runner"]), &config)
        .await
        .unwrap();

    let token = Token::from_jwt(&jwt, verifier, &None, &None).unwrap();
    let entries = registry::find(&db, None, None).await.unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(Some(entry.jti.as_str()), token.jwt_id());
    assert_eq!(entry.sub, "alice");
    assert_eq!(
        entry.permissions.0,
        serde_json::json!({ "prod": { "r": 1 }, "dev-*": { "r": 1, "w": 1 } })
    );
    assert_eq!(entry.issuer.as_deref(), Some("issuer"));
    assert_eq!(entry.audiences.0, ["a", "b"]);
    assert_eq!(Some(entry.issued_at as u64), token.issued_at());
    assert_eq!(Some(entry.not_before as u64), token.not_before());
    assert_eq!(Some(entry.expires_at as u64), token.expires_at());
    assert_eq!(entry.note.as_deref(), Some("ci runner"));

    // No column holds the token, its signature, or its encoded claims.
    let stored = format!("{entry:?}");
    for part in std::iter::once(jwt.as_str()).chain(jwt.split('.')) {
        assert!(!stored.contains(part), "{part:?} is stored: {stored}");
    }
}

#[tokio::test]
async fn no_record_writes_nothing_and_needs_no_database() {
    let (file, db) = database(0).await;
    let jwt = make(&args_with(&["--no-record"]), &config(&file.url()).await)
        .await
        .unwrap();
    assert_eq!(jwt.split('.').count(), 3);
    assert!(registry::find(&db, None, None).await.unwrap().is_empty());

    let jwt = make(&args_with(&["--no-record"]), &config(MISSING_DB).await)
        .await
        .unwrap();
    assert_eq!(jwt.split('.').count(), 3);
}

#[tokio::test]
async fn dumped_claims_need_no_database() {
    let claims = make(&args_with(&["--dump-claims"]), &config(MISSING_DB).await)
        .await
        .unwrap();
    assert!(claims.contains(r#""sub":"alice""#), "{claims}");
}

#[tokio::test]
async fn without_a_database_no_token_is_returned() {
    let error = make(&args_with(&[]), &config(MISSING_DB).await)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot record the token (use --no-record to mint it without recording)"
    );
}

#[tokio::test]
async fn with_pending_migrations_no_token_is_returned() {
    let (file, db) = database(2).await;

    let error = make(&args_with(&[]), &config(&file.url()).await)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.root_cause().downcast_ref(),
            Some(SchemaError::PendingMigrations)
        ),
        "{error:?}"
    );
    // The registry table is created by one of the pending migrations.
    assert!(registry::find(&db, None, None).await.is_err());
}

#[test]
fn note_conflicts_with_no_record_and_dump_claims() {
    let parse = |extra: &[&str]| {
        let argv = ["atticusadm", "make-token"].iter().chain(ARGS).chain(extra);
        Opts::try_parse_from(argv).map(|_| ())
    };

    assert!(parse(&["--note", "x"]).is_ok());
    assert!(parse(&["--no-record", "--dump-claims"]).is_ok());
    assert!(parse(&["--note", "x", "--no-record"]).is_err());
    assert!(parse(&["--note", "x", "--dump-claims"]).is_err());
}

/// `make-token` arguments that grant pull on `count` distinct caches.
fn many_patterns(count: usize, extra: &[&str]) -> MakeToken {
    let names: Vec<String> = (0..count).map(|i| format!("cache-number-{i:04}")).collect();
    let mut args = vec!["--sub", "alice", "--validity", "1h"];
    for name in &names {
        args.extend(["--pull", name.as_str()]);
    }
    args.extend(extra);
    parse(&args).unwrap()
}

#[test]
fn long_token_gets_a_netrc_warning() {
    let sub = many_patterns(150, &[]);
    let jwt = output(&sub, &dummy_config()).unwrap();
    assert!(jwt.len() >= NETRC_TOKEN_LIMIT, "{}", jwt.len());
    assert!(!jwt.contains(char::is_whitespace));
    assert_eq!(jwt.split('.').count(), 3);

    let warning = netrc_warning(&sub, &jwt).unwrap();
    assert!(warning.contains("netrc"), "{warning}");
    assert!(
        warning.contains(&format!("{} bytes long", jwt.len())),
        "{warning}"
    );
}

#[test]
fn short_token_or_dumped_claims_get_no_netrc_warning() {
    let sub = many_patterns(1, &[]);
    let jwt = output(&sub, &dummy_config()).unwrap();
    assert_eq!(netrc_warning(&sub, &jwt), None);

    let sub = many_patterns(150, &["--dump-claims"]);
    let claims = output(&sub, &dummy_config()).unwrap();
    assert!(claims.len() >= NETRC_TOKEN_LIMIT, "{}", claims.len());
    assert_eq!(netrc_warning(&sub, &claims), None);
}

/// Returns the permissions that the token minted with `args` grants on `cache`.
fn permission_on(args: &[&str], cache: &str) -> CachePermission {
    let base = ["--sub", "ci", "--validity", "1d"];
    let sub = parse(&[&base[..], args].concat()).unwrap();
    build_token(&sub)
        .unwrap()
        .get_permission_for_cache(&cache.parse().unwrap())
}

/// A flag grants its permission on each cache its pattern matches, even when
/// another flag names a more specific pattern.
#[test]
fn overlapping_patterns_keep_every_grant() {
    let args = ["--pull", "*", "--push", "prod"];
    let prod = permission_on(&args, "prod");
    assert!(prod.pull && prod.push, "{prod:?}");
    let other = permission_on(&args, "other");
    assert!(other.pull && !other.push, "{other:?}");
}

/// Of two nested wildcard patterns, the server applies the first that
/// matches, so the narrower one must come first even when its flag comes
/// later.
#[test]
fn nested_wildcard_patterns_keep_every_grant() {
    for args in [
        ["--pull", "team-*", "--push", "team-a*"],
        ["--push", "team-a*", "--pull", "team-*"],
    ] {
        let narrow = permission_on(&args, "team-abc");
        assert!(narrow.pull && narrow.push, "{args:?}: {narrow:?}");
        let broad = permission_on(&args, "team-b");
        assert!(broad.pull && !broad.push, "{args:?}: {broad:?}");
    }
}

/// A narrower pattern's grants never reach the rest of a broader pattern.
#[test]
fn narrow_grants_do_not_widen_broad_patterns() {
    let args = ["--push", "*", "--pull", "prod", "--destroy-cache", "team-*"];
    let prod = permission_on(&args, "prod");
    assert!(prod.pull && prod.push && !prod.destroy_cache, "{prod:?}");
    let team = permission_on(&args, "team-a");
    assert!(!team.pull && team.push && team.destroy_cache, "{team:?}");
    let other = permission_on(&args, "other");
    assert!(
        !other.pull && other.push && !other.destroy_cache,
        "{other:?}"
    );
}

#[tokio::test]
async fn verify_only_server_cannot_mint() {
    for signing in [Signing::Rs256VerifyOnly, Signing::MlDsa44VerifyOnly] {
        let server = TestServer::builder().signing(signing).build().await;
        let sub = parse(&["--sub", "alice", "--validity", "1h"]).unwrap();
        let errors = [
            output(&sub, server.config()).unwrap_err().to_string(),
            make(&sub, server.config()).await.unwrap_err().to_string(),
        ];
        for error in errors {
            assert!(
                error.contains("verify-only server") && error.contains("no signing key"),
                "{signing:?}: {error}"
            );
        }
    }
}
