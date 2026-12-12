//! Tests for `list-tokens`.

use chrono::TimeZone;
use sea_orm::ActiveValue::Set;

use super::*;
use crate::command::tests::{T0, at, migrated_db};
use attic_server::database::entity::Json;
use attic_server::database::entity::issued_token;
use attic_server::database::revocation::Revocation;

/// Records a token of `sub` issued at `issued` and expiring at `expires_at`.
async fn record(db: &DatabaseConnection, jti: &str, sub: &str, issued: i64, expires_at: i64) {
    registry::record(
        db,
        issued_token::ActiveModel {
            jti: Set(jti.to_string()),
            sub: Set(sub.to_string()),
            permissions: Set(Json(
                json!({ "dev-*": { "r": 1, "w": 1 }, "prod": { "r": 1 } }),
            )),
            issuer: Set(None),
            audiences: Set(Json(Vec::new())),
            issued_at: Set(issued),
            not_before: Set(issued),
            expires_at: Set(expires_at),
            created_at: Set(Utc.timestamp_opt(issued, 0).unwrap()),
            note: Set((sub == "alice").then(|| "laptop".to_string())),
            ..Default::default()
        },
    )
    .await
    .unwrap();
}

/// A database with a token of each status at `T0 + 10`:
///
/// - `a1`: alice's, issued before her cutoff at `T0 + 1`, so revoked;
/// - `a2`: alice's, issued at the cutoff, so active;
/// - `b1`: bob's, expired at `T0 + 10`;
/// - `c1`: carol's, revoked by its JWT ID.
async fn seeded_db() -> DatabaseConnection {
    let db = migrated_db().await;
    let year = 365 * 86_400;
    record(&db, "a1", "alice", T0 - 86_400, T0 + year).await;
    record(&db, "a2", "alice", T0 + 1, T0 + year).await;
    record(&db, "b1", "bob", T0 - 2 * 86_400, T0 + 10).await;
    record(&db, "c1", "carol", T0 - 3 * 86_400, T0 + year).await;

    let now = at(T0, 0);
    let revocations = [
        Revocation::Subject {
            sub: "alice".to_string(),
            revoked_before: T0 + 1,
        },
        Revocation::JwtId {
            jti: "c1".to_string(),
            expires_at: Some(T0 + year),
        },
    ];
    for revocation in &revocations {
        revocation::revoke(&db, revocation, None, now)
            .await
            .unwrap();
    }
    db
}

fn statuses(tokens: &[Listed]) -> Vec<(&str, &str)> {
    tokens
        .iter()
        .map(|listed| (listed.token.jti.as_str(), status_name(&listed.status)))
        .collect()
}

#[tokio::test]
async fn statuses_follow_the_revocation_rule() {
    let db = seeded_db().await;
    let now = T0 + 10;

    let all = list(&db, None, StatusFilter::All, now).await.unwrap();
    assert_eq!(
        statuses(&all),
        [
            ("c1", "revoked"),
            ("b1", "expired"),
            ("a1", "revoked"),
            ("a2", "active"),
        ]
    );
    let via: Vec<String> = all
        .iter()
        .filter_map(|listed| match &listed.status {
            Status::Revoked(revocation) => Some(revoked_via(revocation)),
            _ => None,
        })
        .collect();
    assert_eq!(via, ["jti", "sub<2026-12-10T12:00:01Z"]);

    let filtered = |sub, filter| {
        let db = db.clone();
        async move { list(&db, sub, filter, now).await.unwrap() }
    };
    assert_eq!(
        statuses(&filtered(None, StatusFilter::Active).await),
        [("a2", "active")]
    );
    assert_eq!(
        statuses(&filtered(None, StatusFilter::Expired).await),
        [("b1", "expired")]
    );
    assert_eq!(
        statuses(&filtered(None, StatusFilter::Revoked).await),
        [("c1", "revoked"), ("a1", "revoked")]
    );
    assert_eq!(
        statuses(&filtered(Some("alice"), StatusFilter::All).await),
        [("a1", "revoked"), ("a2", "active")]
    );
    assert!(filtered(Some("bob"), StatusFilter::Active).await.is_empty());
}

#[tokio::test]
async fn a_revoked_token_stays_revoked_after_it_expires() {
    let db = seeded_db().await;
    let later = T0 + 2 * 365 * 86_400;

    let all = list(&db, None, StatusFilter::All, later).await.unwrap();
    assert_eq!(
        statuses(&all),
        [
            ("c1", "revoked"),
            ("b1", "expired"),
            ("a1", "revoked"),
            ("a2", "expired"),
        ]
    );
}

#[tokio::test]
async fn an_all_token_cutoff_revokes_every_earlier_token() {
    let db = seeded_db().await;
    revocation::revoke(
        &db,
        &Revocation::All {
            revoked_before: T0 + 2,
        },
        None,
        at(T0, 0),
    )
    .await
    .unwrap();

    let all = list(&db, None, StatusFilter::All, T0 + 10).await.unwrap();
    assert!(
        all.iter()
            .all(|listed| matches!(listed.status, Status::Revoked(_)))
    );
    // The more specific revocation is named.
    assert_eq!(revoked_via(revoked(&all, "a2")), "all<2026-12-10T12:00:02Z");
    assert_eq!(revoked_via(revoked(&all, "a1")), "sub<2026-12-10T12:00:01Z");
    assert_eq!(revoked_via(revoked(&all, "c1")), "jti");
}

fn revoked<'a>(tokens: &'a [Listed], jti: &str) -> &'a TokenRevocationModel {
    match &tokens
        .iter()
        .find(|listed| listed.token.jti == jti)
        .unwrap()
        .status
    {
        Status::Revoked(revocation) => revocation,
        status => panic!("{jti} is {status:?}"),
    }
}

#[tokio::test]
async fn formats_a_table() {
    let db = seeded_db().await;
    let tokens = list(&db, Some("alice"), StatusFilter::All, T0 + 10)
        .await
        .unwrap();

    assert_eq!(
        format_table(&tokens, StatusFilter::All),
        "\
JTI  SUB    STATUS   VIA                       NOT BEFORE            EXPIRES AT            PERMISSIONS       NOTE
a1   alice  revoked  sub<2026-12-10T12:00:01Z  2026-12-09T12:00:00Z  2027-12-10T12:00:00Z  dev-*:r,w prod:r  laptop
a2   alice  active   -                         2026-12-10T12:00:01Z  2027-12-10T12:00:00Z  dev-*:r,w prod:r  laptop
2 tokens shown (status: all).
"
    );
    assert_eq!(
        format_table(&[], StatusFilter::Active),
        "No tokens (status: active).\n"
    );
}

#[tokio::test]
async fn formats_valid_json() {
    let db = seeded_db().await;
    let tokens = list(&db, None, StatusFilter::All, T0 + 10).await.unwrap();

    let parsed: Value = serde_json::from_str(&format_json(&tokens).unwrap()).unwrap();
    let parsed = parsed.as_array().unwrap();
    assert_eq!(parsed.len(), 4);
    assert_eq!(
        parsed[2],
        json!({
            "jti": "a1",
            "sub": "alice",
            "status": "revoked",
            "revoked_via": { "scope": "sub", "revoked_before": T0 + 1 },
            "issued_at": T0 - 86_400,
            "not_before": T0 - 86_400,
            "expires_at": T0 + 365 * 86_400,
            "created_at": "2026-12-09T12:00:00Z",
            "permissions": { "dev-*": { "r": 1, "w": 1 }, "prod": { "r": 1 } },
            "issuer": null,
            "audiences": [],
            "note": "laptop",
        })
    );
    assert_eq!(parsed[1]["revoked_via"], Value::Null);
    assert_eq!(
        parsed[0]["revoked_via"],
        json!({ "scope": "jti", "revoked_before": null })
    );

    assert_eq!(format_json(&[]).unwrap(), "[]");
}

#[test]
fn summarizes_permissions_with_claim_letters() {
    assert_eq!(
        summarize_permissions(&json!({
            "dev-*": { "cd": 1, "w": 1, "r": 1, "cc": 1, "d": 1, "cq": 1, "cr": 1 },
            "prod": { "r": 1, "x": 1, "w": 0 },
            "empty": {},
        })),
        "dev-*:r,w,d,cc,cr,cq,cd empty:- prod:r,x"
    );
    assert_eq!(summarize_permissions(&json!({})), "-");
}

#[tokio::test]
async fn the_note_names_when_the_registry_was_created() {
    let db = migrated_db().await;
    seaql_migrations::Entity::update_many()
        .col_expr(
            seaql_migrations::Column::AppliedAt,
            sea_orm::sea_query::Expr::value(T0),
        )
        .exec(&db)
        .await
        .unwrap();

    assert_eq!(
        unlisted_note(&db).await.unwrap(),
        "Not listed: tokens minted before 2026-12-10T12:00:00Z or with --no-record, the root \
        token printed when the server first started, and tokens from other issuers. Subject \
        and all-token revocations still apply to them."
    );
}
