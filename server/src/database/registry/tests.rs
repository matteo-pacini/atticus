//! Tests for the issued token registry, on a migrated in-memory SQLite
//! database.

use chrono::{TimeZone, Utc};
use sea_orm::{ActiveValue::Set, Database, DatabaseConnection};
use sea_orm_migration::MigratorTrait;

use super::*;
use crate::database::entity::Json;
use crate::database::migration::Migrator;

/// 2026-12-10T12:00:00Z.
const T0: i64 = 1_796_904_000;

async fn migrated_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

/// A token of `sub` with JWT ID `jti`, issued at `T0 + offset` and expiring
/// at `expires_at`.
fn token(jti: &str, sub: &str, offset: i64, expires_at: i64) -> issued_token::ActiveModel {
    issued_token::ActiveModel {
        jti: Set(jti.to_string()),
        sub: Set(sub.to_string()),
        permissions: Set(Json(serde_json::json!({ "prod": { "r": 1 } }))),
        issuer: Set(None),
        audiences: Set(Json(Vec::new())),
        issued_at: Set(T0 + offset),
        not_before: Set(T0 + offset),
        expires_at: Set(expires_at),
        created_at: Set(Utc.timestamp_opt(T0 + offset, 0).unwrap()),
        note: Set(None),
        ..Default::default()
    }
}

fn jtis(tokens: &[issued_token::Model]) -> Vec<&str> {
    tokens.iter().map(|token| token.jti.as_str()).collect()
}

#[test]
fn registry_migration_is_known() {
    assert!(
        Migrator::migrations()
            .iter()
            .any(|migration| migration.name() == REGISTRY_MIGRATION)
    );
}

#[tokio::test]
async fn record_rejects_a_duplicate_jwt_id() {
    let db = migrated_db().await;

    let recorded = record(&db, token("jti-1", "alice", 0, T0 + 60))
        .await
        .unwrap();
    assert_eq!(recorded.jti, "jti-1");
    assert!(
        record(&db, token("jti-1", "bob", 1, T0 + 60))
            .await
            .is_err()
    );
    assert_eq!(jtis(&find(&db, None, None).await.unwrap()), ["jti-1"]);
}

#[tokio::test]
async fn find_filters_by_subject_and_expiry_oldest_first() {
    let db = migrated_db().await;
    for (jti, sub, offset, expires_at) in [
        ("c", "alice", 2, T0 + 60),
        ("a", "alice", 0, T0),
        ("b", "bob", 1, T0 + 60),
    ] {
        record(&db, token(jti, sub, offset, expires_at))
            .await
            .unwrap();
    }

    assert_eq!(jtis(&find(&db, None, None).await.unwrap()), ["a", "b", "c"]);
    assert_eq!(
        jtis(&find(&db, Some("alice"), None).await.unwrap()),
        ["a", "c"]
    );
    // A token expiring at `now` has expired.
    assert_eq!(jtis(&find(&db, None, Some(T0)).await.unwrap()), ["b", "c"]);
    assert_eq!(
        jtis(&find(&db, Some("alice"), Some(T0)).await.unwrap()),
        ["c"]
    );
    assert!(find(&db, Some("carol"), None).await.unwrap().is_empty());
}

#[tokio::test]
async fn find_by_jti_prefix_matches_prefixes_exactly() {
    let db = migrated_db().await;
    let ids = [
        "0b6f4c1e-1111-4222-8333-944455556666",
        "0b6f4c1e-1111-4222-8333-944455557777",
        "0b6f4c1f-0000-4000-8000-000000000000",
        "0b6f4c1e",
    ];
    for (offset, jti) in (0..).zip(ids) {
        record(&db, token(jti, "alice", offset, T0 + 60))
            .await
            .unwrap();
    }

    let found = |prefix| {
        let db = db.clone();
        async move { find_by_jti_prefix(&db, prefix).await.unwrap() }
    };

    assert_eq!(jtis(&found(ids[0]).await), [ids[0]]);
    assert_eq!(
        jtis(&found("0b6f4c1e-1111-4222-8333-94445555").await),
        [ids[0], ids[1]]
    );
    assert_eq!(jtis(&found("0b6f4c1e").await), [ids[3], ids[0], ids[1]]);
    assert_eq!(jtis(&found("0b6f4c1f").await), [ids[2]]);
    assert_eq!(jtis(&found("0b6f4c1").await).len(), 4);
    assert!(found("0B6F4C1E").await.is_empty());
    assert!(found("0b6f4c1e-2").await.is_empty());
    assert!(found("ffffffff").await.is_empty());
}
