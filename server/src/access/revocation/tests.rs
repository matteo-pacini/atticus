//! Tests for the cached revocation list, on a migrated in-memory SQLite
//! database.

use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::{ConnectionTrait, Database};
use sea_orm_migration::MigratorTrait;

use super::*;
use crate::access::{Algorithm, decode_secret_base64};
use crate::database::migration::Migrator;
use crate::database::revocation::{Revocation, RevocationTarget};

async fn migrated_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

fn token(sub: &str) -> Token {
    Token::new(sub.to_string(), &(Utc::now() + ChronoDuration::hours(1)))
}

fn token_with_jti(sub: &str, jti: &str) -> Token {
    let mut token = token(sub);
    token.set_jwt_id(jti.to_string());
    token
}

/// Revokes every token of `sub` issued up to `token`.
async fn revoke_sub(db: &DatabaseConnection, sub: &str, token: &Token) {
    let revocation = Revocation::Subject {
        sub: sub.to_string(),
        revoked_before: token.not_before().unwrap() as i64 + 1,
    };
    revocation::revoke(db, &revocation, None, Utc::now())
        .await
        .unwrap();
}

async fn rename_table(db: &DatabaseConnection, from: &str, to: &str) {
    db.execute_unprepared(&format!("ALTER TABLE {from} RENAME TO {to}"))
        .await
        .unwrap();
}

#[test]
fn never_loaded_is_unverified() {
    let revocations = Revocations::default();
    assert_eq!(
        revocations.check(&token("alice"), Instant::now()),
        TokenStatus::Unverified
    );
}

#[tokio::test]
async fn empty_list_verifies_tokens() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let now = Instant::now();

    revocations.refresh(&db, now).await.unwrap();

    assert_eq!(revocations.check(&token("alice"), now), TokenStatus::Valid);
}

#[tokio::test]
async fn revocation_applies_after_refresh_only() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();

    let alice = token("alice");
    revoke_sub(&db, "alice", &alice).await;
    assert_eq!(revocations.check(&alice, t0), TokenStatus::Valid);

    let t1 = t0 + REFRESH_INTERVAL;
    revocations.refresh(&db, t1).await.unwrap();
    assert_eq!(revocations.check(&alice, t1), TokenStatus::Revoked);
    assert_eq!(revocations.check(&token("bob"), t1), TokenStatus::Valid);
}

#[tokio::test]
async fn unrevoke_applies_after_refresh() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let alice = token("alice");
    revoke_sub(&db, "alice", &alice).await;
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();
    assert_eq!(revocations.check(&alice, t0), TokenStatus::Revoked);

    let target = RevocationTarget::Subject("alice".to_string());
    assert!(revocation::unrevoke(&db, &target).await.unwrap());
    assert_eq!(revocations.check(&alice, t0), TokenStatus::Revoked);

    let t1 = t0 + REFRESH_INTERVAL;
    revocations.refresh(&db, t1).await.unwrap();
    assert_eq!(revocations.check(&alice, t1), TokenStatus::Valid);
}

#[tokio::test]
async fn jti_revocation_spares_other_tokens_of_the_subject() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let revocation = Revocation::JwtId {
        jti: "first".to_string(),
        expires_at: None,
    };
    revocation::revoke(&db, &revocation, None, Utc::now())
        .await
        .unwrap();
    let now = Instant::now();
    revocations.refresh(&db, now).await.unwrap();

    assert_eq!(
        revocations.check(&token_with_jti("alice", "first"), now),
        TokenStatus::Revoked
    );
    assert_eq!(
        revocations.check(&token_with_jti("alice", "second"), now),
        TokenStatus::Valid
    );
}

#[tokio::test]
async fn ml_dsa_44_token_is_checked_by_its_jti() {
    let key = decode_secret_base64(
        Algorithm::MlDsa44,
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    )
    .unwrap();
    let jwt = token_with_jti("alice", "ml-dsa-first")
        .encode(&key, &None, &None)
        .unwrap();
    let token = Token::from_jwt(&jwt, &key.verifying_key(), &None, &None).unwrap();

    let db = migrated_db().await;
    let revocations = Revocations::default();
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();
    assert_eq!(revocations.check(&token, t0), TokenStatus::Valid);

    let revocation = Revocation::JwtId {
        jti: "ml-dsa-first".to_string(),
        expires_at: None,
    };
    revocation::revoke(&db, &revocation, None, Utc::now())
        .await
        .unwrap();
    let t1 = t0 + REFRESH_INTERVAL;
    revocations.refresh(&db, t1).await.unwrap();
    assert_eq!(revocations.check(&token, t1), TokenStatus::Revoked);
}

#[tokio::test]
async fn unchanged_version_skips_reload_until_forced() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();

    // A change that leaves the version alone is seen only by a forced reload.
    let alice = token("alice");
    db.execute_unprepared(&format!(
        "INSERT INTO token_revocation (scope, target, revoked_before, revoked_at) \
         VALUES ('S', 'alice', {}, '2026-12-10T00:00:00Z')",
        alice.not_before().unwrap() + 1
    ))
    .await
    .unwrap();

    let t1 = t0 + FORCED_RELOAD - Duration::from_secs(1);
    revocations.refresh(&db, t1).await.unwrap();
    assert_eq!(revocations.check(&alice, t1), TokenStatus::Valid);

    let t2 = t0 + FORCED_RELOAD;
    revocations.refresh(&db, t2).await.unwrap();
    assert_eq!(revocations.check(&alice, t2), TokenStatus::Revoked);
}

#[tokio::test]
async fn error_keeps_the_last_list_until_stale_then_recovers() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let alice = token("alice");
    revoke_sub(&db, "alice", &alice).await;
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();

    rename_table(&db, "token_revocation_state", "moved_state").await;
    let t1 = t0 + REFRESH_INTERVAL;
    assert!(revocations.refresh(&db, t1).await.is_err());
    assert_eq!(revocations.check(&alice, t1), TokenStatus::Revoked);
    assert_eq!(revocations.check(&token("bob"), t1), TokenStatus::Valid);

    let edge = t0 + MAX_STALENESS;
    assert_eq!(revocations.check(&token("bob"), edge), TokenStatus::Valid);

    let stale = edge + Duration::from_secs(1);
    assert!(revocations.refresh(&db, stale).await.is_err());
    assert_eq!(revocations.check(&alice, stale), TokenStatus::Unverified);
    assert_eq!(
        revocations.check(&token("bob"), stale),
        TokenStatus::Unverified
    );

    rename_table(&db, "moved_state", "token_revocation_state").await;
    revocations.refresh(&db, stale).await.unwrap();
    assert_eq!(revocations.check(&alice, stale), TokenStatus::Revoked);
    assert_eq!(revocations.check(&token("bob"), stale), TokenStatus::Valid);
}

#[tokio::test]
async fn missing_table_is_an_error_and_unverified() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let revocations = Revocations::default();
    let now = Instant::now();

    assert!(revocations.refresh(&db, now).await.is_err());
    assert_eq!(
        revocations.check(&token("alice"), now),
        TokenStatus::Unverified
    );
}

#[tokio::test]
async fn failed_row_read_after_a_version_change_keeps_the_last_list() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();

    let alice = token("alice");
    revoke_sub(&db, "alice", &alice).await;
    rename_table(&db, "token_revocation", "moved_revocation").await;
    let t1 = t0 + REFRESH_INTERVAL;
    assert!(revocations.refresh(&db, t1).await.is_err());
    assert_eq!(revocations.check(&alice, t1), TokenStatus::Valid);
    assert_eq!(
        revocations.check(&alice, t0 + MAX_STALENESS + Duration::from_secs(1)),
        TokenStatus::Unverified
    );

    rename_table(&db, "moved_revocation", "token_revocation").await;
    let t2 = t1 + REFRESH_INTERVAL;
    revocations.refresh(&db, t2).await.unwrap();
    assert_eq!(revocations.check(&alice, t2), TokenStatus::Revoked);
}

#[tokio::test]
async fn failed_forced_reload_keeps_the_last_list() {
    let db = migrated_db().await;
    let revocations = Revocations::default();
    let alice = token("alice");
    revoke_sub(&db, "alice", &alice).await;
    let t0 = Instant::now();
    revocations.refresh(&db, t0).await.unwrap();

    let t1 = t0 + FORCED_RELOAD - REFRESH_INTERVAL;
    revocations.refresh(&db, t1).await.unwrap();

    rename_table(&db, "token_revocation", "moved_revocation").await;
    let t2 = t0 + FORCED_RELOAD;
    assert!(revocations.refresh(&db, t2).await.is_err());
    assert_eq!(revocations.check(&alice, t2), TokenStatus::Revoked);
    assert_eq!(revocations.check(&token("bob"), t2), TokenStatus::Valid);
    assert_eq!(
        revocations.check(&alice, t1 + MAX_STALENESS + Duration::from_secs(1)),
        TokenStatus::Unverified
    );
}
