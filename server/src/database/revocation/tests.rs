//! Tests for the revocation list, on a migrated in-memory SQLite database.

use chrono::{TimeZone, Utc};
use sea_orm::{ActiveValue::Set, Database, DatabaseConnection};
use sea_orm_migration::MigratorTrait;

use super::*;
use crate::database::migration::Migrator;

/// 2026-12-10T12:00:00Z.
const T0: i64 = 1_796_904_000;

async fn migrated_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

fn at(secs: i64, nanos: u32) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, nanos).unwrap()
}

fn subject(sub: &str, revoked_before: i64) -> Revocation {
    Revocation::Subject {
        sub: sub.to_string(),
        revoked_before,
    }
}

fn jwt_id(jti: &str, expires_at: Option<i64>) -> Revocation {
    Revocation::JwtId {
        jti: jti.to_string(),
        expires_at,
    }
}

async fn row(db: &DatabaseConnection, target: &RevocationTarget) -> token_revocation::Model {
    let (scope, target) = target.scope_and_target();
    TokenRevocation::find()
        .filter(token_revocation::Column::Scope.eq(scope))
        .filter(token_revocation::Column::Target.eq(target))
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

#[test]
fn default_cutoff_is_the_next_second() {
    assert_eq!(default_cutoff(at(T0, 0)), T0 + 1);
    assert_eq!(default_cutoff(at(T0, 1)), T0 + 1);
    assert_eq!(default_cutoff(at(T0, 999_999_999)), T0 + 1);
}

#[test]
fn cutoff_before_rounds_up() {
    let now = at(T0, 0);
    assert_eq!(cutoff_before(at(T0 - 60, 0), now).unwrap(), T0 - 60);
    assert_eq!(cutoff_before(at(T0 - 60, 1), now).unwrap(), T0 - 59);
    assert_eq!(
        cutoff_before(at(T0 - 60, 500_000_000), now).unwrap(),
        T0 - 59
    );
}

#[test]
fn cutoff_before_rejects_more_than_one_second_ahead() {
    let now = at(T0, 250_000_000);
    assert_eq!(cutoff_before(at(T0 + 1, 250_000_000), now).unwrap(), T0 + 2);
    assert!(matches!(
        cutoff_before(at(T0 + 1, 250_000_001), now),
        Err(CutoffError::InFuture(_))
    ));
    assert!(matches!(
        cutoff_before(at(T0 + 3600, 0), now),
        Err(CutoffError::InFuture(_))
    ));
}

#[tokio::test]
async fn cutoff_only_rises() {
    let db = migrated_db().await;
    let alice = RevocationTarget::Subject("alice".to_string());

    let stored = revoke(
        &db,
        &subject("alice", T0),
        Some("first".to_string()),
        at(T0, 0),
    )
    .await
    .unwrap();
    assert_eq!(stored, Some(T0));
    let first = row(&db, &alice).await;
    assert_eq!(first.revoked_before, Some(T0));
    assert_eq!(first.expires_at, None);
    assert_eq!(first.reason.as_deref(), Some("first"));

    // A lower cutoff keeps the higher one, and returns it, but records the
    // new write.
    let stored = revoke(&db, &subject("alice", T0 - 10), None, at(T0 + 5, 0))
        .await
        .unwrap();
    assert_eq!(stored, Some(T0));
    let lower = row(&db, &alice).await;
    assert_eq!(lower.id, first.id);
    assert_eq!(lower.revoked_before, Some(T0));
    assert_eq!(lower.revoked_at, at(T0 + 5, 0));
    assert_eq!(lower.reason, None);

    let stored = revoke(&db, &subject("alice", T0 + 10), None, at(T0 + 9, 0))
        .await
        .unwrap();
    assert_eq!(stored, Some(T0 + 10));
    assert_eq!(row(&db, &alice).await.revoked_before, Some(T0 + 10));

    // Other targets are separate rows.
    revoke(&db, &subject("bob", T0 - 100), None, at(T0, 0))
        .await
        .unwrap();
    revoke(
        &db,
        &Revocation::All {
            revoked_before: T0 - 50,
        },
        None,
        at(T0, 0),
    )
    .await
    .unwrap();
    let stored = revoke(
        &db,
        &Revocation::All {
            revoked_before: T0 - 60,
        },
        None,
        at(T0, 0),
    )
    .await
    .unwrap();
    assert_eq!(stored, Some(T0 - 50));
    assert_eq!(
        row(&db, &RevocationTarget::Subject("bob".to_string()))
            .await
            .revoked_before,
        Some(T0 - 100)
    );
    let all = row(&db, &RevocationTarget::All).await;
    assert_eq!(all.target, "");
    assert_eq!(all.revoked_before, Some(T0 - 50));
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 3);
}

#[tokio::test]
async fn jwt_id_revocation_keeps_its_first_expiry() {
    let db = migrated_db().await;
    let target = RevocationTarget::JwtId("jti-1".to_string());

    let stored = revoke(&db, &jwt_id("jti-1", Some(T0 + 3600)), None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(stored, None);
    let first = row(&db, &target).await;
    assert_eq!(first.scope, RevocationScope::JwtId);
    assert_eq!(first.revoked_before, None);
    assert_eq!(first.expires_at, Some(T0 + 3600));

    revoke(
        &db,
        &jwt_id("jti-1", Some(T0 + 7200)),
        Some("again".to_string()),
        at(T0 + 1, 0),
    )
    .await
    .unwrap();
    let again = row(&db, &target).await;
    assert_eq!(again.id, first.id);
    assert_eq!(again.revoked_before, None);
    assert_eq!(again.expires_at, Some(T0 + 3600));
    assert_eq!(again.reason.as_deref(), Some("again"));

    // A subject and a JWT ID with the same value are separate rows.
    revoke(&db, &subject("jti-1", T0), None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 2);
}

#[tokio::test]
async fn unrevoke_deletes_the_row() {
    let db = migrated_db().await;
    revoke(&db, &subject("alice", T0), None, at(T0, 0))
        .await
        .unwrap();
    revoke(&db, &jwt_id("alice", None), None, at(T0, 0))
        .await
        .unwrap();

    let alice = RevocationTarget::Subject("alice".to_string());
    assert!(unrevoke(&db, &alice).await.unwrap());
    assert!(!unrevoke(&db, &alice).await.unwrap());

    let left = TokenRevocation::find().all(&db).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].scope, RevocationScope::JwtId);
}

#[tokio::test]
async fn prune_deletes_only_rows_expired_beyond_the_margin() {
    let db = migrated_db().await;
    let now = T0;
    for (jti, expires_at) in [
        ("long-expired", Some(now - PRUNE_MARGIN_SECS - 1)),
        ("at-margin", Some(now - PRUNE_MARGIN_SECS)),
        ("recently-expired", Some(now - 3600)),
        ("valid", Some(now + 3600)),
        ("kept-forever", None),
    ] {
        revoke(&db, &jwt_id(jti, expires_at), None, at(now, 0))
            .await
            .unwrap();
    }
    revoke(&db, &subject("alice", now), None, at(now, 0))
        .await
        .unwrap();

    assert_eq!(prune_expired(&db, now).await.unwrap(), 1);

    let mut left: Vec<String> = TokenRevocation::find()
        .all(&db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.target)
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            "alice",
            "at-margin",
            "kept-forever",
            "recently-expired",
            "valid"
        ]
    );
}

#[tokio::test]
async fn every_change_bumps_the_version() {
    let db = migrated_db().await;
    assert_eq!(load_version(&db).await.unwrap(), 0);

    revoke(&db, &subject("alice", T0), None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(load_version(&db).await.unwrap(), 1);

    // A write that leaves the cutoff unchanged still counts.
    revoke(&db, &subject("alice", T0 - 1), None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(load_version(&db).await.unwrap(), 2);

    revoke(&db, &jwt_id("jti-1", Some(T0)), None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(load_version(&db).await.unwrap(), 3);

    unrevoke(&db, &RevocationTarget::Subject("alice".to_string()))
        .await
        .unwrap();
    assert_eq!(load_version(&db).await.unwrap(), 4);

    // Pruning bumps the version only when there are expired rows to delete.
    assert_eq!(prune_expired(&db, T0).await.unwrap(), 0);
    assert_eq!(load_version(&db).await.unwrap(), 4);
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 1);
    assert_eq!(
        prune_expired(&db, T0 + PRUNE_MARGIN_SECS + 1)
            .await
            .unwrap(),
        1
    );
    assert_eq!(load_version(&db).await.unwrap(), 5);
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 0);
}

#[tokio::test]
async fn snapshot_holds_the_version_and_every_row() {
    let db = migrated_db().await;
    let empty = load_snapshot(&db).await.unwrap();
    assert_eq!(empty.version, 0);
    assert!(empty.revocations.is_empty());

    revoke(&db, &subject("alice", T0), None, at(T0, 0))
        .await
        .unwrap();
    revoke(&db, &jwt_id("jti-1", Some(T0)), None, at(T0, 0))
        .await
        .unwrap();

    let snapshot = load_snapshot(&db).await.unwrap();
    assert_eq!(snapshot.version, 2);
    let mut revocations = snapshot.revocations;
    revocations.sort_by_key(|r| r.id);
    assert_eq!(
        revocations,
        [
            row(&db, &RevocationTarget::Subject("alice".to_string())).await,
            row(&db, &RevocationTarget::JwtId("jti-1".to_string())).await,
        ]
    );
}

#[tokio::test]
async fn writes_fail_without_the_version_row() {
    let db = migrated_db().await;
    TokenRevocationState::delete_by_id(STATE_ID)
        .exec(&db)
        .await
        .unwrap();

    assert!(
        revoke(&db, &subject("alice", T0), None, at(T0, 0))
            .await
            .is_err()
    );
    assert!(load_version(&db).await.is_err());
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 0);

    // Pruning fails too, and deletes nothing.
    token_revocation::ActiveModel {
        scope: Set(RevocationScope::JwtId),
        target: Set("jti-1".to_string()),
        revoked_before: Set(None),
        expires_at: Set(Some(T0)),
        revoked_at: Set(at(T0, 0)),
        reason: Set(None),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    assert!(
        prune_expired(&db, T0 + PRUNE_MARGIN_SECS + 1)
            .await
            .is_err()
    );
    assert_eq!(TokenRevocation::find().count(&db).await.unwrap(), 1);
}

/// A snapshot holding `rows`, as (scope, target, cutoff).
fn snapshot(rows: &[(RevocationScope, &str, Option<i64>)]) -> Snapshot {
    Snapshot {
        version: 1,
        revocations: rows
            .iter()
            .zip(1..)
            .map(
                |(&(scope, target, revoked_before), id)| token_revocation::Model {
                    id,
                    scope,
                    target: target.to_string(),
                    revoked_before,
                    expires_at: None,
                    revoked_at: at(T0, 0),
                    reason: None,
                },
            )
            .collect(),
    }
}

/// Whether `snapshot` revokes a token of `sub` with `iat = nbf = issued`,
/// checking that its indexed form agrees.
fn revokes(snapshot: &Snapshot, sub: &str, issued: i64) -> bool {
    let claims = (Some(sub), Some("jti-1"), Some(issued), Some(issued));
    let revoked = snapshot.is_revoked(claims.0, claims.1, claims.2, claims.3);
    let indexed = IndexedSnapshot::new(snapshot.clone(), T0);
    assert_eq!(
        indexed.is_revoked(claims.0, claims.1, claims.2, claims.3),
        revoked
    );
    revoked
}

#[test]
fn subject_cutoff_revokes_tokens_issued_before_it() {
    let snapshot = snapshot(&[(RevocationScope::Subject, "alice", Some(T0))]);

    assert!(revokes(&snapshot, "alice", T0 - 1));
    assert!(!revokes(&snapshot, "alice", T0));
    assert!(!revokes(&snapshot, "alice", T0 + 1));
    assert!(!revokes(&snapshot, "bob", T0 - 1));
    assert!(!snapshot.is_revoked(None, None, Some(T0 - 1), Some(T0 - 1)));
}

#[test]
fn all_cutoff_revokes_every_subject() {
    let snapshot = snapshot(&[(RevocationScope::All, "", Some(T0))]);

    assert!(revokes(&snapshot, "alice", T0 - 1));
    assert!(revokes(&snapshot, "bob", T0 - 1));
    assert!(snapshot.is_revoked(None, None, Some(T0 - 1), Some(T0 - 1)));
    assert!(!revokes(&snapshot, "alice", T0));
    assert!(!snapshot.is_revoked(None, None, Some(T0), Some(T0)));
}

#[test]
fn jwt_id_revokes_its_token_whenever_issued() {
    let snapshot = snapshot(&[(RevocationScope::JwtId, "jti-1", None)]);

    for issued in [None, Some(0), Some(T0), Some(i64::MAX)] {
        assert!(snapshot.is_revoked(Some("alice"), Some("jti-1"), issued, issued));
        assert!(snapshot.is_revoked(None, Some("jti-1"), issued, issued));
        assert!(!snapshot.is_revoked(Some("alice"), Some("jti-2"), issued, issued));
        assert!(!snapshot.is_revoked(Some("alice"), None, issued, issued));
    }
}

#[test]
fn tokens_without_time_claims_are_revoked_by_any_applicable_cutoff() {
    let by_sub = snapshot(&[(RevocationScope::Subject, "alice", Some(T0))]);
    assert!(by_sub.is_revoked(Some("alice"), None, None, None));
    assert!(!by_sub.is_revoked(Some("bob"), None, None, None));

    let by_all = snapshot(&[(RevocationScope::All, "", Some(T0))]);
    assert!(by_all.is_revoked(Some("bob"), None, None, None));
    assert!(by_all.is_revoked(None, None, None, None));

    let empty = snapshot(&[]);
    assert!(!empty.is_revoked(Some("alice"), None, None, None));
    assert!(!empty.is_revoked(None, None, None, None));
}

#[test]
fn the_earlier_of_iat_and_nbf_is_the_issue_time() {
    let snapshot = snapshot(&[(RevocationScope::Subject, "alice", Some(T0))]);

    assert!(snapshot.is_revoked(Some("alice"), None, Some(T0 - 1), Some(T0)));
    assert!(snapshot.is_revoked(Some("alice"), None, Some(T0), Some(T0 - 1)));
    assert!(snapshot.is_revoked(Some("alice"), None, Some(T0 - 1), None));
    assert!(snapshot.is_revoked(Some("alice"), None, None, Some(T0 - 1)));
    assert!(!snapshot.is_revoked(Some("alice"), None, Some(T0), None));
    assert!(!snapshot.is_revoked(Some("alice"), None, None, Some(T0)));
}

#[test]
fn each_subject_has_its_own_cutoff() {
    let snapshot = snapshot(&[
        (RevocationScope::Subject, "alice", Some(T0)),
        (RevocationScope::Subject, "bob", Some(T0 + 60)),
        (RevocationScope::All, "", Some(T0 - 60)),
    ]);

    assert!(revokes(&snapshot, "alice", T0 - 1));
    assert!(!revokes(&snapshot, "alice", T0));
    assert!(revokes(&snapshot, "bob", T0 + 59));
    assert!(!revokes(&snapshot, "bob", T0 + 60));
    assert!(revokes(&snapshot, "carol", T0 - 61));
    assert!(!revokes(&snapshot, "carol", T0 - 60));
}

#[test]
fn null_cutoffs_revoke_their_whole_scope() {
    let by_sub = snapshot(&[(RevocationScope::Subject, "alice", None)]);
    assert!(revokes(&by_sub, "alice", T0 + 1_000_000));
    assert!(!revokes(&by_sub, "bob", T0));

    let by_all = snapshot(&[(RevocationScope::All, "", None)]);
    assert!(revokes(&by_all, "bob", T0 + 1_000_000));
}

#[test]
fn revoked_by_prefers_jwt_id_then_subject() {
    let snapshot = snapshot(&[
        (RevocationScope::All, "", Some(T0)),
        (RevocationScope::Subject, "alice", Some(T0)),
        (RevocationScope::JwtId, "jti-1", None),
    ]);
    let scope = |jti| {
        snapshot
            .revoked_by(Some("alice"), jti, Some(T0 - 1), Some(T0 - 1))
            .map(|row| row.scope)
    };

    assert_eq!(scope(Some("jti-1")), Some(RevocationScope::JwtId));
    assert_eq!(scope(Some("jti-2")), Some(RevocationScope::Subject));
    assert_eq!(
        snapshot
            .revoked_by(Some("bob"), None, Some(T0 - 1), Some(T0 - 1))
            .map(|row| row.scope),
        Some(RevocationScope::All)
    );
    assert_eq!(
        snapshot.revoked_by(Some("alice"), Some("jti-2"), Some(T0), Some(T0)),
        None
    );
}

#[test]
fn indexing_drops_jwt_id_revocations_expired_before_now() {
    let mut snapshot = snapshot(&[
        (RevocationScope::JwtId, "expired", None),
        (RevocationScope::JwtId, "expires-now", None),
        (RevocationScope::JwtId, "no-expiry", None),
    ]);
    snapshot.revocations[0].expires_at = Some(T0 - 1);
    snapshot.revocations[1].expires_at = Some(T0);
    let indexed = IndexedSnapshot::new(snapshot.clone(), T0);

    let revoked = |jti| indexed.is_revoked(None, Some(jti), Some(T0), Some(T0));
    assert!(!revoked("expired"));
    assert!(revoked("expires-now"));
    assert!(revoked("no-expiry"));
    assert_eq!(indexed.version(), snapshot.version);
    assert!(snapshot.is_revoked(None, Some("expired"), Some(T0), Some(T0)));
}

#[test]
fn the_later_of_two_cutoffs_for_one_target_applies() {
    for rows in [
        [
            (RevocationScope::Subject, "alice", Some(T0)),
            (RevocationScope::Subject, "alice", Some(T0 + 60)),
        ],
        [
            (RevocationScope::Subject, "alice", Some(T0 + 60)),
            (RevocationScope::Subject, "alice", Some(T0)),
        ],
        [
            (RevocationScope::All, "", Some(T0 + 60)),
            (RevocationScope::All, "", Some(T0)),
        ],
    ] {
        let snapshot = snapshot(&rows);
        assert!(revokes(&snapshot, "alice", T0 + 59));
        assert!(!revokes(&snapshot, "alice", T0 + 60));
    }

    let snapshot = snapshot(&[
        (RevocationScope::Subject, "alice", Some(T0)),
        (RevocationScope::Subject, "alice", None),
    ]);
    assert!(revokes(&snapshot, "alice", T0 + 1_000_000));
}
