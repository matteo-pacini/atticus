//! Tests for `list-revocations`.

use super::*;
use crate::command::tests::{T0, at, migrated_db};
use attic_server::database::revocation::Revocation;

#[tokio::test]
async fn lists_nothing() {
    let db = migrated_db().await;
    assert_eq!(list(&db).await.unwrap(), "No revocations.\n");
}

#[tokio::test]
async fn lists_rows_sorted_by_scope_and_target() {
    let db = migrated_db().await;
    let now = at(T0, 0);
    for (revocation, reason) in [
        (
            Revocation::JwtId {
                jti: "0b6f6e4c".to_string(),
                expires_at: Some(T0 + 3600),
            },
            None,
        ),
        (
            Revocation::Subject {
                sub: "bob".to_string(),
                revoked_before: T0 + 1,
            },
            Some("left the team".to_string()),
        ),
        (
            Revocation::Subject {
                sub: "alice".to_string(),
                revoked_before: T0 - 60,
            },
            None,
        ),
        (
            Revocation::All {
                revoked_before: T0 - 3600,
            },
            Some("key rotation".to_string()),
        ),
    ] {
        revocation::revoke(&db, &revocation, reason, now)
            .await
            .unwrap();
    }

    assert_eq!(
        list(&db).await.unwrap(),
        "\
SCOPE  TARGET    REVOKED BEFORE        EXPIRES AT            REVOKED AT            REASON
all              2026-12-10T11:00:00Z  -                     2026-12-10T12:00:00Z  key rotation
sub    alice     2026-12-10T11:59:00Z  -                     2026-12-10T12:00:00Z  -
sub    bob       2026-12-10T12:00:01Z  -                     2026-12-10T12:00:00Z  left the team
jti    0b6f6e4c  -                     2026-12-10T13:00:00Z  2026-12-10T12:00:00Z  -
"
    );
}

#[test]
fn formats_out_of_range_times_as_numbers() {
    assert_eq!(format_time(T0), "2026-12-10T12:00:00Z");
    assert_eq!(format_time(i64::MAX), i64::MAX.to_string());
}
