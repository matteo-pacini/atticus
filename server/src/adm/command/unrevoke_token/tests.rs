//! Tests for `unrevoke-token`.

use clap::Parser;

use super::*;
use crate::command::tests::{T0, at, migrated_db};
use attic_server::database::revocation::Revocation;

fn parse(args: &[&str]) -> Result<UnrevokeToken, clap::Error> {
    let argv = ["atticusadm", "unrevoke-token"].iter().chain(args);
    Opts::try_parse_from(argv).map(|opts| opts.command.into_unrevoke_token().unwrap())
}

#[test]
fn parses_exactly_one_target() {
    assert_eq!(
        target(&parse(&["--sub", "alice"]).unwrap()),
        RevocationTarget::Subject("alice".to_string())
    );
    assert_eq!(target(&parse(&["--all"]).unwrap()), RevocationTarget::All);
    assert_eq!(
        target(&parse(&["--jti", "0b6f6e4c-full"]).unwrap()),
        RevocationTarget::JwtId("0b6f6e4c-full".to_string())
    );

    assert!(parse(&[]).is_err());
    assert!(parse(&["--dry-run"]).is_err());
    assert!(parse(&["--sub", "alice", "--all"]).is_err());
    assert!(parse(&["--sub", "alice", "--jti", "x"]).is_err());
}

#[tokio::test]
async fn removes_a_revocation_once() {
    let db = migrated_db().await;
    let alice = RevocationTarget::Subject("alice".to_string());
    revocation::revoke(
        &db,
        &Revocation::Subject {
            sub: "alice".to_string(),
            revoked_before: T0,
        },
        None,
        at(T0, 0),
    )
    .await
    .unwrap();

    assert_eq!(
        unrevoke(&db, &alice, false).await.unwrap(),
        (
            "Removed the revocation of subject \"alice\".\n".to_string(),
            true
        )
    );
    assert!(
        revocation::load_snapshot(&db)
            .await
            .unwrap()
            .revocations
            .is_empty()
    );

    assert_eq!(
        unrevoke(&db, &alice, false).await.unwrap(),
        (
            "Nothing to remove: there is no revocation of subject \"alice\".\n".to_string(),
            false
        )
    );
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    let db = migrated_db().await;
    revocation::revoke(
        &db,
        &Revocation::All { revoked_before: T0 },
        None,
        at(T0, 0),
    )
    .await
    .unwrap();
    let before = revocation::load_snapshot(&db).await.unwrap();

    let (output, removed) = unrevoke(&db, &RevocationTarget::All, true).await.unwrap();
    assert!(!removed);
    assert!(
        output.starts_with("Would remove the revocation of all tokens:\nSCOPE"),
        "{output}"
    );
    assert!(
        output.ends_with("Dry run: nothing was written.\n"),
        "{output}"
    );
    assert_eq!(revocation::load_snapshot(&db).await.unwrap(), before);

    assert_eq!(
        unrevoke(&db, &RevocationTarget::JwtId("x".to_string()), true)
            .await
            .unwrap(),
        (
            "Nothing to remove: there is no revocation of the token with jti \"x\".\n".to_string(),
            false
        )
    );
    assert_eq!(revocation::load_snapshot(&db).await.unwrap(), before);
}
