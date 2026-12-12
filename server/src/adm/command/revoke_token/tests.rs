//! Tests for `revoke-token`.

use chrono::Duration as ChronoDuration;
use clap::Parser;

use super::*;
use crate::command::tests::{T0, at, migrated_db};
use attic_server::database::revocation::RevocationTarget;
use attic_token::HS256Key;

const SECRET: &[u8] = b"revoke-token test secret";

fn parse(args: &[&str]) -> Result<RevokeToken, clap::Error> {
    let argv = ["atticusadm", "revoke-token"].iter().chain(args);
    Opts::try_parse_from(argv).map(|opts| opts.command.into_revoke_token().unwrap())
}

fn signature_type() -> SignatureType {
    SignatureType::HS256(HS256Key::from_bytes(SECRET))
}

fn mint(sub: &str, exp: DateTime<Utc>, jti: Option<&str>) -> String {
    let mut token = Token::new(sub.to_string(), &exp);
    if let Some(jti) = jti {
        token.set_jwt_id(jti.to_string());
    }
    token.encode(&signature_type(), &None, &None).unwrap()
}

#[test]
fn requires_exactly_one_target() {
    assert!(parse(&["--sub", "alice"]).is_ok());
    assert!(parse(&["--all"]).is_ok());
    assert!(parse(&["--token", "-"]).is_ok());

    assert!(parse(&[]).is_err());
    assert!(parse(&["--reason", "x", "--dry-run"]).is_err());
    assert!(parse(&["--sub", "alice", "--all"]).is_err());
    assert!(parse(&["--all", "--token", "-"]).is_err());
}

#[test]
fn before_takes_rfc3339_and_not_with_token() {
    let args = parse(&["--sub", "alice", "--before", "2026-12-10T13:00:00.5+01:00"]).unwrap();
    assert_eq!(args.before, Some(at(T0, 500_000_000)));

    assert!(parse(&["--sub", "alice", "--before", "2026-12-10 12:00:00"]).is_err());
    assert!(parse(&["--sub", "alice", "--before", "yesterday"]).is_err());
    assert!(parse(&["--token", "-", "--before", "2026-12-10T12:00:00Z"]).is_err());
}

#[test]
fn cutoff_defaults_to_the_next_second() {
    let args = parse(&["--sub", "alice"]).unwrap();
    assert_eq!(
        cutoff_revocation(&args, at(T0, 250_000_000)).unwrap(),
        Revocation::Subject {
            sub: "alice".to_string(),
            revoked_before: T0 + 1,
        }
    );

    let args = parse(&["--all"]).unwrap();
    assert_eq!(
        cutoff_revocation(&args, at(T0, 0)).unwrap(),
        Revocation::All {
            revoked_before: T0 + 1,
        }
    );
}

#[test]
fn before_rounds_up_and_rejects_the_future() {
    let args = parse(&["--sub", "alice", "--before", "2026-12-10T11:00:00.1Z"]).unwrap();
    assert_eq!(
        cutoff_revocation(&args, at(T0, 0)).unwrap(),
        Revocation::Subject {
            sub: "alice".to_string(),
            revoked_before: T0 - 3599,
        }
    );

    let args = parse(&["--all", "--before", "2026-12-10T12:00:01Z"]).unwrap();
    assert_eq!(
        cutoff_revocation(&args, at(T0, 0)).unwrap(),
        Revocation::All {
            revoked_before: T0 + 1,
        }
    );

    let args = parse(&["--all", "--before", "2026-12-10T12:00:02Z"]).unwrap();
    let error = cutoff_revocation(&args, at(T0, 0)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("more than one second in the future"),
        "{error}"
    );
}

#[test]
fn waits_until_the_cutoff_second_has_begun() {
    assert_eq!(
        wait_for_cutoff(T0 + 1, at(T0, 250_000_000)),
        CutoffWait::Sleep(Duration::from_millis(750))
    );
    assert_eq!(wait_for_cutoff(T0 + 1, at(T0 + 1, 0)), CutoffWait::Begun);
    assert_eq!(wait_for_cutoff(T0 + 1, at(T0 + 1, 1)), CutoffWait::Begun);
    assert_eq!(wait_for_cutoff(T0 - 60, at(T0, 0)), CutoffWait::Begun);
    assert_eq!(wait_for_cutoff(i64::MIN, at(T0, 0)), CutoffWait::Begun);
}

#[test]
fn does_not_wait_for_a_cutoff_far_ahead() {
    assert_eq!(
        wait_for_cutoff(T0 + 5, at(T0, 0)),
        CutoffWait::Sleep(Duration::from_secs(5))
    );
    assert_eq!(
        wait_for_cutoff(T0 + 5, at(T0, 0) - ChronoDuration::nanoseconds(1)),
        CutoffWait::TooFar
    );
    assert_eq!(wait_for_cutoff(T0 + 86_400, at(T0, 0)), CutoffWait::TooFar);
    assert_eq!(wait_for_cutoff(i64::MAX, at(T0, 0)), CutoffWait::TooFar);
}

#[test]
fn reads_the_token_from_stdin() {
    assert_eq!(read_jwt("-", "  eyJ.a.b\n".as_bytes()).unwrap(), "eyJ.a.b");
    assert_eq!(
        read_jwt("eyJ.c.d", "ignored".as_bytes()).unwrap(),
        "eyJ.c.d"
    );
    assert!(read_jwt("-", "\n".as_bytes()).is_err());
}

#[test]
fn revokes_a_valid_token_by_its_jti() {
    let exp = Utc::now() + ChronoDuration::hours(1);
    let jwt = mint("alice", exp, Some("0b6f6e4c-1111"));

    assert_eq!(
        token_revocation(&jwt, &signature_type(), &None, &None).unwrap(),
        Some(Revocation::JwtId {
            jti: "0b6f6e4c-1111".to_string(),
            expires_at: Some(exp.timestamp()),
        })
    );
}

#[test]
fn an_expired_token_needs_no_revocation() {
    let jwt = mint(
        "alice",
        Utc::now() - ChronoDuration::hours(1),
        Some("0b6f6e4c-1111"),
    );

    assert_eq!(
        token_revocation(&jwt, &signature_type(), &None, &None).unwrap(),
        None
    );
}

#[test]
fn a_token_without_jti_is_refused_with_the_sub_command() {
    let jwt = mint("it's alice", Utc::now() + ChronoDuration::hours(1), None);

    let error = token_revocation(&jwt, &signature_type(), &None, &None).unwrap_err();
    assert!(
        error
            .to_string()
            .ends_with(r"atticusadm revoke-token --sub 'it'\''s alice'"),
        "{error}"
    );
}

#[test]
fn a_token_for_another_server_is_refused() {
    let jwt = mint("alice", Utc::now() + ChronoDuration::hours(1), Some("x"));
    let other = SignatureType::HS256(HS256Key::from_bytes(b"another secret"));

    let error = token_revocation(&jwt, &other, &None, &None).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("the token is not valid for this server"),
        "{error}"
    );
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    let db = migrated_db().await;
    let alice = Revocation::Subject {
        sub: "alice".to_string(),
        revoked_before: T0 + 1,
    };

    let output = dry_run(&db, &alice, Some("stolen".to_string()), at(T0, 0))
        .await
        .unwrap();
    assert_eq!(
        output,
        "\
Stored revocation:
(none)

After revoke-token:
SCOPE  TARGET  REVOKED BEFORE        EXPIRES AT  REVOKED AT            REASON
sub    alice   2026-12-10T12:00:01Z  -           2026-12-10T12:00:00Z  stolen

Dry run: nothing was written.
"
    );
    assert_eq!(revocation::load_version(&db).await.unwrap(), 0);
    assert!(
        revocation::load_snapshot(&db)
            .await
            .unwrap()
            .revocations
            .is_empty()
    );
}

#[tokio::test]
async fn dry_run_shows_that_a_later_stored_cutoff_wins() {
    let db = migrated_db().await;
    revocation::revoke(
        &db,
        &Revocation::Subject {
            sub: "alice".to_string(),
            revoked_before: T0 + 1,
        },
        Some("first".to_string()),
        at(T0, 0),
    )
    .await
    .unwrap();
    let before = revocation::load_snapshot(&db).await.unwrap();

    let earlier = Revocation::Subject {
        sub: "alice".to_string(),
        revoked_before: T0 - 60,
    };
    let output = dry_run(&db, &earlier, None, at(T0 + 5, 0)).await.unwrap();
    assert_eq!(
        output,
        "\
Stored revocation:
SCOPE  TARGET  REVOKED BEFORE        EXPIRES AT  REVOKED AT            REASON
sub    alice   2026-12-10T12:00:01Z  -           2026-12-10T12:00:00Z  first

After revoke-token:
SCOPE  TARGET  REVOKED BEFORE        EXPIRES AT  REVOKED AT            REASON
sub    alice   2026-12-10T12:00:01Z  -           2026-12-10T12:00:05Z  -

Dry run: nothing was written.
"
    );
    assert_eq!(revocation::load_snapshot(&db).await.unwrap(), before);
}

#[tokio::test]
async fn dry_run_of_a_token_keeps_the_stored_expiry() {
    let db = migrated_db().await;
    let first = Revocation::JwtId {
        jti: "0b6f6e4c".to_string(),
        expires_at: Some(T0 + 60),
    };
    revocation::revoke(&db, &first, None, at(T0, 0))
        .await
        .unwrap();

    let again = Revocation::JwtId {
        jti: "0b6f6e4c".to_string(),
        expires_at: Some(T0 + 3600),
    };
    let output = dry_run(&db, &again, None, at(T0, 0)).await.unwrap();
    assert!(
        output.contains(
            "After revoke-token:\nSCOPE  TARGET    REVOKED BEFORE  EXPIRES AT            REVOKED AT            REASON\n\
            jti    0b6f6e4c  -               2026-12-10T12:01:00Z  2026-12-10T12:00:00Z  -\n"
        ),
        "{output}"
    );
}

#[tokio::test]
async fn revokes_and_reports_the_stored_cutoff() {
    let db = migrated_db().await;
    let now = at(T0, 400_000_000);
    let args = parse(&["--sub", "alice", "--reason", "stolen"]).unwrap();
    let alice = cutoff_revocation(&args, now).unwrap();

    let stored = revocation::revoke(&db, &alice, args.reason.clone(), now)
        .await
        .unwrap();
    assert_eq!(stored, Some(T0 + 1));
    assert_eq!(
        describe_revoked(&alice, stored),
        "Revoked subject \"alice\": tokens issued before 2026-12-10T12:00:01Z are rejected."
    );
    assert_eq!(
        wait_for_cutoff(T0 + 1, now),
        CutoffWait::Sleep(Duration::from_millis(600))
    );

    // Running it again is harmless, and a lower cutoff loses to the stored one.
    let args = parse(&["--sub", "alice", "--before", "2026-12-10T11:00:00Z"]).unwrap();
    let earlier = cutoff_revocation(&args, now).unwrap();
    let stored = revocation::revoke(&db, &earlier, None, now).await.unwrap();
    assert_eq!(stored, Some(T0 + 1));
    assert_eq!(
        describe_revoked(&earlier, stored),
        "Revoked subject \"alice\": tokens issued before 2026-12-10T12:00:01Z are rejected \
        (an existing revocation already had this later cutoff)."
    );

    let rows = revocation::load_snapshot(&db).await.unwrap().revocations;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].revoked_before, Some(T0 + 1));
}

#[tokio::test]
async fn revokes_a_token_until_it_expires() {
    let db = migrated_db().await;
    let token = Revocation::JwtId {
        jti: "0b6f6e4c".to_string(),
        expires_at: Some(T0 + 3600),
    };

    let stored = revocation::revoke(&db, &token, None, at(T0, 0))
        .await
        .unwrap();
    assert_eq!(stored, None);
    assert_eq!(
        describe_revoked(&token, Some(T0 + 3600)),
        "Revoked the token with jti \"0b6f6e4c\": it is rejected until it expires at \
        2026-12-10T13:00:00Z."
    );

    // The stored expiry is the first one, and the message names it.
    let again = Revocation::JwtId {
        jti: "0b6f6e4c".to_string(),
        expires_at: Some(T0 + 7200),
    };
    revocation::revoke(&db, &again, None, at(T0, 0))
        .await
        .unwrap();
    let stored = find_revocation(&db, RevocationScope::JwtId, "0b6f6e4c")
        .await
        .unwrap()
        .unwrap()
        .expires_at;
    assert_eq!(
        describe_revoked(&again, stored),
        "Revoked the token with jti \"0b6f6e4c\": it is rejected until it expires at \
        2026-12-10T13:00:00Z."
    );
    assert_eq!(
        describe_revoked(&again, None),
        "Revoked the token with jti \"0b6f6e4c\": it is rejected until it is unrevoked."
    );
    assert!(
        revocation::unrevoke(&db, &RevocationTarget::JwtId("0b6f6e4c".to_string()))
            .await
            .unwrap()
    );
}

#[test]
fn describes_all_tokens() {
    assert_eq!(
        describe_revoked(&Revocation::All { revoked_before: T0 }, Some(T0)),
        "Revoked all tokens: tokens issued before 2026-12-10T12:00:00Z are rejected."
    );
}
