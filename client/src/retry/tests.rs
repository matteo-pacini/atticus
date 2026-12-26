use std::collections::HashSet;

use anyhow::anyhow;
use axum::http::Method;
use clap::Parser;

use super::*;
use crate::api::ApiClient;
use crate::config::ServerConfig;
use crate::testing::{FakeServer, Fault};
use attic::cache::CacheName;

const MISSING_PATHS: &str = "/_api/v1/get-missing-paths";

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn policy(first_wait: Duration) -> RetryPolicy {
    RetryPolicy {
        tries: 5,
        first_wait,
    }
}

#[test]
fn test_wait_doubles_up_to_a_minute() {
    for (first, waits) in [
        (secs(10), [10, 20, 40, 60, 60]),
        (secs(1), [1, 2, 4, 8, 16]),
        // A longer first wait is the limit itself.
        (secs(90), [90, 90, 90, 90, 90]),
    ] {
        for (failed, wait) in (1..).zip(waits.map(secs)) {
            for _ in 0..100 {
                let actual = policy(first).wait_after(failed);
                assert!(
                    actual >= wait && actual <= wait.mul_f64(1.25),
                    "{actual:?} after {failed} tries from {first:?}"
                );
            }
        }
    }
}

#[test]
fn test_wait_is_random_and_never_overflows() {
    let waits: HashSet<_> = (0..100).map(|_| policy(secs(10)).wait_after(1)).collect();
    assert!(waits.len() > 50, "{waits:?}");
    let average = waits.iter().sum::<Duration>() / waits.len() as u32;
    assert!(
        average > secs(10) + Duration::from_millis(500),
        "{average:?}"
    );

    assert_eq!(Duration::MAX, policy(Duration::MAX).wait_after(u32::MAX));
}

/// The error of a request that `fake` answers from its first canned response.
async fn error_from(endpoint: &str) -> Error {
    let config = ServerConfig {
        endpoint: endpoint.to_string(),
        token: None,
    };
    ApiClient::from_server_config(&"demo".parse().unwrap(), config)
        .unwrap()
        .get_missing_paths(&CacheName::new("demo".to_string()).unwrap(), Vec::new())
        .await
        .unwrap_err()
}

async fn status_error(status: u16, body: &str) -> Error {
    let fake = FakeServer::start().await;
    fake.respond(Method::POST, MISSING_PATHS, status, body.to_string());
    error_from(fake.url()).await
}

#[tokio::test]
async fn test_statuses() {
    for status in [401, 403, 408, 429, 499, 500, 501, 502, 503, 504, 520, 599] {
        let error = status_error(status, "text").await;
        assert!(is_temporary(&error), "{error}");
    }
    for status in [304, 400, 404, 405, 409, 410, 413, 422] {
        let error = status_error(status, "text").await;
        assert!(!is_temporary(&error), "{error}");
    }

    // The HTTP status counts, not the code in the body.
    let body = r#"{"code":400,"error":"InternalServerError","message":"boom"}"#;
    let error = status_error(500, body).await;
    assert!(is_temporary(&error), "{error}");
    assert_eq!("InternalServerError: boom", describe(&error));

    let error = status_error(502, "<html>a page</html>").await;
    assert_eq!("HTTP 502 Bad Gateway", describe(&error));
    let error = status_error(499, "").await;
    assert_eq!("HTTP 499", describe(&error));
}

#[tokio::test]
async fn test_transport_errors() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    let error = error_from(&closed).await;
    assert!(is_temporary(&error), "{error:?}");
    assert_eq!("connection refused", describe(&error));

    let fake = FakeServer::start().await;
    fake.fail(Method::POST, MISSING_PATHS, Fault::DropReply);
    let error = error_from(fake.url()).await;
    assert!(is_temporary(&error), "{error:?}");
    assert_eq!(
        "connection closed before message completed",
        describe(&error)
    );

    // A plain HTTP server doesn't answer a TLS handshake with one.
    let fake = FakeServer::start().await;
    let error = error_from(&fake.url().replace("http://", "https://")).await;
    assert!(is_temporary(&error), "{error:?}");

    let fake = FakeServer::start().await;
    fake.fail(Method::POST, MISSING_PATHS, Fault::CutReply(200));
    let error = error_from(fake.url()).await;
    let http: &reqwest::Error = error.downcast_ref().unwrap();
    assert!(http.is_decode(), "{error:?}");
    assert!(is_temporary(&error), "{error:?}");

    // The status of an error counts even if its body can't be read.
    for (status, temporary) in [(413, false), (502, true)] {
        let fake = FakeServer::start().await;
        fake.fail(Method::POST, MISSING_PATHS, Fault::CutReply(status));
        let error = error_from(fake.url()).await;
        let api: &ApiError = error.downcast_ref().unwrap();
        assert_eq!(status, api.status().as_u16());
        assert_eq!(temporary, is_temporary(&error), "{error:?}");
    }
}

#[tokio::test]
async fn test_unusable_replies_and_local_errors() {
    // Cut off without the connection showing it.
    assert!(is_temporary(&status_error(200, "{\"missing").await));

    assert!(!is_temporary(&status_error(200, "<html>").await));
    assert!(!is_temporary(&anyhow!("the path is not valid UTF-8")));
}

#[test]
fn test_settings() {
    #[derive(Parser)]
    struct Flags {
        #[clap(flatten)]
        retry: RetrySettings,
    }
    let parse =
        |args: &[&str]| Flags::try_parse_from([&["push"], args].concat()).map(|flags| flags.retry);
    let values = |flags: &RetrySettings, config: Option<&RetrySettings>| {
        let policy = flags.policy(config);
        (policy.tries, policy.first_wait)
    };

    let none = parse(&[]).unwrap();
    let both = parse(&["--tries", "8", "--retry-wait", "2m"]).unwrap();
    let tries = parse(&["--tries", "1"]).unwrap();

    assert_eq!((5, secs(10)), values(&none, None));
    assert_eq!((8, secs(120)), values(&both, None));
    assert_eq!((8, secs(120)), values(&none, Some(&both)));
    assert_eq!((1, secs(120)), values(&tries, Some(&both)));

    parse(&["--retry-wait", "1s"]).unwrap();
    for args in [
        ["--tries", "0"],
        ["--tries", "many"],
        ["--retry-wait", "999ms"],
        ["--retry-wait", "0s"],
        ["--retry-wait", "20"],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
}

fn gave_up(step: Step, tries: u32, new_uploads: usize) -> GaveUp {
    GaveUp {
        cause: "boom".to_string(),
        tries,
        step,
        new_uploads,
    }
}

#[test]
fn test_stop_rules() {
    // The server doesn't answer: the push stops, for good.
    let mut rules = StopRules::default();
    assert!(rules.gave_up(&gave_up(Step::Question, 5, 0), true));
    rules.uploaded();
    assert!(!rules.gave_up(&gave_up(Step::Upload, 5, 1), true));
    assert!(rules.stopped().is_some());
    assert!(!rules.one_try());

    // Uploads fail: one try each, until something new is uploaded.
    let mut rules = StopRules::default();
    assert!(rules.gave_up(&gave_up(Step::Upload, 5, 0), true));
    assert!(rules.one_try());
    assert!(rules.stopped().is_none());
    // It takes effect once.
    assert!(!rules.gave_up(&gave_up(Step::Upload, 5, 0), true));
    rules.uploaded();
    assert!(!rules.one_try());

    // The server can still go away while uploads fail.
    assert!(rules.gave_up(&gave_up(Step::Upload, 5, 1), true));
    assert!(rules.gave_up(&gave_up(Step::Question, 5, 1), true));
    assert!(rules.stopped().is_some());
}

#[test]
fn test_stop_rules_do_not_apply() {
    for step in [Step::Question, Step::Upload] {
        // Something new was uploaded since the first failure.
        let mut rules = StopRules::default();
        rules.uploaded();
        assert!(!rules.gave_up(&gave_up(step, 5, 0), true));
        // There was only one try.
        assert!(!rules.gave_up(&gave_up(step, 1, 1), true));
        assert!(!rules.one_try() && rules.stopped().is_none());
    }

    // The single-try rule can be left out.
    let mut rules = StopRules::default();
    assert!(!rules.gave_up(&gave_up(Step::Upload, 5, 0), false));
    assert!(!rules.one_try());
}
