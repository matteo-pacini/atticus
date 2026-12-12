use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::routing::post;
use opentelemetry::Value;
use opentelemetry_http::HttpClient;
use opentelemetry_http::hyper::HyperClient;
use opentelemetry_otlp::{Protocol, SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use super::otel::{
    OnRuntime, SERVICE_NAME, Settings, Telemetry, TelemetryError, http_client, layer,
};
use crate::testing::TestServer;

/// Returns a provider that exports synchronously into the returned exporter.
fn in_memory() -> (SdkTracerProvider, InMemorySpanExporter) {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    (provider, exporter)
}

fn attribute<'a>(span: &'a SpanData, key: &str) -> Option<&'a Value> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| &kv.value)
}

fn settings(vars: &[(&str, &str)]) -> Result<Option<Settings>, TelemetryError> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Settings::from_lookup(|key| vars.get(key).cloned())
}

const ENDPOINT: (&str, &str) = ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318");

#[test]
fn spans_reach_the_exporter_with_their_fields() {
    let (provider, exporter) = in_memory();
    let subscriber = tracing_subscriber::registry().with(layer(&provider));

    tracing::subscriber::with_default(subscriber, || {
        let _span = tracing::info_span!("upload_path", cache = "demo").entered();
    });

    let spans = exporter.get_finished_spans().unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].name, "upload_path");
    assert_eq!(attribute(&spans[0], "cache"), Some(&Value::from("demo")));
    assert_eq!(spans[0].instrumentation_scope.name(), SERVICE_NAME);
}

/// The export filter is independent of the fmt layer's `RUST_LOG` filter.
#[test]
fn the_filter_keeps_info_spans_and_drops_noise() {
    let (provider, exporter) = in_memory();
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::sink)
        .with_filter(EnvFilter::new("error"));
    let subscriber = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(layer(&provider));

    tracing::subscriber::with_default(subscriber, || {
        let _kept = tracing::info_span!("get_nar").entered();
        let _hyper = tracing::info_span!(target: "hyper_util::client", "connect").entered();
        let _sqlx = tracing::info_span!(target: "sqlx::query", "query").entered();
        let _aws = tracing::info_span!(target: "aws_smithy_runtime", "invoke").entered();
        let _debug = tracing::debug_span!("chunk").entered();
    });

    let names: Vec<_> = exporter
        .get_finished_spans()
        .unwrap()
        .into_iter()
        .map(|span| span.name)
        .collect();
    assert_eq!(names, ["get_nar"]);
}

/// Drives the real router: the request span is named after the route
/// template, carries the status, and records no credentials.
#[tokio::test]
async fn the_request_span_is_named_after_the_route() {
    let server = TestServer::new().await;
    server.create_cache("demo", false).await;
    let token = server.token("demo", |p| p.pull = true);

    // While at most one dispatcher is alive, tracing-core computes a new
    // callsite's interest from the registering thread's default dispatcher
    // only, and caches it for every thread (`Dispatchers::rebuilder` in
    // tracing-core's callsite.rs). Sibling tests drive the same router
    // callsites with no subscriber, so they could cache "never" for the
    // request span. A second live dispatcher makes tracing-core ask each
    // live dispatcher instead.
    let _second_dispatcher = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

    let (provider, exporter) = in_memory();
    let subscriber = tracing_subscriber::registry().with(layer(&provider));
    let guard = tracing::subscriber::set_default(subscriber);
    let res = server
        .get("/demo/nix-cache-info?secret=query", Some(&token))
        .await;
    let fallback = server.get("/a/b/c/d", None).await;
    drop(guard);
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(fallback.status(), StatusCode::NOT_FOUND);
    // The request span ends with the response body.
    drop((res, fallback));

    // sqlx-sqlite hands each command a clone of the current span (here the
    // handler span) for its worker thread, which drops it only after
    // replying. A child span keeps its parent open, so the request span can
    // close, and be exported, after the response is gone.
    crate::testing::eventually("the request span to be exported", || async {
        exporter
            .get_finished_spans()
            .unwrap()
            .iter()
            .any(|span| span.name == "GET /{cache}/nix-cache-info")
    })
    .await;
    let spans = exporter.get_finished_spans().unwrap();
    let request = spans
        .iter()
        .find(|span| span.name == "GET /{cache}/nix-cache-info")
        .unwrap_or_else(|| panic!("no request span in {spans:#?}"));
    assert_eq!(
        attribute(request, "http.route"),
        Some(&Value::from("/{cache}/nix-cache-info"))
    );
    assert_eq!(
        attribute(request, "http.response.status_code"),
        Some(&Value::I64(200))
    );
    assert_eq!(
        attribute(request, "uri"),
        Some(&Value::from("/demo/nix-cache-info"))
    );

    let handler = spans
        .iter()
        .find(|span| span.name == "get_nix_cache_info")
        .expect("no handler span");
    assert_eq!(handler.parent_span_id, request.span_context.span_id());

    assert!(
        spans.iter().any(|span| span.name == "GET"
            && attribute(span, "http.response.status_code") == Some(&Value::I64(404))),
        "an unmatched request is named after its method only: {spans:#?}"
    );

    let dump = format!("{spans:?}");
    assert!(!dump.contains(&token), "the bearer token was exported");
    assert!(
        !dump.contains("secret=query"),
        "the query string was exported"
    );
}

#[test]
fn export_is_off_without_an_endpoint() {
    assert_eq!(settings(&[]).unwrap(), None);
    assert_eq!(
        settings(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "")]).unwrap(),
        None
    );
}

/// As in the OTLP exporter, only an empty value counts as unset.
#[test]
fn only_empty_variables_count_as_unset() {
    assert!(
        settings(&[("OTEL_EXPORTER_OTLP_ENDPOINT", " ")])
            .unwrap()
            .is_some()
    );
    assert!(
        settings(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")])
            .unwrap()
            .is_some()
    );
    assert!(
        settings(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_PROTOCOL", "")])
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        settings(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_PROTOCOL", " http/protobuf")]),
        Err(TelemetryError::UnsupportedProtocol(..))
    ));
}

#[test]
fn an_endpoint_turns_export_on() {
    let expected = Some(Settings {
        timeout: Duration::from_secs(10),
        service_name: Some("atticusd"),
    });
    assert_eq!(settings(&[ENDPOINT]).unwrap(), expected);
    assert_eq!(
        settings(&[(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://collector:4318/v1/traces"
        )])
        .unwrap(),
        expected
    );
}

#[test]
fn sdk_disabled_wins_over_an_endpoint() {
    assert_eq!(
        settings(&[ENDPOINT, ("OTEL_SDK_DISABLED", "TRUE")]).unwrap(),
        None
    );
    assert!(
        settings(&[ENDPOINT, ("OTEL_SDK_DISABLED", "false")])
            .unwrap()
            .is_some()
    );
}

#[test]
fn only_http_protobuf_is_accepted() {
    for key in [
        "OTEL_EXPORTER_OTLP_PROTOCOL",
        "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    ] {
        assert!(
            settings(&[ENDPOINT, (key, "http/protobuf")])
                .unwrap()
                .is_some()
        );
        for protocol in ["grpc", "http/json"] {
            let error = settings(&[ENDPOINT, (key, protocol)]).unwrap_err();
            assert!(
                matches!(&error, TelemetryError::UnsupportedProtocol(k, p) if *k == key && p == protocol),
                "{error}"
            );
        }
    }

    // The traces variable overrides the general one.
    assert!(
        settings(&[
            ENDPOINT,
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf"),
        ])
        .unwrap()
        .is_some()
    );
}

#[test]
fn the_timeout_comes_from_the_environment() {
    let timeout = |vars: &[(&str, &str)]| settings(vars).unwrap().unwrap().timeout;

    assert_eq!(
        timeout(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_TIMEOUT", "2500")]),
        Duration::from_millis(2500)
    );
    assert_eq!(
        timeout(&[
            ENDPOINT,
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "2500"),
            ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "700"),
        ]),
        Duration::from_millis(700)
    );
    assert_eq!(
        timeout(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_TIMEOUT", "soon")]),
        Duration::from_secs(10)
    );
    // An unparsable traces timeout falls back to the general one, as in the
    // exporter, which uses the same value as its retry deadline.
    assert_eq!(
        timeout(&[
            ENDPOINT,
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "2500"),
            ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "soon"),
        ]),
        Duration::from_millis(2500)
    );
    assert_eq!(
        timeout(&[ENDPOINT, ("OTEL_EXPORTER_OTLP_TIMEOUT", " 2500")]),
        Duration::from_secs(10)
    );
}

#[test]
fn the_environment_can_override_the_service_name() {
    let service_name = |vars: &[(&str, &str)]| settings(vars).unwrap().unwrap().service_name;

    assert_eq!(service_name(&[ENDPOINT]), Some("atticusd"));
    assert_eq!(
        service_name(&[ENDPOINT, ("OTEL_SERVICE_NAME", "cache")]),
        None
    );
    assert_eq!(
        service_name(&[
            ENDPOINT,
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "deployment.environment=prod, service.name=cache"
            )
        ]),
        None
    );
    assert_eq!(
        service_name(&[
            ENDPOINT,
            ("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=prod")
        ]),
        Some("atticusd")
    );
}

/// Serves a fake collector on 127.0.0.1. Returns the traces endpoint and a
/// receiver of the content type of each export it accepts.
async fn fake_collector() -> (String, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/traces",
        post(move |headers: HeaderMap, body: Bytes| async move {
            assert!(!body.is_empty());
            let content_type = headers[CONTENT_TYPE].to_str().unwrap().to_owned();
            tx.send(content_type).unwrap();
            StatusCode::OK
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}/v1/traces"), rx)
}

/// Exports one span through the hyper client to a fake collector.
async fn export_one_span(endpoint: String) -> Telemetry {
    let exporter = SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_http_client(http_client(Duration::from_secs(5), |_| {}).unwrap())
        .with_endpoint(endpoint)
        .build()
        .unwrap();
    let telemetry = Telemetry::new(exporter, Some(SERVICE_NAME));

    let subscriber = tracing_subscriber::registry().with(telemetry.layer());
    tracing::subscriber::with_default(subscriber, || {
        let _span = tracing::info_span!("upload_path").entered();
    });
    telemetry
}

/// As in `main`, the export is dropped in the runtime's `block_on`, with a
/// single worker left to send the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn dropping_the_export_flushes_it_over_http() {
    let (endpoint, mut exports) = fake_collector().await;

    drop(export_one_span(endpoint).await);

    assert_eq!(exports.try_recv().unwrap(), "application/x-protobuf");
}

/// Dropped on the only worker, the export must not starve the runtime that
/// sends its last batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn dropping_the_export_on_a_worker_flushes_it() {
    let (endpoint, mut exports) = fake_collector().await;

    tokio::spawn(async move { drop(export_one_span(endpoint).await) })
        .await
        .unwrap();

    assert_eq!(exports.try_recv().unwrap(), "application/x-protobuf");
}

/// The lines reported by `failure_reports_are_rate_limited`.
static REPORTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Exports that fail are reported once until one succeeds again, with no URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn failure_reports_are_rate_limited() {
    let status = Arc::new(AtomicU16::new(401));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(|State(status): State<Arc<AtomicU16>>| async move {
                StatusCode::from_u16(status.load(Ordering::Relaxed)).unwrap()
            }),
        )
        .with_state(status.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let client = OnRuntime::new(
        HyperClient::with_default_connector(Duration::from_secs(5), None),
        |line| REPORTS.lock().unwrap().push(line.to_owned()),
    );
    let export = || async {
        let request = Request::post(format!("http://{addr}/v1/traces"))
            .body(Bytes::from_static(b"spans"))
            .unwrap();
        let _ = client.send_bytes(request).await;
    };
    let reports = || std::mem::take(&mut *REPORTS.lock().unwrap());

    export().await;
    export().await;
    assert_eq!(
        reports(),
        [
            "OTLP trace export failed: HTTP status 401 Unauthorized; further failures are not reported until an export succeeds"
        ]
    );

    status.store(200, Ordering::Relaxed);
    export().await;
    export().await;
    assert_eq!(reports(), ["OTLP trace export recovered"]);

    server.abort();
    let _ = server.await;
    export().await;
    export().await;
    let reports = reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(
        reports[0].starts_with("OTLP trace export failed: client error"),
        "{reports:?}"
    );
    assert!(!reports[0].contains(&addr.to_string()), "{reports:?}");
}

/// Names the test that a re-executed child of this test binary runs.
const CHILD_ENV: &str = "ATTICUS_TEST_OTEL_CHILD";

/// Runs in a re-executed copy of the test binary with a controlled
/// environment; does nothing in a normal test run.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn child_exports_through_the_environment() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }

    let telemetry = Telemetry::from_env()
        .unwrap()
        .expect("the environment turns export on");
    let subscriber = tracing_subscriber::registry().with(telemetry.layer());
    tracing::subscriber::with_default(subscriber, || {
        let _span = tracing::info_span!("upload_path").entered();
    });
    drop(telemetry);
}

/// `Telemetry::from_env` takes the endpoint and the headers from the
/// standard variables, and sends to `<endpoint>/v1/traces`.
#[tokio::test(flavor = "multi_thread")]
async fn the_environment_configures_the_exporter() {
    let (tx, mut requests) = mpsc::unbounded_channel();
    let app = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap| {
        let header = headers
            .get("x-test")
            .map(|value| value.to_str().unwrap().to_owned());
        tx.send((method.to_string(), uri.path().to_owned(), header))
            .unwrap();
        async { StatusCode::OK }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let test = "telemetry::tests::child_exports_through_the_environment";
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, test);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("OTEL_") {
            child.env_remove(key);
        }
    }
    child
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{addr}"))
        .env("OTEL_EXPORTER_OTLP_HEADERS", "x-test=1");

    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .unwrap()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {}\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "child did not run the test:\n{stdout}"
    );

    assert_eq!(
        requests
            .try_recv()
            .expect("the collector received no export"),
        (
            "POST".to_owned(),
            "/v1/traces".to_owned(),
            Some("1".to_owned())
        )
    );
}
