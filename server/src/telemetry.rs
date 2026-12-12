//! OpenTelemetry trace export.
//!
//! With the `otel` feature, atticusd exports its spans over OTLP/HTTP
//! (`http/protobuf`). Export is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` or
//! `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set and non-empty, and
//! `OTEL_SDK_DISABLED=true` turns it off. Everything else comes from the
//! standard `OTEL_*` environment variables, read by the OpenTelemetry SDK.
//!
//! Only spans at `info` or above are exported, and none from the HTTP, TLS,
//! database, AWS, Google Cloud or tokio libraries. This filter is independent
//! of `RUST_LOG`.

use std::time::Duration;

use axum::extract::MatchedPath;
use axum::http::{Request, Response};
use tower_http::trace::{DefaultOnResponse, OnResponse};
use tracing::Span;

#[cfg(feature = "otel")]
pub use otel::{Telemetry, TelemetryError};

#[cfg(not(feature = "otel"))]
pub use disabled::Telemetry;

#[cfg(all(test, feature = "otel"))]
mod tests;

/// The target of the request span, as in tower-http's `DefaultMakeSpan`.
const REQUEST_SPAN_TARGET: &str = "tower_http::trace::make_span";

/// Makes the span of an HTTP request.
///
/// Its OpenTelemetry name is the method and the matched route template, e.g.
/// `GET /{cache}/nar/{path}`, so that span names stay bounded. It records no
/// header, query string or body: they can carry bearer tokens.
///
/// Its target is [`REQUEST_SPAN_TARGET`], the target of tower-http's default
/// span, so that `RUST_LOG` directives that selected that span still do.
pub(crate) fn request_span<B>(request: &Request<B>) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);

    tracing::info_span!(
        target: REQUEST_SPAN_TARGET,
        "request",
        method = %request.method(),
        uri = %request.uri().path(),
        version = ?request.version(),
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        otel.kind = "server",
        otel.name = %match route {
            Some(route) => format!("{} {route}", request.method()),
            None => request.method().to_string(),
        },
    )
}

/// Records the response status on the request span, then logs the response
/// as tower-http does by default.
pub(crate) fn on_response<B>(response: &Response<B>, latency: Duration, span: &Span) {
    // An i64, not a u16: tracing-opentelemetry exports unsigned integers as strings.
    span.record(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    DefaultOnResponse::default().on_response(response, latency, span);
}

#[cfg(not(feature = "otel"))]
mod disabled {
    use std::convert::Infallible;

    use tracing_subscriber::layer::Identity;

    /// Trace export, which this build leaves out: it never exists.
    pub enum Telemetry {}

    impl Telemetry {
        /// Returns `None`: this build cannot export traces.
        pub fn from_env() -> Result<Option<Self>, Infallible> {
            Ok(None)
        }

        /// Returns a layer that does nothing.
        pub fn layer(&self) -> Identity {
            match *self {}
        }
    }
}

#[cfg(feature = "otel")]
mod otel {
    use std::env;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use displaydoc::Display;
    use opentelemetry::KeyValue;
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_http::hyper::HyperClient;
    use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
    use opentelemetry_otlp::{
        ExporterBuildError, Protocol, SpanExporter, WithExportConfig, WithHttpConfig,
    };
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tokio::runtime::{Handle, RuntimeFlavor};
    use tracing::Subscriber;
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::Layer;
    use tracing_subscriber::filter::Targets;
    use tracing_subscriber::registry::LookupSpan;

    /// The service name used unless the environment sets one.
    pub(super) const SERVICE_NAME: &str = "atticusd";

    /// Target prefixes whose spans and events are never exported.
    const QUIET_TARGETS: &[&str] = &[
        "aws",
        "google_cloud",
        "h2",
        "hyper",
        "opentelemetry",
        "reqwest",
        "rustls",
        "sea_orm",
        "sqlx",
        "tokio",
        "tower",
    ];

    /// The OTLP request timeout when the environment sets none, as in the
    /// OTLP exporter specification.
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

    /// An error that keeps trace export from starting.
    #[derive(Debug, Display)]
    pub enum TelemetryError {
        /// {0} is "{1}", but atticusd only exports "http/protobuf"
        UnsupportedProtocol(&'static str, String),

        /// Failed to set up TLS for the OTLP exporter: {0}
        Tls(rustls::Error),

        /// Failed to build the OTLP exporter: {0}
        Exporter(ExporterBuildError),
    }

    impl std::error::Error for TelemetryError {}

    /// What the `OTEL_*` environment asks of atticusd itself.
    ///
    /// The SDK and the OTLP exporter read the other variables (endpoint,
    /// headers, compression, batching, resource) themselves.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Settings {
        /// The timeout of one OTLP request.
        pub(super) timeout: Duration,

        /// The service name to set, or `None` if the environment sets one.
        pub(super) service_name: Option<&'static str>,
    }

    impl Settings {
        /// Reads the settings through `var`, which returns the value of an
        /// environment variable.
        ///
        /// Returns `None` if trace export is off. As in the OTLP exporter, an
        /// empty variable counts as unset, and values are not trimmed.
        pub(super) fn from_lookup(
            var: impl Fn(&str) -> Option<String>,
        ) -> Result<Option<Self>, TelemetryError> {
            let non_empty = |key: &str| var(key).filter(|value| !value.is_empty());

            if var("OTEL_SDK_DISABLED").is_some_and(|value| value.eq_ignore_ascii_case("true")) {
                return Ok(None);
            }
            if non_empty("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_none()
                && non_empty("OTEL_EXPORTER_OTLP_ENDPOINT").is_none()
            {
                return Ok(None);
            }

            for key in [
                "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
                "OTEL_EXPORTER_OTLP_PROTOCOL",
            ] {
                if let Some(protocol) = non_empty(key) {
                    if protocol != "http/protobuf" {
                        return Err(TelemetryError::UnsupportedProtocol(key, protocol));
                    }
                    break;
                }
            }

            // Each variable in turn, as the exporter resolves its own deadline.
            let millis = |key: &str| non_empty(key).and_then(|value| value.parse().ok());
            let timeout = millis("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT")
                .or_else(|| millis("OTEL_EXPORTER_OTLP_TIMEOUT"))
                .map_or(DEFAULT_TIMEOUT, Duration::from_millis);

            let service_name_set = non_empty("OTEL_SERVICE_NAME").is_some()
                || var("OTEL_RESOURCE_ATTRIBUTES").is_some_and(|attributes| {
                    attributes
                        .split(',')
                        .filter_map(|attribute| attribute.split_once('='))
                        .any(|(key, value)| {
                            key.trim() == "service.name" && !value.trim().is_empty()
                        })
                });

            Ok(Some(Self {
                timeout,
                service_name: (!service_name_set).then_some(SERVICE_NAME),
            }))
        }
    }

    /// Trace export to an OTLP collector.
    ///
    /// Spans are exported in batches from a thread of the OpenTelemetry SDK.
    /// Dropping the value flushes the last batch and stops export. Keep it
    /// for as long as spans should be exported, and drop it inside a
    /// multi-thread tokio runtime or outside any runtime: on a current-thread
    /// runtime the flush cannot run and gives up after five seconds.
    pub struct Telemetry {
        provider: SdkTracerProvider,
    }

    impl Telemetry {
        /// Starts trace export if the `OTEL_*` environment asks for it.
        ///
        /// Returns `None` if export is off. Must be called inside a tokio
        /// runtime, which then sends every OTLP request.
        pub fn from_env() -> Result<Option<Self>, TelemetryError> {
            let Some(settings) = Settings::from_lookup(|key| env::var(key).ok())? else {
                return Ok(None);
            };

            let exporter = SpanExporter::builder()
                .with_http()
                .with_protocol(Protocol::HttpBinary)
                .with_http_client(http_client(settings.timeout, report_to_stderr)?)
                .build()
                .map_err(TelemetryError::Exporter)?;

            Ok(Some(Self::new(exporter, settings.service_name)))
        }

        /// Exports through `exporter` in batches, setting the service name to
        /// `service_name` if it is given.
        pub(super) fn new(exporter: SpanExporter, service_name: Option<&'static str>) -> Self {
            let mut resource = Resource::builder()
                .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")));
            if let Some(service_name) = service_name {
                resource = resource.with_service_name(service_name);
            }

            let provider = SdkTracerProvider::builder()
                .with_resource(resource.build())
                .with_batch_exporter(exporter)
                .build();

            Self { provider }
        }

        /// Returns the layer that sends spans to the collector.
        pub fn layer<S>(&self) -> impl Layer<S> + use<S>
        where
            S: Subscriber + for<'a> LookupSpan<'a>,
        {
            layer(&self.provider)
        }
    }

    impl Drop for Telemetry {
        fn drop(&mut self) {
            // `shutdown` blocks this thread until the SDK's batch thread has
            // exported, and the export itself runs on the tokio runtime (see
            // `OnRuntime`). On a runtime worker, hand its other tasks to a
            // new worker first, so that the export can still be scheduled.
            let shutdown = || self.provider.shutdown();
            let result = match Handle::try_current().map(|handle| handle.runtime_flavor()) {
                Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(shutdown),
                _ => shutdown(),
            };

            if let Err(e) = result {
                eprintln!("Failed to export the last traces: {e}");
            }
        }
    }

    /// Returns a layer that sends the spans that pass the export filter to
    /// `provider`.
    pub(super) fn layer<S>(provider: &SdkTracerProvider) -> impl Layer<S> + use<S>
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        // The request span's target is more specific than `tower`, so it
        // wins over that entry of `QUIET_TARGETS`.
        let filter = Targets::new()
            .with_default(LevelFilter::INFO)
            .with_targets(
                QUIET_TARGETS
                    .iter()
                    .map(|target| (*target, LevelFilter::OFF)),
            )
            .with_target(super::REQUEST_SPAN_TARGET, LevelFilter::INFO);

        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer(SERVICE_NAME))
            .with_filter(filter)
    }

    /// Prints a line on stderr, which the default log filter does not hide.
    fn report_to_stderr(line: &str) {
        eprintln!("{line}");
    }

    /// Returns the HTTP client of the OTLP exporter, which sends each request
    /// on the current tokio runtime.
    ///
    /// TLS uses rustls with aws-lc-rs and the platform's root certificates,
    /// as the S3 client does. `report` gets a line when the root certificates
    /// fail to load, when exports start failing and when they recover. No
    /// line holds the endpoint or a header.
    pub(super) fn http_client(
        timeout: Duration,
        report: fn(&str),
    ) -> Result<impl HttpClient, TelemetryError> {
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            report(&format!(
                "Warning: Some root certificates for OTLP trace export failed to load: {:?}",
                native.errors
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            report("Warning: No root certificates found: OTLP trace export over HTTPS will fail");
        }

        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(TelemetryError::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();

        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();

        Ok(OnRuntime::new(
            HyperClient::new(connector, timeout, None),
            report,
        ))
    }

    /// An HTTP client that sends each request on a tokio runtime, and reports
    /// when exports start failing and when they recover.
    ///
    /// The SDK's batch span processor exports from its own thread, which has
    /// no tokio runtime, while hyper needs one.
    #[derive(Debug)]
    pub(super) struct OnRuntime<C> {
        /// The client that sends the requests.
        client: Arc<C>,

        /// The runtime the requests run on.
        runtime: Handle,

        /// Whether the last export failed.
        failing: AtomicBool,

        /// Where to report a change between failing and working exports.
        report: fn(&str),
    }

    impl<C> OnRuntime<C> {
        /// Sends the requests of `client` on the current tokio runtime.
        pub(super) fn new(client: C, report: fn(&str)) -> Self {
            Self {
                client: Arc::new(client),
                runtime: Handle::current(),
                failing: AtomicBool::new(false),
                report,
            }
        }

        /// Reports a failed export, unless the last one failed too.
        fn failed(&self, reason: &str) {
            if !self.failing.swap(true, Ordering::Relaxed) {
                (self.report)(&format!(
                    "OTLP trace export failed: {reason}; further failures are not reported until an export succeeds"
                ));
            }
        }
    }

    #[async_trait::async_trait]
    impl<C> HttpClient for OnRuntime<C>
    where
        C: HttpClient + 'static,
    {
        async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
            let client = self.client.clone();
            let result = self
                .runtime
                .spawn(async move { client.send_bytes(request).await })
                .await
                .map_err(HttpError::from)
                .and_then(|result| result);

            match &result {
                Ok(response) if response.status().is_success() => {
                    if self.failing.swap(false, Ordering::Relaxed) {
                        (self.report)("OTLP trace export recovered");
                    }
                }
                Ok(response) => self.failed(&format!("HTTP status {}", response.status())),
                Err(e) => {
                    // The sources say why, e.g. "client error (Connect)" is
                    // caused by "tcp connect error", caused by the OS error.
                    // None of them holds the request URI.
                    let mut reason = e.to_string();
                    let mut source = e.source();
                    while let Some(cause) = source {
                        reason.push_str(&format!(": {cause}"));
                        source = cause.source();
                    }
                    self.failed(&reason);
                }
            }

            result
        }
    }
}
