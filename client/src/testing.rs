//! A fake HTTP server for client tests.
//!
//! [`FakeServer`] answers every request from a table of canned responses
//! keyed by method and path, records each request in full, and can hold
//! requests open to observe how many the client keeps in flight.
//!
//! For checks against the real protocol, use
//! `attic_server::testing::TestServer::spawn_tcp` instead.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use futures::stream::{self, StreamExt};
use serde::Serialize;
use tokio::sync::watch;

use crate::config::Config;

pub mod child;

/// Writes a client configuration with the single server `demo-server` at
/// `endpoint` (with `token`, if any) as the default to `dir/config.toml`,
/// and loads it from there. Retrying is turned off.
pub fn client_config(dir: &Path, endpoint: &str, token: Option<&str>) -> Config {
    let mut toml = format!(
        "default-server = \"demo-server\"\n\n[servers.demo-server]\nendpoint = \"{endpoint}\"\n"
    );
    if let Some(token) = token {
        toml += &format!("token = \"{token}\"\n");
    }
    toml += "\n[push]\ntries = 1\n";

    let path = dir.join("config.toml");
    std::fs::write(&path, toml).unwrap();
    Config::from_path(path).unwrap()
}

/// A request received by a [`FakeServer`].
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// The request method.
    pub method: Method,

    /// The request path, without the query string.
    pub path: String,

    /// The query string, if any.
    pub query: Option<String>,

    /// All request headers.
    pub headers: HeaderMap,

    /// The full request body.
    pub body: Bytes,
}

/// How a [`FakeServer`] breaks a connection instead of answering.
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Closes it without reading the request body, which is recorded empty.
    DropRequest,

    /// Reads the whole request, then closes it without an answer.
    DropReply,

    /// Closes it after the start of an answer with this status.
    CutReply(u16),
}

#[derive(Debug, Clone)]
enum Canned {
    Response {
        status: StatusCode,
        content_type: Option<&'static str>,
        body: Bytes,
    },
    Fault(Fault),
}

type Route = (Method, String);

/// The requests that block before they are answered.
#[derive(Debug, Clone)]
enum Hold {
    None,
    All,
    Route(Route),
}

impl Hold {
    fn holds(&self, route: &Route) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Route(held) => held == route,
        }
    }
}

#[derive(Debug)]
struct FakeState {
    /// Responses per route, served front to back; the last one repeats.
    routes: Mutex<HashMap<Route, VecDeque<Canned>>>,
    requests: Mutex<Vec<RecordedRequest>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    hold: watch::Sender<Hold>,
}

/// A fake HTTP server on 127.0.0.1 with an OS-assigned port.
///
/// It stops when the test's runtime shuts down.
#[derive(Debug)]
pub struct FakeServer {
    url: String,
    state: Arc<FakeState>,
}

impl FakeServer {
    /// Starts a server with no canned responses. Unknown routes get
    /// `404` with the body `no canned response`.
    pub async fn start() -> Self {
        let state = Arc::new(FakeState {
            routes: Mutex::new(HashMap::new()),
            requests: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            hold: watch::Sender::new(Hold::None),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind 127.0.0.1:0");
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let router = Router::new().fallback(handle).with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });

        Self { url, state }
    }

    /// Returns the base URL, with a trailing slash.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Appends a canned response for `method` and `path` (no query string).
    ///
    /// Responses for a route are served in the order they were added; the
    /// last one is repeated for all further requests.
    pub fn respond(&self, method: Method, path: &str, status: u16, body: impl Into<Bytes>) {
        self.push(method, path, status, None, body.into());
    }

    /// Like [`Self::respond`], with `body` serialized as JSON and
    /// `Content-Type: application/json`.
    pub fn respond_json(&self, method: Method, path: &str, status: u16, body: &impl Serialize) {
        let body = serde_json::to_vec(body).expect("failed to serialize canned body");
        self.push(
            method,
            path,
            status,
            Some("application/json"),
            Bytes::from(body),
        );
    }

    /// Appends a broken connection to the responses for `method` and `path`.
    pub fn fail(&self, method: Method, path: &str, fault: Fault) {
        self.push_canned(method, path, Canned::Fault(fault));
    }

    /// Returns every request received so far, in arrival order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests.lock().unwrap().clone()
    }

    /// Makes new and waiting requests block before they are answered, until
    /// [`Self::release`]. Requests are recorded on arrival.
    pub fn hold(&self) {
        self.state.hold.send_replace(Hold::All);
    }

    /// Like [`Self::hold`], for the requests of one route only.
    pub fn hold_route(&self, method: Method, path: &str) {
        let route = (method, path.to_string());
        self.state.hold.send_replace(Hold::Route(route));
    }

    /// Lets held requests complete.
    pub fn release(&self) {
        self.state.hold.send_replace(Hold::None);
    }

    /// Returns the number of requests currently being handled.
    pub fn in_flight(&self) -> usize {
        self.state.in_flight.load(Ordering::SeqCst)
    }

    /// Returns the highest number of requests that were handled at once.
    pub fn max_in_flight(&self) -> usize {
        self.state.max_in_flight.load(Ordering::SeqCst)
    }

    /// Waits until exactly `n` requests are in flight.
    ///
    /// Panics after 5 seconds.
    pub async fn wait_in_flight(&self, n: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.in_flight() != n {
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {n} requests in flight (have {})",
                    self.in_flight()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn push(
        &self,
        method: Method,
        path: &str,
        status: u16,
        content_type: Option<&'static str>,
        body: Bytes,
    ) {
        let status = StatusCode::from_u16(status).expect("invalid status code");
        self.push_canned(
            method,
            path,
            Canned::Response {
                status,
                content_type,
                body,
            },
        );
    }

    fn push_canned(&self, method: Method, path: &str, canned: Canned) {
        self.state
            .routes
            .lock()
            .unwrap()
            .entry((method, path.to_string()))
            .or_default()
            .push_back(canned);
    }
}

async fn handle(State(state): State<Arc<FakeState>>, req: Request) -> Response {
    let in_flight = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    state.max_in_flight.fetch_max(in_flight, Ordering::SeqCst);
    // A guard, so that requests the client abandons are counted out too.
    let _in_flight = InFlight(&state.in_flight);

    let (parts, body) = req.into_parts();
    let key = (parts.method.clone(), parts.uri.path().to_string());
    let drop_request = matches!(
        state
            .routes
            .lock()
            .unwrap()
            .get(&key)
            .and_then(|queue| queue.front()),
        Some(Canned::Fault(Fault::DropRequest))
    );
    let body = if drop_request {
        Bytes::new()
    } else {
        axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap_or_default()
    };
    state.requests.lock().unwrap().push(RecordedRequest {
        method: parts.method,
        path: parts.uri.path().to_string(),
        query: parts.uri.query().map(str::to_string),
        headers: parts.headers,
        body,
    });

    let mut hold = state.hold.subscribe();
    let _ = hold.wait_for(|hold| !hold.holds(&key)).await;

    let canned = {
        let mut routes = state.routes.lock().unwrap();
        routes.get_mut(&key).and_then(|queue| {
            if queue.len() > 1 {
                queue.pop_front()
            } else {
                queue.front().cloned()
            }
        })
    };

    let mut builder = Response::builder();
    match canned {
        Some(Canned::Response {
            status,
            content_type,
            body,
        }) => {
            builder = builder.status(status);
            if let Some(content_type) = content_type {
                builder = builder.header("Content-Type", content_type);
            }
            builder.body(Body::from(body)).unwrap()
        }
        // Unwinding ends the task that serves the connection, which closes it.
        // Unlike `panic!`, this prints nothing.
        Some(Canned::Fault(Fault::DropRequest | Fault::DropReply)) => {
            std::panic::resume_unwind(Box::new("dropped connection"))
        }
        Some(Canned::Fault(Fault::CutReply(status))) => {
            let start = stream::once(async { Ok(Bytes::from_static(b"{")) });
            let end = stream::once(async {
                // Lets hyper send the start first.
                tokio::task::yield_now().await;
                Err(std::io::Error::other("cut reply"))
            });
            builder
                .status(status)
                .body(Body::from_stream(start.chain(end)))
                .unwrap()
        }
        None => builder
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("no canned response"))
            .unwrap(),
    }
}

struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub mod store;

mod tests;
