use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use bytes::Bytes;
use const_format::formatcp;
use displaydoc::Display;
use futures::{
    future,
    stream::{self, StreamExt, TryStream, TryStreamExt},
};
use reqwest::{
    Body, Certificate, Client as HttpClient, Response, StatusCode, Url,
    header::{AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT},
};
use serde::Deserialize;

use crate::cache::ServerName;
use crate::config::ServerConfig;
use crate::version::ATTIC_DISTRIBUTOR;
use attic::api::v1::cache_config::{CacheConfig, CreateCacheRequest, ListCachesResponse};
use attic::api::v1::get_missing_paths::{GetMissingPathsRequest, GetMissingPathsResponse};
use attic::api::v1::upload_path::{
    ATTIC_NAR_INFO, ATTIC_NAR_INFO_PREAMBLE_SIZE, UploadPathNarInfo, UploadPathResult,
};
use attic::cache::CacheName;
use attic::nix_store::StorePathHash;
use attic::pin::PinName;

#[cfg(test)]
mod tests;

/// The User-Agent string of Atticus.
const ATTIC_USER_AGENT: &str =
    formatcp!("Atticus/{} ({})", env!("CARGO_PKG_NAME"), ATTIC_DISTRIBUTOR);

/// The size threshold to send the upload info as part of the PUT body.
const NAR_INFO_PREAMBLE_THRESHOLD: usize = 4 * 1024; // 4 KiB

/// How long connecting to the server may take, name lookup and TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The Atticus API client.
#[derive(Debug, Clone)]
pub struct ApiClient {
    /// Base endpoint of the server.
    endpoint: Url,

    /// An initialized HTTP client.
    client: HttpClient,
}

/// An API error.
#[derive(Debug, Display)]
pub enum ApiError {
    /// {1}
    Structured(StatusCode, StructuredApiError),

    /// HTTP {0}: {1}
    Unstructured(StatusCode, String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct StructuredApiError {
    code: u16,
    error: String,
    message: String,
}

impl ApiClient {
    /// Creates a client for the server `name`, configured by `config`.
    ///
    /// An invalid endpoint or token is an error that names the server; it
    /// never includes the token.
    pub fn from_server_config(name: &ServerName, config: ServerConfig) -> Result<Self> {
        let build = || -> Result<Self> {
            Ok(Self {
                client: build_http_client(config.token()?.as_deref())?,
                endpoint: parse_endpoint(&config.endpoint)?,
            })
        };
        build().with_context(|| format!("Invalid configuration for server \"{}\"", name.as_str()))
    }

    /// Sets the API endpoint of this client.
    pub fn set_endpoint(&mut self, endpoint: &str) -> Result<()> {
        self.endpoint = parse_endpoint(endpoint)?;
        Ok(())
    }

    /// Returns the caches visible to the caller.
    pub async fn list_caches(&self) -> Result<ListCachesResponse> {
        let endpoint = self.endpoint.join("_api/v1/cache-config")?;
        let res = self.client.get(endpoint).send().await?;

        if res.status().is_success() {
            let response = res.json().await?;
            Ok(response)
        } else {
            let api_error = ApiError::from_response(res).await;
            match api_error {
                // Servers without this route answer it with their generic NotFound.
                ApiError::Structured(_, e) if e.error == "NotFound" => Err(anyhow!(
                    "The server does not support listing caches; it may be older than this client"
                )),
                _ => Err(api_error.into()),
            }
        }
    }

    /// Returns the configuration of a cache.
    pub async fn get_cache_config(&self, cache: &CacheName) -> Result<CacheConfig> {
        let endpoint = self
            .endpoint
            .join("_api/v1/cache-config/")?
            .join(cache.as_str())?;

        let res = self.client.get(endpoint).send().await?;

        if res.status().is_success() {
            let cache_config = res.json().await?;
            Ok(cache_config)
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Creates a cache.
    pub async fn create_cache(&self, cache: &CacheName, request: CreateCacheRequest) -> Result<()> {
        let endpoint = self
            .endpoint
            .join("_api/v1/cache-config/")?
            .join(cache.as_str())?;

        let res = self.client.post(endpoint).json(&request).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Configures a cache.
    pub async fn configure_cache(&self, cache: &CacheName, config: &CacheConfig) -> Result<()> {
        let endpoint = self
            .endpoint
            .join("_api/v1/cache-config/")?
            .join(cache.as_str())?;

        let res = self.client.patch(endpoint).json(&config).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Destroys a cache.
    pub async fn destroy_cache(&self, cache: &CacheName) -> Result<()> {
        let endpoint = self
            .endpoint
            .join("_api/v1/cache-config/")?
            .join(cache.as_str())?;

        let res = self.client.delete(endpoint).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Returns paths missing from a cache.
    pub async fn get_missing_paths(
        &self,
        cache: &CacheName,
        store_path_hashes: Vec<StorePathHash>,
    ) -> Result<GetMissingPathsResponse> {
        let endpoint = self.endpoint.join("_api/v1/get-missing-paths")?;
        let payload = GetMissingPathsRequest {
            cache: cache.to_owned(),
            store_path_hashes,
        };

        let res = self.client.post(endpoint).json(&payload).send().await?;

        if res.status().is_success() {
            let cache_config = res.json().await?;
            Ok(cache_config)
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Uploads a path.
    pub async fn upload_path<S>(
        &self,
        nar_info: &UploadPathNarInfo,
        stream: S,
        force_preamble: bool,
    ) -> Result<Option<UploadPathResult>>
    where
        S: TryStream<Ok = Bytes> + Send + Sync + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>> + Send + Sync,
    {
        let endpoint = self.endpoint.join("_api/v1/upload-path")?;
        let upload_info_json = serde_json::to_string(nar_info)?;

        let mut req = self.client.put(endpoint);

        if force_preamble || upload_info_json.len() >= NAR_INFO_PREAMBLE_THRESHOLD {
            let preamble = Bytes::from(upload_info_json);
            let preamble_len = preamble.len();
            let preamble_stream = stream::once(future::ok(preamble));

            let chained = preamble_stream.chain(stream.into_stream());
            req = req
                .header(ATTIC_NAR_INFO_PREAMBLE_SIZE, preamble_len)
                .body(Body::wrap_stream(chained));
        } else {
            req = req
                .header(ATTIC_NAR_INFO, HeaderValue::from_str(&upload_info_json)?)
                .body(Body::wrap_stream(stream));
        }

        let res = req.send().await?;

        if res.status().is_success() {
            match res.json().await {
                Ok(r) => Ok(Some(r)),
                Err(_) => Ok(None),
            }
        } else {
            let api_error = ApiError::from_response(res).await;
            Err(api_error.into())
        }
    }

    /// Returns the URL of the pins of a cache, or of one pin.
    fn pin_endpoint(&self, cache: &CacheName, pin: Option<&PinName>) -> Result<Url> {
        let path = match pin {
            Some(pin) => format!("_api/v1/pins/{cache}/{pin}"),
            None => format!("_api/v1/pins/{cache}"),
        };
        Ok(self.endpoint.join(&path)?)
    }

    /// Returns the pins of a cache, as a map from name to store path.
    pub async fn list_pins(&self, cache: &CacheName) -> Result<BTreeMap<PinName, String>> {
        let endpoint = self.pin_endpoint(cache, None)?;

        let res = self.client.get(endpoint).send().await?;

        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(pin_api_error(res).await)
        }
    }

    /// Pins a full store path under a name, replacing the pin's old path.
    pub async fn create_pin(
        &self,
        cache: &CacheName,
        pin: &PinName,
        store_path: &str,
    ) -> Result<()> {
        let endpoint = self.pin_endpoint(cache, Some(pin))?;

        let res = self.client.put(endpoint).json(store_path).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            Err(pin_api_error(res).await)
        }
    }

    /// Removes a pin. Removing a pin that does not exist succeeds.
    pub async fn delete_pin(&self, cache: &CacheName, pin: &PinName) -> Result<()> {
        let endpoint = self.pin_endpoint(cache, Some(pin))?;

        let res = self.client.delete(endpoint).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            Err(pin_api_error(res).await)
        }
    }
}

/// Converts an error response from a pin endpoint into an error.
///
/// A server without pins answers these endpoints like any unknown URL.
async fn pin_api_error(res: Response) -> anyhow::Error {
    let api_error = ApiError::from_response(res).await;
    if api_error.is_unknown_url() {
        anyhow!("The server does not support pins: {api_error}")
    } else {
        api_error.into()
    }
}

impl StdError for ApiError {}

impl ApiError {
    /// Reads an error response. A body that can't be read counts as empty, so
    /// that the status is never lost.
    async fn from_response(response: Response) -> Self {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        match serde_json::from_str(&text) {
            Ok(s) => Self::Structured(status, s),
            Err(_) => Self::Unstructured(status, text),
        }
    }

    /// Returns the HTTP status of the response.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Structured(status, _) | Self::Unstructured(status, _) => *status,
        }
    }

    /// Returns whether the server does not know the requested URL.
    fn is_unknown_url(&self) -> bool {
        matches!(self, Self::Structured(_, e) if e.code == 404 && e.error == "NotFound")
    }
}

impl fmt::Display for StructuredApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error, self.message)
    }
}

/// Parses the base endpoint of the API, making its path end with `/`.
///
/// [`Url::join`] replaces the last path segment of a base that doesn't end
/// with `/`, so `https://host/prefix` would send requests to
/// `https://host/_api/…` instead of `https://host/prefix/_api/…`.
pub(crate) fn parse_endpoint(endpoint: &str) -> Result<Url> {
    let mut url = Url::parse(endpoint)?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

fn build_http_client(token: Option<&str>) -> Result<HttpClient> {
    let mut headers = HeaderMap::new();

    headers.insert(USER_AGENT, HeaderValue::from_str(ATTIC_USER_AGENT).unwrap());

    if let Some(token) = token {
        let mut auth_header = HeaderValue::from_str(&format!("bearer {}", token)).map_err(|_| {
            anyhow!(
                "The token contains a character that is not allowed in an HTTP header, such as a line break"
            )
        })?;
        auth_header.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_header);
    }

    let mut builder = HttpClient::builder()
        .default_headers(headers)
        .connect_timeout(CONNECT_TIMEOUT);

    // reqwest defaults to a 30-second TCP_USER_TIMEOUT, which kills an
    // upload whenever the server stops reading its body for that long,
    // e.g. while its storage is busy. The kernel's retransmission timeout
    // and keepalive probes still detect a dead peer.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    {
        builder = builder.tcp_user_timeout(None);
    }

    let cert_file = std::env::var_os("NIX_SSL_CERT_FILE")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);

    if let Some(path) = &cert_file {
        let certificates = load_certificate_bundle(path)?;
        builder = builder.tls_certs_only(certificates);
    }

    let client = builder.build();
    match &cert_file {
        Some(path) => client.with_context(|| {
            format!(
                "Failed to build HTTP client with the certificates in NIX_SSL_CERT_FILE: {}",
                path.display()
            )
        }),
        None => client.context("Failed to build HTTP client"),
    }
}

fn load_certificate_bundle(path: &Path) -> Result<Vec<Certificate>> {
    let pem = std::fs::read(path)
        .with_context(|| format!("Failed to read NIX_SSL_CERT_FILE: {}", path.display()))?;
    let certificates = Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("Failed to parse NIX_SSL_CERT_FILE: {}", path.display()))?;

    ensure!(
        !certificates.is_empty(),
        "NIX_SSL_CERT_FILE contains no certificates: {}",
        path.display()
    );

    Ok(certificates)
}
