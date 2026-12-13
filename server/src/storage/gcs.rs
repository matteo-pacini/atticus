//! Google Cloud Storage remote files.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use google_cloud_auth::credentials::{self, service_account};
use google_cloud_auth::signer::Signer;
use google_cloud_gax::error::rpc::Code;
use google_cloud_storage::builder::storage::SignedUrlBuilder;
use google_cloud_storage::client::{Storage, StorageControl};
use google_cloud_storage::streaming_source::StreamingSource;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use tokio::sync::mpsc;
use tokio_util::io::StreamReader;

use super::{Download, RemoteFile, StorageBackend};
use crate::config::{UnknownKeys, keys};
use crate::error::{ErrorKind, ServerError, ServerResult};
use attic::io::read_chunk_async;

#[cfg(test)]
mod tests;

/// The size of each chunk read from an upload stream, and of the resumable upload buffer.
const CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// How long a signed download URL stays valid.
const SIGNED_URL_EXPIRATION: Duration = Duration::from_secs(600);

/// The Google Cloud universe that Application Default Credentials are used in.
const UNIVERSE_DOMAIN: &str = "googleapis.com";

/// The Google Cloud Storage remote file storage backend.
///
/// Its `Debug` output shows only the configuration, which names the credentials
/// file but not its contents. It leaves out the clients and the URL signer,
/// which hold the credentials.
pub struct GcsBackend {
    client: Storage,
    control: StorageControl,
    signer: Option<Signer>,
    config: GcsStorageConfig,
}

impl fmt::Debug for GcsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsBackend")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Google Cloud Storage remote file storage configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct GcsStorageConfig {
    /// The name of the bucket.
    bucket: String,

    /// Path to a service account key JSON file.
    ///
    /// If not set, Application Default Credentials (ADC) are used.
    #[serde(rename = "credentials-file")]
    credentials_file: Option<PathBuf>,

    /// Custom Google Cloud Storage endpoint.
    ///
    /// Set this if you are using an emulator or a private endpoint. Signed download
    /// URLs point at it too, so clients must be able to reach it. It must be a URL
    /// without a username or password.
    #[serde(default, deserialize_with = "super::deserialize_endpoint")]
    endpoint: Option<String>,

    /// Custom endpoint for the gRPC API, which deletes objects.
    ///
    /// Defaults to `endpoint`. Set this if the gRPC API is served elsewhere, as
    /// with an emulator that uses a separate gRPC port. It must be a URL without a
    /// username or password.
    #[serde(
        rename = "grpc-endpoint",
        default,
        deserialize_with = "super::deserialize_endpoint"
    )]
    grpc_endpoint: Option<String>,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

impl GcsStorageConfig {
    /// Returns the unrecognized keys, relative to the storage table.
    pub(crate) fn unknown_keys(&self) -> Vec<String> {
        keys(&self.unknown)
    }
}

/// Reference to a file in a Google Cloud Storage bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsRemoteFile {
    /// Name of the bucket.
    pub bucket: String,

    /// Name of the object.
    pub name: String,
}

/// A [`StreamingSource`] that yields the chunks sent by [`reader_source`].
///
/// The SDK requires a `Sync + 'static` source, which a borrowed
/// `dyn AsyncRead + Send` is not, so the reader is drained into a channel instead.
struct ChannelSource {
    chunks: mpsc::Receiver<io::Result<Bytes>>,
}

impl StreamingSource for ChannelSource {
    type Error = io::Error;

    async fn next(&mut self) -> Option<io::Result<Bytes>> {
        self.chunks.recv().await
    }
}

/// Bridges `stream` to a [`StreamingSource`].
///
/// The returned future reads `stream` in chunks and feeds them to the source; it
/// must be polled alongside the upload. A read error is passed on as an `Err`
/// item, so the SDK fails the upload instead of finalizing a truncated object.
/// Once the source is dropped, the future stops at its next send.
fn reader_source<'a>(
    mut stream: &'a mut (dyn AsyncRead + Unpin + Send),
) -> (ChannelSource, impl Future<Output = ()> + Send + 'a) {
    let (tx, rx) = mpsc::channel(1);

    let feed = async move {
        loop {
            let chunk =
                match read_chunk_async(&mut stream, BytesMut::with_capacity(CHUNK_SIZE)).await {
                    Ok(chunk) if chunk.is_empty() => break,
                    chunk => chunk,
                };
            let failed = chunk.is_err();
            if tx.send(chunk).await.is_err() || failed {
                break;
            }
        }
    };

    (ChannelSource { chunks: rx }, feed)
}

impl GcsBackend {
    /// Creates a backend from `config`.
    ///
    /// The credentials file, if any, is read here. No request is made to Google Cloud
    /// or to the GCE metadata server.
    pub async fn new(config: GcsStorageConfig) -> ServerResult<Self> {
        let mut storage_builder = Storage::builder().with_resumable_upload_buffer_size(CHUNK_SIZE);
        let mut control_builder = StorageControl::builder();

        let signer = match &config.credentials_file {
            Some(path) => {
                let key = read_service_account_key(path).await?;
                let credentials =
                    service_account::Builder::new(key.clone())
                        .build()
                        .map_err(|e| {
                            ErrorKind::StorageError(anyhow::anyhow!(
                                "Invalid GCS credentials in {}: {e}",
                                path.display()
                            ))
                        })?;
                storage_builder = storage_builder.with_credentials(credentials.clone());
                control_builder = control_builder.with_credentials(credentials);
                service_account::Builder::new(key).build_signer()
            }
            None => {
                // Without an explicit universe domain, building each client asks the GCE
                // metadata server for it and waits for an answer, which can take minutes
                // off GCE.
                let adc = || credentials::Builder::default().with_universe_domain(UNIVERSE_DOMAIN);
                let credentials = adc().build().map_err(|e| {
                    ErrorKind::StorageError(anyhow::anyhow!(
                        "Failed to load GCS Application Default Credentials: {e}"
                    ))
                })?;
                storage_builder = storage_builder.with_credentials(credentials.clone());
                control_builder = control_builder.with_credentials(credentials);
                adc().build_signer()
            }
        };
        let signer = signer
            .inspect_err(|e| {
                tracing::warn!("GCS signed URLs unavailable, downloads will be streamed: {e}");
            })
            .ok();

        if let Some(endpoint) = &config.endpoint {
            storage_builder = storage_builder.with_endpoint(endpoint);
        }
        if let Some(endpoint) = config.grpc_endpoint.as_ref().or(config.endpoint.as_ref()) {
            control_builder = control_builder.with_endpoint(endpoint);
        }

        let client = storage_builder
            .build()
            .await
            .map_err(ServerError::storage_error)?;
        let control = control_builder
            .build()
            .await
            .map_err(ServerError::storage_error)?;

        Ok(Self {
            client,
            control,
            signer,
            config,
        })
    }

    fn get_db_ref<'a>(&self, file: &'a RemoteFile) -> ServerResult<&'a GcsRemoteFile> {
        if let RemoteFile::Gcs(file) = file {
            Ok(file)
        } else {
            Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into())
        }
    }

    /// Deletes an object. An object that does not exist counts as deleted.
    async fn delete_object(&self, bucket: &str, name: &str) -> ServerResult<()> {
        let deletion = self
            .control
            .delete_object()
            .set_bucket(bucket_path(bucket))
            .set_object(name)
            .send()
            .await;

        match deletion {
            Ok(_) => tracing::debug!("delete_file -> {bucket}/{name}"),
            Err(e) if e.status().is_some_and(|s| s.code == Code::NotFound) => {
                tracing::debug!("delete_file -> {bucket}/{name} did not exist");
            }
            Err(e) => return Err(ServerError::storage_error(e)),
        }

        Ok(())
    }

    async fn get_download(
        &self,
        file: &GcsRemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        let bucket = bucket_path(&file.bucket);

        if !prefer_stream && let Some(signer) = &self.signer {
            let mut builder = SignedUrlBuilder::for_object(&bucket, &file.name)
                .with_method(google_cloud_storage::http::Method::GET)
                .with_expiration(SIGNED_URL_EXPIRATION);
            if let Some(endpoint) = &self.config.endpoint {
                builder = builder.with_endpoint(endpoint);
            }
            match builder.sign_with(signer).await {
                Ok(url) => return Ok(Download::Url(url)),
                Err(e) => {
                    tracing::warn!("Failed to sign a GCS download URL, streaming instead: {e}");
                }
            }
        }

        let mut resp = self
            .client
            .read_object(&bucket, &file.name)
            .send()
            .await
            .map_err(|e| {
                if is_no_such_object(&e) {
                    tracing::error!(bucket = %file.bucket, name = %file.name, "Object is missing from storage");
                    ErrorKind::IncompleteNar.into()
                } else {
                    ServerError::storage_error(e)
                }
            })?;

        let stream = async_stream::stream! {
            while let Some(chunk) = resp.next().await {
                yield chunk.map_err(io::Error::other);
            }
        };

        Ok(Download::AsyncRead(Box::new(StreamReader::new(Box::pin(
            stream,
        )))))
    }
}

/// Reads and parses a service account key file.
async fn read_service_account_key(path: &Path) -> ServerResult<serde_json::Value> {
    let json = tokio::fs::read(path).await.map_err(|e| {
        ErrorKind::StorageError(anyhow::anyhow!(
            "Failed to read GCS credentials file {}: {e}",
            path.display()
        ))
    })?;
    serde_json::from_slice(&json).map_err(|e| {
        ErrorKind::StorageError(anyhow::anyhow!(
            "Invalid GCS credentials JSON in {}: {e}",
            path.display()
        ))
        .into()
    })
}

/// Returns whether a `read_object` error says that the object does not exist.
///
/// False for a missing bucket, which is a misconfiguration rather than a missing
/// object.
fn is_no_such_object(e: &google_cloud_storage::Error) -> bool {
    // GCS answers 404 with reason `notFound` for a missing bucket too, so only the
    // message tells them apart. An unknown wording falls back to a storage error.
    const NO_SUCH_OBJECT: &str = "No such object";
    e.http_status_code() == Some(404)
        && (e
            .status()
            .is_some_and(|s| s.message.starts_with(NO_SUCH_OBJECT))
            || e.http_payload()
                .is_some_and(|p| p.starts_with(NO_SUCH_OBJECT.as_bytes())))
}

/// Returns the bucket's resource name, as the API expects it.
fn bucket_path(bucket: &str) -> String {
    format!("projects/_/buckets/{bucket}")
}

impl StorageBackend for GcsBackend {
    async fn upload_file(
        &self,
        name: String,
        stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile> {
        let (source, feed) = reader_source(stream);

        let upload = self
            .client
            .write_object(bucket_path(&self.config.bucket), &name, source)
            .send_buffered();

        let (upload, ()) = tokio::join!(upload, feed);
        let object = upload.map_err(ServerError::storage_error)?;

        tracing::debug!("write_object -> {:#?}", object);

        Ok(RemoteFile::Gcs(GcsRemoteFile {
            bucket: self.config.bucket.clone(),
            name,
        }))
    }

    async fn delete_file(&self, name: String) -> ServerResult<()> {
        self.delete_object(&self.config.bucket, &name).await
    }

    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()> {
        let file = self.get_db_ref(file)?;
        self.delete_object(&file.bucket, &file.name).await
    }

    async fn download_file_db(
        &self,
        file: &RemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        let file = self.get_db_ref(file)?;
        self.get_download(file, prefer_stream).await
    }

    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile> {
        Ok(RemoteFile::Gcs(GcsRemoteFile {
            bucket: self.config.bucket.clone(),
            name,
        }))
    }
}
