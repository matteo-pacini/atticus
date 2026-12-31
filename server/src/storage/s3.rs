//! S3 remote files.

use std::collections::HashMap;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_config::{BehaviorVersion, SdkConfig, retry::RetryConfig};
use aws_sdk_s3::{
    Client,
    config::Builder as S3ConfigBuilder,
    config::{Credentials, Region},
    operation::get_object::GetObjectError,
    operation::get_object::builders::GetObjectFluentBuilder,
    operation::upload_part::UploadPartOutput,
    presigning::PresigningConfig,
    types::{CompletedMultipartUpload, CompletedPart},
};
use aws_types::service_config::ServiceConfigKey;
use bytes::BytesMut;
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio_util::io::StreamReader;
use url::Url;

use super::{Download, RemoteFile, StorageBackend};
use crate::config::{Redacted, UnknownKeys, keys};
use crate::error::{ErrorKind, ServerError, ServerResult};
use attic::io::read_chunk_async;
use attic::util::Finally;

mod region;
mod resume;
#[cfg(test)]
mod tests;

/// The chunk size for each part in a multipart upload.
const CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// The most parts of one multipart upload that are sent at once.
///
/// An upload buffers about one part more than this, so it holds roughly
/// `(MAX_PARTS_IN_FLIGHT + 1) * CHUNK_SIZE` bytes.
const MAX_PARTS_IN_FLIGHT: usize = 4;

/// The S3 remote file storage backend.
///
/// Its `Debug` output shows only the configuration, whose `Debug` redacts the
/// secret access key. It leaves out the clients, which hold the credentials.
pub struct S3Backend {
    client: Client,

    /// Clients for regions other than the configured one, created on first use, keyed by
    /// region and by whether they derive from `public_download_client`.
    ///
    /// Each `Client` owns its HTTP connection pool, so reusing it keeps connections alive
    /// across requests.
    region_clients: Mutex<HashMap<(String, bool), Client>>,

    public_download_client: Option<Client>,
    config: S3StorageConfig,
}

impl fmt::Debug for S3Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Backend")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// S3 remote file storage configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct S3StorageConfig {
    /// The AWS region.
    region: String,

    /// The name of the bucket.
    bucket: String,

    /// Custom S3 endpoint.
    ///
    /// Set this if you are using an S3-compatible object storage (e.g., Minio).
    /// It must be a URL without a username or password.
    #[serde(default, deserialize_with = "super::deserialize_endpoint")]
    endpoint: Option<String>,

    /// Public S3 endpoint for client-facing presigned download URLs.
    ///
    /// If set, this is only used for generating presigned download URLs.
    /// Internal reads/writes still use `endpoint`. Like `endpoint`, it is
    /// addressed path-style. It must be a URL without a username or password.
    #[serde(
        rename = "public-endpoint",
        default,
        deserialize_with = "super::deserialize_endpoint"
    )]
    public_endpoint: Option<String>,

    /// S3 credentials.
    ///
    /// If not specified, the AWS SDK's default chain resolves them, in order:
    /// the `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (and optional
    /// `AWS_SESSION_TOKEN`) environment variables, the shared config and
    /// credentials files (`AWS_PROFILE`), web identity tokens (EKS IRSA),
    /// ECS/EKS container credentials, then the EC2 instance metadata service.
    credentials: Option<S3CredentialsConfig>,

    /// Whether to stream NARs through atticusd instead of redirecting
    /// clients to presigned S3 URLs.
    ///
    /// When false (the default), a single-object download is a redirect
    /// to a presigned URL, so clients must be able to reach S3. When true,
    /// atticusd fetches the object and streams it, for clients that cannot
    /// reach S3 or to keep bandwidth and auditing at atticusd. Multi-chunk
    /// NARs are always streamed.
    #[serde(rename = "prefer-stream", default)]
    prefer_stream: bool,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

impl S3StorageConfig {
    /// Returns the unrecognized keys, relative to the storage table.
    pub(crate) fn unknown_keys(&self) -> Vec<String> {
        let credentials = self.credentials.iter().flat_map(|credentials| {
            keys(&credentials.unknown)
                .into_iter()
                .map(|key| format!("credentials.{key}"))
        });
        keys(&self.unknown).into_iter().chain(credentials).collect()
    }
}

/// S3 credential configuration.
///
/// Its `Debug` output redacts the secret access key.
#[derive(Clone, Deserialize)]
pub struct S3CredentialsConfig {
    /// Access key ID.
    access_key_id: String,

    /// Secret access key.
    secret_access_key: String,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

impl fmt::Debug for S3CredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3CredentialsConfig")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &Redacted)
            .field("unknown", &self.unknown)
            .finish()
    }
}

/// Returns the endpoint that an S3 client built from `shared_config` uses when
/// `endpoint` is not set, if any.
///
/// The S3 configuration has no getter for it, so this follows
/// `aws_sdk_s3::config::Builder::from(&SdkConfig)`. Its service configuration lookup
/// reads `AWS_ENDPOINT_URL_S3`, then `AWS_ENDPOINT_URL`, then `endpoint_url` in the
/// profile's `services` section for S3, then the profile's `endpoint_url`. If that
/// yields nothing, the `SdkConfig`'s own endpoint applies. Both are empty when
/// `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`, or `ignore_configured_endpoint_urls` in the
/// profile, is true.
fn ambient_endpoint(shared_config: &SdkConfig) -> Option<String> {
    let key = ServiceConfigKey::builder()
        .service_id("S3")
        .env("AWS_ENDPOINT_URL")
        .profile("endpoint_url")
        .build()
        .expect("every field of the key is set");
    shared_config
        .service_config()
        .and_then(|service_config| service_config.load_config(key))
        .or_else(|| shared_config.endpoint_url().map(str::to_owned))
}

/// Reference to a file in an S3-compatible storage bucket.
///
/// We store the region and bucket to facilitate migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3RemoteFile {
    /// Name of the S3 region.
    pub region: String,

    /// Name of the bucket.
    pub bucket: String,

    /// Key of the file.
    pub key: String,
}

impl S3Backend {
    pub async fn new(config: S3StorageConfig) -> ServerResult<Self> {
        let s3_config = Self::config_builder(&config)
            .await?
            .retry_config(RetryConfig::adaptive())
            .build();
        let client = Client::from_conf(s3_config);

        // Derived from the I/O client rather than built by config_builder again, so
        // both share one credentials provider and its cache.
        let public_download_client = config.public_endpoint.as_ref().map(|public_endpoint| {
            let public_s3_config = client
                .config()
                .to_builder()
                .endpoint_url(public_endpoint)
                .force_path_style(true);
            Client::from_conf(region::set_region(public_s3_config, &config.region, true).build())
        });

        Ok(Self {
            client,
            region_clients: Mutex::new(HashMap::new()),
            public_download_client,
            config,
        })
    }

    async fn config_builder(config: &S3StorageConfig) -> ServerResult<S3ConfigBuilder> {
        // TODO: Move to a newer behavior version. This one is pinned because later ones
        // change the retry behavior and replace the identity cache.
        #[allow(deprecated)]
        let behavior_version = BehaviorVersion::v2026_01_12();
        // An explicit region keeps the default chain from probing EC2 instance metadata.
        let shared_config = aws_config::defaults(behavior_version)
            .region(Region::new(config.region.to_owned()))
            .load()
            .await;
        let mut builder = S3ConfigBuilder::from(&shared_config);

        if let Some(credentials) = &config.credentials {
            builder = builder.credentials_provider(Credentials::new(
                &credentials.access_key_id,
                &credentials.secret_access_key,
                None,
                None,
                "s3",
            ));
        }

        if let Some(endpoint) = &config.endpoint {
            builder = builder.endpoint_url(endpoint).force_path_style(true);
        } else if let Some(endpoint) = ambient_endpoint(&shared_config) {
            // Neither message repeats the endpoint: it may hold a password.
            let problem = match Url::parse(&endpoint) {
                Err(_) => Some("is not a valid URL"),
                Ok(url) if super::has_userinfo(&url) => {
                    Some("must not contain a username or password")
                }
                Ok(_) => None,
            };
            if let Some(problem) = problem {
                return Err(ErrorKind::StorageError(anyhow::anyhow!(
                    "the S3 endpoint from the AWS environment or config file {problem}"
                ))
                .into());
            }
        }

        Ok(region::set_region(
            builder,
            &config.region,
            config.endpoint.is_some(),
        ))
    }

    async fn get_client_from_db_ref<'a>(
        &self,
        file: &'a RemoteFile,
        for_presigned_url: bool,
    ) -> ServerResult<(Client, &'a S3RemoteFile)> {
        let file = if let RemoteFile::S3(file) = file {
            file
        } else {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into());
        };

        let base_client = if for_presigned_url {
            self.public_download_client.as_ref().unwrap_or(&self.client)
        } else {
            &self.client
        };

        // FIXME: Ugly
        let client = if self.config.region == file.region {
            base_client.clone()
        } else {
            let from_public = for_presigned_url && self.public_download_client.is_some();
            // A panic while inserting leaves no half-built entry, so a poisoned map is still valid.
            let mut clients = self
                .region_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            clients
                .entry((file.region.clone(), from_public))
                .or_insert_with(|| {
                    // Derived from the existing config so the credentials provider and its
                    // cache are shared rather than resolved again for every region.
                    let s3_conf = region::set_region(
                        base_client.config().to_builder(),
                        &file.region,
                        from_public || self.config.endpoint.is_some(),
                    );
                    Client::from_conf(s3_conf.build())
                })
                .clone()
        };

        Ok((client, file))
    }

    async fn get_download(
        &self,
        req: GetObjectFluentBuilder,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        if prefer_stream {
            let bucket = req.get_bucket().clone().unwrap_or_default();
            let key = req.get_key().clone().unwrap_or_default();
            let output = req.clone().send().await.map_err(|e| {
                if e.as_service_error()
                    .is_some_and(GetObjectError::is_no_such_key)
                {
                    tracing::error!(%bucket, %key, "Object is missing from storage");
                    ErrorKind::IncompleteNar.into()
                } else {
                    ServerError::storage_error(e)
                }
            })?;
            let body = resume::resumable_body(req, output);

            Ok(Download::AsyncRead(Box::new(StreamReader::new(Box::pin(
                body,
            )))))
        } else {
            // FIXME: Configurable expiration
            let presign_config = PresigningConfig::expires_in(Duration::from_secs(600))
                .map_err(ServerError::storage_error)?;

            let presigned = req
                .presigned(presign_config)
                .await
                .map_err(ServerError::storage_error)?;

            Ok(Download::Url(presigned.uri().to_string()))
        }
    }

    /// Turns the result of one part task into its entry in the completion request.
    fn completed_part<E: std::error::Error + Send + Sync + 'static>(
        result: Result<(i32, Result<UploadPartOutput, E>), JoinError>,
    ) -> ServerResult<CompletedPart> {
        let (part_number, output) = result.map_err(ServerError::storage_error)?;
        let output = output.map_err(ServerError::storage_error)?;
        Ok(CompletedPart::builder()
            .set_e_tag(output.e_tag().map(str::to_string))
            .part_number(part_number)
            .build())
    }

    /// Uploads `stream` to `name`, in parts of `part_size` bytes if it is
    /// at least that large.
    async fn upload_with_part_size(
        &self,
        name: String,
        mut stream: &mut (dyn AsyncRead + Unpin + Send),
        part_size: usize,
    ) -> ServerResult<RemoteFile> {
        let buf = BytesMut::with_capacity(part_size);
        let first_chunk = read_chunk_async(&mut stream, buf)
            .await
            .map_err(ServerError::storage_error)?;

        if first_chunk.len() < part_size {
            // do a normal PutObject
            let put_object = self
                .client
                .put_object()
                .bucket(&self.config.bucket)
                .key(&name)
                .body(first_chunk.into())
                .send()
                .await
                .map_err(ServerError::storage_error)?;

            tracing::debug!("put_object -> {:#?}", put_object);

            return Ok(RemoteFile::S3(S3RemoteFile {
                region: self.config.region.clone(),
                bucket: self.config.bucket.clone(),
                key: name,
            }));
        }

        let multipart = self
            .client
            .create_multipart_upload()
            .bucket(&self.config.bucket)
            .key(&name)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        let upload_id = multipart.upload_id().unwrap();

        // Every part task holds a permit until it ends, so taking all of them
        // waits until every part task has ended, and no part request is still
        // being sent when the abort goes out.
        let part_permits = Arc::new(Semaphore::new(MAX_PARTS_IN_FLIGHT));

        // Aborts the upload on any early exit. Dropping `parts` aborts the part
        // tasks, and the permits make this wait until they have ended.
        let cleanup = Finally::new({
            let bucket = self.config.bucket.clone();
            let client = self.client.clone();
            let upload_id = upload_id.to_owned();
            let name = name.clone();
            let part_permits = part_permits.clone();

            async move {
                tracing::warn!("Upload was interrupted - Aborting multipart upload");

                let _parts_ended = part_permits.acquire_many(MAX_PARTS_IN_FLIGHT as u32).await;

                let r = client
                    .abort_multipart_upload()
                    .bucket(bucket)
                    .key(name)
                    .upload_id(upload_id)
                    .send()
                    .await;

                if let Err(e) = r {
                    tracing::warn!("Failed to abort multipart upload: {}", e);
                }
            }
        });

        let mut parts = JoinSet::new();
        let mut completed_parts = Vec::new();
        let mut next_chunk = Some(first_chunk);

        for part_number in 1.. {
            let chunk = match next_chunk.take() {
                Some(chunk) => chunk,
                None => {
                    let buf = BytesMut::with_capacity(part_size);
                    read_chunk_async(&mut stream, buf)
                        .await
                        .map_err(ServerError::storage_error)?
                }
            };

            if chunk.is_empty() {
                break;
            }

            // A part that already failed ends the upload before another one starts.
            while let Some(result) = parts.try_join_next() {
                completed_parts.push(Self::completed_part(result)?);
            }
            if parts.len() >= MAX_PARTS_IN_FLIGHT {
                let result = parts.join_next().await.unwrap();
                completed_parts.push(Self::completed_part(result)?);
            }

            let permit = part_permits.clone().acquire_owned().await.unwrap();
            let upload = self
                .client
                .upload_part()
                .bucket(&self.config.bucket)
                .key(&name)
                .upload_id(upload_id)
                .part_number(part_number)
                .body(chunk.into())
                .send();
            parts.spawn(async move {
                let output = upload.await;
                drop(permit);
                (part_number, output)
            });
        }

        while let Some(result) = parts.join_next().await {
            completed_parts.push(Self::completed_part(result)?);
        }
        completed_parts.sort_by_key(|part| part.part_number());

        let completed_multipart_upload = CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();

        let completion = self
            .client
            .complete_multipart_upload()
            .bucket(&self.config.bucket)
            .key(&name)
            .upload_id(upload_id)
            .multipart_upload(completed_multipart_upload)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("complete_multipart_upload -> {:#?}", completion);

        cleanup.cancel();

        Ok(RemoteFile::S3(S3RemoteFile {
            region: self.config.region.clone(),
            bucket: self.config.bucket.clone(),
            key: name,
        }))
    }
}

impl StorageBackend for S3Backend {
    async fn upload_file(
        &self,
        name: String,
        stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile> {
        // Report a panic in the SDK as a failed upload instead of unwinding the
        // request.
        AssertUnwindSafe(self.upload_with_part_size(name, stream, CHUNK_SIZE))
            .catch_unwind()
            .await
            .unwrap_or_else(|panic| {
                let message = panic
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown panic");
                Err(
                    ErrorKind::StorageError(anyhow::anyhow!("S3 upload panicked: {message}"))
                        .into(),
                )
            })
    }

    async fn delete_file(&self, name: String) -> ServerResult<()> {
        let deletion = self
            .client
            .delete_object()
            .bucket(&self.config.bucket)
            .key(&name)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("delete_file -> {:#?}", deletion);

        Ok(())
    }

    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()> {
        let (client, file) = self.get_client_from_db_ref(file, false).await?;

        let deletion = client
            .delete_object()
            .bucket(&file.bucket)
            .key(&file.key)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("delete_file -> {:#?}", deletion);

        Ok(())
    }

    async fn download_file_db(
        &self,
        file: &RemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        let prefer_stream = prefer_stream || self.config.prefer_stream;
        let (client, file) = self.get_client_from_db_ref(file, !prefer_stream).await?;

        let req = client.get_object().bucket(&file.bucket).key(&file.key);

        self.get_download(req, prefer_stream).await
    }

    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile> {
        Ok(RemoteFile::S3(S3RemoteFile {
            region: self.config.region.clone(),
            bucket: self.config.bucket.clone(),
            key: name,
        }))
    }
}
