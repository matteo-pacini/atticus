//! Azure Blob Storage remote files.

use std::fmt;
use std::io;
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use bytes::BytesMut;
use futures::TryStreamExt;
use object_store::azure::{MicrosoftAzure, MicrosoftAzureBuilder};
use object_store::path::Path;
use object_store::signer::{Method, Signer};
use object_store::{ClientOptions, ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use url::Url;

use super::{Download, RemoteFile, StorageBackend};
use crate::config::{UnknownKeys, keys};
use crate::error::{ErrorKind, ServerError, ServerResult};
use attic::io::read_chunk_async;

#[cfg(test)]
mod tests;

/// The size of each block in a staged upload.
///
/// A file smaller than this is uploaded with a single Put Blob.
const BLOCK_SIZE: usize = 8 * 1024 * 1024;

/// How long a SAS download URL stays valid.
const SIGNED_URL_EXPIRATION: Duration = Duration::from_secs(600);

/// How long a request may wait for its response, or for the next read of a
/// response body.
const READ_TIMEOUT: Duration = Duration::from_secs(600);

/// The Azure Blob Storage remote file storage backend.
///
/// Its `Debug` output shows only the configuration, which names any files that
/// hold secrets but not their contents. It leaves out the store, which holds the
/// credentials read from them.
pub struct AzureBackend {
    store: MicrosoftAzure,
    config: AzureStorageConfig,
}

impl fmt::Debug for AzureBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureBackend")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Azure Blob Storage remote file storage configuration.
///
/// At most one way to authenticate may be configured. Without any, the managed
/// identity of the host is used.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "AzureStorageConfigToml")]
pub struct AzureStorageConfig {
    /// The name of the storage account.
    account: String,

    /// The name of the container.
    container: String,

    /// The blob service endpoint. Its path has no trailing slash, unless it is the root.
    endpoint: Url,

    /// How to authenticate.
    credentials: AzureCredentials,

    /// Unrecognized keys.
    unknown: UnknownKeys,
}

/// How the backend authenticates to Azure.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AzureCredentials {
    /// The storage account's shared key, read from a file.
    ///
    /// Download URLs are service SAS URLs signed with the key.
    AccountKey {
        /// Path to the file holding the base64-encoded key.
        file: PathBuf,
    },

    /// The managed identity of the host, from the instance metadata service.
    ///
    /// Download URLs are user delegation SAS URLs.
    ManagedIdentity {
        /// The client ID of a user-assigned identity. `None` selects the
        /// system-assigned identity.
        client_id: Option<String>,
    },

    /// Microsoft Entra workload identity federation.
    ///
    /// Download URLs are user delegation SAS URLs.
    WorkloadIdentity {
        /// The application (client) ID.
        client_id: String,

        /// The directory (tenant) ID.
        tenant_id: String,

        /// Path to the federated token, read again for every access token.
        federated_token_file: PathBuf,
    },

    /// A Microsoft Entra application with a client secret.
    ///
    /// Download URLs are user delegation SAS URLs.
    ClientSecret {
        /// The application (client) ID.
        client_id: String,

        /// The directory (tenant) ID.
        tenant_id: String,

        /// Path to the file holding the client secret.
        secret_file: PathBuf,
    },
}

/// The `[storage]` table of an Azure backend as written in the configuration file.
#[derive(Deserialize)]
struct AzureStorageConfigToml {
    /// See [`AzureStorageConfig::account`].
    account: String,

    /// See [`AzureStorageConfig::container`].
    container: String,

    /// Custom blob service endpoint.
    ///
    /// Defaults to `https://<account>.blob.core.windows.net`. Download URLs point
    /// at it too, so clients must be able to reach it.
    endpoint: Option<String>,

    /// Path to a file holding the storage account key.
    #[serde(rename = "account-key-file")]
    account_key_file: Option<PathBuf>,

    /// The client ID of a user-assigned managed identity or an Entra application.
    #[serde(rename = "client-id")]
    client_id: Option<String>,

    /// The Entra tenant ID, for workload identity or a client secret.
    #[serde(rename = "tenant-id")]
    tenant_id: Option<String>,

    /// Path to a file holding the client secret of an Entra application.
    #[serde(rename = "client-secret-file")]
    client_secret_file: Option<PathBuf>,

    /// Path to the federated token file of a workload identity.
    #[serde(rename = "federated-token-file")]
    federated_token_file: Option<PathBuf>,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

impl TryFrom<AzureStorageConfigToml> for AzureStorageConfig {
    type Error = String;

    fn try_from(toml: AzureStorageConfigToml) -> Result<Self, String> {
        let account = toml.account;
        if !(3..=24).contains(&account.len())
            || !account
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(format!(
                "invalid Azure storage account name `{account}`: it must be 3 to 24 lowercase letters and digits"
            ));
        }

        let endpoint = toml
            .endpoint
            .unwrap_or_else(|| format!("https://{account}.blob.core.windows.net"));
        let endpoint = parse_endpoint(&endpoint)?;

        let credentials = match (
            toml.account_key_file,
            toml.client_secret_file,
            toml.federated_token_file,
            toml.client_id,
            toml.tenant_id,
        ) {
            (Some(file), None, None, None, None) => AzureCredentials::AccountKey { file },
            (Some(_), None, None, _, _) => {
                return Err(
                    "`account-key-file` cannot be combined with `client-id` or `tenant-id`"
                        .to_owned(),
                );
            }
            (None, Some(secret_file), None, Some(client_id), Some(tenant_id)) => {
                AzureCredentials::ClientSecret {
                    client_id,
                    tenant_id,
                    secret_file,
                }
            }
            (None, Some(_), None, _, _) => {
                return Err(
                    "`client-secret-file` requires both `client-id` and `tenant-id`".to_owned(),
                );
            }
            (None, None, Some(federated_token_file), Some(client_id), Some(tenant_id)) => {
                AzureCredentials::WorkloadIdentity {
                    client_id,
                    tenant_id,
                    federated_token_file,
                }
            }
            (None, None, Some(_), _, _) => {
                return Err(
                    "`federated-token-file` requires both `client-id` and `tenant-id`".to_owned(),
                );
            }
            (None, None, None, client_id, None) => AzureCredentials::ManagedIdentity { client_id },
            (None, None, None, _, Some(_)) => {
                return Err(
                    "`tenant-id` requires `client-secret-file` or `federated-token-file`"
                        .to_owned(),
                );
            }
            _ => {
                return Err("only one of `account-key-file`, `client-secret-file` and \
                    `federated-token-file` may be set"
                    .to_owned());
            }
        };

        Ok(Self {
            account,
            container: toml.container,
            endpoint,
            credentials,
            unknown: toml.unknown,
        })
    }
}

impl AzureStorageConfig {
    /// Returns the unrecognized keys, relative to the storage table.
    pub(crate) fn unknown_keys(&self) -> Vec<String> {
        keys(&self.unknown)
    }
}

/// Parses a blob service endpoint, which must be a plain HTTPS URL.
///
/// Trailing slashes are removed from the path, except from a root path.
fn parse_endpoint(endpoint: &str) -> Result<Url, String> {
    let mut url =
        Url::parse(endpoint).map_err(|e| format!("invalid Azure endpoint `{endpoint}`: {e}"))?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!(
            "invalid Azure endpoint `{endpoint}`: it must be an https:// URL \
            without credentials, query or fragment"
        ));
    }
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Ok(url)
}

/// Reference to a blob in an Azure Blob Storage container.
///
/// The endpoint is not stored, so the account can move to another endpoint
/// (a private endpoint or a custom domain) without stranding its blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureRemoteFile {
    /// Name of the storage account.
    pub account: String,

    /// Name of the container.
    pub container: String,

    /// Name of the blob.
    pub key: String,
}

impl AzureBackend {
    /// Creates a backend from `config`.
    ///
    /// The account key or client secret file, if any, is read here. No request is
    /// made to Azure: credentials are fetched when first needed.
    pub async fn new(config: AzureStorageConfig) -> ServerResult<Self> {
        let builder = MicrosoftAzureBuilder::new()
            .with_account(&config.account)
            .with_container_name(&config.container)
            .with_endpoint(config.endpoint.to_string())
            // The default 30 s total timeout would cap every 8 MiB block upload
            // and every streamed download, failing them on a slow link. reqwest
            // arms the read timeout when the request is sent and resets it only
            // per response body read, so it also bounds a block upload, but it
            // never cuts a download that is still receiving data.
            .with_client_options(
                ClientOptions::new()
                    .with_allow_http(false)
                    .with_timeout_disabled()
                    .with_read_timeout(READ_TIMEOUT),
            );

        let builder = match &config.credentials {
            AzureCredentials::AccountKey { file } => builder
                .with_credential_type("access_key")
                .with_access_key(read_secret_file(file, "account key").await?),
            AzureCredentials::ManagedIdentity { client_id } => {
                let builder = builder.with_credential_type("managed_identity");
                match client_id {
                    Some(client_id) => builder.with_client_id(client_id),
                    None => builder,
                }
            }
            AzureCredentials::WorkloadIdentity {
                client_id,
                tenant_id,
                federated_token_file,
            } => builder
                .with_credential_type("workload_identity")
                .with_client_id(client_id)
                .with_tenant_id(tenant_id)
                .with_federated_token_file(federated_token_file.to_string_lossy()),
            AzureCredentials::ClientSecret {
                client_id,
                tenant_id,
                secret_file,
            } => builder
                .with_credential_type("client_secret")
                .with_client_id(client_id)
                .with_tenant_id(tenant_id)
                .with_client_secret(read_secret_file(secret_file, "client secret").await?),
        };

        let store = builder.build().map_err(|e| {
            ErrorKind::StorageError(anyhow::anyhow!("Invalid Azure storage configuration: {e}"))
        })?;

        Ok(Self { store, config })
    }

    /// Returns the blob path of a database reference.
    ///
    /// The reference must name the configured account and container, so that a
    /// reference to another one is never read or deleted here.
    fn path_from_ref(&self, file: &RemoteFile) -> ServerResult<Path> {
        let RemoteFile::Azure(file) = file else {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into());
        };
        if file.account != self.config.account || file.container != self.config.container {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Remote file reference {}/{} does not match the configured account and container {}/{}",
                file.account,
                file.container,
                self.config.account,
                self.config.container
            ))
            .into());
        }
        blob_path(&file.key)
    }

    /// Deletes a blob. A blob that does not exist counts as deleted.
    async fn delete(&self, path: &Path) -> ServerResult<()> {
        match self.store.delete(path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(ServerError::storage_error(e)),
        }
    }
}

/// Reads a secret from a file, without surrounding whitespace.
async fn read_secret_file(path: &FsPath, what: &str) -> ServerResult<String> {
    let secret = tokio::fs::read_to_string(path).await.map_err(|e| {
        ErrorKind::StorageError(anyhow::anyhow!(
            "Failed to read the Azure {what} file {}: {e}",
            path.display()
        ))
    })?;
    Ok(secret.trim().to_owned())
}

/// Returns the blob path for a file name.
fn blob_path(name: &str) -> ServerResult<Path> {
    Path::parse(name).map_err(ServerError::storage_error)
}

/// Streams the blob at `path`.
///
/// A missing blob is [`ErrorKind::IncompleteNar`]: the database still references
/// it, so the NAR it belongs to cannot be served. Its path goes only to the log.
async fn stream(store: &dyn ObjectStore, path: &Path) -> ServerResult<Download> {
    let result = store.get(path).await.map_err(|e| match e {
        object_store::Error::NotFound { .. } => {
            tracing::error!(%path, "Blob is missing from storage");
            ErrorKind::IncompleteNar.into()
        }
        e => ServerError::storage_error(e),
    })?;
    let reader = StreamReader::new(result.into_stream().map_err(io::Error::other));
    Ok(Download::AsyncRead(Box::new(reader)))
}

/// Uploads `stream` to `path`.
///
/// A stream shorter than [`BLOCK_SIZE`] is uploaded with a single put. A longer
/// one is staged block by block and committed at the end. If reading `stream`
/// fails, or any request before the final commit fails, an error is returned
/// and nothing is committed.
async fn upload(
    store: &dyn ObjectStore,
    path: &Path,
    mut stream: &mut (dyn AsyncRead + Unpin + Send),
) -> ServerResult<()> {
    let mut block = read_chunk_async(&mut stream, BytesMut::with_capacity(BLOCK_SIZE))
        .await
        .map_err(ServerError::storage_error)?;

    if block.len() < BLOCK_SIZE {
        store
            .put(path, block.into())
            .await
            .map_err(ServerError::storage_error)?;
        return Ok(());
    }

    let mut upload = store
        .put_multipart(path)
        .await
        .map_err(ServerError::storage_error)?;

    let result = async {
        while !block.is_empty() {
            upload
                .put_part(block.into())
                .await
                .map_err(ServerError::storage_error)?;
            block = read_chunk_async(&mut stream, BytesMut::with_capacity(BLOCK_SIZE))
                .await
                .map_err(ServerError::storage_error)?;
        }
        upload
            .complete()
            .await
            .map_err(ServerError::storage_error)?;
        Ok(())
    }
    .await;

    if result.is_err()
        && let Err(e) = upload.abort().await
    {
        tracing::warn!("Failed to abort an Azure block upload: {e}");
    }
    result
}

impl StorageBackend for AzureBackend {
    async fn upload_file(
        &self,
        name: String,
        stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile> {
        upload(&self.store, &blob_path(&name)?, stream).await?;
        self.make_db_reference(name).await
    }

    async fn delete_file(&self, name: String) -> ServerResult<()> {
        self.delete(&blob_path(&name)?).await
    }

    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()> {
        self.delete(&self.path_from_ref(file)?).await
    }

    async fn download_file_db(
        &self,
        file: &RemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        let path = self.path_from_ref(file)?;

        if !prefer_stream {
            match self
                .store
                .signed_url(Method::GET, &path, SIGNED_URL_EXPIRATION)
                .await
            {
                Ok(url) => return Ok(Download::Url(url.into())),
                Err(e) => {
                    tracing::warn!("Failed to sign an Azure download URL, streaming instead: {e}");
                }
            }
        }

        stream(&self.store, &path).await
    }

    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile> {
        Ok(RemoteFile::Azure(AzureRemoteFile {
            account: self.config.account.clone(),
            container: self.config.container.clone(),
            key: name,
        }))
    }
}
