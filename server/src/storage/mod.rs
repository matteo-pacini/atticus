//! Remote file storage.

mod azure;
mod gcs;
mod local;
mod s3;

#[cfg(test)]
mod tests;

use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize, de};
use tokio::io::AsyncRead;
use url::Url;

use crate::error::ServerResult;

pub(crate) use self::azure::{AzureBackend, AzureRemoteFile, AzureStorageConfig};
pub(crate) use self::gcs::{GcsBackend, GcsRemoteFile, GcsStorageConfig};
pub(crate) use self::local::{LocalBackend, LocalRemoteFile, LocalStorageConfig};
pub(crate) use self::s3::{S3Backend, S3RemoteFile, S3StorageConfig};

/// Deserializes an optional endpoint URL, refusing one that does not parse or
/// that has a username or password.
///
/// The SDKs copy the endpoint into the download URLs that clients are
/// redirected to, so credentials in it would reach every client.
fn deserialize_endpoint<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let Some(endpoint) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let url = Url::parse(&endpoint).map_err(|e| Error::custom(format!("invalid endpoint: {e}")))?;
    if has_userinfo(&url) {
        return Err(Error::custom(
            "the endpoint must not contain a username or password",
        ));
    }
    Ok(Some(endpoint))
}

/// Returns whether `url` has a username or password.
fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// Reference to a location where a NAR is stored.
///
/// To be compatible with the Nix Binary Cache API, the reference
/// must be able to be converted to a (time-limited) direct link
/// to the file that the client will be redirected to when they
/// request the NAR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteFile {
    /// File in an S3-compatible storage bucket.
    S3(S3RemoteFile),

    /// File in a Google Cloud Storage bucket.
    #[serde(rename = "GCS")]
    Gcs(GcsRemoteFile),

    /// File in local storage.
    Local(LocalRemoteFile),

    /// Blob in an Azure Blob Storage container.
    #[serde(rename = "Azure")]
    Azure(AzureRemoteFile),

    /// A direct HTTP link.
    ///
    /// This is mostly here to facilitate testing.
    Http(HttpRemoteFile),
}

/// Way to download a file.
pub enum Download {
    /// A possibly ephemeral URL.
    Url(String),

    /// An AsyncRead.
    AsyncRead(Box<dyn AsyncRead + Unpin + Send>),
}

#[enum_dispatch(StorageBackend)]
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "a single instance is created and shared behind an Arc"
)]
#[allow(
    clippy::enum_variant_names,
    reason = "enum_dispatch names each variant after the backend type it holds"
)]
pub(crate) enum StorageBackendImpl {
    LocalBackend,
    S3Backend,
    GcsBackend,
    AzureBackend,
}

// TODO: Maybe make RemoteFile the one true reference instead of having two sets of APIs?
/// A storage backend.
#[enum_dispatch]
pub(crate) trait StorageBackend: Send + Sync + std::fmt::Debug {
    /// Uploads a file.
    async fn upload_file(
        &self,
        name: String,
        stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile>;

    /// Deletes a file.
    async fn delete_file(&self, name: String) -> ServerResult<()>;

    /// Deletes a file using a database reference.
    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()>;

    /// Downloads a file using a database reference.
    async fn download_file_db(
        &self,
        file: &RemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download>;

    /// Creates a database reference for a file.
    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile>;
}

/// Reference to an HTTP link from which the file can be downloaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRemoteFile {
    /// URL of the file.
    pub url: String,
}

impl RemoteFile {
    /// Returns the remote file ID.
    pub fn remote_file_id(&self) -> String {
        match self {
            Self::S3(f) => format!("s3:{}/{}/{}", f.region, f.bucket, f.key),
            Self::Gcs(f) => format!("gcs:{}/{}", f.bucket, f.name),
            Self::Http(f) => format!("http:{}", f.url),
            Self::Local(f) => format!("local:{}", f.name),
            Self::Azure(f) => format!("azure:{}/{}/{}", f.account, f.container, f.key),
        }
    }
}
