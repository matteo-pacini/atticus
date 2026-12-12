//! Local file storage.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::fs::{self, File};
use tokio::io::{self, AsyncRead};

use super::{Download, RemoteFile, StorageBackend};
use crate::config::{UnknownKeys, keys};
use crate::error::{ErrorKind, ServerError, ServerResult};

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub struct LocalBackend {
    config: LocalStorageConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocalStorageConfig {
    /// The directory to store all files under.
    path: PathBuf,

    /// Unrecognized keys.
    #[serde(flatten)]
    unknown: UnknownKeys,
}

impl LocalStorageConfig {
    /// Returns the unrecognized keys, relative to the storage table.
    pub(crate) fn unknown_keys(&self) -> Vec<String> {
        keys(&self.unknown)
    }
}

/// Reference to a file in local storage.
///
/// We still call it "remote file" for consistency :)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRemoteFile {
    /// Name of the file.
    pub name: String,
}

/// The newest on-disk layout this server reads and writes.
const LAYOUT_VERSION: u32 = 1;

async fn read_version(storage_path: &Path) -> ServerResult<u32> {
    let version_path = storage_path.join("VERSION");
    let v = match fs::read_to_string(&version_path).await {
        Ok(version) => version
            .trim()
            .parse()
            .map_err(|_| ErrorKind::StorageError(anyhow::anyhow!("Invalid version file")))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Failed to read version file: {}",
                e
            ))
            .into());
        }
    };
    Ok(v)
}

async fn write_version(storage_path: &Path, version: u32) -> ServerResult<()> {
    let version_path = storage_path.join("VERSION");
    fs::write(&version_path, format!("{}", version))
        .await
        .map_err(ServerError::storage_error)?;
    Ok(())
}

async fn upgrade_0_to_1(storage_path: &Path) -> ServerResult<()> {
    let mut files = fs::read_dir(storage_path)
        .await
        .map_err(ServerError::storage_error)?;
    // move all files to subdirectory using the first two characters of the filename
    while let Some(file) = files
        .next_entry()
        .await
        .map_err(ServerError::storage_error)?
    {
        if file
            .file_type()
            .await
            .map_err(ServerError::storage_error)?
            .is_file()
        {
            let name = file.file_name();
            let parents = match name.to_str() {
                Some(name) => {
                    let (level1, level2) = shard_dirs(name);
                    storage_path.join(level1).join(level2)
                }
                // Not reachable through `get_path`, which takes UTF-8 names;
                // shard by bytes so the upgrade still completes.
                None => {
                    let bytes = name.as_bytes();
                    storage_path
                        .join(OsStr::from_bytes(&bytes[..1]))
                        .join(OsStr::from_bytes(&bytes[..bytes.len().min(2)]))
                }
            };
            let new_path = parents.join(name);
            fs::create_dir_all(&parents).await.map_err(|e| {
                ErrorKind::StorageError(anyhow::anyhow!("Failed to create directory {}", e))
            })?;
            fs::rename(&file.path(), &new_path).await.map_err(|e| {
                ErrorKind::StorageError(anyhow::anyhow!(
                    "Failed to move file {} to {}: {}",
                    file.path().display(),
                    new_path.display(),
                    e
                ))
            })?;
        }
    }

    Ok(())
}

/// Returns the two directory levels that the file `name` is stored under:
/// its first character, and its first two characters (or just the first,
/// if it has only one).
fn shard_dirs(name: &str) -> (&str, &str) {
    let mut ends = name.char_indices().map(|(i, c)| i + c.len_utf8());
    let first = ends.next().unwrap_or(0);
    let second = ends.next().unwrap_or(first);
    (&name[..first], &name[..second])
}

impl LocalBackend {
    pub async fn new(config: LocalStorageConfig) -> ServerResult<Self> {
        fs::create_dir_all(&config.path).await.map_err(|e| {
            ErrorKind::StorageError(anyhow::anyhow!(
                "Failed to create storage directory {}: {}",
                config.path.display(),
                e
            ))
        })?;

        let version = read_version(&config.path).await?;
        if version > LAYOUT_VERSION {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Storage directory {} has layout version {}, but this server supports up to {}; \
                 it was written by a newer server",
                config.path.display(),
                version,
                LAYOUT_VERSION
            ))
            .into());
        }
        if version == 0 {
            upgrade_0_to_1(&config.path).await?;
        }
        write_version(&config.path, LAYOUT_VERSION).await?;

        Ok(Self { config })
    }

    /// Returns the path of the file named `p`, under two levels of
    /// directories named after its first one and two characters.
    ///
    /// Fails if `p` is empty, or could resolve outside the storage root: if
    /// it contains a path separator or NUL, or is `.` or `..`.
    fn get_path(&self, p: &str) -> ServerResult<PathBuf> {
        if p.is_empty() || p.contains(['/', '\0']) || p == "." || p == ".." {
            return Err(ErrorKind::StorageError(anyhow::anyhow!("Invalid file name {p:?}")).into());
        }

        let (level1, level2) = shard_dirs(p);
        Ok(self.config.path.join(level1).join(level2).join(p))
    }
}

/// Deletes the file at `path`. A file that is already gone counts as
/// deleted, as with S3's `DeleteObject`.
async fn remove_file(path: &Path) -> ServerResult<()> {
    match fs::remove_file(path).await {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(ServerError::storage_error(e)),
        _ => Ok(()),
    }
}

impl StorageBackend for LocalBackend {
    async fn upload_file(
        &self,
        name: String,
        mut stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile> {
        let path = self.get_path(&name)?;
        fs::create_dir_all(path.parent().unwrap())
            .await
            .map_err(|e| {
                ErrorKind::StorageError(anyhow::anyhow!(
                    "Failed to create directory {}: {}",
                    path.parent().unwrap().display(),
                    e
                ))
            })?;
        let mut file = File::create(&path).await.map_err(|e| {
            ErrorKind::StorageError(anyhow::anyhow!(
                "Failed to create file {}: {}",
                path.display(),
                e
            ))
        })?;

        io::copy(&mut stream, &mut file)
            .await
            .map_err(ServerError::storage_error)?;

        Ok(RemoteFile::Local(LocalRemoteFile { name }))
    }

    async fn delete_file(&self, name: String) -> ServerResult<()> {
        remove_file(&self.get_path(&name)?).await
    }

    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()> {
        let file = if let RemoteFile::Local(file) = file {
            file
        } else {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into());
        };

        remove_file(&self.get_path(&file.name)?).await
    }

    async fn download_file_db(
        &self,
        file: &RemoteFile,
        _prefer_stream: bool,
    ) -> ServerResult<Download> {
        let file = if let RemoteFile::Local(file) = file {
            file
        } else {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into());
        };

        let file = File::open(self.get_path(&file.name)?).await.map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                tracing::error!(name = %file.name, "File is missing from storage");
                ErrorKind::IncompleteNar.into()
            } else {
                ServerError::storage_error(e)
            }
        })?;

        Ok(Download::AsyncRead(Box::new(file)))
    }

    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile> {
        Ok(RemoteFile::Local(LocalRemoteFile { name }))
    }
}
