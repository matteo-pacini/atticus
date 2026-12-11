use super::*;

use tempfile::TempDir;
use tokio::io::AsyncReadExt;

use crate::storage::{HttpRemoteFile, S3RemoteFile};

async fn backend(path: &Path) -> ServerResult<LocalBackend> {
    LocalBackend::new(LocalStorageConfig {
        path: path.to_owned(),
        unknown: Default::default(),
    })
    .await
}

fn local(name: &str) -> RemoteFile {
    RemoteFile::Local(LocalRemoteFile {
        name: name.to_owned(),
    })
}

fn assert_storage_error<T>(result: ServerResult<T>) {
    match result {
        Ok(_) => panic!("expected a storage error, got Ok"),
        Err(e) => {
            let message = e.to_string();
            assert!(
                message.starts_with("Storage error:"),
                "expected a storage error, got: {message}"
            );
        }
    }
}

async fn read_download(download: Download) -> Vec<u8> {
    let Download::AsyncRead(mut reader) = download else {
        panic!("local storage must return a stream");
    };
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    buf
}

/// Collects every regular file under `dir`, canonicalised.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        if ty.is_dir() {
            out.extend(files_under(&entry.path()));
        } else if ty.is_file() {
            out.push(entry.path().canonicalize().unwrap());
        }
    }
    out
}

#[tokio::test]
async fn new_creates_directory_and_version() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("a/b/storage");

    let b = backend(&root).await.unwrap();
    assert_eq!(std::fs::read_to_string(root.join("VERSION")).unwrap(), "1");

    let mut data: &[u8] = b"hello";
    b.upload_file("abcdef".to_owned(), &mut data).await.unwrap();

    let b = backend(&root).await.unwrap();
    assert_eq!(std::fs::read_to_string(root.join("VERSION")).unwrap(), "1");
    assert_eq!(
        std::fs::read(root.join("a/ab/abcdef")).unwrap(),
        b"hello",
        "a second start must keep existing files in place"
    );
    let download = b.download_file_db(&local("abcdef"), false).await.unwrap();
    assert_eq!(read_download(download).await, b"hello");
}

#[tokio::test]
async fn upgrade_0_to_1_moves_root_files() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("abc.chunk"), b"chunk").unwrap();
    std::fs::write(root.join("xy"), b"two").unwrap();
    std::fs::create_dir_all(root.join("q/qr")).unwrap();
    std::fs::write(root.join("q/qr/qrs"), b"nested").unwrap();

    backend(root).await.unwrap();

    assert_eq!(
        std::fs::read(root.join("a/ab/abc.chunk")).unwrap(),
        b"chunk"
    );
    assert_eq!(std::fs::read(root.join("x/xy/xy")).unwrap(), b"two");
    assert_eq!(std::fs::read(root.join("q/qr/qrs")).unwrap(), b"nested");
    assert!(!root.join("abc.chunk").exists());
    assert!(!root.join("xy").exists());
    assert_eq!(std::fs::read_to_string(root.join("VERSION")).unwrap(), "1");
}

#[tokio::test]
async fn upgrade_0_to_1_resumes_after_partial_run() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    // An interrupted upgrade: one file already moved, VERSION not written yet.
    std::fs::create_dir_all(root.join("a/ab")).unwrap();
    std::fs::write(root.join("a/ab/abc"), b"moved").unwrap();
    std::fs::write(root.join("def"), b"pending").unwrap();

    backend(root).await.unwrap();

    assert_eq!(std::fs::read(root.join("a/ab/abc")).unwrap(), b"moved");
    assert_eq!(std::fs::read(root.join("d/de/def")).unwrap(), b"pending");
    assert!(!root.join("def").exists());
    assert_eq!(std::fs::read_to_string(root.join("VERSION")).unwrap(), "1");
}

#[tokio::test]
async fn new_rejects_garbage_version() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("VERSION"), "not a number").unwrap();

    assert_storage_error(backend(tmp.path()).await);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("VERSION")).unwrap(),
        "not a number"
    );
}

#[tokio::test]
#[ignore = "a VERSION newer than supported is silently rewritten to 1 instead of refusing to start"]
async fn new_rejects_newer_version() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("VERSION"), "2").unwrap();

    assert_storage_error(backend(tmp.path()).await);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("VERSION")).unwrap(),
        "2"
    );
}

#[tokio::test]
#[ignore = "the 0 to 1 layout upgrade panics on a file whose name is a single byte"]
async fn upgrade_0_to_1_handles_one_byte_name() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("x"), b"short").unwrap();

    let result = backend(root).await;

    // Either outcome is acceptable as long as the data survives under the root.
    if let Err(e) = result {
        assert!(e.to_string().starts_with("Storage error:"), "{e}");
    }
    let canonical_root = root.canonicalize().unwrap();
    let survivors: Vec<_> = files_under(root)
        .into_iter()
        .filter(|p| p.file_name().unwrap() == "x")
        .collect();
    assert_eq!(survivors.len(), 1, "{survivors:?}");
    assert!(survivors[0].starts_with(&canonical_root));
    assert_eq!(std::fs::read(&survivors[0]).unwrap(), b"short");
}

#[tokio::test]
async fn upload_download_delete_round_trip() {
    let tmp = TempDir::new().unwrap();
    let b = backend(tmp.path()).await.unwrap();
    let payload: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();

    let mut reader: &[u8] = &payload;
    let file = b
        .upload_file("0123-uuid.chunk".to_owned(), &mut reader)
        .await
        .unwrap();
    assert_eq!(file, local("0123-uuid.chunk"));
    assert_eq!(
        file,
        b.make_db_reference("0123-uuid.chunk".to_owned())
            .await
            .unwrap()
    );
    assert_eq!(
        std::fs::read(tmp.path().join("0/01/0123-uuid.chunk")).unwrap(),
        payload
    );

    // `prefer_stream` has no effect: local storage always streams.
    for prefer_stream in [false, true] {
        let download = b.download_file_db(&file, prefer_stream).await.unwrap();
        assert_eq!(read_download(download).await, payload);
    }

    b.delete_file_db(&file).await.unwrap();
    assert!(!tmp.path().join("0/01/0123-uuid.chunk").exists());
    let Err(e) = b.download_file_db(&file, false).await else {
        panic!("a deleted file must not open");
    };
    assert_eq!(
        e.to_string(),
        ServerError::from(ErrorKind::IncompleteNar).to_string()
    );
    assert_storage_error(b.delete_file_db(&file).await);
}

#[tokio::test]
async fn delete_file_by_name() {
    let tmp = TempDir::new().unwrap();
    let b = backend(tmp.path()).await.unwrap();
    let mut data: &[u8] = b"x";
    b.upload_file("named".to_owned(), &mut data).await.unwrap();

    b.delete_file("named".to_owned()).await.unwrap();
    assert!(!tmp.path().join("n/na/named").exists());
    assert_storage_error(b.delete_file("named".to_owned()).await);
}

#[tokio::test]
async fn foreign_remote_files_are_rejected() {
    let tmp = TempDir::new().unwrap();
    let b = backend(tmp.path()).await.unwrap();
    let foreign = [
        RemoteFile::S3(S3RemoteFile {
            region: "us-east-1".to_owned(),
            bucket: "bucket".to_owned(),
            key: "key".to_owned(),
        }),
        RemoteFile::Http(HttpRemoteFile {
            url: "https://example.com/file".to_owned(),
        }),
    ];

    for file in &foreign {
        assert_storage_error(b.download_file_db(file, false).await);
        assert_storage_error(b.delete_file_db(file).await);
    }
}

#[tokio::test]
async fn names_cannot_escape_root() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("a/storage");
    let b = backend(&root).await.unwrap();
    let absolute = tmp.path().join("absolute").to_str().unwrap().to_owned();

    for name in ["../x", "a/../../../../y", absolute.as_str()] {
        let mut data: &[u8] = b"escape";
        // Rejecting the name and storing it inside the root are both fine.
        let _ = b.upload_file(name.to_owned(), &mut data).await;
    }

    let canonical_root = root.canonicalize().unwrap();
    for file in files_under(tmp.path()) {
        assert!(
            file.starts_with(&canonical_root),
            "{} was written outside {}",
            file.display(),
            canonical_root.display()
        );
    }
}

#[tokio::test]
#[ignore = "an empty file name panics instead of returning an error"]
async fn empty_name_is_an_error() {
    let tmp = TempDir::new().unwrap();
    let b = backend(tmp.path()).await.unwrap();
    let mut data: &[u8] = b"x";

    assert_storage_error(b.upload_file(String::new(), &mut data).await);
    assert_storage_error(b.download_file_db(&local(""), false).await);
}

#[tokio::test]
#[ignore = "a file name starting with a multi-byte character panics on a byte-index slice"]
async fn non_ascii_name_does_not_panic() {
    let tmp = TempDir::new().unwrap();
    let b = backend(tmp.path()).await.unwrap();
    let mut data: &[u8] = b"accent";

    // Rejecting the name is acceptable; storing it must round-trip.
    if b.upload_file("éa".to_owned(), &mut data).await.is_ok() {
        let download = b.download_file_db(&local("éa"), false).await.unwrap();
        assert_eq!(read_download(download).await, b"accent");
    }
}
