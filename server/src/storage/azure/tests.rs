use super::*;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
use futures::stream;
use object_store::memory::InMemory;
use tempfile::NamedTempFile;

/// The well-known Azurite development account key. It protects nothing.
const DEV_ACCOUNT_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

fn parse(toml: &str) -> Result<AzureStorageConfig, String> {
    toml::from_str(toml).map_err(|e| e.to_string())
}

fn parse_with_auth(auth: &str) -> Result<AzureStorageConfig, String> {
    parse(&format!(
        "account = \"account\"\ncontainer = \"container\"\n{auth}"
    ))
}

fn azure_file(account: &str, container: &str, key: &str) -> RemoteFile {
    RemoteFile::Azure(AzureRemoteFile {
        account: account.to_owned(),
        container: container.to_owned(),
        key: key.to_owned(),
    })
}

/// Returns a file holding the development account key, followed by a newline.
fn key_file() -> NamedTempFile {
    let file = NamedTempFile::new().unwrap();
    std::fs::write(file.path(), format!("{DEV_ACCOUNT_KEY}\n")).unwrap();
    file
}

/// Returns a backend with account key credentials and `endpoint`, if given.
async fn key_backend(key: &NamedTempFile, endpoint: Option<&str>) -> AzureBackend {
    let endpoint = endpoint
        .map(|e| format!("endpoint = \"{e}\"\n"))
        .unwrap_or_default();
    let config = parse(&format!(
        "account = \"devstoreaccount1\"\ncontainer = \"attic\"\n{endpoint}account-key-file = \"{}\"",
        key.path().display()
    ))
    .unwrap();
    AzureBackend::new(config).await.unwrap()
}

/// Returns `len` bytes of a pattern that does not repeat at block boundaries.
fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A reader that yields `data`, then fails if `fail` is set.
fn reader(data: &[u8], fail: bool) -> impl AsyncRead + Unpin + Send + use<> {
    let items: Vec<io::Result<Bytes>> = data
        .chunks(1 << 20)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .chain(fail.then(|| Err(io::Error::other("client went away"))))
        .collect();
    StreamReader::new(stream::iter(items))
}

#[test]
fn account_key_config() {
    let config = parse(
        r#"
        account = "account"
        container = "container"
        endpoint = "https://proxy.example/account///"
        account-key-file = "/run/credentials/atticd.service/azure-key"
        "#,
    )
    .unwrap();

    assert_eq!(config.account, "account");
    assert_eq!(config.container, "container");
    assert_eq!(config.endpoint.as_str(), "https://proxy.example/account");
    assert_eq!(
        config.credentials,
        AzureCredentials::AccountKey {
            file: "/run/credentials/atticd.service/azure-key".into()
        }
    );
    assert!(config.unknown_keys().is_empty());
}

#[test]
fn managed_identity_is_the_default() {
    let config = parse_with_auth("").unwrap();
    assert_eq!(
        config.endpoint.as_str(),
        "https://account.blob.core.windows.net/"
    );
    assert_eq!(
        config.credentials,
        AzureCredentials::ManagedIdentity { client_id: None }
    );

    let config = parse_with_auth(r#"client-id = "id""#).unwrap();
    assert_eq!(
        config.credentials,
        AzureCredentials::ManagedIdentity {
            client_id: Some("id".to_owned())
        }
    );
}

#[test]
fn workload_identity_config() {
    let config = parse_with_auth(
        r#"
        client-id = "id"
        tenant-id = "tenant"
        federated-token-file = "/var/run/secrets/azure/tokens/azure-identity-token"
        "#,
    )
    .unwrap();
    assert_eq!(
        config.credentials,
        AzureCredentials::WorkloadIdentity {
            client_id: "id".to_owned(),
            tenant_id: "tenant".to_owned(),
            federated_token_file: "/var/run/secrets/azure/tokens/azure-identity-token".into(),
        }
    );
}

#[test]
fn client_secret_config() {
    let config = parse_with_auth(
        r#"
        client-id = "id"
        tenant-id = "tenant"
        client-secret-file = "/run/credentials/atticd.service/azure-secret"
        "#,
    )
    .unwrap();
    assert_eq!(
        config.credentials,
        AzureCredentials::ClientSecret {
            client_id: "id".to_owned(),
            tenant_id: "tenant".to_owned(),
            secret_file: "/run/credentials/atticd.service/azure-secret".into(),
        }
    );
}

#[test]
fn conflicting_or_incomplete_credentials_are_rejected() {
    let cases = [
        (
            "account-key-file = \"k\"\nclient-secret-file = \"s\"\nclient-id = \"i\"\ntenant-id = \"t\"",
            "only one of",
        ),
        (
            "client-secret-file = \"s\"\nfederated-token-file = \"f\"\nclient-id = \"i\"\ntenant-id = \"t\"",
            "only one of",
        ),
        (
            "account-key-file = \"k\"\nclient-id = \"i\"",
            "`account-key-file` cannot be combined",
        ),
        (
            "client-secret-file = \"s\"\nclient-id = \"i\"",
            "`client-secret-file` requires",
        ),
        (
            "federated-token-file = \"f\"\ntenant-id = \"t\"",
            "`federated-token-file` requires",
        ),
        ("tenant-id = \"t\"", "`tenant-id` requires"),
    ];

    for (auth, expected) in cases {
        let e = parse_with_auth(auth).unwrap_err();
        assert!(
            e.contains(expected),
            "{auth:?}: expected {expected:?} in {e}"
        );
    }
}

#[test]
fn invalid_endpoints_and_accounts_are_rejected() {
    for endpoint in [
        "http://account.blob.core.windows.net",
        "https://user:pass@account.blob.core.windows.net",
        "https://account.blob.core.windows.net/?sv=1",
        "https://account.blob.core.windows.net/#x",
        "not a url",
    ] {
        let e = parse_with_auth(&format!("endpoint = \"{endpoint}\"")).unwrap_err();
        assert!(e.contains("invalid Azure endpoint"), "{endpoint}: {e}");
    }

    for account in ["ab", "Account", "account-name", &"a".repeat(25)] {
        let e = parse(&format!(
            "account = \"{account}\"\ncontainer = \"container\""
        ))
        .unwrap_err();
        assert!(e.contains("invalid Azure storage account name"), "{e}");
    }
}

#[test]
fn remote_file_json_shape() {
    let file = azure_file("account", "container", "abc.chunk");
    let json = r#"{"Azure":{"account":"account","container":"container","key":"abc.chunk"}}"#;

    assert_eq!(serde_json::to_string(&file).unwrap(), json);
    assert_eq!(serde_json::from_str::<RemoteFile>(json).unwrap(), file);
    assert_eq!(file.remote_file_id(), "azure:account/container/abc.chunk");
}

#[tokio::test]
async fn missing_account_key_file_is_an_error() {
    let config = parse_with_auth(r#"account-key-file = "/nonexistent/atticus-azure-key""#).unwrap();
    let e = AzureBackend::new(config).await.unwrap_err();
    assert!(
        e.to_string()
            .contains("Failed to read the Azure account key file /nonexistent/atticus-azure-key"),
        "{e}"
    );
}

#[tokio::test]
async fn references_must_match_the_account_and_container() {
    let key = key_file();
    let backend = key_backend(&key, None).await;

    let reference = backend.make_db_reference("abc.chunk".into()).await.unwrap();
    assert_eq!(
        reference,
        azure_file("devstoreaccount1", "attic", "abc.chunk")
    );
    assert_eq!(
        backend.path_from_ref(&reference).unwrap(),
        Path::from("abc.chunk")
    );

    // Both are rejected before any request is made.
    for file in [
        azure_file("otheraccount", "attic", "abc.chunk"),
        azure_file("devstoreaccount1", "other", "abc.chunk"),
    ] {
        let e = backend.delete_file_db(&file).await.unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
        let Err(e) = backend.download_file_db(&file, true).await else {
            panic!("a reference to another container must not be downloaded");
        };
        assert!(e.to_string().contains("does not match"), "{e}");
    }

    let http = RemoteFile::Http(super::super::HttpRemoteFile {
        url: "https://example.com/abc.chunk".to_owned(),
    });
    let e = backend.delete_file_db(&http).await.unwrap_err();
    assert!(
        e.to_string()
            .contains("Does not understand the remote file reference"),
        "{e}"
    );
}

#[tokio::test]
async fn signed_url_with_an_account_key() {
    let key = key_file();

    for (endpoint, base) in [
        (
            None,
            "https://devstoreaccount1.blob.core.windows.net/attic/dir/abc.chunk",
        ),
        (
            Some("https://server:10000/devstoreaccount1/"),
            "https://server:10000/devstoreaccount1/attic/dir/abc.chunk",
        ),
    ] {
        let backend = key_backend(&key, endpoint).await;
        let file = azure_file("devstoreaccount1", "attic", "dir/abc.chunk");
        let Download::Url(url) = backend.download_file_db(&file, false).await.unwrap() else {
            panic!("prefer_stream = false must return a SAS URL");
        };

        let (url_base, query) = url.split_once('?').unwrap();
        assert_eq!(url_base, base);
        let params: Vec<_> = query.split('&').collect();
        assert!(params.contains(&"sp=r"), "{url}");
        for prefix in ["sig=", "se=", "sv="] {
            assert!(
                params.iter().any(|p| p.starts_with(prefix)),
                "{prefix} not in {url}"
            );
        }
    }
}

#[tokio::test]
async fn upload_stores_every_byte() {
    for len in [
        0,
        42,
        BLOCK_SIZE - 1,
        BLOCK_SIZE,
        BLOCK_SIZE + 42,
        2 * BLOCK_SIZE,
    ] {
        let store = InMemory::new();
        let path = Path::from("abc.chunk");
        let data = data(len);

        upload(&store, &path, &mut reader(&data, false))
            .await
            .unwrap();

        let stored = store.get(&path).await.unwrap().bytes().await.unwrap();
        assert!(stored == data, "{len} bytes were not stored intact");
    }
}

#[tokio::test]
async fn truncated_upload_commits_nothing() {
    for len in [
        0,
        42,
        BLOCK_SIZE - 1,
        BLOCK_SIZE,
        BLOCK_SIZE + 42,
        2 * BLOCK_SIZE,
    ] {
        let store = InMemory::new();
        let path = Path::from("abc.chunk");

        let result = upload(&store, &path, &mut reader(&data(len), true)).await;

        assert!(
            result.is_err(),
            "a read error after {len} bytes must fail the upload"
        );
        assert!(
            matches!(
                store.head(&path).await,
                Err(object_store::Error::NotFound { .. })
            ),
            "a read error after {len} bytes must not commit an object"
        );
    }
}

/// An in-memory store whose single puts fail, whose `fail_part`th block fails, or
/// whose reads fail.
#[derive(Debug)]
struct FailingStore {
    inner: InMemory,
    fail_put: bool,
    fail_part: Option<usize>,
    fail_get: bool,
}

impl FailingStore {
    fn new(fail_put: bool, fail_part: Option<usize>) -> Self {
        Self {
            inner: InMemory::new(),
            fail_put,
            fail_part,
            fail_get: false,
        }
    }
}

fn injected_error() -> object_store::Error {
    object_store::Error::Generic {
        store: "FailingStore",
        source: "injected request failure".into(),
    }
}

impl std::fmt::Display for FailingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FailingStore")
    }
}

#[async_trait::async_trait]
impl ObjectStore for FailingStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        if self.fail_put {
            return Err(injected_error());
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        let inner = self.inner.put_multipart_opts(location, opts).await?;
        Ok(Box::new(FailingUpload {
            inner,
            parts: 0,
            fail_part: self.fail_part,
        }))
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        if self.fail_get {
            return Err(injected_error());
        }
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<'static, object_store::Result<Path>>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

/// A block upload whose `fail_part`th block (counting from 1) fails.
#[derive(Debug)]
struct FailingUpload {
    inner: Box<dyn object_store::MultipartUpload>,
    parts: usize,
    fail_part: Option<usize>,
}

#[async_trait::async_trait]
impl object_store::MultipartUpload for FailingUpload {
    fn put_part(&mut self, data: object_store::PutPayload) -> object_store::UploadPart {
        self.parts += 1;
        if self.fail_part == Some(self.parts) {
            return Box::pin(async { Err(injected_error()) });
        }
        self.inner.put_part(data)
    }

    async fn complete(&mut self) -> object_store::Result<object_store::PutResult> {
        self.inner.complete().await
    }

    async fn abort(&mut self) -> object_store::Result<()> {
        self.inner.abort().await
    }
}

#[tokio::test]
async fn failed_request_commits_nothing() {
    let cases = [
        (FailingStore::new(true, None), 42),
        (FailingStore::new(false, Some(1)), 2 * BLOCK_SIZE + 42),
        (FailingStore::new(false, Some(3)), 2 * BLOCK_SIZE + 42),
    ];

    for (store, len) in cases {
        let path = Path::from("abc.chunk");
        let description = format!(
            "fail_put = {}, fail_part = {:?}, {len} bytes",
            store.fail_put, store.fail_part
        );

        let result = upload(&store, &path, &mut reader(&data(len), false)).await;

        assert!(result.is_err(), "{description} must fail the upload");
        assert!(
            matches!(
                store.head(&path).await,
                Err(object_store::Error::NotFound { .. })
            ),
            "{description} must not commit an object"
        );
    }
}

#[tokio::test]
async fn streaming_reads_the_blob() {
    let store = InMemory::new();
    let path = Path::from("abc.chunk");
    let data = data(42);
    store.put(&path, data.clone().into()).await.unwrap();

    let Download::AsyncRead(mut reader) = stream(&store, &path).await.unwrap() else {
        panic!("stream must return a reader");
    };
    let mut read = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut read)
        .await
        .unwrap();
    assert_eq!(read, data);
}

#[tokio::test]
async fn streaming_a_missing_blob_is_incomplete_nar() {
    let Err(e) = stream(&InMemory::new(), &Path::from("abc.chunk")).await else {
        panic!("a missing blob must be an error");
    };
    assert_eq!(
        e.to_string(),
        ServerError::from(ErrorKind::IncompleteNar).to_string()
    );
}

#[tokio::test]
async fn streaming_with_another_error_is_a_storage_error() {
    let store = FailingStore {
        fail_get: true,
        ..FailingStore::new(false, None)
    };
    let Err(e) = stream(&store, &Path::from("abc.chunk")).await else {
        panic!("a failed read must be an error");
    };
    let message = e.to_string();
    assert!(message.starts_with("Storage error:"), "{message}");
}

#[tokio::test]
async fn debug_redacts_account_key() {
    let key = key_file();
    let backend = key_backend(&key, None).await;
    let decoded = BASE64_STANDARD.decode(DEV_ACCOUNT_KEY).unwrap();
    // The client holds the decoded key, which a derived Debug prints as a byte list.
    let decoded_prefix = decoded[..16]
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");

    for debug in [format!("{backend:?}"), format!("{backend:#?}")] {
        let compact: String = debug.split_whitespace().collect();
        assert!(!debug.contains(DEV_ACCOUNT_KEY), "{debug}");
        assert!(!compact.contains(&decoded_prefix), "{debug}");
        assert!(debug.contains(r#"container: "attic""#), "{debug}");
    }
    assert_eq!(
        format!("{backend:?}"),
        format!("AzureBackend {{ config: {:?}, .. }}", backend.config)
    );
}
