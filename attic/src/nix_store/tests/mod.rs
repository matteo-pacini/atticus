use super::*;

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

use futures::StreamExt;
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use super::bindings::AsyncWriteAdapter;
pub use crate::testing::test_nar;

/// A store path of valid format that is never present in the store.
const ABSENT_PATH: &str = "/nix/store/00000000000000000000000000000000-attic-test-absent";

/// The one store shared by every test in this process. Tests get it through
/// `connect()` and must never call `NixStore::connect()` directly: on
/// Nix >= 2.31, constructing a second LocalStore runs Nix's ZFS workaround,
/// which opens and then closes `db.sqlite-shm` (NixOS/nix#13826, for #13515).
/// On Linux that close drops every fcntl lock this process holds on the file,
/// including the first store's SQLite lock, so another process (such as a
/// `nix-store --import` child) can truncate the shm under the live mapping and
/// this process gets SIGBUS. A store caches path info per instance, including
/// "invalid" results, so a test must import a path before it queries it.
static STORE: LazyLock<NixStore> =
    LazyLock::new(|| NixStore::connect().expect("Failed to connect to the Nix store"));

fn connect() -> &'static NixStore {
    &STORE
}

/// Evaluates a Nix expression using the command-line interface.
fn cli_eval<T>(expression: &str) -> T
where
    T: DeserializeOwned,
{
    let cli = Command::new("nix-instantiate")
        .args(["--eval", "--json", "-E", expression])
        .output()
        .expect("Failed to evaluate");

    if !cli.status.success() {
        panic!("Evaluation of '{}' failed: {:?}", expression, cli.status);
    }

    let json = std::str::from_utf8(&cli.stdout).expect("Result not valid UTF-8");

    serde_json::from_str(json).expect("Failed to parse output")
}

fn assert_base_name(store: &str, path: &str, expected: &str) {
    let expected = PathBuf::from(expected);

    assert_eq!(
        expected,
        to_base_name(store.as_ref(), path.as_ref()).unwrap(),
    );
}

fn assert_base_name_err(store: &str, path: &str, err: &str) {
    let e = to_base_name(store.as_ref(), path.as_ref()).unwrap_err();

    if let AtticError::InvalidStorePath { path: _, reason } = e {
        assert!(reason.contains(err));
    } else {
        panic!("to_base_name didn't return an InvalidStorePath");
    }
}

#[test]
fn test_connect() {
    connect();
}

#[test]
fn test_store_dir() {
    let store = connect();
    let expected: PathBuf = cli_eval("builtins.storeDir");
    assert_eq!(store.store_dir(), expected);
}

#[test]
fn test_to_base_name() {
    assert_base_name(
        "/nix/store",
        "/nix/store/3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0",
        "3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0",
    );
    assert_base_name(
        "/gnu/store",
        "/gnu/store/3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0/",
        "3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0",
    );
    assert_base_name(
        "/nix/store",
        "/nix/store/3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0/bin/firefox",
        "3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0",
    );
    assert_base_name_err(
        "/gnu/store",
        "/nix/store/3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0",
        "Path is not in store directory",
    );
    assert_base_name_err("/nix/store", "/nix/store", "Path is store directory itself");
    assert_base_name_err(
        "/nix/store",
        "/nix/store/",
        "Path is store directory itself",
    );
    assert_base_name_err("/nix/store", "/nix/store/tooshort", "Path is too short");
    assert_base_name_err(
        "/nix/store",
        "/nix/store/../etc/passwd",
        "Path is too short",
    );

    // Only the length is checked here; StorePath::from_base_name checks the format.
    assert_base_name(
        "/nix/store",
        "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-x",
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-x",
    );
}

#[test]
fn test_base_name() {
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr-ruby-2.7.5");
    StorePath::from_base_name(bn).unwrap();

    // name has invalid UTF-8
    let osstr = OsStr::from_bytes(b"ia70ss13m22znbl8khrf2hq72qmh5drr-\xc3");
    let bn = PathBuf::from(osstr);
    StorePath::from_base_name(bn).unwrap_err();

    // hash has bad characters
    let bn = PathBuf::from("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-ruby-2.7.5");
    StorePath::from_base_name(bn).unwrap_err();

    // name has bad characters
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr-shocking!!!");
    StorePath::from_base_name(bn).unwrap_err();

    // name portion empty
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr-");
    StorePath::from_base_name(bn).unwrap_err();

    // no name portion
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr");
    StorePath::from_base_name(bn).unwrap_err();

    // too short
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq");
    StorePath::from_base_name(bn).unwrap_err();
}

#[test]
fn test_base_name_rejects_comma() {
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr-a,b");
    StorePath::from_base_name(bn).unwrap_err();
}

#[test]
fn test_parse_store_path() {
    let parse =
        |store: &str, path: &str| StorePath::parse_store_path(store.as_ref(), path.as_ref());
    let base = "3iq73s1p4mh4mrflj2k1whkzsimxf0l7-firefox-91.0";

    for path in [
        format!("/nix/store/{base}"),
        format!("/nix/store/{base}/"),
        format!("/nix/store/{base}/bin/firefox"),
    ] {
        let parsed = parse("/nix/store", &path).unwrap();
        assert_eq!(OsStr::new(base), parsed.as_os_str(), "{path}");
        assert_eq!(
            "3iq73s1p4mh4mrflj2k1whkzsimxf0l7",
            parsed.to_hash().as_str()
        );
    }
    assert_eq!(
        OsStr::new(base),
        parse("/gnu/store", &format!("/gnu/store/{base}"))
            .unwrap()
            .as_os_str()
    );

    let path_errors = [
        ("/gnu/store", format!("/nix/store/{base}")),
        ("/nix/store", "/nix/store".to_string()),
        ("/nix/store", "/nix/store/tooshort".to_string()),
        ("/nix/store", "relative/path".to_string()),
    ];
    for (store, path) in path_errors {
        let e = parse(store, &path).unwrap_err();
        assert!(
            matches!(e, AtticError::InvalidStorePath { .. }),
            "{store} {path}: {e}"
        );
    }

    // The hash has a banned character ('e').
    let e = parse(
        "/nix/store",
        "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-firefox-91.0",
    )
    .unwrap_err();
    assert!(matches!(e, AtticError::InvalidStorePathName { .. }), "{e}");
}

#[test]
fn test_store_path_parts() {
    let bn = PathBuf::from("ia70ss13m22znbl8khrf2hq72qmh5drr-ruby-2.7.5");
    let path = StorePath::from_base_name(bn).unwrap();

    assert_eq!("ia70ss13m22znbl8khrf2hq72qmh5drr", path.to_hash().as_str());
    assert_eq!("ruby-2.7.5", path.name());
}

#[test]
fn test_store_path_hash() {
    // valid base-32 hash
    let h = "ia70ss13m22znbl8khrf2hq72qmh5drr".to_string();
    StorePathHash::new(h).unwrap();

    // invalid characters
    let h = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string();
    StorePathHash::new(h).unwrap_err();
    let h = "IA70SS13M22ZNBL8KHRF2HQ72QMH5DRR".to_string();
    StorePathHash::new(h).unwrap_err();

    // too short
    let h = "ia70ss13m22znbl8khrf2hq".to_string();
    StorePathHash::new(h).unwrap_err();
}

#[test]
fn test_store_path_hash_deserialize() {
    let h: StorePathHash = serde_json::from_str("\"ia70ss13m22znbl8khrf2hq72qmh5drr\"").unwrap();
    assert_eq!("ia70ss13m22znbl8khrf2hq72qmh5drr", h.as_str());

    let cases = [
        ("\"ia70ss13m22znbl8khrf2hq\"", "Hash is of invalid length"),
        (
            "\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"",
            "Hash is of invalid format",
        ),
        (
            "\"IA70SS13M22ZNBL8KHRF2HQ72QMH5DRR\"",
            "Hash is of invalid format",
        ),
    ];

    for (json, reason) in cases {
        let e = serde_json::from_str::<StorePathHash>(json).unwrap_err();
        assert!(e.to_string().contains(reason), "{json}: {e}");
    }
}

#[tokio::test]
async fn test_nar_streaming() {
    let store = connect();

    let test_nar = test_nar::NO_DEPS;
    test_nar.import().await.expect("Could not import test NAR");

    let target = test_nar.get_target().expect("Could not create dump target");
    let writer = target.get_writer().await.expect("Could not get writer");

    let store_path = store.parse_store_path(test_nar.path()).unwrap();

    let stream = store.nar_from_path(store_path);
    stream.write_all(writer).await.unwrap();

    target
        .validate()
        .await
        .expect("Could not validate resulting dump");
}

#[tokio::test]
async fn test_compute_fs_closure() {
    use test_nar::{WITH_DEPS_A, WITH_DEPS_B, WITH_DEPS_C};

    let store = connect();

    for nar in [WITH_DEPS_C, WITH_DEPS_B, WITH_DEPS_A] {
        nar.import().await.expect("Could not import test NAR");

        let path = store
            .parse_store_path(nar.path())
            .expect("Could not parse store path");

        let actual: HashSet<StorePath> = store
            .compute_fs_closure(path, false, false, false)
            .await
            .expect("Could not compute closure")
            .into_iter()
            .collect();

        assert_eq!(nar.closure(), actual);
    }
}

#[tokio::test]
async fn test_compute_fs_closure_multi() {
    use test_nar::{NO_DEPS, WITH_DEPS_A, WITH_DEPS_B, WITH_DEPS_C};

    let store = connect();

    for nar in [NO_DEPS, WITH_DEPS_C, WITH_DEPS_B, WITH_DEPS_A] {
        nar.import().await.expect("Could not import test NAR");
    }

    let mut expected = NO_DEPS.closure();
    expected.extend(WITH_DEPS_A.closure());

    let paths = vec![
        store.parse_store_path(WITH_DEPS_A.path()).unwrap(),
        store.parse_store_path(NO_DEPS.path()).unwrap(),
    ];

    let actual: HashSet<StorePath> = store
        .compute_fs_closure_multi(paths, false, false, false)
        .await
        .expect("Could not compute closure")
        .into_iter()
        .collect();

    eprintln!("Closure: {:#?}", actual);

    assert_eq!(expected, actual);
}

/// Instantiates the derivation that built [`test_nar::NO_DEPS`] and returns its
/// `.drv` path, which `NO_DEPS` records as its deriver.
fn instantiate_no_deps_drv() -> StorePath {
    // The builder is imported by name and NAR serialisation, executable bit
    // included, so the file must be named and moded as in the repo for the
    // `.drv` to hash to the recorded deriver.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("no-deps.nix");
    std::fs::write(
        &file,
        include_bytes!("../../testing/test_nar/drv/no-deps.nix"),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cli = Command::new("nix-instantiate")
        .arg(&file)
        .output()
        .expect("Failed to instantiate");
    assert!(cli.status.success(), "nix-instantiate failed: {cli:?}");

    let drv = std::str::from_utf8(&cli.stdout).unwrap().trim_end();
    assert_eq!(
        "/nix/store/dvz2n7iqlpa2rs9mqhx4mhkzrgrpca8v-attic-test-no-deps.drv",
        drv
    );

    connect().parse_store_path(drv).unwrap()
}

#[tokio::test]
async fn test_compute_fs_closure_derivers_outputs() {
    let nar = test_nar::NO_DEPS;
    nar.import().await.expect("Could not import test NAR");
    let drv = instantiate_no_deps_drv();

    let store = connect();
    let output = store.parse_store_path(nar.path()).unwrap();

    let closure = |path: &StorePath, include_outputs, include_derivers| {
        let path = path.clone();
        async move {
            store
                .compute_fs_closure(path, false, include_outputs, include_derivers)
                .await
                .expect("Could not compute closure")
                .into_iter()
                .collect::<HashSet<StorePath>>()
        }
    };

    // The `.drv` and its builder source, but not the output.
    let drv_closure = closure(&drv, false, false).await;
    assert!(drv_closure.contains(&drv));
    assert!(!drv_closure.contains(&output));

    let mut expected = drv_closure.clone();
    expected.insert(output.clone());

    assert_eq!(nar.closure(), closure(&output, true, false).await);
    assert_eq!(expected, closure(&output, false, true).await);
    assert_eq!(expected, closure(&drv, true, false).await);

    let multi: HashSet<StorePath> = store
        .compute_fs_closure_multi(vec![output], false, false, true)
        .await
        .expect("Could not compute closure")
        .into_iter()
        .collect();
    assert_eq!(expected, multi);
}

#[tokio::test]
async fn test_query_path_info() {
    use test_nar::{WITH_DEPS_B, WITH_DEPS_C};

    let store = connect();

    for nar in [WITH_DEPS_C, WITH_DEPS_B] {
        nar.import().await.expect("Could not import test NAR");
    }

    let nar = WITH_DEPS_B;
    let path = store.parse_store_path(nar.path()).unwrap();
    let path_info = store
        .query_path_info(path)
        .await
        .expect("Could not query path info");

    eprintln!("Path info: {:?}", path_info);

    assert_eq!(nar.nar().len() as u64, path_info.nar_size);
    assert_eq!(
        vec![PathBuf::from(
            "3k1wymic8p7h5pfcqfhh0jan8ny2a712-attic-test-with-deps-c-final"
        ),],
        path_info.references
    );
}

#[tokio::test]
async fn test_follow_store_path() {
    let store = connect();

    let nar = test_nar::NO_DEPS;
    nar.import().await.expect("Could not import test NAR");
    let expected = store.parse_store_path(nar.path()).unwrap();

    let dir = tempfile::tempdir().unwrap();

    let link = dir.path().join("result");
    symlink(nar.path(), &link).unwrap();
    assert_eq!(expected, store.follow_store_path(&link).unwrap());

    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("missing"), &dangling).unwrap();
    assert!(matches!(
        store.follow_store_path(&dangling),
        Err(AtticError::IoError { .. })
    ));

    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(matches!(
        store.follow_store_path(&file),
        Err(AtticError::InvalidStorePath {
            reason: "Path is not in store directory",
            ..
        })
    ));
}

#[tokio::test]
async fn test_absent_path() {
    let store = connect();
    let absent = store.parse_store_path(ABSENT_PATH).unwrap();

    assert!(matches!(
        store.query_path_info(absent.clone()).await,
        Err(AtticError::CxxError { .. })
    ));
    assert!(matches!(
        store
            .compute_fs_closure(absent.clone(), false, false, false)
            .await,
        Err(AtticError::CxxError { .. })
    ));
    assert!(matches!(
        store
            .compute_fs_closure_multi(vec![absent.clone()], false, false, false)
            .await,
        Err(AtticError::CxxError { .. })
    ));

    let mut stream = store.nar_from_path(absent);
    let first = timeout(Duration::from_secs(30), stream.next())
        .await
        .expect("NAR stream did not report the error");
    assert!(matches!(first, Some(Err(AtticError::CxxError { .. }))));
}

#[tokio::test]
async fn test_compute_fs_closure_multi_empty() {
    let store = connect();

    let closure = store
        .compute_fs_closure_multi(Vec::new(), false, false, false)
        .await
        .expect("Could not compute closure");

    assert!(closure.is_empty());
}

#[tokio::test]
async fn test_nar_stream_errors() {
    let (adapter, mut sender) = AsyncWriteAdapter::new();
    std::thread::spawn(move || sender.rust_error(io::Error::other("boom")).unwrap())
        .join()
        .unwrap();

    let items: Vec<_> = adapter.take(2).collect().await;
    assert!(matches!(
        &items[0],
        Err(AtticError::CxxError { exception }) if exception == "boom"
    ));
    assert!(matches!(
        &items[1],
        Err(AtticError::IoError { error }) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

/// A NAR whose producer stops without signalling the end is truncated, not complete.
#[tokio::test]
async fn test_nar_stream_without_eof() {
    let (adapter, sender) = AsyncWriteAdapter::new();
    drop(sender);

    let result = adapter.write_all(Box::new(tokio::io::sink())).await;
    assert!(matches!(
        result,
        Err(AtticError::IoError { error }) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

#[tokio::test]
async fn test_is_valid_path() {
    let store = connect();

    let nar = test_nar::NO_DEPS;
    nar.import().await.expect("Could not import test NAR");

    let valid = store.parse_store_path(nar.path()).unwrap();
    assert!(
        store
            .is_valid_path(valid)
            .await
            .expect("Could not check validity")
    );

    let absent = store.parse_store_path(ABSENT_PATH).unwrap();
    assert!(
        !store
            .is_valid_path(absent)
            .await
            .expect("Could not check validity")
    );
}
