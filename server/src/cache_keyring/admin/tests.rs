use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use sea_orm::{ActiveValue::Set, Database};
use sea_orm_migration::MigratorTrait;

use super::*;
use crate::database::entity::Json;
use crate::database::migration::Migrator;
use attic::signing::NixKeypair;

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];
const K3: [u8; 32] = [3; 32];

/// Kids of `K1` and `K2`, as pinned in the keyring tests.
const KID_1: &str = "a788d270";
const KID_2: &str = "99d12414";

/// A temporary directory, removed with its contents on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "atticus-cache-keys-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keyring(current: Option<[u8; 32]>, previous: &[[u8; 32]]) -> CacheKeyring {
    CacheKeyring::from_keys(current, previous).unwrap()
}

/// Returns a new keypair and its plaintext form.
fn keypair(name: &str) -> (NixKeypair, String) {
    let keypair = NixKeypair::generate(name).unwrap();
    let plaintext = keypair.export_keypair();
    (keypair, plaintext)
}

/// Returns the base64 part of a plaintext keypair, which holds the secret key.
fn secret_of(plaintext: &str) -> &str {
    plaintext.split_once(':').unwrap().1
}

async fn migrate(db: &DatabaseConnection) {
    Migrator::up(db, None).await.unwrap();
}

async fn memory_database() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate(&db).await;
    db
}

/// Inserts a cache with the stored keypair `stored`.
async fn insert(db: &DatabaseConnection, name: &str, stored: &str, deleted: bool) {
    Cache::insert(cache::ActiveModel {
        name: Set(name.to_string()),
        keypair: Set(stored.to_string()),
        is_public: Set(false),
        store_dir: Set("/nix/store".to_string()),
        priority: Set(41),
        upstream_cache_key_names: Set(Json(Vec::new())),
        created_at: Set(Utc::now()),
        deleted_at: Set(deleted.then(Utc::now)),
        ..Default::default()
    })
    .exec(db)
    .await
    .unwrap();
}

/// Returns the stored keypair of the cache `name`.
async fn stored(db: &DatabaseConnection, name: &str) -> String {
    Cache::find()
        .filter(cache::Column::Name.eq(name))
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .keypair
}

/// Overwrites the stored keypair of the cache `name`, as a server would.
async fn set_stored(db: &DatabaseConnection, name: &str, value: &str) {
    Cache::update_many()
        .col_expr(cache::Column::Keypair, Expr::value(value))
        .filter(cache::Column::Name.eq(name))
        .exec(db)
        .await
        .unwrap();
}

async fn run(db: &DatabaseConnection, keyring: &CacheKeyring, conversion: Conversion) -> Report {
    convert(db, keyring, conversion, false, |_| {})
        .await
        .unwrap()
}

/// Returns the outcomes of a report by cache name, as short labels.
fn outcomes(report: &Report) -> Vec<(&str, &'static str)> {
    report
        .rows
        .iter()
        .map(|row| {
            let label = match row.outcome {
                RowOutcome::Converted => "converted",
                RowOutcome::Unchanged => "unchanged",
                RowOutcome::Left => "left",
                RowOutcome::Gone => "gone",
                RowOutcome::Conflict => "conflict",
                RowOutcome::Failed(_) => "failed",
            };
            (row.cache.as_str(), label)
        })
        .collect()
}

/// Asserts that `value` is an envelope under `kid` that opens to `plaintext`.
fn assert_envelope(keyring: &CacheKeyring, name: &str, value: &str, kid: &str, plaintext: &str) {
    assert_eq!(classify(value), StoredKeypair::Envelope { kid });
    assert_eq!(
        keyring.open(name, value).unwrap().export_keypair(),
        plaintext
    );
}

#[tokio::test]
async fn test_status() {
    let db = memory_database().await;
    let k1 = keyring(Some(K1), &[]);
    let k2 = keyring(Some(K2), &[]);
    let k3 = keyring(Some(K3), &[]);

    let (_, plain) = keypair("plain");
    insert(&db, "plain", &plain, false).await;
    let (_, plain_deleted) = keypair("plain-deleted");
    insert(&db, "plain-deleted", &plain_deleted, true).await;
    let (kp, _) = keypair("current");
    insert(&db, "current", &k1.seal("current", &kp).unwrap(), false).await;
    let (kp, _) = keypair("previous");
    insert(&db, "previous", &k2.seal("previous", &kp).unwrap(), true).await;
    let (kp, _) = keypair("unknown");
    let unknown = k3.seal("unknown", &kp).unwrap();
    insert(&db, "unknown", &unknown, false).await;
    let (kp, _) = keypair("swapped");
    insert(&db, "swapped", &k1.seal("other", &kp).unwrap(), false).await;
    insert(&db, "v2", "atticus-enc-v2.x", true).await;
    insert(&db, "corrupt", "garbage", false).await;

    let ring = keyring(Some(K1), &[K2]);
    let status = status(&db, Some(&ring)).await.unwrap();

    let unknown_kid = match classify(&unknown) {
        StoredKeypair::Envelope { kid } => kid.to_string(),
        other => panic!("{other:?}"),
    };
    let envelope = |kid: &str, role| Form::Envelope {
        kid: kid.to_string(),
        role,
    };
    let count = |live, deleted| Count { live, deleted };
    let expected: BTreeMap<Form, Count> = [
        (Form::Plaintext, count(1, 1)),
        (envelope(KID_1, KekRole::Current), count(2, 0)),
        (envelope(KID_2, KekRole::Previous), count(0, 1)),
        (envelope(&unknown_kid, KekRole::Unknown), count(1, 0)),
        (
            Form::UnsupportedVersion {
                version: "2".to_string(),
            },
            count(0, 1),
        ),
        (Form::Corrupt, count(1, 0)),
    ]
    .into_iter()
    .collect();
    assert_eq!(status.counts, expected);
    assert_eq!(status.live_plaintext(), 1);

    let failures: Vec<_> = status
        .failures
        .iter()
        .map(|f| (f.cache.as_str(), f.deleted, f.error.to_string()))
        .collect();
    assert_eq!(failures.len(), 4, "{failures:?}");
    assert!(matches!(
        &status.failures[0].error,
        RowError::Keyring(KeyringError::UnknownKek { kid }) if *kid == unknown_kid
    ));
    assert!(matches!(
        &status.failures[1].error,
        RowError::Keyring(KeyringError::Decrypt { .. })
    ));
    assert_eq!(
        failures
            .iter()
            .map(|(name, deleted, _)| (*name, *deleted))
            .collect::<Vec<_>>(),
        [
            ("unknown", false),
            ("swapped", false),
            ("v2", true),
            ("corrupt", false)
        ]
    );

    // Without a keyring every envelope is unknown and fails to open.
    let status = super::status(&db, None).await.unwrap();
    assert!(status.counts.keys().all(|form| !matches!(
        form,
        Form::Envelope {
            role: KekRole::Current | KekRole::Previous,
            ..
        }
    )));
    assert_eq!(status.failures.len(), 6);
}

#[tokio::test]
async fn test_encrypt() {
    let db = memory_database().await;
    let old = keyring(Some(K2), &[]);
    let ring = keyring(Some(K1), &[K2]);

    let (_, live) = keypair("live");
    insert(&db, "live", &live, false).await;
    let (_, deleted) = keypair("deleted");
    insert(&db, "deleted", &deleted, true).await;
    let (kp, _) = keypair("sealed-old");
    let sealed_old = old.seal("sealed-old", &kp).unwrap();
    insert(&db, "sealed-old", &sealed_old, true).await;
    let (kp, _) = keypair("sealed");
    let sealed = ring.seal("sealed", &kp).unwrap();
    insert(&db, "sealed", &sealed, false).await;

    let report = run(&db, &ring, Conversion::Encrypt).await;
    assert_eq!(
        outcomes(&report),
        [
            ("live", "converted"),
            ("deleted", "converted"),
            ("sealed-old", "unchanged"),
            ("sealed", "unchanged"),
        ]
    );
    assert!(!report.rows[0].deleted && report.rows[1].deleted);

    assert_envelope(&ring, "live", &stored(&db, "live").await, KID_1, &live);
    assert_envelope(
        &ring,
        "deleted",
        &stored(&db, "deleted").await,
        KID_1,
        &deleted,
    );
    assert_eq!(stored(&db, "sealed-old").await, sealed_old);
    assert_eq!(stored(&db, "sealed").await, sealed);

    // A second run changes nothing.
    let before = [stored(&db, "live").await, stored(&db, "deleted").await];
    let report = run(&db, &ring, Conversion::Encrypt).await;
    assert_eq!(report.count(|o| matches!(o, RowOutcome::Unchanged)), 4);
    assert_eq!(stored(&db, "live").await, before[0]);
    assert_eq!(stored(&db, "deleted").await, before[1]);
}

#[tokio::test]
async fn test_rewrap() {
    let db = memory_database().await;
    let old = keyring(Some(K1), &[]);
    let ring = keyring(Some(K2), &[K1]);

    let (kp, live) = keypair("live");
    insert(&db, "live", &old.seal("live", &kp).unwrap(), false).await;
    let (kp, deleted) = keypair("deleted");
    insert(&db, "deleted", &old.seal("deleted", &kp).unwrap(), true).await;
    let (kp, _) = keypair("current");
    let current = ring.seal("current", &kp).unwrap();
    insert(&db, "current", &current, false).await;
    let (_, plain) = keypair("plain");
    insert(&db, "plain", &plain, false).await;

    let report = run(&db, &ring, Conversion::Rewrap).await;
    assert_eq!(
        outcomes(&report),
        [
            ("live", "converted"),
            ("deleted", "converted"),
            ("current", "unchanged"),
            ("plain", "left"),
        ]
    );
    assert_envelope(&ring, "live", &stored(&db, "live").await, KID_2, &live);
    assert_envelope(
        &ring,
        "deleted",
        &stored(&db, "deleted").await,
        KID_2,
        &deleted,
    );
    assert_eq!(stored(&db, "current").await, current);
    assert_eq!(stored(&db, "plain").await, plain);

    // The old key is no longer needed.
    let new_only = keyring(Some(K2), &[]);
    let status = status(&db, Some(&new_only)).await.unwrap();
    assert!(status.failures.is_empty(), "{:?}", status.failures);

    let report = run(&db, &ring, Conversion::Rewrap).await;
    assert_eq!(
        outcomes(&report),
        [
            ("live", "unchanged"),
            ("deleted", "unchanged"),
            ("current", "unchanged"),
            ("plain", "left"),
        ]
    );
}

#[tokio::test]
async fn test_decrypt() {
    let db = memory_database().await;
    let k1 = keyring(Some(K1), &[]);
    let k2 = keyring(Some(K2), &[]);

    let (kp, live) = keypair("live");
    insert(&db, "live", &k1.seal("live", &kp).unwrap(), false).await;
    let (kp, deleted) = keypair("deleted");
    insert(&db, "deleted", &k2.seal("deleted", &kp).unwrap(), true).await;
    let (_, plain) = keypair("plain");
    insert(&db, "plain", &plain, false).await;

    // Refused while a current key is configured, and nothing changes.
    let sealed = stored(&db, "live").await;
    for ring in [keyring(Some(K1), &[K2]), keyring(Some(K3), &[K1, K2])] {
        let error = convert(&db, &ring, Conversion::Decrypt, false, |_| {})
            .await
            .unwrap_err();
        assert!(matches!(error, Error::CurrentKeyConfigured), "{error:?}");
    }
    assert_eq!(stored(&db, "live").await, sealed);

    let decrypt_only = keyring(None, &[K1, K2]);
    let report = run(&db, &decrypt_only, Conversion::Decrypt).await;
    assert_eq!(
        outcomes(&report),
        [
            ("live", "converted"),
            ("deleted", "converted"),
            ("plain", "unchanged"),
        ]
    );
    assert_eq!(stored(&db, "live").await, live);
    assert_eq!(stored(&db, "deleted").await, deleted);
    assert_eq!(stored(&db, "plain").await, plain);

    let report = run(&db, &decrypt_only, Conversion::Decrypt).await;
    assert_eq!(report.count(|o| matches!(o, RowOutcome::Unchanged)), 3);
}

#[tokio::test]
async fn test_writers_need_a_current_key() {
    let db = memory_database().await;
    let (_, plain) = keypair("plain");
    insert(&db, "plain", &plain, false).await;

    let decrypt_only = keyring(None, &[K1]);
    for conversion in [Conversion::Encrypt, Conversion::Rewrap] {
        let error = convert(&db, &decrypt_only, conversion, false, |_| {})
            .await
            .unwrap_err();
        assert!(matches!(error, Error::NoCurrentKey), "{error:?}");
    }
    assert_eq!(stored(&db, "plain").await, plain);
}

#[tokio::test]
async fn test_dry_run() {
    let db = memory_database().await;
    let ring = keyring(Some(K1), &[]);
    let (_, plain) = keypair("plain");
    insert(&db, "plain", &plain, false).await;
    insert(&db, "corrupt", "garbage", false).await;

    let mut seen = Vec::new();
    let report = convert(&db, &ring, Conversion::Encrypt, true, |row| {
        seen.push(row.cache.clone())
    })
    .await
    .unwrap();
    assert_eq!(seen, ["plain", "corrupt"]);
    assert_eq!(
        outcomes(&report),
        [("plain", "converted"), ("corrupt", "failed")]
    );
    assert_eq!(stored(&db, "plain").await, plain);
}

#[tokio::test]
async fn test_failures_do_not_stop_the_run() {
    let db = memory_database().await;
    let k3 = keyring(Some(K3), &[]);
    let decrypt_only = keyring(None, &[K1]);
    let k1 = keyring(Some(K1), &[]);

    let (kp, _) = keypair("unknown");
    let unknown = k3.seal("unknown", &kp).unwrap();
    insert(&db, "unknown", &unknown, false).await;
    let (kp, _) = keypair("swapped");
    let swapped = k1.seal("other", &kp).unwrap();
    insert(&db, "swapped", &swapped, false).await;
    insert(&db, "corrupt", "garbage", true).await;
    let (kp, ok) = keypair("ok");
    insert(&db, "ok", &k1.seal("ok", &kp).unwrap(), false).await;

    let report = run(&db, &decrypt_only, Conversion::Decrypt).await;
    assert_eq!(
        outcomes(&report),
        [
            ("unknown", "failed"),
            ("swapped", "failed"),
            ("corrupt", "failed"),
            ("ok", "converted"),
        ]
    );
    assert!(matches!(
        report.rows[0].outcome,
        RowOutcome::Failed(RowError::Keyring(KeyringError::UnknownKek { .. }))
    ));
    assert_eq!(stored(&db, "unknown").await, unknown);
    assert_eq!(stored(&db, "swapped").await, swapped);
    assert_eq!(stored(&db, "corrupt").await, "garbage");
    assert_eq!(stored(&db, "ok").await, ok);
}

/// Encrypts with a hook that regenerates the row's keypair, as a server
/// would, before each of the first `changes` compare-and-swaps.
async fn encrypt_with_concurrent_changes(changes: usize) -> (DatabaseConnection, Report, String) {
    let db = memory_database().await;
    let ring = keyring(Some(K1), &[]);
    let (_, original) = keypair("racy");
    insert(&db, "racy", &original, false).await;

    let calls = Arc::new(AtomicUsize::new(0));
    let latest = Arc::new(std::sync::Mutex::new(original));
    let hook = {
        let db = db.clone();
        let calls = calls.clone();
        let latest = latest.clone();
        move |_id: i64| {
            let db = db.clone();
            let calls = calls.clone();
            let latest = latest.clone();
            async move {
                if calls.fetch_add(1, Ordering::SeqCst) < changes {
                    let (_, regenerated) = keypair("racy");
                    set_stored(&db, "racy", &regenerated).await;
                    *latest.lock().unwrap() = regenerated;
                }
            }
        }
    };

    let report = convert_with_hook(&db, &ring, Conversion::Encrypt, false, |_| {}, hook)
        .await
        .unwrap();
    let latest = latest.lock().unwrap().clone();
    (db, report, latest)
}

#[tokio::test]
async fn test_conflict_is_retried() {
    let (db, report, latest) = encrypt_with_concurrent_changes(1).await;
    let ring = keyring(Some(K1), &[]);

    assert_eq!(outcomes(&report), [("racy", "converted")]);
    // The concurrent value is the one that was encrypted.
    assert_envelope(&ring, "racy", &stored(&db, "racy").await, KID_1, &latest);
}

#[tokio::test]
async fn test_conflict_is_reported() {
    let (db, report, latest) = encrypt_with_concurrent_changes(usize::MAX).await;

    assert_eq!(outcomes(&report), [("racy", "conflict")]);
    // The concurrent write is kept.
    assert_eq!(stored(&db, "racy").await, latest);
}

#[tokio::test]
async fn test_deleted_during_the_run() {
    let db = memory_database().await;
    let ring = keyring(Some(K1), &[]);
    let (_, plain) = keypair("gone");
    insert(&db, "gone", &plain, false).await;

    let hook = {
        let db = db.clone();
        move |id: i64| {
            let db = db.clone();
            async move {
                Cache::delete_by_id(id).exec(&db).await.unwrap();
            }
        }
    };
    let report = convert_with_hook(&db, &ring, Conversion::Encrypt, false, |_| {}, hook)
        .await
        .unwrap();
    assert_eq!(outcomes(&report), [("gone", "gone")]);
}

/// Installs a trigger that replaces the cache's keypair with `value` as soon
/// as anything else is written to it.
async fn replace_after_update(db: &DatabaseConnection, value: &str) {
    let sql = format!(
        "CREATE TRIGGER replace_keypair AFTER UPDATE OF keypair ON cache \
         WHEN NEW.keypair != '{value}' \
         BEGIN UPDATE cache SET keypair = '{value}' WHERE id = NEW.id; END"
    );
    db.execute_unprepared(&sql).await.unwrap();
}

#[tokio::test]
async fn test_row_is_read_back() {
    let ring = keyring(Some(K1), &[]);
    let (kp, _) = keypair("racy");

    // Another valid envelope of the same keypair.
    let db = memory_database().await;
    insert(&db, "racy", &kp.export_keypair(), false).await;
    let other = ring.seal("racy", &kp).unwrap();
    replace_after_update(&db, &other).await;
    let report = run(&db, &ring, Conversion::Encrypt).await;
    assert!(
        matches!(
            report.rows[0].outcome,
            RowOutcome::Failed(RowError::ReadBack)
        ),
        "{report:?}"
    );

    // A value that does not open.
    let db = memory_database().await;
    insert(&db, "racy", &kp.export_keypair(), false).await;
    replace_after_update(&db, "garbage").await;
    let report = run(&db, &ring, Conversion::Encrypt).await;
    assert!(
        matches!(
            report.rows[0].outcome,
            RowOutcome::Failed(RowError::Mismatch)
        ),
        "{report:?}"
    );
}

/// Enabling encryption: decrypt-only everywhere, then a current key, then
/// encrypt.
#[tokio::test]
async fn test_enablement_sequence() {
    let db = memory_database().await;
    let (_, before) = keypair("before");
    insert(
        &db,
        "before",
        &CacheKeyring::seal_for_storage(None, "before", &before.parse().unwrap()).unwrap(),
        false,
    )
    .await;

    // Step 1: the key is known, but only for decryption. New keys stay
    // plaintext, so servers without the key can still read them.
    let step1 = keyring(None, &[K1]);
    let (kp, during) = keypair("during");
    let value = CacheKeyring::seal_for_storage(Some(&step1), "during", &kp).unwrap();
    assert_eq!(*value, during);
    insert(&db, "during", &value, false).await;
    let status1 = status(&db, Some(&step1)).await.unwrap();
    assert!(status1.failures.is_empty());
    assert_eq!(status1.live_plaintext(), 2);

    // Step 2: the key becomes current. New keys are sealed.
    let step2 = keyring(Some(K1), &[]);
    let (kp, after) = keypair("after");
    let value = CacheKeyring::seal_for_storage(Some(&step2), "after", &kp).unwrap();
    insert(&db, "after", &value, false).await;
    // A server still at step 1 can read it.
    assert_eq!(step1.open("after", &value).unwrap().export_keypair(), after);

    // Step 3: encrypt the rest.
    let report = run(&db, &step2, Conversion::Encrypt).await;
    assert_eq!(
        outcomes(&report),
        [
            ("before", "converted"),
            ("during", "converted"),
            ("after", "unchanged"),
        ]
    );
    let status3 = status(&db, Some(&step2)).await.unwrap();
    assert!(status3.failures.is_empty());
    assert_eq!(status3.live_plaintext(), 0);
    assert_eq!(
        status3.counts,
        [(
            Form::Envelope {
                kid: KID_1.to_string(),
                role: KekRole::Current
            },
            Count {
                live: 3,
                deleted: 0
            }
        )]
        .into_iter()
        .collect()
    );
    for (name, plaintext) in [("before", &before), ("during", &during), ("after", &after)] {
        assert_envelope(&step2, name, &stored(&db, name).await, KID_1, plaintext);
    }
}

/// Going back to unencrypted keys: demote the current key to previous-only
/// everywhere, decrypt, then run an old server.
#[tokio::test]
async fn test_downgrade_sequence() {
    let db = memory_database().await;
    let ring = keyring(Some(K1), &[]);
    let (kp, live) = keypair("live");
    insert(&db, "live", &ring.seal("live", &kp).unwrap(), false).await;
    let (kp, deleted) = keypair("deleted");
    insert(&db, "deleted", &ring.seal("deleted", &kp).unwrap(), true).await;

    // Step 1: demoted, the key still opens envelopes, and new keys are
    // plaintext.
    let demoted = keyring(None, &[K1]);
    let (kp, new) = keypair("new");
    let value = CacheKeyring::seal_for_storage(Some(&demoted), "new", &kp).unwrap();
    assert_eq!(*value, new);
    insert(&db, "new", &value, false).await;

    // Step 2: decrypt.
    let report = run(&db, &demoted, Conversion::Decrypt).await;
    assert_eq!(
        outcomes(&report),
        [
            ("live", "converted"),
            ("deleted", "converted"),
            ("new", "unchanged"),
        ]
    );

    // Step 3: a server without key encryption parses every row.
    for (name, plaintext) in [("live", &live), ("deleted", &deleted), ("new", &new)] {
        let value = stored(&db, name).await;
        assert_eq!(value, *plaintext);
        let parsed: NixKeypair = value.parse().unwrap();
        assert_eq!(parsed.export_keypair(), *plaintext);
    }
}

/// A SQLite database file set up the way atticusd does, holding plaintext
/// keys.
struct SqliteFixture {
    /// Keeps the database file.
    _dir: TempDir,

    /// Path of the database file.
    path: PathBuf,

    /// A connection that stays open, as a running server's would, so its
    /// WAL is not checkpointed and removed when the command disconnects.
    server: DatabaseConnection,

    /// Secrets of the stored keys, live and soft-deleted.
    secrets: Vec<String>,

    /// Secrets of the keys of hard-deleted caches, left in free pages.
    dropped: Vec<String>,
}

impl SqliteFixture {
    /// Creates the database with `n` caches, every other one soft-deleted.
    async fn new(n: usize) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("server.db");
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let server = crate::connect_database(&toml::from_str(&format!("url = {url:?}")).unwrap())
            .await
            .unwrap();
        migrate(&server).await;

        // They come first, so that the page splits they cause do not leave
        // copies of the other keys behind.
        let mut dropped = Vec::new();
        for i in 0..100 {
            let name = format!("dropped-{i}");
            let (_, plaintext) = keypair(&name);
            insert(&server, &name, &plaintext, false).await;
            dropped.push(secret_of(&plaintext).to_string());
        }
        Cache::delete_many()
            .filter(cache::Column::Name.starts_with("dropped-"))
            .exec(&server)
            .await
            .unwrap();

        let mut secrets = Vec::new();
        for i in 0..n {
            let name = format!("cache-{i}");
            let (_, plaintext) = keypair(&name);
            insert(&server, &name, &plaintext, i % 2 == 1).await;
            secrets.push(secret_of(&plaintext).to_string());
        }

        let fixture = Self {
            _dir: dir,
            path,
            server,
            secrets,
            dropped,
        };
        let files = fixture.files();
        for secret in &fixture.secrets {
            assert!(
                contains(&files, secret),
                "the setup should leave the key in the file"
            );
        }
        assert!(
            fixture
                .dropped
                .iter()
                .any(|secret| contains(&files, secret))
        );
        fixture
    }

    /// Returns the contents of the database file and of its -wal and
    /// -journal files.
    fn files(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for suffix in ["", "-wal", "-journal"] {
            let mut name = self.path.as_os_str().to_owned();
            name.push(suffix);
            if let Ok(contents) = fs::read(&name) {
                bytes.extend_from_slice(&contents);
            }
        }
        bytes
    }

    /// Encrypts the database as the command does.
    async fn encrypt(&self, vacuum: bool) -> Scrub {
        let db = connect(&format!("sqlite://{}", self.path.display()))
            .await
            .unwrap();
        let report = run(&db, &keyring(Some(K1), &[]), Conversion::Encrypt).await;
        assert_eq!(
            report.count(|o| matches!(o, RowOutcome::Converted)),
            self.secrets.len()
        );
        let scrub = scrub(&db, vacuum).await.unwrap();
        db.close().await.unwrap();
        scrub
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[tokio::test]
async fn test_sqlite_encrypt_scrubs_the_file() {
    // Enough caches for page splits, whose copies secure_delete alone does
    // not remove.
    let fixture = SqliteFixture::new(40).await;

    let scrub = fixture.encrypt(true).await;
    assert_eq!(scrub, Scrub::Vacuumed { wal_busy: false });

    let files = fixture.files();
    for secret in fixture.secrets.iter().chain(&fixture.dropped) {
        assert!(!contains(&files, secret));
        assert!(!contains(&files, &secret[..20]));
    }
    fixture.server.close().await.unwrap();
}

#[tokio::test]
async fn test_sqlite_encrypt_without_vacuum() {
    // Few enough caches that they stay on one page.
    let fixture = SqliteFixture::new(20).await;

    let scrub = fixture.encrypt(false).await;
    assert_eq!(scrub, Scrub::Skipped { wal_busy: false });

    // secure_delete overwrites the values that the conversion replaces...
    let files = fixture.files();
    for secret in &fixture.secrets {
        assert!(!contains(&files, secret));
    }
    // ...but only VACUUM removes what was freed before.
    assert!(
        fixture
            .dropped
            .iter()
            .any(|secret| contains(&files, secret))
    );
    fixture.server.close().await.unwrap();
}

#[tokio::test]
async fn test_connect_enables_secure_delete() {
    let dir = TempDir::new();
    let url = format!("sqlite://{}?mode=rwc", dir.0.join("server.db").display());
    let db = connect(&url).await.unwrap();
    let stmt = Statement::from_string(DbBackend::Sqlite, "PRAGMA secure_delete");
    let row = db.query_one_raw(stmt).await.unwrap().unwrap();
    assert_eq!(row.try_get::<i32>("", "secure_delete").unwrap(), 1);
    db.close().await.unwrap();
}
