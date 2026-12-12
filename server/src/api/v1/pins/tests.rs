use super::*;

use chrono::{DateTime, Utc};
use sea_orm::sea_query::Query;
use sea_orm::{ActiveModelTrait, Database, PaginatorTrait};
use sea_orm_migration::MigratorTrait;

use crate::database::entity::cache;
use crate::database::entity::nar::{Entity as Nar, NarState};
use crate::database::migration::Migrator;

/// A valid store path hash made of one repeated character.
fn hash(c: char) -> String {
    c.to_string().repeat(32)
}

fn path(c: char) -> String {
    format!("/nix/store/{}-{c}", hash(c))
}

fn push_only() -> CachePermission {
    CachePermission {
        push: true,
        ..Default::default()
    }
}

fn push_and_delete() -> CachePermission {
    CachePermission {
        push: true,
        delete: true,
        ..Default::default()
    }
}

/// Connects to a migrated in-memory database holding one NAR.
async fn database() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();

    let insert_nar = Query::insert()
        .into_table(Nar)
        .columns([
            crate::database::entity::nar::Column::State,
            crate::database::entity::nar::Column::NarHash,
            crate::database::entity::nar::Column::NarSize,
            crate::database::entity::nar::Column::Compression,
            crate::database::entity::nar::Column::NumChunks,
            crate::database::entity::nar::Column::HoldersCount,
            crate::database::entity::nar::Column::CreatedAt,
        ])
        .values_panic([
            NarState::Valid.into(),
            "sha256:0".into(),
            0.into(),
            "none".into(),
            0.into(),
            0.into(),
            Utc::now().into(),
        ])
        .to_owned();
    db.execute(&insert_nar).await.unwrap();

    db
}

async fn add_cache(db: &DatabaseConnection, name: &str) -> CacheModel {
    cache::ActiveModel {
        name: Set(name.to_string()),
        keypair: Set(String::new()),
        is_public: Set(false),
        store_dir: Set("/nix/store".to_string()),
        priority: Set(41),
        upstream_cache_key_names: Set(DbJson(Vec::new())),
        created_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
}

/// Adds the object for `path(c)` to a cache, referencing the base names in
/// `references`.
async fn add_object(db: &DatabaseConnection, cache: &CacheModel, c: char, references: &[String]) {
    object::ActiveModel {
        cache_id: Set(cache.id),
        nar_id: Set(1),
        store_path_hash: Set(hash(c)),
        store_path: Set(path(c)),
        references: Set(DbJson(references.to_vec())),
        sigs: Set(DbJson(Vec::new())),
        created_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
}

fn base_name(c: char) -> String {
    format!("{}-{c}", hash(c))
}

/// Returns the hashes that the pins of a cache keep.
async fn pinned(db: &DatabaseConnection, cache: &CacheModel) -> BTreeSet<String> {
    PinObject::find()
        .filter(pin_object::Column::CacheId.eq(cache.id))
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.store_path_hash)
        .collect()
}

async fn pin_target(db: &DatabaseConnection, cache: &CacheModel, name: &str) -> Option<String> {
    Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .filter(pin::Column::Name.eq(name))
        .one(db)
        .await
        .unwrap()
        .map(|pin| pin.store_path)
}

fn name(s: &str) -> PinName {
    s.parse().unwrap()
}

/// Cache `a` holds a root `0` with a two-level reference chain `0 -> 1 -> 2`,
/// plus references to `3` (in no cache), `4` (only in cache `b`), an
/// invalid reference, and itself.
async fn closure_fixture() -> (DatabaseConnection, CacheModel, CacheModel) {
    let db = database().await;
    let a = add_cache(&db, "a").await;
    let b = add_cache(&db, "b").await;

    add_object(
        &db,
        &a,
        '0',
        &[
            base_name('0'),
            base_name('1'),
            base_name('4'),
            "not a store path".to_string(),
        ],
    )
    .await;
    add_object(&db, &a, '1', &[base_name('2'), base_name('3')]).await;
    add_object(&db, &a, '2', &[]).await;
    add_object(&db, &b, '4', &[]).await;

    (db, a, b)
}

#[tokio::test]
async fn closure_covers_references_in_the_same_cache() {
    let (db, a, _) = closure_fixture().await;

    let closure = closure_in_cache(&db, a.id, FsPath::new("/nix/store"), &hash('0'))
        .await
        .unwrap();
    assert_eq!(closure, BTreeSet::from([hash('0'), hash('1'), hash('2')]));
}

#[tokio::test]
async fn pinning_records_the_closure() {
    let (db, a, b) = closure_fixture().await;

    let outcome = pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();
    assert_eq!(outcome, PinOutcome::Created);
    assert_eq!(pin_target(&db, &a, "keep").await, Some(path('0')));
    assert_eq!(
        pinned(&db, &a).await,
        BTreeSet::from([hash('0'), hash('1'), hash('2')])
    );
    assert!(pinned(&db, &b).await.is_empty());
}

#[tokio::test]
async fn repinning_the_same_path_refreshes_the_closure() {
    let (db, a, _) = closure_fixture().await;
    pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();

    // `3` is pushed after the pin, so only a fresh pin records it.
    add_object(&db, &a, '3', &[]).await;
    let outcome = pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();
    assert_eq!(outcome, PinOutcome::Updated);
    assert_eq!(
        pinned(&db, &a).await,
        BTreeSet::from([hash('0'), hash('1'), hash('2'), hash('3')])
    );
    assert_eq!(Pin::find().count(&db).await.unwrap(), 1);
}

#[tokio::test]
async fn repointing_needs_delete() {
    let (db, a, _) = closure_fixture().await;
    pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();

    let e = pin_path(&db, &a, &name("keep"), &path('2'), &push_only())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("permission"), "{e}");
    assert_eq!(pin_target(&db, &a, "keep").await, Some(path('0')));
    assert_eq!(pinned(&db, &a).await.len(), 3);

    let outcome = pin_path(&db, &a, &name("keep"), &path('2'), &push_and_delete())
        .await
        .unwrap();
    assert_eq!(outcome, PinOutcome::Updated);
    assert_eq!(pin_target(&db, &a, "keep").await, Some(path('2')));
    assert_eq!(pinned(&db, &a).await, BTreeSet::from([hash('2')]));
}

#[tokio::test]
async fn pins_with_different_names_are_independent() {
    let (db, a, _) = closure_fixture().await;
    pin_path(&db, &a, &name("one"), &path('0'), &push_only())
        .await
        .unwrap();
    pin_path(&db, &a, &name("two"), &path('2'), &push_only())
        .await
        .unwrap();

    unpin(&db, a.id, &name("one")).await.unwrap();
    assert_eq!(pin_target(&db, &a, "one").await, None);
    assert_eq!(pin_target(&db, &a, "two").await, Some(path('2')));
    assert_eq!(pinned(&db, &a).await, BTreeSet::from([hash('2')]));
}

#[tokio::test]
async fn only_paths_in_the_cache_can_be_pinned() {
    let (db, a, _) = closure_fixture().await;

    let not_found = [
        // Not in any cache.
        path('3'),
        // Only in cache `b`.
        path('4'),
        // The hash of an object in the cache, with another name.
        format!("/nix/store/{}-other", hash('0')),
        // Inside the object, rather than the object itself.
        format!("{}/bin/x", path('0')),
    ];
    for store_path in not_found {
        let e = pin_path(&db, &a, &name("keep"), &store_path, &push_and_delete())
            .await
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("The requested object does not exist"),
            "{store_path}: {e}"
        );
    }

    let invalid = [
        format!("/gnu/store/{}-0", hash('0')),
        "/nix/store".to_string(),
        "relative".to_string(),
    ];
    for store_path in invalid {
        let e = pin_path(&db, &a, &name("keep"), &store_path, &push_and_delete())
            .await
            .unwrap_err();
        assert!(
            e.to_string().contains("General request error"),
            "{store_path}: {e}"
        );
    }

    assert_eq!(Pin::find().count(&db).await.unwrap(), 0);
    assert!(pinned(&db, &a).await.is_empty());
}

#[tokio::test]
async fn unpinning_removes_the_closure_and_is_idempotent() {
    let (db, a, _) = closure_fixture().await;
    pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();

    unpin(&db, a.id, &name("keep")).await.unwrap();
    assert_eq!(pin_target(&db, &a, "keep").await, None);
    assert!(pinned(&db, &a).await.is_empty());

    unpin(&db, a.id, &name("keep")).await.unwrap();
}

#[tokio::test]
async fn finding_a_missing_pin_is_no_such_pin() {
    let (db, a, b) = closure_fixture().await;
    pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();

    assert_eq!(find_pin(&db, a.id, &name("keep")).await.unwrap(), path('0'));
    for (cache, pin) in [(&a, "other"), (&b, "keep")] {
        let e = find_pin(&db, cache.id, &name(pin)).await.unwrap_err();
        assert!(
            e.to_string().contains("The requested pin does not exist"),
            "{e}"
        );
    }
}

async fn last_accessed(
    db: &DatabaseConnection,
    cache: &CacheModel,
    c: char,
) -> Option<DateTime<Utc>> {
    Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .filter(object::Column::StorePathHash.eq(hash(c)))
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .last_accessed_at
}

#[tokio::test]
async fn pinning_marks_the_closure_accessed() {
    let (db, a, b) = closure_fixture().await;
    let before = Utc::now();

    pin_path(&db, &a, &name("keep"), &path('0'), &push_only())
        .await
        .unwrap();
    for c in ['0', '1', '2'] {
        assert!(last_accessed(&db, &a, c).await.unwrap() >= before, "{c}");
    }
    assert_eq!(last_accessed(&db, &b, '4').await, None);
}

#[tokio::test]
async fn marking_a_deleted_object_accessed_asks_to_retry() {
    let (db, a, _) = closure_fixture().await;

    // `3` stands for an object that garbage collection deleted after the
    // closure was read.
    let txn = db.begin().await.unwrap();
    let e = mark_accessed(&txn, a.id, &BTreeSet::from([hash('0'), hash('3')]))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("retry"), "{e}");
    drop(txn);

    assert_eq!(last_accessed(&db, &a, '0').await, None);
    mark_accessed(&db, a.id, &BTreeSet::from([hash('0'), hash('1')]))
        .await
        .unwrap();
    assert!(last_accessed(&db, &a, '0').await.is_some());
}
