use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::ActiveValue::Set;
use sea_orm::{EntityTrait, QueryOrder};

use super::run_time_based_garbage_collection;
use crate::database::entity::object::{self, Entity as Object};
use crate::testing::TestServer;

/// Returns the store path hashes of all objects, sorted.
async fn object_hashes(server: &TestServer) -> Vec<String> {
    Object::find()
        .order_by_asc(object::Column::StorePathHash)
        .all(server.db())
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.store_path_hash)
        .collect()
}

/// Seeds a cache without its own retention period, holding one object per
/// `(store_path_hash, age)`, each created `age` ago and never accessed.
async fn seed_aged_objects(server: &TestServer, objects: &[(&str, ChronoDuration)]) {
    let cache = server.seed_cache("test", |_| {}).await;
    let nar = server.seed_nar(|_| {}).await;
    for (hash, age) in objects {
        server
            .seed_object(cache.id, nar.id, hash, |o| {
                o.created_at = Set(Utc::now() - *age);
            })
            .await;
    }
}

#[tokio::test]
async fn default_retention_beyond_i32_seconds_keeps_young_objects() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "100years"
        "#,
    )
    .await;
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("old", ChronoDuration::days(365 * 90)),
            ("expired", ChronoDuration::days(365 * 101)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "old"]);
}

#[tokio::test]
async fn default_retention_of_2_pow_32_seconds_still_collects() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "4294967296s"
        "#,
    )
    .await;
    let period = ChronoDuration::seconds(1 << 32);
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("young", period - ChronoDuration::days(1)),
            ("expired", period + ChronoDuration::days(1)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "young"]);
}

#[tokio::test]
async fn default_retention_before_earliest_time_keeps_everything() {
    let server = TestServer::with_config(
        r#"
        [garbage-collection]
        default-retention-period = "1000000years"
        "#,
    )
    .await;
    seed_aged_objects(
        &server,
        &[
            ("fresh", ChronoDuration::minutes(1)),
            ("old", ChronoDuration::days(365 * 1000)),
        ],
    )
    .await;

    run_time_based_garbage_collection(server.state(), Utc::now())
        .await
        .unwrap();

    assert_eq!(object_hashes(&server).await, ["fresh", "old"]);
}
