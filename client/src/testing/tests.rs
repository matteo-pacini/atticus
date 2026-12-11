use axum::http::Method;

use super::FakeServer;

#[tokio::test]
async fn serves_queued_responses_then_repeats_the_last() {
    let fake = FakeServer::start().await;
    fake.respond(Method::GET, "/x", 503, "busy");
    fake.respond(Method::GET, "/x", 200, "ok");

    let client = reqwest::Client::new();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let res = client
            .get(format!("{}x?a=1", fake.url()))
            .send()
            .await
            .unwrap();
        seen.push((res.status().as_u16(), res.text().await.unwrap()));
    }
    assert_eq!(
        seen,
        [(503, "busy".into()), (200, "ok".into()), (200, "ok".into())]
    );

    let res = client
        .post(fake.url())
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
    assert_eq!(res.text().await.unwrap(), "no canned response");

    let requests = fake.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].path, "/x");
    assert_eq!(requests[0].query.as_deref(), Some("a=1"));
    assert_eq!(requests[3].method, Method::POST);
    assert_eq!(requests[3].body.as_ref(), b"payload");
}

#[tokio::test]
async fn hold_counts_concurrent_requests() {
    let fake = FakeServer::start().await;
    fake.respond(Method::GET, "/slow", 200, "done");
    fake.hold();

    let client = reqwest::Client::new();
    let handles: Vec<_> = (0..3)
        .map(|_| {
            let request = client.get(format!("{}slow", fake.url())).send();
            tokio::spawn(request)
        })
        .collect();

    fake.wait_in_flight(3).await;
    fake.release();
    for handle in handles {
        assert_eq!(handle.await.unwrap().unwrap().status(), 200);
    }
    assert_eq!(fake.in_flight(), 0);
    assert_eq!(fake.max_in_flight(), 3);
}
