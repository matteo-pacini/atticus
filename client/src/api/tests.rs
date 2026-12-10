use super::*;

fn client(endpoint: &str) -> ApiClient {
    ApiClient::from_server_config(ServerConfig {
        endpoint: endpoint.to_string(),
        token: None,
    })
    .unwrap()
}

/// Requests go below the endpoint's path, whether or not it ends with `/`,
/// both for the configured endpoint and for one set later (e.g. the
/// server-provided API endpoint).
#[test]
fn test_endpoint_path_is_kept() {
    let cases = [
        (
            "https://cache.example",
            "https://cache.example/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/",
            "https://cache.example/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/prefix",
            "https://cache.example/prefix/_api/v1/get-missing-paths",
        ),
        (
            "https://cache.example/prefix/",
            "https://cache.example/prefix/_api/v1/get-missing-paths",
        ),
    ];

    for (endpoint, expected) in cases {
        let configured = client(endpoint);

        let mut delegated = client("https://other.example/");
        delegated.set_endpoint(endpoint).unwrap();

        for api in [configured, delegated] {
            let url = api.endpoint.join("_api/v1/get-missing-paths").unwrap();
            assert_eq!(expected, url.as_str(), "{endpoint}");
        }
    }
}
