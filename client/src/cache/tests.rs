use super::*;

#[test]
fn test_cache_ref_parse() {
    match "foo".parse::<CacheRef>().unwrap() {
        CacheRef::DefaultServer(cache) => assert_eq!("foo", cache.as_str()),
        r => panic!("expected DefaultServer, got {r:?}"),
    }

    match "srv:foo".parse::<CacheRef>().unwrap() {
        CacheRef::ServerQualified(server, cache) => {
            assert_eq!("srv", server.as_str());
            assert_eq!("foo", cache.as_str());
        }
        r => panic!("expected ServerQualified, got {r:?}"),
    }

    let longest = "a".repeat(50);
    assert!(longest.parse::<CacheRef>().is_ok());
}

#[test]
fn test_cache_ref_parse_invalid() {
    let too_long = "a".repeat(51);
    let cases = ["", "srv:", ":foo", "a:b:c", "bad name", too_long.as_str()];

    for case in cases {
        let err = case.parse::<CacheRef>().unwrap_err();
        assert_eq!("Invalid cache reference", err.to_string(), "case {case:?}");
    }
}
