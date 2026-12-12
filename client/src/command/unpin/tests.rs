use super::*;

#[test]
fn test_parse_unpin() {
    let unpin = Unpin::try_parse_from(["unpin", "server:demo", "keep"]).unwrap();
    assert!(matches!(unpin.cache, CacheRef::ServerQualified(..)));

    Unpin::try_parse_from(["unpin", "demo"]).unwrap_err();
    Unpin::try_parse_from(["unpin", "demo", "keep", "extra"]).unwrap_err();
    Unpin::try_parse_from(["unpin", "demo", "a b"]).unwrap_err();
}
