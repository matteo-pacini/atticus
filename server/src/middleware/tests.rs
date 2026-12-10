use axum::http::HeaderValue;

use super::claims_https;

/// URI schemes are case-insensitive (RFC 3986, section 3.1), so any casing of
/// `https` counts, and anything else, including no header, does not.
#[test]
fn forwarded_proto_scheme_is_case_insensitive() {
    for value in ["https", "HTTPS", "Https"] {
        assert!(
            claims_https(Some(&HeaderValue::from_static(value))),
            "{value}"
        );
    }

    for value in ["http", "HTTP", "", "https,http", " https"] {
        assert!(
            !claims_https(Some(&HeaderValue::from_static(value))),
            "{value}"
        );
    }
    let not_utf8 = HeaderValue::from_bytes(b"https\xff").unwrap();
    assert!(!claims_https(Some(&not_utf8)));
    assert!(!claims_https(None));
}
