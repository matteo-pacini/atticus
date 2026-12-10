use std::str;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    static ref AUTHORIZATION_REGEX: Regex =
        Regex::new(r"^(?i)((?P<bearer>bearer)|(?P<basic>basic))(?-i) (?P<rest>(.*))$").unwrap();
}

/// Extracts the JWT from an Authorization header.
pub fn parse_authorization_header(authorization: &str) -> Option<String> {
    let captures = AUTHORIZATION_REGEX.captures(authorization)?;
    let rest = captures.name("rest").unwrap().as_str();

    if captures.name("bearer").is_some() {
        // Bearer token
        Some(rest.to_string())
    } else {
        // Basic auth
        let bytes = BASE64_STANDARD.decode(rest).ok()?;

        let user_pass = str::from_utf8(&bytes).ok()?;
        let colon = user_pass.find(':')?;
        let pass = &user_pass[colon + 1..];

        Some(pass.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_authorization_header() {
        assert_eq!(
            "somepass",
            parse_authorization_header("Basic c29tZXVzZXI6c29tZXBhc3M=").unwrap(),
        );

        assert_eq!(
            "somepass",
            parse_authorization_header("baSIC c29tZXVzZXI6c29tZXBhc3M=").unwrap(),
        );

        assert_eq!(
            "some-token",
            parse_authorization_header("bearer some-token").unwrap(),
        );
    }

    #[test]
    fn test_parse_authorization_header_schemes() {
        assert_eq!(parse_authorization_header("BEARER x").as_deref(), Some("x"));
        assert_eq!(parse_authorization_header("bearer"), None);
        assert_eq!(parse_authorization_header("Bearerx"), None);
        assert_eq!(parse_authorization_header("Token x"), None);
        assert_eq!(parse_authorization_header(" Bearer x"), None);
    }

    #[test]
    fn test_parse_authorization_header_basic() {
        let basic = |user_pass: &[u8]| format!("Basic {}", BASE64_STANDARD.encode(user_pass));

        // Only the first colon separates the username from the password.
        assert_eq!(
            parse_authorization_header(&basic(b"user:pa:ss")).as_deref(),
            Some("pa:ss")
        );
        assert_eq!(
            parse_authorization_header(&basic(b"user:")).as_deref(),
            Some("")
        );
        assert_eq!(parse_authorization_header(&basic(b"no-colon")), None);
        assert_eq!(parse_authorization_header(&basic(b"\xc3\x28:pass")), None);
        assert_eq!(parse_authorization_header("Basic !!!"), None);
    }
}
