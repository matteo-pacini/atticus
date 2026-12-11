//! Limits on the credentials Nix reads from a netrc.

/// Length in bytes from which Nix ignores a netrc token.
///
/// Nix authenticates to HTTP binary caches only through netrc, and libcurl's
/// netrc parser drops any token of `MAX_NETRC_TOKEN` (4096) bytes or more.
/// Nix sets `CURL_NETRC_OPTIONAL`, so the request then goes out without an
/// `Authorization` header and a private cache answers 401.
pub const NETRC_TOKEN_LIMIT: usize = 4096;

/// Explains why Nix would ignore `token` as a netrc password, or returns
/// `None` if it is shorter than [`NETRC_TOKEN_LIMIT`].
pub fn netrc_token_problem(token: &str) -> Option<String> {
    (token.len() >= NETRC_TOKEN_LIMIT).then(|| {
        format!(
            "The token is {len} bytes long. Nix (libcurl) ignores netrc passwords of \
             {NETRC_TOKEN_LIMIT} bytes or more, so substitution from the cache would \
             silently fail with 401 Unauthorized. Mint a token with fewer cache patterns \
             (use wildcards such as \"team-*\"), or with a signature algorithm that \
             produces smaller tokens.",
            len = token.len(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_starts_at_the_limit() {
        assert_eq!(
            None,
            netrc_token_problem(&"a".repeat(NETRC_TOKEN_LIMIT - 1))
        );

        let problem = netrc_token_problem(&"a".repeat(NETRC_TOKEN_LIMIT)).unwrap();
        assert!(problem.contains("4096 bytes long"), "{problem}");
        assert!(problem.contains("netrc"), "{problem}");
    }
}
