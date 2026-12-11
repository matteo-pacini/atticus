//! The startup warning for a PostgreSQL connection that does not verify the
//! server's certificate.
//!
//! The classification uses sqlx's own parsing of the database URL, so it
//! follows the `PG*` environment variables (`PGHOST`, `PGSSLMODE`, …) exactly
//! as the connection will.

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgSslMode};

/// Returns the warning to print if `url` is a PostgreSQL URL whose connection
/// goes over TCP with an effective `sslmode` other than `verify-full`.
///
/// Returns `None` for any other database, for a unix socket, for a loopback
/// host (`localhost` as written, `127.0.0.0/8` or `::1`), and for a URL that
/// sqlx cannot parse, since connecting will report that error. The warning
/// names the host and port only, never the user name or password.
pub fn postgres_tls_warning(url: &str) -> Option<String> {
    let scheme = url.split_once(':')?.0.to_ascii_lowercase();
    if scheme != "postgres" && scheme != "postgresql" {
        return None;
    }

    let options = PgConnectOptions::from_str(url).ok()?;

    // Mirrors sqlx's own choice between a unix socket and TCP when connecting.
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        return None;
    }

    let host = options.get_host();
    if is_loopback_host(host) {
        return None;
    }

    let ssl_mode = match options.get_ssl_mode() {
        PgSslMode::VerifyFull => return None,
        PgSslMode::Disable => "disable",
        PgSslMode::Allow => "allow",
        PgSslMode::Prefer => "prefer",
        PgSslMode::Require => "require",
        PgSslMode::VerifyCa => "verify-ca",
    };

    let port = options.get_port();
    Some(format!(
        "the PostgreSQL connection to {host}:{port} does not verify the server's \
        certificate (effective sslmode={ssl_mode}; prefer is the default when \
        neither the URL nor PGSSLMODE sets one). An active attacker on the network \
        path can impersonate the database and read or alter everything in it, \
        including the cache signing keys. Add sslmode=verify-full to the database \
        URL, plus sslrootcert=<CA file> if the server's certificate is issued by \
        a private CA"
    ))
}

/// Returns whether `host`, as sqlx reports it, names the loopback interface:
/// `localhost` (compared as written, without a DNS lookup), an address in
/// `127.0.0.0/8`, or `::1`.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}
