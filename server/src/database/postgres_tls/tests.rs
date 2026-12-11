use std::env;
use std::process::Command;

use super::*;

/// Set in the environment of a child test process started by [`run_child`].
const CHILD_MARKER: &str = "ATTICUS_TEST_POSTGRES_TLS_CHILD";

/// Runs the ignored test `name` of this module in a child process, with every
/// `PG*` variable removed and then `env` set, and asserts that it passed.
///
/// sqlx reads `PG*` from the process environment, which tests running in
/// parallel must not modify.
fn run_child(name: &str, env: &[(&str, &str)]) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args([
        "--exact",
        &format!("database::postgres_tls::tests::{name}"),
        "--ignored",
        "--test-threads=1",
    ]);
    for (key, _) in env::vars_os() {
        if key.to_string_lossy().starts_with("PG") {
            cmd.env_remove(key);
        }
    }
    cmd.env(CHILD_MARKER, "1").envs(env.iter().copied());

    let output = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child test {name} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Whether this process is a child started by [`run_child`].
fn is_child() -> bool {
    env::var_os(CHILD_MARKER).is_some()
}

fn assert_warns(url: &str, ssl_mode: &str, host_port: &str) {
    let warning = postgres_tls_warning(url).unwrap_or_else(|| panic!("no warning for {url}"));
    assert!(
        warning.contains(&format!("sslmode={ssl_mode}")),
        "{url}: {warning}"
    );
    assert!(
        warning.contains(&format!(" to {host_port} ")),
        "{url}: {warning}"
    );
}

#[test]
fn socket_via_host_parameter_is_silent() {
    assert_eq!(
        postgres_tls_warning("postgresql:///atticus?host=/run/postgresql"),
        None
    );
}

#[test]
fn socket_via_percent_encoded_host_is_silent() {
    assert_eq!(
        postgres_tls_warning("postgres://atticus@%2Frun%2Fpostgresql/atticus"),
        None
    );
}

#[test]
fn tcp_without_sslmode_warns() {
    run_child("child_tcp_without_sslmode_warns", &[]);
}

#[test]
#[ignore = "run by tcp_without_sslmode_warns in a child process"]
fn child_tcp_without_sslmode_warns() {
    if is_child() {
        assert_warns(
            "postgresql://db.example.com/atticus",
            "prefer",
            "db.example.com:5432",
        );
    }
}

#[test]
fn unverified_ssl_modes_warn() {
    for mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
        assert_warns(
            &format!("postgresql://db.example.com:6543/atticus?sslmode={mode}"),
            mode,
            "db.example.com:6543",
        );
    }
}

#[test]
fn verify_full_is_silent() {
    assert_eq!(
        postgres_tls_warning("postgresql://db.example.com/atticus?sslmode=verify-full"),
        None
    );
}

#[test]
fn ssl_mode_spelling_is_honoured() {
    assert_eq!(
        postgres_tls_warning("postgresql://db.example.com/atticus?ssl-mode=verify-full"),
        None
    );
    assert_warns(
        "postgresql://db.example.com/atticus?ssl-mode=require",
        "require",
        "db.example.com:5432",
    );
}

#[test]
fn uppercase_scheme_is_postgres() {
    assert_warns(
        "POSTGRES://db.example.com/atticus?sslmode=disable",
        "disable",
        "db.example.com:5432",
    );
}

#[test]
fn pgsslmode_verify_full_silences() {
    run_child(
        "child_pgsslmode_verify_full_silences",
        &[("PGSSLMODE", "verify-full")],
    );
}

#[test]
#[ignore = "run by pgsslmode_verify_full_silences in a child process"]
fn child_pgsslmode_verify_full_silences() {
    if is_child() {
        assert_eq!(
            postgres_tls_warning("postgresql://db.example.com/atticus"),
            None
        );
    }
}

#[test]
fn pgsslmode_unverified_warns() {
    run_child(
        "child_pgsslmode_unverified_warns",
        &[("PGSSLMODE", "disable")],
    );
}

#[test]
#[ignore = "run by pgsslmode_unverified_warns in a child process"]
fn child_pgsslmode_unverified_warns() {
    if is_child() {
        assert_warns(
            "postgresql://db.example.com/atticus",
            "disable",
            "db.example.com:5432",
        );
    }
}

#[test]
fn url_sslmode_overrides_pgsslmode() {
    run_child(
        "child_url_sslmode_overrides_pgsslmode",
        &[("PGSSLMODE", "verify-full")],
    );
}

#[test]
#[ignore = "run by url_sslmode_overrides_pgsslmode in a child process"]
fn child_url_sslmode_overrides_pgsslmode() {
    if is_child() {
        assert_warns(
            "postgresql://db.example.com/atticus?sslmode=require",
            "require",
            "db.example.com:5432",
        );
    }
}

#[test]
fn pghost_socket_is_silent() {
    run_child(
        "child_pghost_socket_is_silent",
        &[("PGHOST", "/run/postgresql")],
    );
}

#[test]
#[ignore = "run by pghost_socket_is_silent in a child process"]
fn child_pghost_socket_is_silent() {
    if is_child() {
        assert_eq!(postgres_tls_warning("postgresql:///atticus"), None);
    }
}

#[test]
fn pghost_tcp_warns() {
    run_child(
        "child_pghost_tcp_warns",
        &[("PGHOST", "db.example.com"), ("PGPORT", "6543")],
    );
}

#[test]
#[ignore = "run by pghost_tcp_warns in a child process"]
fn child_pghost_tcp_warns() {
    if is_child() {
        assert_warns("postgresql:///atticus", "prefer", "db.example.com:6543");
    }
}

#[test]
fn non_postgres_is_silent() {
    for url in [
        "sqlite://:memory:",
        "sqlite:///var/lib/atticus/server.db?mode=rwc",
        "sqlite://server.db?mode=rwc",
        "mysql://db.example.com/atticus",
    ] {
        assert_eq!(postgres_tls_warning(url), None, "{url}");
    }
}

#[test]
fn unparsable_url_is_silent() {
    for url in [
        "",
        "not a url",
        "postgresql://db.example.com:notaport/atticus",
        "postgresql://db.example.com/atticus?sslmode=bogus",
    ] {
        assert_eq!(postgres_tls_warning(url), None, "{url}");
    }
}

#[test]
fn ipv6_host_warns() {
    assert_warns(
        "postgresql://[2001:db8::1]:5433/atticus?sslmode=require",
        "require",
        "[2001:db8::1]:5433",
    );
}

#[test]
fn loopback_tcp_is_silent() {
    for url in [
        "postgresql://localhost/atticus",
        "postgresql://127.0.0.1/atticus",
        "postgresql://127.8.9.10:6543/atticus",
        "postgresql://[::1]/atticus",
        "postgresql://user:pw@localhost/atticus?sslmode=disable",
    ] {
        assert_eq!(postgres_tls_warning(url), None, "{url}");
    }
}

#[test]
fn near_loopback_tcp_warns() {
    for (url, host_port) in [
        (
            "postgresql://localhost.example.com/atticus?sslmode=prefer",
            "localhost.example.com:5432",
        ),
        (
            "postgresql://128.0.0.1/atticus?sslmode=prefer",
            "128.0.0.1:5432",
        ),
        ("postgresql://[::2]/atticus?sslmode=prefer", "[::2]:5432"),
    ] {
        assert_warns(url, "prefer", host_port);
    }
}

#[test]
fn loopback_hosts_are_recognised() {
    for host in [
        "localhost",
        "LocalHost",
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "[::1]",
    ] {
        assert!(is_loopback_host(host), "{host}");
    }
    for host in [
        "db.example.com",
        "localhost.example.com",
        "10.0.0.1",
        "128.0.0.1",
        "[2001:db8::1]",
        "",
    ] {
        assert!(!is_loopback_host(host), "{host}");
    }
}

#[test]
fn warning_omits_credentials() {
    for url in [
        "postgresql://alice:s3cr3t-pw@db.example.com/atticus?sslmode=disable",
        "postgresql://db.example.com/atticus?user=alice&password=s3cr3t-pw&sslmode=disable",
    ] {
        let warning = postgres_tls_warning(url).unwrap();
        assert!(!warning.contains("s3cr3t-pw"), "{warning}");
        assert!(!warning.contains("alice"), "{warning}");
    }
}
