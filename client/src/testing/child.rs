//! Running one test in a re-executed copy of the test binary.
//!
//! Tests that depend on process-wide state, such as environment variables
//! or whether stdin is a terminal, run their body in a child process with a
//! controlled environment instead of changing the state of the test process.

use std::io::Write;
use std::process::{Command, Output, Stdio};

/// Set on the re-executed test binary to the name of the test that should
/// run for real.
pub const CHILD_ENV: &str = "ATTICUS_TEST_CLIENT_CHILD";

/// Returns whether this process is the re-executed child for `test`, the
/// test's full path (e.g. `config::tests::child_load`).
pub fn is_child(test: &str) -> bool {
    std::env::var_os(CHILD_ENV).is_some_and(|v| v == test)
}

/// Re-executes this test binary to run only `test`, after `configure` has
/// adjusted the command (e.g. its environment), with `stdin` as standard
/// input and standard output and error captured, so none of them is a
/// terminal.
///
/// Panics unless the child ran the test and it passed. Returns the child's
/// output for further checks.
pub fn run_child(test: &str, stdin: &[u8], configure: impl FnOnce(&mut Command)) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, test)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure(&mut command);

    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let output = child.wait_with_output().unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {}\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "child did not run the test:\n{stdout}"
    );

    output
}
