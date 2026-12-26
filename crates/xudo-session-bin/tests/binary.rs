//! The record helper, run as a process.
//!
//! The logic is tested in `xudod::unit_record` against fakes. What only a
//! process shows is the exit status and the single line on standard error for
//! a caller who is not root and was not started by pid 1: which is every test
//! here, so every test can only show a refusal. A record actually written needs
//! root, a unit under `xudo.slice` and systemd as the parent; that belongs to
//! the systemd lane (H2b).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // The one program here is the binary under test, by its absolute path.
    clippy::disallowed_methods
)]

use std::process::Command;

const SESSION: &str = env!("CARGO_BIN_EXE_xudo-session");

/// The exit code and standard error of `cmd`.
fn status(cmd: &mut Command) -> (Option<i32>, String) {
    let output = cmd.output().unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn run(args: &[&str]) -> (Option<i32>, String) {
    status(Command::new(SESSION).args(args))
}

#[test]
fn a_caller_that_is_not_root_and_not_pid_1s_child_is_refused_and_nothing_is_written() {
    for verb in ["record", "void"] {
        let (code, err) = run(&[verb, "codex"]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.starts_with("xudo-session: refused"), "{err}");
    }
}

#[test]
fn a_command_line_that_is_not_record_or_void_and_a_label_exits_2() {
    let (code, err) = run(&[]);
    assert_eq!(code, Some(2));
    assert!(err.contains("usage"), "{err}");
    for args in [
        &["record"][..],
        &["record", "codex", "extra"],
        &["start", "codex"],
        &["record", "Not A Label"],
        &["record", "../codex"],
    ] {
        assert_eq!(run(args).0, Some(2), "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_a_usage_error_not_a_crash() {
    use std::os::unix::ffi::OsStrExt;
    let hostile = std::ffi::OsStr::from_bytes(b"co\xffdex");
    let (code, err) = status(Command::new(SESSION).arg("record").arg(hostile));
    assert_eq!(code, Some(2));
    assert!(err.contains("usage"), "{err}");
}

#[test]
fn the_environment_cannot_change_the_answer() {
    let (code, err) = status(
        Command::new(SESSION)
            .args(["record", "codex"])
            .env("XUDO_SESSION_ROOT", "1")
            .env("USER", "root")
            .env("SUDO_UID", "0"),
    );
    assert_eq!(code, Some(1), "{err}");
}
