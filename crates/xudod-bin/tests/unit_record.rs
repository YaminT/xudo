//! `xudod unit-record`, and every argv that is not it, run as a process.
//!
//! The record logic is tested in `xudod::unit_record` against fakes, and the
//! argv reading in `xudod::command`. What only a process shows is the exit
//! status, the one line on standard error, and that a start with an argument
//! never serves descriptor 0. These run as whoever runs the suite, never root
//! and never a child of pid 1, so every record verb here can only be refused:
//! a record actually written needs root, a unit under `xudo.slice` and systemd
//! as the parent, which is the systemd lane's (`ci/systemd/e2e.sh`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // The one program here is the binary under test, by its absolute path.
    clippy::disallowed_methods
)]

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

const XUDOD: &str = env!("CARGO_BIN_EXE_xudod");

/// The exit code and standard error of `cmd`.
fn status(cmd: &mut Command) -> (Option<i32>, String) {
    let output = cmd.stdin(Stdio::null()).output().unwrap();
    assert!(output.stdout.is_empty(), "nothing on standard output");
    (
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn run(args: &[&str]) -> (Option<i32>, String) {
    status(Command::new(XUDOD).args(args).env_clear())
}

/// Starts `xudod <args>` with a live connection on descriptor 0 and a request
/// already written to it, the way an attacker would hope to get it served,
/// and returns what came back on the connection and how it exited.
fn with_a_connection(args: &[&str]) -> (Vec<u8>, Option<i32>, String) {
    let (served, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let request = br#"{"program":"/usr/bin/id","args":[],"claimed_class":"enrolled-agent-yolo"}"#;
    client.write_all(request).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let child = Command::new(XUDOD)
        .args(args)
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(served)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let mut answer = Vec::new();
    // A peer that closes with the request still unread resets the connection
    // on Linux; that is the "never read" this asks about, not an error.
    match client.read_to_end(&mut answer) {
        Ok(_) => {}
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    (
        answer,
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn a_user_running_unit_record_is_refused_and_nothing_is_written() {
    // Not root, and the parent is this test, not pid 1.
    for verb in ["record", "void"] {
        let (code, err) = run(&["unit-record", verb, "codex"]);
        assert_eq!(code, Some(1), "{err}");
        assert_eq!(err, "xudod unit-record: refused: not run as root\n");
    }
}

#[test]
fn a_unit_record_command_line_that_is_not_record_or_void_and_a_label_exits_2() {
    for args in [
        &["unit-record"][..],
        &["unit-record", "record"],
        &["unit-record", "record", "codex", "extra"],
        &["unit-record", "start", "codex"],
        &["unit-record", "record", "Not A Label"],
        &["unit-record", "record", "../codex"],
    ] {
        let (code, err) = run(args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(
            err.starts_with("xudod unit-record: usage: xudod unit-record record <label>"),
            "{err}"
        );
    }
}

#[test]
fn an_unknown_argument_is_a_usage_error_and_never_a_broker_start() {
    for args in [
        &["record", "codex"][..],
        &["void", "codex"],
        &["--help"],
        &["serve"],
        &["Unit-Record", "record", "codex"],
        &["unit_record", "record", "codex"],
        &[""],
    ] {
        let (code, err) = run(args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(err.starts_with("xudod: usage: xudod (no argument"), "{err}");
    }
}

#[test]
fn a_connection_on_descriptor_zero_is_never_served_when_there_is_an_argument() {
    // Without an argument the same connection gets an answer
    // (`tests/broker.rs`); with one, the bytes on it are never read and
    // nothing is written back.
    for args in [
        &["bogus"][..],
        &["unit-record", "record", "codex"],
        &["unit-record", "void", "codex"],
        &["unit-record"],
    ] {
        let (answer, code, err) = with_a_connection(args);
        assert!(answer.is_empty(), "{args:?} answered {answer:?}");
        assert!(matches!(code, Some(1 | 2)), "{args:?}: {code:?} {err}");
    }
    let (answer, _, _) = with_a_connection(&[]);
    assert!(!answer.is_empty(), "the broker itself still answers");
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_a_usage_error_not_a_crash() {
    use std::os::unix::ffi::OsStrExt;
    let hostile = std::ffi::OsStr::from_bytes(b"co\xffdex");
    let (code, err) = status(
        Command::new(XUDOD)
            .args(["unit-record", "record"])
            .arg(hostile),
    );
    assert_eq!(code, Some(2));
    assert!(err.contains("usage"), "{err}");
    let sub = std::ffi::OsStr::from_bytes(b"unit-record\xff");
    let (code, err) = status(Command::new(XUDOD).arg(sub).args(["record", "codex"]));
    assert_eq!(code, Some(2));
    assert!(err.starts_with("xudod: usage"), "{err}");
}

#[test]
fn the_environment_cannot_change_the_answer() {
    let (code, err) = status(
        Command::new(XUDOD)
            .args(["unit-record", "record", "codex"])
            .env("XUDO_SESSION_ROOT", "1")
            .env("USER", "root")
            .env("SUDO_UID", "0")
            .env("LISTEN_FDS", "1"),
    );
    assert_eq!(code, Some(1), "{err}");
    assert_eq!(err, "xudod unit-record: refused: not run as root\n");
}
