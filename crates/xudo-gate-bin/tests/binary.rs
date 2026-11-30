//! The gate, run as a process.
//!
//! The sequence is tested in the `xudo-gate` library, step by step, against
//! fakes. What only a process shows is what `sudo` and a hostile user can
//! both see: the exit status, the single line on standard error, and that the
//! binary does what the library says when it is started the way it will be
//! started — under a hardlink's name, with whatever descriptors it was left.
//!
//! These tests run unprivileged, as the hostile user does, so they can only
//! ever show a refusal. What the gate does with an entry minted for it needs a
//! root-owned spool and ruleset, and a process that runs them as root: that is
//! the executing half of the differential matrix (`xudo-tests`, M2b step 8).
//!
//! # Where each refusal comes from depends on the host
//!
//! On Linux an unprivileged test process may be unable to raise its limits to
//! PID 1's values, so the gate refuses at caller-state reset. A privileged
//! test host proceeds to the invocation check, where the executed file (not
//! a file under `/usr/libexec/xudo`) is refused before any ruleset is read.
//! Off Linux `close_range` is refused first.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::{contains, starts_with};

/// The binary Cargo built for this package's tests.
const GATE: &str = env!("CARGO_BIN_EXE_xudo-gate");

/// The first step the gate cannot take on this host, for a refusal that comes
/// before the invocation is looked at.
const FIRST_STEP: &str = if cfg!(target_os = "linux") {
    "gate_failed_invocation"
} else {
    "gate_failed_descriptors"
};

/// What the gate reaches on a host with no xudo installed: the executed file
/// is neither gate file under `/usr/libexec/xudo`, so the mode step refuses
/// (before the ruleset is read) on Linux, and `close_range` elsewhere.
const NO_XUDO_HERE: &str = if cfg!(target_os = "linux") {
    "gate_failed_invocation"
} else {
    "gate_failed_descriptors"
};

/// A hardlink to the gate under `name`, the way a hostile user could name it:
/// in the workspace's target directory, never `/tmp`. The package ships two
/// files of their own, not links, and the gate refuses a file with a second
/// name, so this is what an attacker has and the installer does not make.
fn named(name: &str) -> PathBuf {
    // One directory per build of the gate: a link left by an earlier build
    // names that build's file, and reusing it would test a stale gate.
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(GATE).unwrap());
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("gate-names")
        .join(inode.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    match std::fs::hard_link(GATE, &link) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("cannot link the gate as {name}: {error}"),
    }
    link
}

fn refusal_line(code: &str, severity: &str) -> String {
    format!("xudo-gate: refused ({code}, severity {severity})\n")
}

fn assert_first_refusal(stderr: &str, expected_later_code: &str, later_severity: &str) {
    let mut allowed = vec![refusal_line(expected_later_code, later_severity)];
    if cfg!(target_os = "linux") {
        allowed.push(refusal_line("gate_failed_caller_state", "normal"));
    }
    assert!(
        allowed.iter().any(|expected| expected == stderr),
        "{stderr:?}"
    );
}

#[test]
fn a_direct_hostile_invocation_with_no_entry_does_nothing_and_exits_unusable() {
    // Every member of the `xudo` group may start the gate through sudo, so
    // starting it with nothing to act on is the ordinary attack. Exit 19,
    // nothing on standard output, one line on standard error.
    Command::new(named("xudo-gate-auth"))
        .assert()
        .code(19)
        .stdout("")
        .stderr(
            starts_with("xudo-gate: refused (gate_failed_")
                .and(contains(NO_XUDO_HERE).or(contains("gate_failed_caller_state"))),
        );
}

#[test]
fn arguments_are_refused() {
    // The sudoers rule grants the gate with no arguments at all.
    let (later_code, later_severity) = if cfg!(target_os = "linux") {
        ("gate_failed_invocation", "high")
    } else {
        ("gate_failed_descriptors", "normal")
    };
    for args in [vec!["--help"], vec!["exec", "/bin/sh"], vec![""]] {
        let output = Command::new(named("xudo-gate-auth"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(19));
        assert!(output.stdout.is_empty());
        assert_first_refusal(
            &String::from_utf8(output.stderr).unwrap(),
            later_code,
            later_severity,
        );
    }
}

#[test]
fn an_unexpected_argv0_is_refused() {
    // The installed name of the binary and a name that is neither gate name.
    // `-nopass` is a gate name too: it is accepted here and refused on the
    // executed file instead (the next tests, and `root_invocation_refusals`).
    for name in ["xudo-gate", "sh"] {
        let output = Command::new(named(name)).output().unwrap();
        assert_eq!(output.status.code(), Some(19), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_first_refusal(
            &stderr,
            FIRST_STEP,
            if cfg!(target_os = "linux") {
                "high"
            } else {
                "normal"
            },
        );
    }
}

#[test]
fn the_refusal_line_carries_a_code_and_nothing_the_caller_supplied() {
    // Nothing the caller controls reaches the line a terminal will print.
    let output = Command::new(named("xudo-gate-auth"))
        .arg("\x1b]0;pwned\x07")
        .arg("--secret-token-4711")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains('\x1b'), "{stderr:?}");
    assert!(!stderr.contains("secret-token-4711"), "{stderr:?}");
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
}

#[test]
fn closed_standard_streams_do_not_change_what_the_gate_does() {
    // Started with descriptors 0, 1 and 2 closed, as a set-user-ID program's
    // attacker would start it. What fills them here is Rust's runtime, which
    // replaces a closed 0, 1 or 2 with /dev/null before `main` runs, so the
    // gate's own fill (`xudo-sys`, `hygiene`) is never reached from a process
    // test, and this test cannot show that it works. It shows what a process
    // can: the gate refuses exactly as it does with them open, and what it
    // opens afterwards is never standard error. The fill itself, and that a
    // filled stream survives the exec that follows, is held on the real
    // descriptors by `xudo-sys/tests/std_streams.rs`.
    let link = named("xudo-gate-auth");
    let open = Command::new(&link).output().unwrap();
    let closed = Command::new("/bin/sh")
        .args(["-c", r#"exec "$0" <&- >&- 2>&-"#])
        .arg(&link)
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(19));
    assert_eq!(closed.status.code(), Some(19));
    // The closed run's diagnostic went to the /dev/null that replaced
    // standard error, not to a file the gate had opened.
    assert!(closed.stdout.is_empty());
    assert!(closed.stderr.is_empty());
}

#[test]
fn a_gate_started_with_a_leaked_descriptor_refuses_without_using_it() {
    // Descriptor 3 left open by the caller, as sudo or a hostile parent may.
    // The gate marks it close-on-exec first and never reads or writes it.
    let link = named("xudo-gate-auth");
    let output = Command::new("/bin/sh")
        .args(["-c", r#"exec 3>/dev/null; exec "$0""#])
        .arg(&link)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(19));
    assert!(output.stdout.is_empty());
}

#[test]
fn the_environment_is_never_read() {
    // The gate is reached through sudo, which has already reset the
    // environment, and does not rely on that. Nothing here is an input.
    for (key, value) in [
        ("LD_PRELOAD", ""),
        ("XUDO_RULES", "/tmp/evil"),
        ("PATH", "/tmp/evil"),
        ("CLAUDECODE", "1"),
    ] {
        let output = Command::new(named("xudo-gate-auth"))
            .env(key, value)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(19), "{key}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains(NO_XUDO_HERE) || stderr.contains("gate_failed_caller_state"),
            "{key}: {stderr}"
        );
    }
}

#[test]
fn direct_nopass_invocation_with_no_entry_does_nothing() {
    // The passwordless name, started by a user with nothing minted for them.
    // Nothing is installed here, so the executed file is neither gate file:
    // refused at the invocation, high severity, nothing on standard output.
    let output = Command::new(named("xudo-gate-nopass")).output().unwrap();
    assert_eq!(output.status.code(), Some(19));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_first_refusal(
        &stderr,
        FIRST_STEP,
        if cfg!(target_os = "linux") {
            "high"
        } else {
            "normal"
        },
    );
}

#[test]
fn a_symlink_or_copy_under_a_gate_name_is_not_a_gate_file() {
    // A name is the caller's to choose, and so is a file in a directory they
    // own. Neither is `/usr/libexec/xudo/xudo-gate-*`, and the mode comes from
    // which inode runs, so every such name is refused the same way.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("gate-impostors");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["xudo-gate-auth", "xudo-gate-nopass"] {
        let link = dir.join(format!("sym-{name}"));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(GATE, &link).unwrap();
        let copy = dir.join(format!("copy-{name}"));
        let _ = std::fs::remove_file(&copy);
        std::fs::copy(GATE, &copy).unwrap();
        for impostor in [&link, &copy] {
            // `argv[0]` is the full path: the last segment must be the name.
            let renamed = dir.join(name);
            let _ = std::fs::remove_file(&renamed);
            std::fs::hard_link(impostor.canonicalize().unwrap(), &renamed).unwrap();
            let output = Command::new(&renamed).output().unwrap();
            assert_eq!(output.status.code(), Some(19), "{name}");
            assert!(output.stdout.is_empty(), "{name}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
        }
    }
}

/// The value of `field` in `/proc/<pid>/status`, as hex digits for a mask.
#[cfg(target_os = "linux")]
fn status_field(pid: u32, field: &str) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find(|line| line.starts_with(field))
        .map(|line| line[field.len()..].trim().to_owned())
}

#[cfg(target_os = "linux")]
fn mask(pid: u32, field: &str) -> u64 {
    u64::from_str_radix(&status_field(pid, field).unwrap(), 16).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
// Spawned, not waited on, by the absolute path of the built gate.
#[allow(clippy::disallowed_methods)]
fn a_relayed_stop_or_term_cannot_stop_a_deciding_gate() {
    // Attack: `sudo` relays the caller's SIGTSTP and SIGTERM to the gate.
    // Stopped while it holds the audit log's lock, a gate holds every other
    // writer behind it. Here a real gate is caught before it can exit: its
    // standard error is a pipe already full, so it blocks writing its refusal,
    // the way it could block in an append. Signalled there, it must neither
    // stop nor die: both signals stay pending.
    use rustix::process::{Pid, Signal, kill_process};
    use std::io::Write;

    let (reader, writer) = rustix::pipe::pipe().unwrap();
    let room = rustix::pipe::fcntl_getpipe_size(&writer).unwrap();
    let mut full = std::fs::File::from(writer.try_clone().unwrap());
    full.write_all(&vec![b'x'; room]).unwrap();
    let mut gate = std::process::Command::new(named("xudo-gate-auth"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(writer))
        .spawn()
        .unwrap();
    drop(full);
    let pid = gate.id();
    let started = std::time::Instant::now();
    while status_field(pid, "State:").is_some_and(|state| !state.starts_with('S'))
        || mask(pid, "SigBlk:") == 0
    {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "the gate never blocked: {:?} {:?}",
            status_field(pid, "State:"),
            status_field(pid, "SigBlk:")
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let blocked = mask(pid, "SigBlk:");
    let bit = |signal: Signal| 1u64 << (signal.as_raw() - 1);
    for signal in [
        Signal::TSTP,
        Signal::TERM,
        Signal::HUP,
        Signal::INT,
        Signal::TTOU,
    ] {
        assert_ne!(blocked & bit(signal), 0, "{signal:?} is not held");
    }
    let target = Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    kill_process(target, Signal::TSTP).unwrap();
    kill_process(target, Signal::TERM).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let state = status_field(pid, "State:").unwrap();
    assert!(
        state.starts_with('S'),
        "the gate was stopped or ended: {state}"
    );
    let pending = mask(pid, "ShdPnd:");
    assert_ne!(pending & bit(Signal::TSTP), 0);
    assert_ne!(pending & bit(Signal::TERM), 0);
    kill_process(target, Signal::KILL).unwrap();
    let _ = gate.wait().unwrap();
    drop(reader);
}
