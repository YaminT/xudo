//! The binary, run as a process.
//!
//! Everything else in this crate drives the library directly, which is the
//! right default. These tests exist for the part that only exists in a real
//! process: argument parsing at the entry point, and the exit status a shell
//! actually receives. An exit code asserted only in a unit test is an exit code
//! nobody has watched a shell receive.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // Every program here is named by an absolute path.
    clippy::disallowed_methods
)]

use std::path::{Path, PathBuf};
use std::process::Command;

const XUDO: &str = env!("CARGO_BIN_EXE_xudo");

/// What a shell receives: the exit code, then standard output and error.
fn run(cmd: &mut Command) -> (Option<i32>, String, String) {
    let output = cmd.output().unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// A rules directory under the workspace target dir — never `/tmp`.
fn rules_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("10-rules.toml"),
        r#"
[[action]]
id = "xudo.svc.restart"
tier = "svc-control"
exe = "/usr/bin/systemctl"
args = [
  { name = "verb", matcher = { literal = "restart" } },
  { name = "unit", matcher = { name = "unit-name" } },
]
"#,
    )
    .unwrap();
    dir
}

fn xudo(dir: &Path) -> Command {
    let mut cmd = Command::new(XUDO);
    cmd.arg("--rules").arg(dir);
    cmd
}

#[test]
fn a_permitted_command_exits_zero() {
    let (code, out, err) = run(xudo(&rules_dir("bin-allow")).args([
        "explain",
        "--",
        "/usr/bin/systemctl",
        "restart",
        "nginx.service",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("ALLOW") && out.contains("xudo.svc.restart"),
        "{out}"
    );
}

#[test]
fn a_refused_command_exits_seventeen() {
    // 17, not 1: a shell must be able to tell a policy denial from a crash, and
    // the code sits above the signal range so it cannot be confused with a
    // killed child.
    let (code, out, _) = run(xudo(&rules_dir("bin-deny")).args([
        "explain",
        "--",
        "/usr/bin/systemctl",
        "restart",
        "nginx",
    ]));
    assert_eq!(code, Some(17));
    assert!(out.contains("DENY"), "{out}");
}

#[test]
fn a_deny_listed_command_exits_seventeen_and_says_not_to_retry() {
    let dir = rules_dir("bin-denylist");
    std::fs::write(
        dir.join("99-oops.toml"),
        r#"
[[action]]
id = "xudo.oops"
tier = "diag-read"
exe = "/bin/sh"
args = [{ name = "c", matcher = { literal = "-c" } }]
"#,
    )
    .unwrap();
    let (code, out, _) =
        run(xudo(&dir).args(["explain", "--action", "xudo.oops", "--", "/bin/sh", "-c"]));
    assert_eq!(code, Some(17));
    assert!(
        out.contains("deny_listed") && out.contains("do not retry"),
        "{out}"
    );
}

#[test]
fn check_load_error_exits_twenty_one() {
    let dir = rules_dir("bin-unusable");
    std::fs::write(dir.join("20-broken.toml"), "[[action]\nid =").unwrap();
    let (code, _, err) = run(xudo(&dir).args(["check"]));
    assert_eq!(code, Some(21));
    assert!(err.contains("TOML parse error"), "{err}");
}

#[test]
fn the_json_envelope_is_parseable_from_a_pipe() {
    // What an agent actually consumes.
    let output = xudo(&rules_dir("bin-json"))
        .args([
            "--output",
            "json",
            "explain",
            "--",
            "/usr/bin/systemctl",
            "restart",
            "nginx.service",
        ])
        .output()
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        parsed["schema_version"],
        xudo_policy::decision::ENVELOPE_SCHEMA_VERSION
    );
    assert_eq!(parsed["verdict"], "allow");
}

#[test]
fn doctor_succeeds_and_states_that_nothing_is_executed() {
    let (code, out, err) = run(xudo(&rules_dir("bin-doctor")).args(["doctor"]));
    assert_eq!(code, Some(0), "{err}");
    for want in ["exec path    ", "0 trusted", "not a"] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

/// The `paths_to_root` check that reports on the caller's `PATH`.
fn user_path_check(envelope: &serde_json::Value) -> &serde_json::Value {
    envelope["paths_to_root"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["check"] == "user_path")
        .unwrap()
}

#[test]
fn doctor_json_reports_on_the_path_the_process_was_started_with() {
    // The binary is the one place the environment is read, so this is the one
    // place it can be shown that the PATH a shell exported is the PATH the
    // report judged: a directory this user owns, ahead of /usr/bin, is a
    // place an agent could plant a `sudo` that captures the next password.
    let planted = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bin-doctor-path-bin");
    let _ = std::fs::remove_dir_all(&planted);
    std::fs::create_dir_all(&planted).unwrap();
    let planted = std::fs::canonicalize(&planted).unwrap();
    let path = format!("{}:/usr/bin:/bin", planted.display());
    let output = xudo(&rules_dir("bin-doctor-json"))
        .env("PATH", &path)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["schema_version"], 1);
    assert!(
        envelope["exec_path"]
            .as_str()
            .unwrap()
            .contains("xudo exec")
    );
    let check = user_path_check(&envelope);
    assert_eq!(check["status"], "found", "{check}");
    assert_eq!(
        check["findings"][0]["path"],
        planted.display().to_string(),
        "{check}"
    );
    assert_eq!(envelope["proposals"], serde_json::Value::Null);
}

#[test]
fn doctor_without_a_path_says_it_could_not_look_rather_than_clean() {
    let output = xudo(&rules_dir("bin-doctor-nopath"))
        .env_remove("PATH")
        .args(["--output", "json", "doctor"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = user_path_check(&envelope);
    assert_eq!(check["status"], "unverified", "{check}");
    assert_eq!(check["unverified"][0]["path"], "$PATH", "{check}");
}

#[test]
fn doctor_fix_prints_proposals_and_changes_nothing() {
    let (code, out, err) = run(xudo(&rules_dir("bin-doctor-fix")).args(["doctor", "--fix"]));
    assert_eq!(code, Some(0), "{err}");
    for want in [
        "other paths to root",
        "proposed fixes: xudo applies none of them",
        "Nothing was changed.",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

#[test]
fn check_succeeds_on_the_shipped_ruleset() {
    // The rules that actually ship, run through the real binary: valid, and
    // no two of them accept the same command.
    let shipped = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules");
    let (code, out, err) = run(Command::new(XUDO).arg("--rules").arg(&shipped).arg("check"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("ok:") && !out.contains("overlap"), "{out}");
}

#[test]
fn agentdoc_writes_a_block_a_harness_can_splice() {
    let (code, out, err) =
        run(xudo(&rules_dir("bin-agentdoc")).args(["agentdoc", "--format", "claude"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("xudo:begin") && out.contains("xudo:end"),
        "{out}"
    );
}

#[test]
fn an_unknown_subcommand_fails_rather_than_defaulting_to_something() {
    let (code, _, _) = run(Command::new(XUDO).arg("frobnicate"));
    assert!(code.is_some_and(|code| code != 0), "{code:?}");
}

#[test]
fn exec_with_no_broker_exits_nineteen() {
    // On a machine with a broker this would ask it, so only assert without one.
    if Path::new("/run/xudo/broker.sock").exists() {
        return;
    }
    let (code, _, err) = run(xudo(&rules_dir("bin-exec")).args(["exec", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(19));
    assert!(err.contains("xudo doctor"), "{err}");
}

#[test]
fn version_reports_the_beta_version_and_audit_status() {
    let (code, out, _) = run(Command::new(XUDO).arg("--version"));
    assert_eq!(code, Some(0));
    assert_eq!(out, "xudo 0.1.0-beta.3 (beta, not externally audited)\n");
}
