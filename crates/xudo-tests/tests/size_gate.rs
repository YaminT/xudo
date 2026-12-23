//! The package size gate: `ci/size/check.sh` fails a .deb over its budget.
//!
//! A shell fixture, because the gate is a shell script that `ci/deb/run.sh`
//! calls. Standard library alone, like the other checks in this package.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A scratch directory holding a "deb" of `size` bytes and a budget file.
fn fixture(name: &str, size: usize, budget: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = repo()
        .join("target")
        .join("size-fixtures")
        .join(format!("{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let deb = dir.join("xudo.deb");
    fs::write(&deb, vec![b'x'; size]).unwrap();
    let file = dir.join("size-budget");
    fs::write(&file, budget).unwrap();
    (dir, deb, file)
}

/// Runs the check; `Ok` is its output on success, `Err` on a failure.
fn check(deb: &Path, arch: &str, budget: &Path) -> Result<String, String> {
    run(&[], deb, arch, budget)
}

fn run(flags: &[&str], deb: &Path, arch: &str, budget: &Path) -> Result<String, String> {
    let output = Command::new("/bin/bash")
        .arg(repo().join("ci/size/check.sh"))
        .args(flags)
        .arg(deb)
        .arg(arch)
        .arg(budget)
        .output()
        .unwrap();
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

#[test]
fn the_size_check_fails_one_byte_over_budget() {
    let (dir, deb, budget) = fixture("one-over", 1001, "amd64 5000 1000\n");
    let err = check(&deb, "amd64", &budget).unwrap_err();
    assert!(err.contains("1 over the budget of 1000"), "{err}");
    fs::write(&deb, vec![b'x'; 1000]).unwrap();
    let ok = check(&deb, "amd64", &budget).unwrap();
    assert!(ok.contains("PASS: package_size"), "{ok}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_ratchet_is_the_limit_and_final_takes_the_lower_of_the_two() {
    // Over the end state but inside the ratchet: fine day to day, refused
    // for a release. A ratchet raised past the ceiling cannot loosen --final.
    let (dir, deb, budget) = fixture("lower", 1500, "amd64 1000 2000\narm64 9000 1000\n");
    check(&deb, "amd64", &budget).unwrap();
    let err = run(&["--final"], &deb, "amd64", &budget).unwrap_err();
    assert!(err.contains("500 over the budget of 1000"), "{err}");
    assert!(check(&deb, "arm64", &budget).is_err());
    assert!(run(&["--final"], &deb, "arm64", &budget).is_err());
    fs::write(&deb, vec![b'x'; 1000]).unwrap();
    run(&["--final"], &deb, "amd64", &budget).unwrap();
    run(&["--final"], &deb, "arm64", &budget).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_damaged_budget_file_fails_closed() {
    for (name, text) in [
        ("empty", ""),
        ("other-arch", "arm64 100 100\n"),
        ("not-a-number", "amd64 100 1e3\n"),
        ("missing-ratchet", "amd64 100\n"),
        ("trailing-field", "amd64 100 100 7\n"),
        ("duplicate", "amd64 100 100\namd64 100 100\n"),
    ] {
        let (dir, deb, budget) = fixture(name, 10, text);
        assert!(check(&deb, "amd64", &budget).is_err(), "{name} passed");
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_missing_package_or_budget_fails_closed() {
    let (dir, deb, budget) = fixture("missing", 10, "amd64 100 100\n");
    assert!(check(&dir.join("absent.deb"), "amd64", &budget).is_err());
    assert!(check(&deb, "amd64", &dir.join("absent")).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_shipped_budget_names_both_architectures_and_the_owner_ceilings() {
    let text = fs::read_to_string(repo().join("packaging/deb/size-budget")).unwrap();
    for (arch, ceiling) in [("amd64", "2200000"), ("arm64", "1900000")] {
        let line = text
            .lines()
            .find(|line| line.starts_with(arch))
            .unwrap_or_else(|| panic!("no {arch} line"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3, "{line}");
        assert_eq!(fields[1], ceiling, "{line}");
        // The ratchet starts above the end state and only ever comes down.
        let ratchet: u64 = fields[2].parse().unwrap();
        assert!(ratchet > 0, "{line}");
    }
}

#[test]
fn the_deb_lane_runs_the_size_check() {
    let run = fs::read_to_string(repo().join("ci/deb/run.sh")).unwrap();
    assert!(
        run.contains("ci/size/check.sh"),
        "ci/deb/run.sh skips the size gate"
    );
}
