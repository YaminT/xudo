//! The guide's xudo verbs are the real binary's help surface, not a copied list.
// The binary path is Cargo's absolute CARGO_BIN_EXE_xudo, never PATH lookup.
#![allow(clippy::unwrap_used, clippy::panic, clippy::disallowed_methods)]

use std::process::Command;

const XUDO: &str = env!("CARGO_BIN_EXE_xudo");
const GUIDE: &str = include_str!("../../../QUICKSTART.md");

fn command_paths(guide: &str) -> Vec<Vec<&str>> {
    let mut paths = Vec::new();
    let mut fenced = false;
    for line in guide.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced || line.trim_start().starts_with('#') {
            continue;
        }
        let words: Vec<_> = line.split_whitespace().collect();
        let at = match words.first() {
            Some(&"xudo") => 0_usize,
            Some(&"sudo") if words.get(1) == Some(&"xudo") => 1_usize,
            _ => continue,
        };
        let mut path: Vec<_> = words
            .iter()
            .skip(at.saturating_add(1))
            .take(1)
            .copied()
            .collect();
        if matches!(path.first(), Some(&"agent" | &"rules" | &"config")) {
            path.extend(words.iter().skip(at.saturating_add(2)).take(1).copied());
        }
        paths.push(path);
    }
    paths
}

fn accepts(path: &[&str]) -> bool {
    Command::new(XUDO)
        .args(path)
        .arg("--help")
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn every_fenced_quickstart_subcommand_is_on_the_real_help_surface() {
    let help = Command::new(XUDO).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    let paths = command_paths(GUIDE);
    assert!(paths.len() >= 18, "guide lost its runnable journey");
    for path in &paths {
        assert!(
            path.first().is_some_and(|verb| help
                .lines()
                .any(|line| line.split_whitespace().next() == Some(verb))),
            "not in xudo --help: {path:?}"
        );
        assert!(accepts(path), "stale guide command: {path:?}");
    }
    assert!(!accepts(&["remove"]));
    assert!(!accepts(&["agent", "launch"]));
    // Nested harness commands count too; prose, comments and other tools do not.
    assert_eq!(
        command_paths(
            "xudo nope\n```sh\n# xudo no\nsudo xudo agent enrol a\n  xudo exec -- /usr/bin/id\n```\n"
        ),
        [vec!["agent", "enrol"], vec!["exec"]]
    );
}

#[test]
fn readme_stays_short_and_points_to_the_executed_guide() {
    let readme = include_str!("../../../README.md");
    assert!(readme.lines().count() <= 60);
    assert!(readme.contains("[QUICKSTART.md](QUICKSTART.md)"));
    let row = include_str!("../../../ci/systemd/quickstart.sh");
    let e2e = include_str!("../../../ci/systemd/e2e.sh");
    assert!(e2e.contains(". /harness/quickstart.sh"));
    for block in GUIDE.split("```sh\n").skip(1) {
        let label = block
            .lines()
            .next()
            .unwrap()
            .strip_prefix("# quickstart: ")
            .unwrap();
        assert!(row.contains(label), "guide block has no lane step: {label}");
    }
}
