//! The purge recognisers in `packaging/deb/postrm`, against the bytes xudo
//! really writes.
//!
//! Purge deletes a file only when it is still what xudo wrote, and the
//! package's own binary is gone by then, so the test is a shell function per
//! kind of file. These run those functions, copied out of the script itself,
//! on files made from the same constants and plans `xudo install` and
//! `xudo agent enrol` use: a drift between the two is a failed test, not a
//! purge that deletes an operator's edit or keeps xudo's file. The real purge,
//! as root in a real distribution, is `ci/deb/row.sh` and `ci/systemd/e2e.sh`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // `/bin/sh`, by its absolute path, is the one program run here.
    clippy::disallowed_methods
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use xudo_backend::enrol::{AccountScan, DropInState, EnrolPlan, EnrolRequest, Facts, plan};
use xudo_backend::snippet::{MANAGED_MARKER, PTRACE_DROP_IN};

const POSTRM: &str = include_str!("../../../packaging/deb/postrm");

/// The script's helper functions, between its two marker lines.
fn helpers() -> &'static str {
    let begin = POSTRM.find("# purge-helpers-begin").unwrap();
    let end = POSTRM.find("# purge-helpers-end").unwrap();
    &POSTRM[begin..end]
}

/// Whether `check <file> <label>` says the file is xudo's.
fn holds(check: &str, file: &Path, label: &str) -> bool {
    let script = format!("set -eu\n{}\n{check} \"$1\" \"$2\"\n", helpers());
    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("purge-test")
        .arg(file)
        .arg(label)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .status()
        .unwrap()
        .success()
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("purge-script-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

/// What `xudo agent enrol` writes for `codex`, with `group` as `/etc/group`.
fn enrol(group: &str) -> EnrolPlan {
    let request = EnrolRequest {
        label: "codex".to_owned(),
        account: "agent".to_owned(),
        reviewers: vec!["alice".to_owned(), "bob".to_owned()],
        // Quotes, a backslash, a specifier and a variable: systemd escaping.
        argv: vec![
            "/usr/bin/codex".to_owned(),
            "exec".to_owned(),
            "--say=\"a b\" \\ %i $HOME".to_owned(),
        ],
    };
    let facts = Facts {
        passwd: b"root:x:0:0:root:/root:/bin/bash\nagent:x:990:990::/var/lib/agent:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n".to_vec(),
        shadow: Some(b"root:$6$x:19000:0:99999:7:::\nagent:!:19000::::::\n".to_vec()),
        group: group.as_bytes().to_vec(),
        registry: Vec::new(),
        drop_in: DropInState::Absent,
        env_present: false,
        scan: AccountScan {
            uid: 990,
            blockers: Vec::new(),
            doas: false,
        },
    };
    plan(&request, &facts).unwrap()
}

/// Enrolment that joins the account to both groups, and one that joins none.
fn both_registries() -> [String; 2] {
    let joins = enrol("root:x:0:\nagent:x:990:\nxudo:x:998:\nxudo-agent:x:997:\n");
    let member = enrol("root:x:0:\nagent:x:990:\nxudo:x:998:agent\nxudo-agent:x:997:agent\n");
    assert!(joins.registry.contents.contains("# xudo-joined-groups: "));
    assert!(!member.registry.contents.contains("# xudo-joined-groups"));
    [joins.registry.contents, member.registry.contents]
}

/// Edits an operator could make that keep xudo's first line.
fn edits_of(text: &str) -> Vec<String> {
    vec![
        format!("{text}Environment=X=1\n"),
        format!("{text}\n"),
        text.trim_end_matches('\n').to_owned(),
        text.replace('\n', "\r\n"),
        text.replacen('\n', "\n# mine\n", 2),
        format!(" {text}"),
    ]
}

#[test]
fn purge_removes_the_ptrace_drop_in_it_wrote() {
    let dir = scratch("ptrace");
    let exact = write(&dir, "05-xudo-ptrace-scope.conf", PTRACE_DROP_IN.as_bytes());
    assert!(holds("is_ptrace_drop_in", &exact, ""));
}

#[test]
fn purge_keeps_an_operator_edited_drop_in() {
    let dir = scratch("edited-drop-in");
    for (index, edit) in edits_of(PTRACE_DROP_IN).iter().enumerate() {
        let file = write(&dir, &format!("ptrace-{index}"), edit.as_bytes());
        assert!(!holds("is_ptrace_drop_in", &file, ""), "{edit:?}");
    }
    let lowered = PTRACE_DROP_IN.replace("ptrace_scope = 1", "ptrace_scope = 0");
    let file = write(&dir, "ptrace-lowered", lowered.as_bytes());
    assert!(!holds("is_ptrace_drop_in", &file, ""));

    let drop_in = enrol("root:x:0:\n").drop_in.contents;
    let file = write(&dir, "10-xudo.conf", drop_in.as_bytes());
    assert!(holds("is_enrol_drop_in", &file, ""), "{drop_in}");
    let mut edits = edits_of(&drop_in);
    edits.push(drop_in.replace("[Service]", "[Unit]"));
    edits.push(format!("{MANAGED_MARKER}\n"));
    for (index, edit) in edits.iter().enumerate() {
        let file = write(&dir, &format!("unit-{index}"), edit.as_bytes());
        assert!(!holds("is_enrol_drop_in", &file, ""), "{edit:?}");
    }
}

#[test]
fn purge_removes_a_registry_entry_enrol_wrote_and_keeps_an_edited_one() {
    let dir = scratch("registry");
    for (index, registry) in both_registries().iter().enumerate() {
        let file = write(&dir, &format!("codex-{index}.toml"), registry.as_bytes());
        assert!(holds("is_enrol_registry", &file, "codex"), "{registry}");
        // The same bytes under another label's name are not that label's entry.
        assert!(!holds("is_enrol_registry", &file, "claude"));
        let mut edits = edits_of(registry);
        edits.push(registry.replace("way = \"service\"", "way = \"session\""));
        edits.push(registry.replace("max-sessions = 1", "max-sessions = 4"));
        edits.push(registry.replace("# xudo-joined-groups: ", "# xudo-joined-group: "));
        for (edit_index, edit) in edits.iter().filter(|e| e != &registry).enumerate() {
            let file = write(&dir, &format!("edit-{index}-{edit_index}"), edit.as_bytes());
            assert!(!holds("is_enrol_registry", &file, "codex"), "{edit:?}");
        }
    }
}

#[test]
fn purge_removes_an_untouched_credentials_stub_and_keeps_one_with_credentials() {
    let dir = scratch("env");
    let stub = enrol("root:x:0:\n").env.contents;
    let file = write(&dir, "codex.env", stub.as_bytes());
    assert!(holds("is_enrol_env_stub", &file, "codex"), "{stub}");
    assert!(!holds("is_enrol_env_stub", &file, "claude"));
    for (index, edit) in edits_of(&stub)
        .iter()
        .chain(std::iter::once(&format!("{stub}TOKEN=secret\n")))
        .enumerate()
    {
        let file = write(&dir, &format!("env-{index}"), edit.as_bytes());
        assert!(!holds("is_enrol_env_stub", &file, "codex"), "{edit:?}");
    }
}

#[test]
fn purge_takes_only_a_pack_rules_add_installed() {
    let dir = scratch("pack");
    let pack = xudo_policy::pack::installed_bytes(b"[pack]\nname = \"ops\"\n");
    let file = write(&dir, "pack-ops.toml", &pack);
    assert!(holds("is_pack", &file, ""));
    for other in [
        format!("{MANAGED_MARKER}\n[pack]\n"),
        String::from_utf8(pack.clone())
            .unwrap()
            .replacen("Rule pack:", "Rule  pack:", 1),
        format!("# mine\n{}", String::from_utf8(pack.clone()).unwrap()),
    ] {
        let file = write(&dir, "pack-other.toml", other.as_bytes());
        assert!(!holds("is_pack", &file, ""), "{other:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_to_an_exact_copy_is_never_taken_for_xudos_file() {
    let dir = scratch("links");
    let plan = enrol("root:x:0:\n");
    let [registry, _] = both_registries();
    let pack = xudo_policy::pack::installed_bytes(b"[pack]\n");
    for (check, label, bytes) in [
        ("is_ptrace_drop_in", "", PTRACE_DROP_IN.as_bytes()),
        ("is_enrol_drop_in", "", plan.drop_in.contents.as_bytes()),
        ("is_enrol_registry", "codex", registry.as_bytes()),
        ("is_enrol_env_stub", "codex", plan.env.contents.as_bytes()),
        ("is_pack", "", pack.as_slice()),
    ] {
        let target = write(&dir, &format!("{check}-target"), bytes);
        assert!(holds(check, &target, label), "{check}");
        let link = dir.join(format!("{check}-link"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!holds(check, &link, label), "{check} followed a link");
        assert!(
            !holds(check, &dir.join("absent"), label),
            "{check} on nothing"
        );
        assert!(!holds(check, &dir, label), "{check} on a directory");
    }
}
