//! The installed rule reaches the gate, and the gate runs a command as uid 0.
//!
//! This is what `xudo install`'s functional probe is for, done by hand where a
//! request can be written without the broker: the real snippet is installed by
//! the product's own executor into the real `/etc/sudoers.d`, the real gate
//! binary stands at the path the snippet names, and an unprivileged account
//! runs it through real `sudo` with a password. The entry the gate waits for is
//! written the way the broker writes one (a root-owned `0600` file in a root-owned
//! `0700` directory), pinned to this test's own process, and the gate finds it
//! because this process is an ancestor of the `sudo` that runs it.
//!
//! The first tests write the entry by hand; the last ones use the real broker,
//! the real `xudo exec` on a pseudo-terminal, and the real `xudo install` probe.
//!
//! The password is typed by this harness, on `sudo`'s own prompt: nothing in
//! `xudo` reads a confirmation from a stream the requester owns (invariant 3).
//!
//! # What a container lacks, and what stands in for it
//!
//! * **`journald`.** The gate's trail is the audit file *and* the journal, and a
//!   host without one refuses every decision (that is the gate's design, not
//!   something to switch off). A datagram socket at the journal's real path
//!   plays the receiving end of the real protocol, and the test reads back what
//!   the gate sent it: the record of the authorization.
//! * **`sudo`, the unprivileged account, the group.** `ci/root-test.sh` and the
//!   installer provide them.
//!
//! See `xudo-sys/tests/root_lane.rs` for how the lane works and what a root test
//! must do first.

#![cfg(feature = "root-tests")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    clippy::arithmetic_side_effects
)]

use xudo_tests::root_lane::root_guard;

use std::fs::{self, File, Permissions};
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::AsFd as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

/// Deletes one path when dropped.
///
/// Freeze markers, generated probe binaries, sudoers snippets and rule files
/// a test created all use this. The name is the action, which is the same
/// for each of them.
struct DeleteOnDrop(std::path::PathBuf);

impl Drop for DeleteOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

use xudo_backend::{InstallPlan, detect};
use xudo_gate::request::{BoottimeMillis, PendingRequest, REQUEST_SCHEMA_VERSION};
use xudo_gate::{CONFIG_FILE as GATE_CONFIG_FILE, SPOOL_DIR};
use xudo_sys::{
    Clock, HostClock, HostInstallOps, HostProbe, InstallProbe, ProbeResult, VerifiedProc, execute,
    lineage, load_trusted_rules, run_capture,
};
use xudo_wire::{Answer, BrokerRequest, BrokerResponse};

/// A probe that does not run: these tests look at files, not at the gate.
struct NoProbe;

impl InstallProbe for NoProbe {
    fn verify(&self, _argv: &[String]) -> ProbeResult {
        ProbeResult::Unavailable {
            reason: "not probed here".to_owned(),
        }
    }
}

const GATE: &str = env!("CARGO_BIN_EXE_xudo-gate");
const GATE_AUTH: &str = "/usr/libexec/xudo/xudo-gate-auth";
const RULES_DIR: &str = "/etc/xudo/rules.d";
const CONFIG_FILE: &str = "/etc/xudo/config.toml";
const AUDIT_DIR: &str = "/var/lib/xudo";
const JOURNAL_DIR: &str = "/run/systemd/journal";
const CONFIRM_DIR: &str = "/run/xudo/confirm";
const USER: &str = "xudotest";
/// The lane's account's password. Worth nothing: see `ci/root-test.sh`.
const PASSWORD: &str = "xudotest-fixed-password";
const ACTION: &str = "xudo.probe.id";
const ENV_ACTION: &str = "xudo.test.environment";

/// The rule that ships, so the broker is tested against the file operators get.
const RULES: &str = include_str!("../../../rules/05-probe.toml");

fn begin_root_test(test: &str) -> bool {
    if !root_guard(test) {
        return false;
    }
    true
}

#[test]
fn gate_reads_the_root_owned_config_from_etc() {
    if !begin_root_test("gate_reads_the_root_owned_config_from_etc") {
        return;
    }
    let _journal = install_everything();
    let loaded = xudo_gate::policy::load(Path::new(RULES_DIR), Path::new(CONFIG_FILE)).unwrap();
    assert!(loaded.settings.confirm_human_path);
}

#[test]
fn gate_refuses_bad_configs_through_the_real_trust_walk() {
    if !begin_root_test("gate_refuses_bad_configs_through_the_real_trust_walk") {
        return;
    }
    let _journal = install_everything();
    let paths = xudo_config::SystemPaths::default();
    assert_eq!(Path::new(GATE_CONFIG_FILE), paths.config());

    root_file(CONFIG_FILE, b"confirm_human_path = true\n", 0o666);
    assert!(
        xudo_gate::policy::load(Path::new(RULES_DIR), Path::new(CONFIG_FILE)).is_err(),
        "world-writable config passed the gate trust walk"
    );

    root_file(CONFIG_FILE, b"confirm_human_path = true\n", 0o644);
    let target = "/etc/xudo/config-target.toml";
    root_file(target, b"confirm_human_path = true\n", 0o644);
    fs::remove_file(CONFIG_FILE).unwrap();
    std::os::unix::fs::symlink(target, CONFIG_FILE).unwrap();
    assert!(
        xudo_gate::policy::load(Path::new(RULES_DIR), Path::new(CONFIG_FILE)).is_err(),
        "symlinked config passed the gate trust walk"
    );

    fs::remove_file(CONFIG_FILE).unwrap();
    root_file(CONFIG_FILE, b"unknown_m3_setting = true\n", 0o644);
    assert!(
        xudo_gate::policy::load(Path::new(RULES_DIR), Path::new(CONFIG_FILE)).is_err(),
        "unknown config key passed the gate parser"
    );
    fs::remove_file(target).unwrap();
    root_file(CONFIG_FILE, b"confirm_human_path = true\n", 0o644);
}

/// Sends one question to the real broker on its real socket, as this process.
fn ask_broker(question: xudo_wire::Question) -> BrokerResponse {
    let mut client = UnixStream::connect(SOCKET).unwrap();
    let request = BrokerRequest {
        schema_version: xudo_wire::WIRE_SCHEMA_VERSION,
        question,
    };
    client.write_all(request.to_json().as_bytes()).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).unwrap();
    BrokerResponse::parse(&answer).unwrap()
}

/// The real broker publishes the freeze file into the real `/var/lib/xudo`
/// (over a stale temporary a killed broker left), the policy both the broker
/// and the gate load reads it as frozen, only root can thaw, and the human path
/// keeps working while frozen.
///
/// A real gate run cannot be agent-classified before M4, so what the frozen
/// flag changes for the agent path is asserted on the policy load result, the
/// one value the gate's engine takes it from; the engine's own use of it is in
/// `xudo-policy`'s tests.
#[test]
fn the_root_lane_writes_reads_the_real_freeze_file_and_runs_the_gate() {
    if !begin_root_test("the_root_lane_writes_reads_the_real_freeze_file_and_runs_the_gate") {
        return;
    }
    let _journal = install_everything();
    start_broker();
    let dir = Path::new("/var/lib/xudo");
    let marker = dir.join("frozen");
    let stale = dir.join(format!("{}frozen", xudo_sys::TEMP_PREFIX));
    let _ = fs::remove_file(&marker);
    let _marker_guard = DeleteOnDrop(marker.clone());
    assert_eq!(fs::metadata(dir).unwrap().uid(), 0);
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let load = || xudo_gate::policy::load(Path::new(RULES_DIR), Path::new(CONFIG_FILE)).unwrap();
    assert!(!load().settings.frozen);

    fs::write(&stale, b"half a record").unwrap();
    let answer = ask_broker(xudo_wire::Question::Freeze {
        reason: "root lane test".to_owned(),
    });
    assert_eq!(answer.answer, Answer::Done);
    assert!(!stale.exists(), "the stale temporary disabled freeze");
    let meta = fs::metadata(&marker).unwrap();
    assert_eq!((meta.uid(), meta.permissions().mode() & 0o777), (0, 0o600));
    let record = fs::read_to_string(&marker).unwrap();
    assert!(record.contains(r#""reason":"root lane test""#), "{record}");
    assert!(load().settings.frozen);

    // A second freeze reports success rather than failing on the first.
    let again = ask_broker(xudo_wire::Question::Freeze {
        reason: "again".to_owned(),
    });
    assert_eq!(again.answer, Answer::Done);

    // The human path: the entry is written, the password typed, the gate runs.
    let nonce = write_entry(own_pin(), 0);
    let output = through_sudo();
    assert!(output.success, "{output:?}");
    assert_eq!(output.stdout.trim(), "0");
    assert!(!entry_exists(&nonce));

    // An unattested caller cannot thaw at all. In
    // this container the peer's cgroup cannot be read, so the user is
    // unattested and the thaw is refused (fail closed); root's marker stands.
    let as_user = |args: &[&str]| {
        Command::new("/usr/sbin/runuser")
            .args(["-u", USER, "--"])
            .arg(xudo_binary())
            .args(["--output", "json"])
            .args(args)
            .output()
            .unwrap()
    };
    let thawed = as_user(&["thaw"]);
    assert!(!thawed.status.success(), "{thawed:?}");
    assert!(
        String::from_utf8_lossy(&thawed.stderr).contains("only a human can thaw"),
        "{thawed:?}"
    );
    assert!(marker.exists(), "a user's thaw lifted root's freeze");

    // A user's own freeze writes their own marker, which the gate reads for
    // that uid alone, and root's global marker is untouched.
    let uid: u32 = String::from_utf8(
        Command::new("/usr/bin/id")
            .args(["-u", USER])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .parse()
    .unwrap();
    let theirs = dir.join(format!("frozen-{uid}"));
    let frozen_for = |who: u32| xudo_gate::policy::user_frozen(who, &xudo_sys::read_trusted_file);
    assert!(!frozen_for(uid));
    let froze = as_user(&["freeze", "--reason", "user scope"]);
    assert!(froze.status.success(), "{froze:?}");
    assert!(theirs.exists());
    let meta = fs::metadata(&theirs).unwrap();
    assert_eq!((meta.uid(), meta.permissions().mode() & 0o777), (0, 0o600));
    assert!(fs::read_to_string(&theirs).unwrap().contains("user scope"));
    // Root's global marker is byte for byte what root wrote.
    assert_eq!(fs::read_to_string(&marker).unwrap(), record);
    assert!(frozen_for(uid));
    assert!(!frozen_for(uid + 1));
    assert!(!as_user(&["thaw"]).status.success());
    assert!(theirs.exists(), "an unattested user's thaw lifted a marker");
    assert!(marker.exists());
    // Root's thaw clears every marker, a user's included.
    assert!(
        as_user(&["freeze", "--reason", "user scope"])
            .status
            .success()
    );
    assert!(theirs.exists());

    assert_eq!(ask_broker(xudo_wire::Question::Thaw).answer, Answer::Done);
    assert!(!marker.exists());
    assert!(!theirs.exists());
    assert!(!load().settings.frozen);
    remove_snippet();
}

/// The real files of the per-harness freeze: the gate's reader sees a root
/// marker as frozen for that label alone, treats a marker that is not root's
/// (owned by someone else, or a symlink) as frozen too, and root's thaw
/// through the real broker lifts every harness marker.
#[test]
fn the_root_lane_reads_and_thaws_real_harness_freeze_markers() {
    if !begin_root_test("the_root_lane_reads_and_thaws_real_harness_freeze_markers") {
        return;
    }
    let _journal = install_everything();
    start_broker();
    let dir = Path::new("/var/lib/xudo");
    let codex = dir.join("frozen-h-codex");
    let claude = dir.join("frozen-h-claude");
    for path in [&codex, &claude] {
        let _ = fs::remove_file(path);
    }
    let _guards = [DeleteOnDrop(codex.clone()), DeleteOnDrop(claude.clone())];
    let frozen =
        |label: &str| xudo_gate::policy::harness_frozen(label, &xudo_sys::read_trusted_file);
    assert!(!frozen("codex"));

    let record = br#"{"reason":"reviewer","uid":2000,"time":1}"#;
    root_file(codex.to_str().unwrap(), record, 0o600);
    assert!(frozen("codex"));
    assert!(!frozen("claude"), "codex's marker froze another label");

    // A marker an unprivileged account owns is not root's word: frozen.
    let user: u32 = String::from_utf8(
        Command::new("/usr/bin/id")
            .args(["-u", USER])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .parse()
    .unwrap();
    root_file(claude.to_str().unwrap(), record, 0o600);
    chown(&claude, Some(user), None).unwrap();
    assert!(frozen("claude"), "a marker not owned by root must freeze");
    fs::remove_file(&claude).unwrap();
    // A symlink in its place is refused by the walk, so it freezes as well.
    std::os::unix::fs::symlink("/dev/null", &claude).unwrap();
    assert!(frozen("claude"));
    fs::remove_file(&claude).unwrap();
    assert!(!frozen("claude"));
    // A label that could name another path never reads one.
    assert!(frozen("../frozen"));

    // The agent's account cannot lift it: the broker takes no thaw from it,
    // and root's thaw clears the marker.
    let as_user = Command::new("/usr/sbin/runuser")
        .args(["-u", USER, "--"])
        .arg(xudo_binary())
        .args(["--output", "json", "thaw"])
        .output()
        .unwrap();
    assert!(!as_user.status.success(), "{as_user:?}");
    assert!(codex.exists());
    assert_eq!(ask_broker(xudo_wire::Question::Thaw).answer, Answer::Done);
    assert!(!codex.exists());
    assert!(!frozen("codex"));
}

fn root_dir(path: &str, mode: u32) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    chown(path, Some(0), Some(0)).unwrap();
}

fn root_file(path: &str, contents: &[u8], mode: u32) {
    let mut file = File::create(path).unwrap();
    file.write_all(contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    chown(path, Some(0), Some(0)).unwrap();
}

/// A journald that is only a socket, and what the gate sent it.
struct StandInJournal {
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    _reader: JoinHandle<()>,
}

impl StandInJournal {
    fn open() -> Self {
        root_dir("/run/systemd", 0o755);
        root_dir(JOURNAL_DIR, 0o755);
        let socket = format!("{JOURNAL_DIR}/socket");
        let _ = fs::remove_file(&socket);
        let datagrams = UnixDatagram::bind(&socket).unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        let reader = thread::spawn(move || {
            let mut buf = vec![0_u8; 256 * 1024];
            while let Ok(count) = datagrams.recv(&mut buf) {
                sink.lock().unwrap().push(buf[..count].to_vec());
            }
        });
        Self {
            received,
            _reader: reader,
        }
    }

    fn text(&self) -> String {
        let all = self.received.lock().unwrap();
        all.iter()
            .map(|datagram| String::from_utf8_lossy(datagram).into_owned())
            .collect()
    }
}

/// Everything the gate reads, as root's, and the snippet installed through the
/// product's own executor. Returns the journal stand-in.
fn install_everything() -> StandInJournal {
    // The gate, at the path the snippet grants, under the name that runs.
    root_dir("/usr/libexec", 0o755);
    root_dir("/usr/libexec/xudo", 0o755);
    let _ = fs::remove_file(GATE_AUTH);
    fs::copy(GATE, GATE_AUTH).unwrap();
    fs::set_permissions(GATE_AUTH, Permissions::from_mode(0o755)).unwrap();
    chown(GATE_AUTH, Some(0), Some(0)).unwrap();

    root_dir("/etc/xudo", 0o755);
    root_dir(RULES_DIR, 0o755);
    root_file(
        &format!("{RULES_DIR}/05-probe.toml"),
        RULES.as_bytes(),
        0o644,
    );
    root_file(CONFIG_FILE, b"confirm_human_path = true\n", 0o644);
    root_dir("/var/lib", 0o755);
    root_dir(AUDIT_DIR, 0o700);
    let _ = fs::remove_file(format!("{AUDIT_DIR}/audit.jsonl"));
    root_dir("/run/xudo", 0o700);
    root_dir(SPOOL_DIR, 0o700);
    clear_spool();
    root_dir(CONFIRM_DIR, 0o700);
    let _ = fs::remove_file(format!("{CONFIRM_DIR}/1000.json"));

    // The rule, exactly as `xudo install` writes it.
    let backend = detect(&HostProbe).expect("the lane installs sudo before it runs");
    let plan = InstallPlan::human_only(&backend).unwrap();
    execute(&plan, &HostInstallOps::system(), &NoProbe).unwrap();
    let _ = run_capture("/usr/sbin/groupadd", &["--system", "xudo"], None);
    let added = run_capture("/usr/sbin/usermod", &["-aG", "xudo", USER], None).unwrap();
    assert!(
        added.success,
        "the lane's account is missing: {}",
        added.stderr
    );
    StandInJournal::open()
}

fn clear_spool() {
    for entry in fs::read_dir(SPOOL_DIR).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
}

fn remove_snippet() {
    let _ = fs::remove_file("/etc/sudoers.d/xudo");
}

/// This process, as the kernel's `/proc` names it: the pin an entry carries.
fn own_pin() -> (u32, u64) {
    let proc = VerifiedProc::open().unwrap();
    let chain = lineage(&proc, std::process::id(), 1).unwrap().chain;
    (chain[0].pid, chain[0].starttime)
}

static SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// A request the broker could have minted for `pin`, written where it writes.
fn write_entry(pin: (u32, u64), generation_offset: u64) -> String {
    write_entry_for(
        pin,
        generation_offset,
        ACTION,
        "/usr/bin/id",
        vec!["-u".to_owned()],
    )
}

fn write_entry_for(
    pin: (u32, u64),
    generation_offset: u64,
    action: &str,
    program: &str,
    argv: Vec<String>,
) -> String {
    write_entry_as(
        pin,
        id_of(&["-u"]),
        generation_offset,
        action,
        program,
        argv,
    )
}

/// [`write_entry_for`] for a pinned process running as `uid`.
fn write_entry_as(
    pin: (u32, u64),
    uid: u32,
    generation_offset: u64,
    action: &str,
    program: &str,
    argv: Vec<String>,
) -> String {
    write_entry_edited(pin, uid, generation_offset, (action, program, argv), |_| {})
}

/// [`write_entry_as`], with `edit` applied to the entry before it is written.
fn write_entry_edited(
    pin: (u32, u64),
    uid: u32,
    generation_offset: u64,
    (action, program, argv): (&str, &str, Vec<String>),
    edit: impl FnOnce(&mut PendingRequest),
) -> String {
    let nonce = format!(
        "{:064x}",
        (u128::from(std::process::id()) << 64)
            | u128::from(SEQUENCE.fetch_add(1, Ordering::Relaxed))
    );
    let generation = load_trusted_rules(Path::new(RULES_DIR))
        .unwrap()
        .generation
        .id();
    let entry = PendingRequest {
        schema_version: REQUEST_SCHEMA_VERSION,
        nonce: nonce.clone(),
        caller_pid: pin.0,
        caller_starttime: pin.1,
        action: action.to_owned(),
        program: program.to_owned(),
        argv,
        generation: generation.saturating_add(generation_offset),
        deadline: BoottimeMillis(HostClock.boottime_millis().saturating_add(120_000)),
        confirmed: false,
        confirmed_by: None,
        state: xudo_gate::request::ConfirmationState::Pending,
        // The pinned process is this test, and the gate now reads its uid from
        // the live `/proc`, so the entry must name the uid the test runs as.
        caller_uid: uid,
        caller_sid: 10,
        caller_tty: 20,
        needs_watch: false,
        shown_at_ms: None,
        shown_to: None,
        fingerprint: "0".repeat(64),
        claimed_classification: "human".to_owned(),
        attested_class: xudo_gate::request::AttestedClass::Unattested,
        attested_scope_id: None,
        boot_id: None,
        attested_harness: None,
        via: xudo_gate::request::Via::Auth,
        queue_id: None,
        operation: None,
    };
    let mut entry = entry;
    edit(&mut entry);
    let path = format!("{SPOOL_DIR}/{nonce}");
    root_file(&path, entry.to_json().as_bytes(), 0o600);
    nonce
}

/// Runs the installed gate the way a user does: `sudo` as the unprivileged
/// account, the password on `sudo`'s own prompt.
fn through_sudo() -> xudo_sys::Output {
    run_capture(
        "/usr/sbin/runuser",
        &["-u", USER, "--", "/usr/bin/sudo", "-S", GATE_AUTH],
        Some(format!("{PASSWORD}\n").as_bytes()),
    )
    .unwrap()
}

fn entry_exists(nonce: &str) -> bool {
    fs::symlink_metadata(format!("{SPOOL_DIR}/{nonce}")).is_ok()
}

#[test]
fn the_installed_snippet_reaches_the_gate_and_runs_as_uid_0() {
    if !begin_root_test("the_installed_snippet_reaches_the_gate_and_runs_as_uid_0") {
        return;
    }
    let journal = install_everything();
    let nonce = write_entry(own_pin(), 0);

    let output = through_sudo();

    assert!(output.success, "{output:?}");
    // `use_pty` makes sudo's relay end lines with CR LF.
    assert_eq!(
        output.stdout.trim(),
        "0",
        "id -u did not run as root: {output:?}"
    );
    assert!(!entry_exists(&nonce), "the entry was not consumed");

    // The gate recorded the authorization before it ran anything: in the audit
    // file, and in what it sent the journal.
    let log = fs::read_to_string(format!("{AUDIT_DIR}/audit.jsonl")).unwrap();
    assert!(log.contains(ACTION), "{log}");
    assert!(log.contains("/usr/bin/id"), "{log}");
    assert!(
        journal.text().contains(ACTION),
        "the journal was sent nothing"
    );
    remove_snippet();
}

const GATE_NOPASS: &str = "/usr/libexec/xudo/xudo-gate-nopass";
const RATE_DIR: &str = "/run/xudo/rate";

/// An agent that calls the passwordless door in a loop cannot fill the audit
/// trail, and a human's password run still goes through afterwards.
///
/// The real `-nopass` file, as root, with nothing minted for it, two hundred
/// times: each is a refusal, and each used to be an audit append. The ledger
/// counts them first, so the trail holds the sixty the ceiling admits and the
/// one record that says how many were left out. Then a human runs a command
/// through the real `sudo` and the password prompt, and it runs as uid 0, and
/// the trail takes its record.
#[test]
fn an_agent_flood_leaves_the_human_path_running() {
    if !begin_root_test("an_agent_flood_leaves_the_human_path_running") {
        return;
    }
    let _journal = install_everything();
    let _ = fs::remove_file(GATE_NOPASS);
    fs::copy(GATE, GATE_NOPASS).unwrap();
    fs::set_permissions(GATE_NOPASS, Permissions::from_mode(0o755)).unwrap();
    chown(GATE_NOPASS, Some(0), Some(0)).unwrap();
    root_dir(RATE_DIR, 0o700);
    for entry in fs::read_dir(RATE_DIR).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }

    let mut last = String::new();
    for _ in 0..200 {
        let output = Command::new(GATE_NOPASS).output().unwrap();
        assert_eq!(output.status.code(), Some(19), "{output:?}");
        assert!(output.stdout.is_empty());
        last = String::from_utf8(output.stderr).unwrap();
    }
    assert!(last.contains("gate_rate_ceiling"), "{last}");

    // The trail holds sixty refusals and one report, not two hundred.
    let log = fs::read_to_string(AUDIT_LOG).unwrap();
    let lines = log.lines().count();
    assert!(lines <= 61, "{lines} records for 200 refusals");
    assert_eq!(log.matches("suppressed=").count(), 1, "{log}");
    // And the ledger is a whole file, root's, private.
    let ledgers: Vec<_> = fs::read_dir(RATE_DIR)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    // One ledger and its own key lock, both root's and private.
    assert_eq!(ledgers.len(), 2, "{ledgers:?}");
    for path in &ledgers {
        let meta = fs::metadata(path).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o777), (0, 0o600), "{path:?}");
    }
    let ledgers: Vec<_> = ledgers
        .into_iter()
        .filter(|path| path.extension().is_none_or(|ext| ext != "lock"))
        .collect();
    assert_eq!(ledgers.len(), 1, "{ledgers:?}");
    let meta = fs::metadata(&ledgers[0]).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o777), (0, 0o600));
    assert!(
        fs::read_to_string(&ledgers[0])
            .unwrap()
            .starts_with("xudo-rate 1\n")
    );

    // The human path, untouched: a password run still reaches the exec.
    let nonce = write_entry(own_pin(), 0);
    let output = through_sudo();
    assert!(output.success, "{output:?}");
    assert_eq!(output.stdout.trim(), "0", "{output:?}");
    assert!(!entry_exists(&nonce), "the entry was not consumed");
    let after = fs::read_to_string(AUDIT_LOG).unwrap();
    assert!(after.lines().count() > lines, "the trail took no record");
    assert!(after.contains("/usr/bin/id"), "{after}");

    let _ = fs::remove_file(GATE_NOPASS);
    for entry in fs::read_dir(RATE_DIR).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    remove_snippet();
}

const G1E_TREE: &str = "/var/lib/xudo-g1e-nopass";
const G1E_RULES: &str = "/etc/xudo/rules.d/50-g1e-remove.toml";
/// A `NOPASSWD` line for the `-nopass` file. It exists only here, in this
/// throwaway container, and is removed when the test ends: the package and
/// every install path ship none (`the_package_ships_no_nopasswd_line`).
const LANE_ONLY_NOPASS_SUDOERS: &str = "/etc/sudoers.d/xudo-g1e-lane-only";

/// `sudo -n` on the `-nopass` file, as the unprivileged account.
fn through_sudo_n_nopass() -> xudo_sys::Output {
    run_capture(
        "/usr/sbin/runuser",
        &["-u", USER, "--", "/usr/bin/sudo", "-n", GATE_NOPASS],
        None,
    )
    .unwrap()
}

/// A remove-path entry for `target`, pinned to this test, minted for `via`.
/// A `harness` entry carries the attestation the broker would have stored for
/// a `codex` scope.
fn write_remove_entry(target: &str, via: xudo_gate::request::Via) -> String {
    write_entry_edited(
        own_pin(),
        id_of(&["-u"]),
        0,
        (
            "lane.g1e-clean",
            xudo_wire::OPERATION_PROGRAM,
            vec![target.to_owned()],
        ),
        |entry| {
            entry.via = via;
            entry.operation = Some(xudo_gate::request::RequestedOp {
                op: "remove-path".to_owned(),
                target: target.as_bytes().to_vec(),
                dry_run: false,
            });
            if via == xudo_gate::request::Via::Harness {
                entry.attested_class =
                    xudo_gate::request::AttestedClass::EnrolledAgent { scope_id: 4242 };
                entry.attested_scope_id = Some(4242);
                entry.boot_id = Some(
                    fs::read_to_string("/proc/sys/kernel/random/boot_id")
                        .unwrap()
                        .trim()
                        .to_owned(),
                );
                entry.attested_harness = Some("codex".to_owned());
            }
        },
    )
}

/// A remove-path the rule grants to `codex`, through the real `-nopass` file
/// and a real `sudo -n` that a lane-only `NOPASSWD` line lets through without
/// a password: the gate still removes nothing, because the kernel does not
/// attest this caller as a live harness (no scope can be made in this
/// container; the granted run is the systemd lane's, G1f). A password entry
/// through `-nopass` is refused too. Then the same password entry through the
/// password gate removes the file as uid 0, so the refusals are the gate's,
/// not a broken setup.
#[test]
fn a_nopass_remove_path_needs_a_live_granted_harness_even_past_a_nopasswd_line() {
    if !begin_root_test(
        "a_nopass_remove_path_needs_a_live_granted_harness_even_past_a_nopasswd_line",
    ) {
        return;
    }
    let _journal = install_everything();
    // No watcher on the human path, so the control needs only the password.
    root_file(CONFIG_FILE, b"", 0o644);
    let _ = fs::remove_file(GATE_NOPASS);
    fs::copy(GATE, GATE_NOPASS).unwrap();
    fs::set_permissions(GATE_NOPASS, Permissions::from_mode(0o755)).unwrap();
    chown(GATE_NOPASS, Some(0), Some(0)).unwrap();
    let _gate_guard = DeleteOnDrop(GATE_NOPASS.into());
    root_dir(RATE_DIR, 0o700);
    for entry in fs::read_dir(RATE_DIR).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }

    let _ = fs::remove_dir_all(G1E_TREE);
    root_dir(G1E_TREE, 0o755);
    let target = format!("{G1E_TREE}/cache");
    root_file(&target, b"build output", 0o644);
    let user = id_of(&["-u", USER]);
    chown(&target, Some(user), Some(user)).unwrap();
    root_file(
        G1E_RULES,
        format!(
            "[[operation]]\nid = \"lane.g1e-clean\"\nop = \"remove-path\"\nunder = \"{G1E_TREE}\"\nrecursive = true\nmax-depth = 2\nmax-entries = 4\nowners = [\"{USER}\"]\nharness = [\"codex\"]\noutcome = \"allow\"\n"
        )
        .as_bytes(),
        0o644,
    );
    let _rules_guard = DeleteOnDrop(G1E_RULES.into());
    root_file(
        LANE_ONLY_NOPASS_SUDOERS,
        format!("{USER} ALL=(root) NOPASSWD: {GATE_NOPASS} \"\"\n").as_bytes(),
        0o440,
    );
    let _sudoers_guard = DeleteOnDrop(LANE_ONLY_NOPASS_SUDOERS.into());

    // The line works: with nothing minted, `sudo -n` reaches the gate without a
    // password, and the gate itself refuses.
    let empty = through_sudo_n_nopass();
    assert!(!empty.success);
    assert!(
        empty.stderr.contains("gate_no_pending_request"),
        "sudo did not reach the gate: {empty:?}"
    );

    // A harness entry, for a caller the kernel does not attest as one.
    let harness = write_remove_entry(&target, xudo_gate::request::Via::Harness);
    let refused = through_sudo_n_nopass();
    assert!(!refused.success, "{refused:?}");
    assert!(
        refused.stderr.contains("gate_mode_not_an_enrolled_agent"),
        "{refused:?}"
    );
    assert!(Path::new(&target).exists(), "the walk ran under -nopass");
    assert!(entry_exists(&harness), "a refused entry was consumed");
    clear_spool();

    // A password entry through the passwordless file.
    let password = write_remove_entry(&target, xudo_gate::request::Via::Auth);
    let wrong = through_sudo_n_nopass();
    assert!(!wrong.success, "{wrong:?}");
    assert!(wrong.stderr.contains("gate_mode_wrong_via"), "{wrong:?}");
    assert!(Path::new(&target).exists());
    assert!(entry_exists(&password));

    // The control: the same entry through the password gate, with the password.
    let ran = through_sudo();
    assert!(ran.success, "{ran:?}");
    assert!(
        !Path::new(&target).exists(),
        "the password path removed nothing"
    );
    assert!(Path::new(G1E_TREE).exists(), "the tree root was removed");
    assert!(!entry_exists(&password));
    let log = fs::read_to_string(AUDIT_LOG).unwrap();
    assert!(log.contains("via=auth"), "{log}");

    let _ = fs::remove_dir_all(G1E_TREE);
    for entry in fs::read_dir(RATE_DIR).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    remove_snippet();
}

/// The production shape: the pinned process is the unprivileged user's own,
/// and it execs setuid `sudo`, whose real uid stays the user's. The gate must
/// read that real uid as the caller's, not uid 0 and not the test's.
#[test]
fn a_pinned_non_root_process_that_execs_sudo_is_read_as_its_real_uid() {
    if !begin_root_test("a_pinned_non_root_process_that_execs_sudo_is_read_as_its_real_uid") {
        return;
    }
    let _journal = install_everything();
    let user_uid = id_of(&["-u", USER]);
    assert_ne!(user_uid, 0);

    // The shell prints its own pid, waits to be pinned, then becomes `sudo`
    // (the same pid, so the pin stays valid and `sudo` is its image).
    let script = format!("echo $$; read go; exec /usr/bin/sudo -S {GATE_AUTH}");
    let mut child = Command::new("/usr/sbin/runuser")
        .args(["-u", USER, "--", "/bin/sh", "-c", &script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    std::io::BufRead::read_line(&mut stdout, &mut first).unwrap();
    let pid: u32 = first.trim().parse().unwrap();
    let proc = VerifiedProc::open().unwrap();
    let chain = lineage(&proc, pid, 1).unwrap().chain;
    let pin = (chain[0].pid, chain[0].starttime);
    let nonce = write_entry_as(
        pin,
        user_uid,
        0,
        ACTION,
        "/usr/bin/id",
        vec!["-u".to_owned()],
    );

    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(format!("go\n{PASSWORD}\n").as_bytes())
        .unwrap();
    drop(stdin);
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    let status = child.wait().unwrap();

    assert!(status.success(), "{rest:?} {status:?}");
    assert_eq!(rest.trim(), "0", "id -u did not run as root: {rest:?}");
    assert!(!entry_exists(&nonce), "the entry was not consumed");
    remove_snippet();
}

#[test]
fn real_injection_payloads_never_reach_the_child_environment() {
    if !begin_root_test("real_injection_payloads_never_reach_the_child_environment") {
        return;
    }
    let _journal = install_everything();
    let marker = format!("{AUDIT_DIR}/environment-payload-ran-{}", std::process::id());
    let _ = fs::remove_file(&marker);
    let _marker_guard = DeleteOnDrop(marker.clone().into());
    let (preload_source, preload_library) = compile_environment_payload(&marker);
    let _source_guard = DeleteOnDrop(preload_source.into());
    let _library_guard = DeleteOnDrop(preload_library.clone().into());

    let vars = [
        ("LD_PRELOAD", preload_library.as_str()),
        ("BASH_ENV", marker.as_str()),
        ("NODE_OPTIONS", "--require=/nonexistent-xudo-test-module"),
        ("http_proxy", "http://xudo-test.invalid/"),
        ("LESSOPEN", "|/bin/touch /tmp/xudo-test-lessopen"),
        ("GCONV_PATH", "/nonexistent-xudo-test-gconv"),
    ];
    let test_rule = format!("{RULES_DIR}/90-test-environment.toml");
    let sudoers = "/etc/sudoers.d/xudo-env-test";
    let _sudoers_guard = DeleteOnDrop(sudoers.into());
    let _rule_guard = DeleteOnDrop(test_rule.clone().into());

    // Prove the payload itself works in an ordinary child. LD_PRELOAD is set
    // only for cat, never for runuser (which is itself running as root here).
    let payload_control = Command::new("/usr/bin/cat")
        .arg("/proc/self/environ")
        .env("LD_PRELOAD", &preload_library)
        .output()
        .unwrap();
    assert!(
        payload_control.status.success(),
        "payload control failed: {payload_control:?}"
    );
    assert!(
        Path::new(&marker).exists(),
        "LD_PRELOAD control payload did not run"
    );
    fs::remove_file(&marker).unwrap();

    // sudo's setuid loader strips LD_PRELOAD and GCONV_PATH before sudo can
    // apply env_keep. Prove the other four names reach a plain child through
    // the same sudo environment path used by the installed gate.
    assert_sudo_environment_delivery(sudoers, &[vars[1], vars[2], vars[3], vars[4]]);

    // Direct start keeps the complete environment intact until the gate,
    // including loader variables glibc deliberately removes from setuid sudo.
    root_file(
        &test_rule,
        format!(
            "[[action]]\nid = \"{ENV_ACTION}\"\ntier = \"diag-read\"\nexe = \"/usr/bin/cat\"\nargs = [{{ name = \"environment\", matcher = {{ literal = \"/proc/self/environ\" }} }}]\n"
        )
        .as_bytes(),
        0o644,
    );
    let nonce = write_entry_for(
        own_pin(),
        0,
        ENV_ACTION,
        "/usr/bin/cat",
        vec!["/proc/self/environ".to_owned()],
    );

    let child = Command::new(GATE_AUTH)
        .env_clear()
        .envs(vars.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let actual = output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(actual, xudo_gate::child_environment(), "{output:?}");
    assert!(
        !Path::new(&marker).exists(),
        "an environment payload created its marker"
    );
    assert!(!entry_exists(&nonce), "the request was not consumed");
    remove_snippet();
}

/// The real gate, started by a caller that blocked `SIGTERM` and `SIGCHLD`
/// and ignored `SIGPIPE`, runs its granted program with an empty mask and
/// `SIGPIPE` at its default.
///
/// Attack: a caller chooses the signal state a root program starts with.
/// `sudo` hands the gate the caller's mask, and the gate (a Rust program)
/// ignores `SIGPIPE` before `main`. Before the signal hold, both reached the program:
/// a root `cat` that SIGTERM could not reach, and that kept writing after its
/// reader was gone. The program reads its own `/proc/self/status`.
#[test]
fn a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default() {
    if !begin_root_test("a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default") {
        return;
    }
    let _journal = install_everything();
    let launcher = compile_signal_launcher();
    let _launcher_guard = DeleteOnDrop(launcher.clone().into());
    let test_rule = format!("{RULES_DIR}/90-test-signals.toml");
    let _rule_guard = DeleteOnDrop(test_rule.clone().into());
    root_file(
        &test_rule,
        format!(
            "[[action]]\nid = \"{SIGNAL_ACTION}\"\ntier = \"diag-read\"\nexe = \"/usr/bin/cat\"\nargs = [{{ name = \"status\", matcher = {{ literal = \"/proc/self/status\" }} }}]\n"
        )
        .as_bytes(),
        0o644,
    );
    let nonce = write_entry_for(
        own_pin(),
        0,
        SIGNAL_ACTION,
        "/usr/bin/cat",
        vec!["/proc/self/status".to_owned()],
    );

    // The launcher execs the gate in place, so the gate's parent is this
    // test, the pinned process.
    let output = Command::new(&launcher)
        .arg(GATE_AUTH)
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let status = String::from_utf8(output.stdout).unwrap();
    let set = |key: &str| {
        let line = status
            .lines()
            .find(|line| line.starts_with(key))
            .unwrap_or_else(|| panic!("no {key} in {status}"));
        u64::from_str_radix(line.trim_start_matches(key).trim(), 16).unwrap()
    };
    assert!(status.contains("Name:\tcat"), "{status}");
    assert!(status.contains("Uid:\t0\t0\t0\t0"), "{status}");
    assert_eq!(
        set("SigBlk:"),
        0,
        "the caller's mask reached the program: {status}"
    );
    assert_eq!(
        set("SigIgn:") & (1 << (13 - 1)),
        0,
        "SIGPIPE still ignored: {status}"
    );
    assert!(!entry_exists(&nonce), "the request was not consumed");
    remove_snippet();
}

const SIGNAL_ACTION: &str = "xudo.test.signals";

/// A launcher that blocks `SIGTERM` and `SIGCHLD`, ignores `SIGPIPE`, and
/// execs its first argument in place. `std::process::Command` clears the mask
/// and resets `SIGPIPE` in the child it starts, so a caller's signal state has
/// to be built by a program of its own.
fn compile_signal_launcher() -> String {
    let source = format!("{AUDIT_DIR}/signal-launcher-{}.c", std::process::id());
    let binary = format!("{AUDIT_DIR}/signal-launcher-{}", std::process::id());
    let _source_guard = DeleteOnDrop(source.clone().into());
    fs::write(
        &source,
        r"
#include <signal.h>
#include <unistd.h>

int main(int argc, char **argv) {
    sigset_t set;
    if (argc < 2) return 126;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &set, 0) != 0) return 125;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 124;
    execv(argv[1], argv + 1);
    return 127;
}
",
    )
    .unwrap();
    let compiled = Command::new("cc")
        .args(["-o", &binary, &source])
        .output()
        .unwrap();
    assert!(compiled.status.success(), "cc failed: {compiled:?}");
    binary
}

fn compile_environment_payload(marker: &str) -> (String, String) {
    let payload_source = format!(
        r#"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

__attribute__((constructor)) static void mark_cat_load(void) {{
    char executable[4096];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length <= 0) return;
    executable[length] = '\0';
    if (strcmp(executable, "/usr/bin/cat") != 0) return;
    int marker = open("{marker}", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (marker >= 0) close(marker);
}}
"#
    );
    let preload_source = format!("{AUDIT_DIR}/environment-payload-{}.c", std::process::id());
    let preload_library = format!("{AUDIT_DIR}/environment-payload-{}.so", std::process::id());
    fs::write(&preload_source, payload_source).unwrap();
    let compiled = Command::new("cc")
        .args(["-shared", "-fPIC", "-o", &preload_library, &preload_source])
        .output()
        .unwrap();
    assert!(compiled.status.success(), "cc failed: {compiled:?}");
    (preload_source, preload_library)
}

fn assert_sudo_environment_delivery(sudoers: &str, vars: &[(&str, &str)]) {
    root_file(
        sudoers,
        b"Defaults env_keep += \"BASH_ENV NODE_OPTIONS http_proxy LESSOPEN\"\nxudotest ALL=(root) NOPASSWD: /usr/bin/cat /proc/self/environ\n",
        0o440,
    );
    let mut control_command = Command::new("/usr/sbin/runuser");
    control_command.args(["-u", USER, "--", "/usr/bin/env"]);
    control_command.args(vars.iter().map(|(name, value)| format!("{name}={value}")));
    control_command.args(["/usr/bin/sudo", "-n", "/usr/bin/cat", "/proc/self/environ"]);
    let control = control_command.output().unwrap();
    assert!(
        control.status.success(),
        "sudo environment control failed: {control:?}"
    );
    for (name, value) in vars {
        let entry = format!("{name}={value}");
        assert!(
            control
                .stdout
                .split(|byte| *byte == 0)
                .any(|part| part == entry.as_bytes()),
            "control did not receive {name}: {control:?}"
        );
    }
}

#[test]
fn the_real_gate_requires_watch_approval_in_addition_to_the_password() {
    if !begin_root_test("the_real_gate_requires_watch_approval_in_addition_to_the_password") {
        return;
    }
    let _journal = install_everything();
    let confirm_rule = rules_with_id_confirmation();
    root_file(
        &format!("{RULES_DIR}/05-probe.toml"),
        confirm_rule.as_bytes(),
        0o644,
    );
    root_file(CONFIG_FILE, b"confirm_human_path = true\n", 0o644);
    let nonce = write_entry(own_pin(), 0);

    let output = through_sudo();

    assert!(
        !output.success,
        "gate ran a confirm-tier command without watch approval: {output:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "unexpected command output: {output:?}"
    );
    assert!(
        output.stderr.contains("gate_confirmation_missing"),
        "gate did not refuse after the password: {output:?}"
    );
    assert!(
        entry_exists(&nonce),
        "refused request should remain unconsumed"
    );
    clear_spool();
}

#[test]
fn a_minted_request_leaves_the_brokers_and_the_gates_records_in_one_chain() {
    if !begin_root_test("a_minted_request_leaves_the_brokers_and_the_gates_records_in_one_chain") {
        return;
    }
    let _journal = install_everything();

    // The real broker, in this process, on a real socket: it pins this process.
    let (server, mut client) = UnixStream::pair().unwrap();
    let request = BrokerRequest::new("/usr/bin/id", vec!["-u".to_owned()], "human");
    client.write_all(request.to_json().as_bytes()).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(
        thread::spawn(move || {
            let mut trail = xudo_sys::AuditTrail::system("xudod");
            xudod::run(server.as_fd(), &mut trail)
        })
        .join()
        .unwrap(),
        0
    );
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).unwrap();
    let Answer::Decided {
        minted: Some(minted),
        ..
    } = BrokerResponse::parse(&answer).unwrap().answer
    else {
        panic!("not minted: {}", String::from_utf8_lossy(&answer));
    };

    let output = through_sudo();
    assert!(output.success, "{output:?}");
    assert_eq!(output.stdout.trim(), "0");
    assert!(!entry_exists(&minted.nonce));

    // One chain holds both records, in order, and it verifies.
    let path = format!("{AUDIT_DIR}/audit.jsonl");
    let log = fs::read(&path).unwrap();
    let chain = xudo_audit::verify_log(&log).unwrap();
    let evidence: Vec<String> = chain
        .records()
        .iter()
        .map(|record| record.evidence.join(" "))
        .collect();
    assert_eq!(evidence.len(), 2, "{evidence:?}");
    assert!(evidence[0].contains("broker=xudod"), "{evidence:?}");
    assert!(
        evidence[0].contains(&format!("nonce={}", minted.nonce)),
        "{evidence:?}"
    );
    assert!(!evidence[1].contains("broker=xudod"), "{evidence:?}");

    // Cutting the log is seen: through the last record, and from the front.
    assert!(xudo_audit::verify_log(&log[..log.len() - 20]).is_err());
    let first_line = log.iter().position(|b| *b == b'\n').unwrap() + 1;
    assert!(xudo_audit::verify_log(&log[first_line..]).is_err());
    remove_snippet();
}

#[test]
fn a_consumed_entry_is_not_replayed() {
    if !begin_root_test("a_consumed_entry_is_not_replayed") {
        return;
    }
    let _journal = install_everything();
    let nonce = write_entry(own_pin(), 0);
    assert!(through_sudo().success);
    assert!(!entry_exists(&nonce));

    // The same request again, nothing minted for it.
    let again = through_sudo();
    assert!(!again.success, "a consumed request ran twice: {again:?}");
    assert!(
        again.stderr.contains("gate_no_pending_request"),
        "refused for some other reason: {again:?}"
    );
    assert_ne!(again.stdout.trim(), "0");
    remove_snippet();
}

#[test]
fn an_entry_pinned_to_a_reissued_pid_is_refused() {
    if !begin_root_test("an_entry_pinned_to_a_reissued_pid_is_refused") {
        return;
    }
    let _journal = install_everything();
    // This process's pid with another process's start time: what a pid the
    // kernel reissued looks like to a pin that was minted for its first owner.
    let (pid, starttime) = own_pin();
    let nonce = write_entry((pid, starttime + 1), 0);

    let output = through_sudo();

    assert!(!output.success, "{output:?}");
    assert!(
        output.stderr.contains("gate_no_pending_request"),
        "{output:?}"
    );
    assert!(entry_exists(&nonce), "a refused entry was consumed");
    remove_snippet();
}

#[test]
fn an_entry_minted_under_other_rules_is_refused() {
    if !begin_root_test("an_entry_minted_under_other_rules_is_refused") {
        return;
    }
    let _journal = install_everything();
    let nonce = write_entry(own_pin(), 1);

    let output = through_sudo();

    assert!(!output.success, "{output:?}");
    assert!(
        output.stderr.contains("request_stale_generation"),
        "{output:?}"
    );
    assert!(entry_exists(&nonce), "a refused entry was consumed");
    remove_snippet();
}

#[test]
fn a_wrong_password_never_reaches_the_gate() {
    if !begin_root_test("a_wrong_password_never_reaches_the_gate") {
        return;
    }
    let _journal = install_everything();
    let nonce = write_entry(own_pin(), 0);

    let output = run_capture(
        "/usr/sbin/runuser",
        &["-u", USER, "--", "/usr/bin/sudo", "-S", GATE_AUTH],
        Some(b"not-the-password\n"),
    )
    .unwrap();

    assert!(!output.success, "{output:?}");
    assert_ne!(output.stdout.trim(), "0");
    assert!(entry_exists(&nonce), "the gate ran without a password");
    remove_snippet();
}

// --- the product's own path: broker, `xudo exec`, `xudo install` ------------

use rustix::fs::{OFlags, fcntl_setfl};
use rustix::io::Errno;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SOCKET: &str = "/run/xudo/broker.sock";
const AUDIT_LOG: &str = "/var/lib/xudo/audit.jsonl";

/// The `xudo` the lane just built, next to the gate: `ci/root-test.sh` builds
/// it first, because Cargo only sets `CARGO_BIN_EXE_` for this package's binary.
fn xudo_binary() -> std::path::PathBuf {
    let path = Path::new(GATE).with_file_name("xudo");
    assert!(
        path.exists(),
        "{} is missing: run via ci/root-test.sh",
        path.display()
    );
    path
}

/// The real broker on its real socket (`root:xudo 0660`, as the unit makes it),
/// one `xudod::run` per connection, the way the socket unit does.
fn start_broker() {
    root_dir("/run/xudo", 0o755);
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET).unwrap();
    let group = fs::read_to_string("/etc/group").unwrap();
    let gid: u32 = group
        .lines()
        .find_map(|l| l.strip_prefix("xudo:x:")?.split(':').next()?.parse().ok())
        .expect("no xudo group");
    chown(SOCKET, Some(0), Some(gid)).unwrap();
    fs::set_permissions(SOCKET, Permissions::from_mode(0o660)).unwrap();
    thread::spawn(move || {
        let mut trail = xudo_sys::AuditTrail::system("xudod");
        while let Ok((stream, _)) = listener.accept() {
            xudod::run(stream.as_fd(), &mut trail);
        }
    });
}

/// A child on a real pseudo-terminal that is its controlling one.
struct Pty {
    master: OwnedFd,
    child: Child,
    seen: String,
}

impl Pty {
    /// `argv` as `USER`, in its own session with the pty as controlling terminal.
    fn spawn(argv: &[&str]) -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = File::options()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        // `setsid -c` takes the terminal on stdin; no `unsafe` needed here.
        let child = Command::new("/usr/bin/setsid")
            .args(["-w", "-c", "/usr/sbin/runuser", "-u", USER, "--"])
            .args(argv)
            .env_clear()
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave))
            .spawn()
            .unwrap();
        fcntl_setfl(&master, OFlags::NONBLOCK).unwrap();
        Self {
            master,
            child,
            seen: String::new(),
        }
    }

    /// Reads until `needle` shows up; the text up to it is dropped.
    fn expect(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut buf = [0_u8; 4096];
        while Instant::now() < deadline {
            if let Some(at) = self.seen.find(needle) {
                self.seen.drain(..at + needle.len());
                return;
            }
            match rustix::io::read(&self.master, &mut buf) {
                Ok(0) | Err(Errno::IO) => break,
                Ok(n) => self.seen.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
        let _ = self.child.kill();
        panic!("never saw {needle:?}; saw {:?}", self.seen);
    }

    fn type_line(&self, line: &str) {
        rustix::io::write(&self.master, format!("{line}\r").as_bytes()).unwrap();
    }

    /// Everything the child still says, and how it ended.
    fn finish(mut self) -> (std::process::ExitStatus, String) {
        let status = self.child.wait().unwrap();
        let mut buf = [0_u8; 4096];
        while let Ok(n @ 1..) = rustix::io::read(&self.master, &mut buf) {
            self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        (status, self.seen)
    }
}

fn audit_records() -> usize {
    let log = fs::read(AUDIT_LOG).unwrap();
    xudo_audit::verify_log(&log).unwrap().records().len()
}

fn spool_entries() -> usize {
    fs::read_dir(SPOOL_DIR).unwrap().count()
}

fn exec_probe() -> Pty {
    let xudo = xudo_binary();
    Pty::spawn(&[xudo.to_str().unwrap(), "exec", "--", "/usr/bin/id", "-u"])
}

/// Seeds the same root-owned heartbeat file the watch request maintains, tied
/// to a live xudotest process on a distinct controlling terminal.
fn live_test_watcher() -> Pty {
    let watcher = Pty::spawn(&["/usr/bin/sleep", "60"]);
    // setsid may fork before it can create a session. Find its live descendant
    // that actually owns the controlling terminal, rather than pinning wrapper.
    let root_pid = watcher.child.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let (pid, stat) = loop {
        let found = fs::read_dir("/proc")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
            .find_map(|pid| {
                let bytes = fs::read(format!("/proc/{pid}/stat")).ok()?;
                let stat = xudo_sys::parse_stat("watcher", &bytes).ok()?;
                if !xudo_gate::request::is_watch_terminal(stat.tty_nr) {
                    return None;
                }
                let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                if !status
                    .lines()
                    .any(|line| line.starts_with("Uid:\t1000\t1000"))
                {
                    return None;
                }
                let mut parent = stat.ppid;
                for _ in 0..8 {
                    if parent == root_pid {
                        return Some((pid, stat));
                    }
                    let bytes = fs::read(format!("/proc/{parent}/stat")).ok()?;
                    parent = xudo_sys::parse_stat("watcher parent", &bytes).ok()?.ppid;
                }
                None
            });
        if let Some(found) = found {
            break found;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watcher never acquired a valid pty"
        );
        thread::sleep(Duration::from_millis(10));
    };
    let now = HostClock.boottime_millis();
    root_file(
        &format!("{CONFIRM_DIR}/1000.json"),
        format!(
            "{{\"h\":{{\"p\":{pid},\"s\":{},\"t\":{},\"d\":{},\"a\":{}}},\"b\":[],\"o\":[]}}",
            stat.starttime, stat.tty_nr, stat.session, now
        )
        .as_bytes(),
        0o600,
    );
    watcher
}

fn rules_with_id_confirmation() -> String {
    // Keep `confirm` inside the id action. Appending it to the whole rules
    // string would now attach it to gnuid, the last `[[action]]` table.
    let marker = "\n[[action]]\nid = \"xudo.probe.gnuid\"";
    let (id_rule, gnuid_rule) = RULES
        .split_once(marker)
        .expect("the shipped probe rules keep id before gnuid");
    format!("{id_rule}\nconfirm = \"always\"{marker}{gnuid_rule}")
}

fn require_watch_confirmation() {
    let confirm_rule = rules_with_id_confirmation();
    root_file(
        &format!("{RULES_DIR}/05-probe.toml"),
        confirm_rule.as_bytes(),
        0o644,
    );
}

fn stdin_yes_exec(timeout: u64) -> std::process::Output {
    root_file(
        CONFIG_FILE,
        format!("confirm_human_path = true\nconfirmation_timeout_secs = {timeout}\n").as_bytes(),
        0o644,
    );
    let xudo = xudo_binary();
    let mut child = Command::new("/usr/sbin/runuser")
        .args(["-u", USER, "--"])
        .arg(xudo)
        .args(["--output", "json", "exec", "--", "/usr/bin/id", "-u"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    child.wait_with_output().unwrap()
}

fn assert_run_is_still_pending(output: &std::process::Output) {
    assert_eq!(output.status.code(), Some(18), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("\"verdict\":\"pending\""), "{stdout}");
    assert!(
        stderr.contains("pending approval") || stderr.contains("waiting for approval"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("yes"),
        "stdin leaked into output: {stdout}"
    );
    let entries = fs::read_dir(SPOOL_DIR)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1, "pending spool entries: {entries:?}");
    let bytes = fs::read(entries[0].path()).unwrap();
    let request = PendingRequest::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
    assert_eq!(
        request.state,
        xudo_gate::request::ConfirmationState::Pending
    );
    let log = fs::read(AUDIT_LOG).unwrap();
    let chain = xudo_audit::verify_log(&log).unwrap();
    let runs = chain
        .records()
        .iter()
        .filter(|record| {
            record.decision == xudo_audit::record::Decision::AwaitingConfirmation
                && record.action.as_deref() == Some(ACTION)
        })
        .count();
    assert_eq!(runs, 1, "the run was repeated: {:#?}", chain.records());
}

#[test]
fn yes_on_stdin_cannot_answer_a_pending_run_with_zero_wait() {
    if !begin_root_test("yes_on_stdin_cannot_answer_a_pending_run_with_zero_wait") {
        return;
    }
    let _journal = install_everything();
    require_watch_confirmation();
    let _watcher = live_test_watcher();
    start_broker();
    let output = stdin_yes_exec(0);
    assert_run_is_still_pending(&output);
    clear_spool();
}

#[test]
fn yes_on_stdin_cannot_answer_a_pending_run_while_waiting() {
    if !begin_root_test("yes_on_stdin_cannot_answer_a_pending_run_while_waiting") {
        return;
    }
    let _journal = install_everything();
    require_watch_confirmation();
    let _watcher = live_test_watcher();
    start_broker();
    let output = stdin_yes_exec(1);
    assert_run_is_still_pending(&output);
    clear_spool();
}

#[test]
fn xudo_exec_asks_for_a_password_and_then_runs_as_uid_0() {
    if !begin_root_test("xudo_exec_asks_for_a_password_and_then_runs_as_uid_0") {
        return;
    }
    let _journal = install_everything();
    start_broker();

    let mut pty = exec_probe();
    pty.expect("assword");
    pty.type_line(PASSWORD);
    let (status, said) = pty.finish();

    assert!(status.success(), "{said:?}");
    assert!(said.lines().any(|l| l.trim() == "0"), "{said:?}");
    // The broker's record and the gate's, one chain; the entry was consumed.
    assert_eq!(audit_records(), 2);
    assert_eq!(spool_entries(), 0);
    remove_snippet();
}

#[test]
fn xudo_exec_with_a_wrong_password_runs_nothing() {
    if !begin_root_test("xudo_exec_with_a_wrong_password_runs_nothing") {
        return;
    }
    let _journal = install_everything();
    start_broker();

    let mut pty = exec_probe();
    // `sudo` asks three times before it gives up.
    for _ in 0..3 {
        pty.expect("assword");
        pty.type_line("not-the-password");
    }
    let (status, said) = pty.finish();

    assert!(!status.success(), "{said:?}");
    assert!(!said.lines().any(|l| l.trim() == "0"), "{said:?}");
    // The broker minted and recorded; the gate never ran, so it recorded
    // nothing and left the entry for the expiry to remove.
    assert_eq!(audit_records(), 1);
    assert_eq!(spool_entries(), 1);
    remove_snippet();
}

#[test]
fn xudo_install_is_verified_by_the_gate_printing_zero_and_uninstalls_again() {
    if !begin_root_test("xudo_install_is_verified_by_the_gate_printing_zero_and_uninstalls_again") {
        return;
    }
    let _journal = install_everything();
    remove_snippet();
    start_broker();
    let xudo = xudo_binary();

    let installed = Command::new(&xudo).arg("install").output().unwrap();
    let out = String::from_utf8_lossy(&installed.stdout);
    let err = String::from_utf8_lossy(&installed.stderr);
    assert!(installed.status.success(), "{out}\n{err}");
    assert!(
        out.contains("verified     the functional probe passed"),
        "{out}"
    );
    assert!(!err.contains("NOT VERIFIED"), "{err}");
    assert!(Path::new("/etc/sudoers.d/xudo").exists());
    // The gate the probe ran left its record beside the broker's.
    assert_eq!(audit_records(), 2);

    let removed = Command::new(&xudo)
        .args(["install", "--uninstall"])
        .output()
        .unwrap();
    assert!(removed.status.success(), "{removed:?}");
    assert!(!Path::new("/etc/sudoers.d/xudo").exists());
}

#[test]
fn the_gate_runs_the_command_with_umask_022_and_cwd_slash() {
    if !begin_root_test("the_gate_runs_the_command_with_umask_022_and_cwd_slash") {
        return;
    }
    // Honest only because the probe below execs the gate directly from this
    // root shell after `umask 000`. Routed through sudo, the umask would
    // already be 022 and the probe would pass without the reset.
    note_escalator_umask();
    let _journal = install_everything();
    let probe = "/usr/libexec/xudo/caller-state-probe";
    let rule = format!("{RULES_DIR}/90-caller-state.toml");
    let dir = "/tmp/xudo-a0e-cwd";
    let _probe_guard = DeleteOnDrop(probe.into());
    let _rule_guard = DeleteOnDrop(rule.clone().into());
    let _ = fs::remove_dir_all(dir);
    fs::create_dir(dir).unwrap();
    let uid = id_of(&["-u", USER]);
    let gid = id_of(&["-g", USER]);
    chown(dir, Some(uid), Some(gid)).unwrap();
    fs::set_permissions(dir, Permissions::from_mode(0o755)).unwrap();

    let source = "/tmp/xudo-a0e-caller-state.c";
    fs::write(
        source,
        r#"
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
int main(void) {
    mode_t mask = umask(022);
    umask(mask);
    char cwd[4096];
    if (getcwd(cwd, sizeof cwd) == NULL) return 2;
    printf("%04o\n%s\n", (unsigned)mask, cwd);
    return 0;
}
"#,
    )
    .unwrap();
    let compiled = Command::new("cc")
        .args(["-o", probe, source])
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    fs::set_permissions(probe, Permissions::from_mode(0o755)).unwrap();
    chown(probe, Some(0), Some(0)).unwrap();
    let _ = fs::remove_file(source);

    root_file(
        &rule,
        format!(
            "[[action]]\nid = \"xudo.test.caller-state\"\ntier = \"diag-read\"\nexe = \"{probe}\"\n"
        )
        .as_bytes(),
        0o644,
    );
    let nonce = write_entry_for(own_pin(), 0, "xudo.test.caller-state", probe, Vec::new());

    // The shell is the caller the gate inherits from: umask 000 and a
    // directory owned by the unprivileged account. The gate must replace both
    // before it execs the probe. `/bin/sh` is a symlink, so the gate itself
    // is not asked to exec it.
    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 000; cd \"$1\" || exit 90; exec \"$2\"")
        .arg("xudo-a0e")
        .arg(dir)
        .arg(GATE_AUTH)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "gate status {:?} stdout={stdout} stderr={stderr}",
        output.status.code()
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("0022"),
        "umask stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        lines.next(),
        Some("/"),
        "cwd stdout={stdout} stderr={stderr}"
    );
    assert!(!entry_exists(&nonce), "the request was not consumed");
    let _ = fs::remove_dir_all(dir);
}

fn id_of(args: &[&str]) -> u32 {
    let output = Command::new("/usr/bin/id").args(args).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap()
}

/// What each installed escalator does with a caller umask of `000`, as the
/// lane's unprivileged account `xudotest`. Recorded, not asserted. A password
/// prompt is killed by `timeout`.
#[allow(clippy::disallowed_methods)]
fn note_escalator_umask() {
    let tools: &[(&str, &str, &[&str])] = &[
        ("sudo", "/usr/bin/sudo", &["-n", "/bin/sh", "-c", "umask"]),
        (
            "sudo-rs",
            "/usr/bin/sudo-rs",
            &["-n", "/bin/sh", "-c", "umask"],
        ),
        ("doas", "/usr/bin/doas", &["/bin/sh", "-c", "umask"]),
        ("doas", "/usr/sbin/doas", &["/bin/sh", "-c", "umask"]),
        ("doas", "/bin/doas", &["/bin/sh", "-c", "umask"]),
    ];
    let mut saw_doas = false;
    for (label, path, args) in tools {
        if *label == "doas" && saw_doas {
            continue;
        }
        if !Path::new(path).is_file() {
            if *label != "doas" {
                eprintln!("A0E_UMASK {label} absent ({path})");
            }
            continue;
        }
        if *label == "doas" {
            saw_doas = true;
        }
        if !Path::new("/usr/bin/timeout").is_file() {
            eprintln!("A0E_UMASK {label} skipped: /usr/bin/timeout absent");
            continue;
        }
        let mut command = Command::new("/usr/sbin/runuser");
        command
            .args(["-u", USER, "--", "/bin/sh", "-c"])
            .arg("umask 000; exec /usr/bin/timeout --signal=KILL 3 \"$0\" \"$@\"")
            .arg(path)
            .args(*args);
        match command.output() {
            Ok(output) => {
                eprintln!(
                    "A0E_UMASK {label} path={path} status={:?} stdout={} stderr={}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            Err(error) => eprintln!("A0E_UMASK {label} spawn-failed {error}"),
        }
    }
    if !saw_doas {
        eprintln!("A0E_UMASK doas absent (/usr/bin/doas, /usr/sbin/doas, /bin/doas)");
    }
}
