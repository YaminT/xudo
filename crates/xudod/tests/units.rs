//! The unit files and the tmpfiles line that ship with the broker, tested as
//! code.
//!
//! Each file is compiled in with `include_str!`, so the files asserted here are
//! the files in the repository, byte for byte. systemd is forgiving in exactly
//! the way a privilege broker cannot afford: a misspelled directive is a
//! warning in the journal and the unit runs without it. So every key in every
//! file must be one this test knows, and every security-relevant line is
//! asserted by value, against the constants the code itself uses.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::time::Duration;
#[cfg(target_os = "linux")]
use xudo_sys::Syscalls;
use xudod::CONFIRM_DIR;

const SOCKET: &str = include_str!("../../../packaging/systemd/xudod.socket");
const SERVICE: &str = include_str!("../../../packaging/systemd/xudod@.service");
const SLICE: &str = include_str!("../../../packaging/systemd/xudo.slice");
const AGENT_SERVICE: &str = include_str!("../../../packaging/systemd/xudo-agent@.service");
const DEB_BUILD: &str = include_str!("../../../packaging/deb/build.sh");
const PASBAN_SERVICE: &str = include_str!("../../../packaging/systemd/xudo-pasban.service");
const PASBAN_TIMER: &str = include_str!("../../../packaging/systemd/xudo-pasban.timer");
const TMPFILES: &str = include_str!("../../../packaging/tmpfiles.d/xudo.conf");
const POSTINST: &str = include_str!("../../../packaging/deb/postinst");

/// One `Key=Value` line, with the section it is in.
#[derive(Debug)]
struct Line {
    section: String,
    key: String,
    value: String,
}

/// Parses a unit file the way systemd reads one: sections, `Key=Value`
/// lines, `#` and `;` comments. A line that is none of those fails the test.
fn parse(unit: &str) -> Vec<Line> {
    let mut section = String::new();
    let mut lines = Vec::new();
    for raw in unit.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            name.clone_into(&mut section);
            continue;
        }
        let (key, value) = line.split_once('=').unwrap();
        assert!(!section.is_empty(), "{line:?} is outside any section");
        lines.push(Line {
            section: section.clone(),
            key: key.trim().to_owned(),
            value: value.trim().to_owned(),
        });
    }
    lines
}

/// Every value `key` has in `section`, in order.
fn values<'a>(lines: &'a [Line], section: &str, key: &str) -> Vec<&'a str> {
    lines
        .iter()
        .filter(|line| line.section == section && line.key == key)
        .map(|line| line.value.as_str())
        .collect()
}

/// The one value `key` has in `section`; set twice or not at all fails.
fn value<'a>(lines: &'a [Line], section: &str, key: &str) -> &'a str {
    let found = values(lines, section, key);
    assert_eq!(
        found.len(),
        1,
        "[{section}] {key}= is set {} times",
        found.len()
    );
    found[0]
}

/// Fails on any key not listed for its section.
fn only_known_keys(lines: &[Line], known: &[(&str, &[&str])]) {
    for line in lines {
        let allowed = known
            .iter()
            .find(|(section, _)| *section == line.section)
            .map_or(&[][..], |(_, keys)| *keys);
        assert!(
            allowed.contains(&line.key.as_str()),
            "[{}] {}= is not a key this test knows; a misspelled directive is one systemd \
             ignores",
            line.section,
            line.key
        );
    }
}

#[test]
fn the_socket_is_the_one_the_front_end_dials_and_only_the_xudo_group_can_reach() {
    let socket = parse(SOCKET);
    only_known_keys(
        &socket,
        &[
            ("Unit", &["Description", "Documentation"]),
            (
                "Socket",
                &[
                    "ListenStream",
                    "Accept",
                    "SocketUser",
                    "SocketGroup",
                    "SocketMode",
                    "DirectoryMode",
                    "MaxConnections",
                    "MaxConnectionsPerSource",
                    "TriggerLimitIntervalSec",
                ],
            ),
            ("Install", &["WantedBy"]),
        ],
    );
    assert_eq!(
        value(&socket, "Socket", "ListenStream"),
        xudo_wire::BROKER_SOCKET
    );
    // One process per connection, with the connection as its stdin.
    assert_eq!(value(&socket, "Socket", "Accept"), "yes");
    assert_eq!(value(&socket, "Socket", "SocketUser"), "root");
    assert_eq!(value(&socket, "Socket", "SocketGroup"), "xudo");
    assert_eq!(value(&socket, "Socket", "SocketMode"), "0660");
    assert_eq!(value(&socket, "Socket", "DirectoryMode"), "0755");
    assert_eq!(value(&socket, "Install", "WantedBy"), "sockets.target");
}

#[test]
fn the_number_of_root_processes_a_caller_can_hold_open_is_bounded() {
    let socket = parse(SOCKET);
    let total: u32 = value(&socket, "Socket", "MaxConnections").parse().unwrap();
    let per_uid: u32 = value(&socket, "Socket", "MaxConnectionsPerSource")
        .parse()
        .unwrap();
    assert!((1..=64).contains(&total), "{total}");
    // Zero would mean unlimited, and one uid must not be able to take them all.
    assert!(per_uid >= 1 && per_uid < total, "{per_uid} of {total}");
}

/// What the note above the connection limits must say, in the unit's own
/// words: the measured cost, and then the rule that cost makes for an
/// operator. Both are one sentence each, so that neither can be dropped while
/// the other keeps the check green.
const NOTE_SAYS: [&str; 2] = [
    "fail this whole socket",
    "/run/xudo must never be reachable from a pid namespace",
];

/// Whether the `#` comment directly above the `MaxConnections=` and
/// `MaxConnectionsPerSource=` pair says everything in [`NOTE_SAYS`], or why not.
///
/// Only that one block counts: the lines of `#` comment that touch the pair,
/// with no blank line or directive between, read as one text with every wrapped
/// sentence joined. The words of the note also appear elsewhere in the unit
/// (the socket's own path is under `/run/xudo`, and another comment mentions
/// the pid namespace), so searching the whole file above the limit would stay
/// green after the rule itself was deleted, or moved to somewhere nobody reads
/// it beside the setting. The two limits must be adjacent lines, in either
/// order, because a note above one says nothing about a second that something
/// else separates from it.
fn the_note_beside_the_limits(unit: &str) -> Result<(), String> {
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    let at = |key: &str| lines.iter().position(|line| line.starts_with(key));
    let (Some(total), Some(per_source)) = (at("MaxConnections="), at("MaxConnectionsPerSource="))
    else {
        return Err("the unit does not set both connection limits".to_owned());
    };
    if total.abs_diff(per_source) != 1 {
        return Err(
            "MaxConnections= and MaxConnectionsPerSource= are not adjacent lines, so a note \
             above the first does not state the cost of the second"
                .to_owned(),
        );
    }
    let mut above: Vec<&str> = lines[..total.min(per_source)]
        .iter()
        .rev()
        .take_while(|line| line.starts_with('#'))
        .map(|line| line.trim_start_matches('#'))
        .collect();
    above.reverse();
    let note = above
        .iter()
        .flat_map(|line| line.split_whitespace())
        .collect::<Vec<_>>()
        .join(" ");
    for phrase in NOTE_SAYS {
        if !note.contains(phrase) {
            return Err(format!(
                "{phrase:?} is not in the comment directly above the limits, which reads: {note:?}"
            ));
        }
    }
    Ok(())
}

#[test]
fn the_per_source_limit_states_what_it_costs_beside_the_limit() {
    // Measured on systemd 257.13: with MaxConnectionsPerSource= set, one
    // connection from a peer outside systemd's pid namespace (SO_PEERCRED
    // pid 0) fails the whole socket ("Failed to get peer credentials of
    // socket: No data available", Result: resources), and the broker never
    // starts. The limit stays, because one uid must not hold every slot, and
    // the rule an operator must keep (/run/xudo is never shared with a pid
    // namespace systemd cannot see into) is written directly above it, so that
    // neither is changed without the other.
    if let Err(why) = the_note_beside_the_limits(SOCKET) {
        panic!("{why}");
    }
}

#[test]
fn a_note_that_was_deleted_moved_or_cut_off_from_the_limits_fails_the_check() {
    // The ways the sentence the test above protects can be lost, each a change
    // that leaves the words the first version of that test looked for
    // somewhere in the file: the socket's own path is under /run/xudo, and the
    // cost sentence mentions the pid namespace.
    let cost =
        "# A peer outside systemd's pid namespace makes systemd\n# fail this whole socket.\n";
    let rule = "# So /run/xudo must never be reachable from a pid\n# namespace that systemd cannot see into.\n";
    let limits = "MaxConnections=32\nMaxConnectionsPerSource=8\n";
    let socket = |above: &str, between: &str| {
        format!("[Socket]\nListenStream=/run/xudo/broker.sock\n{above}{between}{limits}")
    };
    let both = format!("{cost}{rule}");

    assert_eq!(the_note_beside_the_limits(&socket(&both, "")), Ok(()));
    // The wrapped sentence is read whole, and the limits in the other order
    // are still one pair.
    assert_eq!(
        the_note_beside_the_limits(&format!(
            "{both}MaxConnectionsPerSource=8\nMaxConnections=32\n"
        )),
        Ok(())
    );

    // The rule deleted, the measurement left.
    assert!(the_note_beside_the_limits(&socket(cost, "")).is_err());
    // The measurement deleted, the rule left.
    assert!(the_note_beside_the_limits(&socket(rule, "")).is_err());
    // No note at all.
    assert!(the_note_beside_the_limits(&socket("", "")).is_err());
    // The note moved to the top of the section, away from the limits.
    assert!(
        the_note_beside_the_limits(&format!(
            "[Socket]\n{both}ListenStream=/run/xudo/broker.sock\n{limits}"
        ))
        .is_err()
    );
    // A blank line, or a directive, between the note and the limits.
    assert!(the_note_beside_the_limits(&socket(&both, "\n")).is_err());
    assert!(the_note_beside_the_limits(&socket(&both, "Accept=yes\n")).is_err());
    // The note below the limits instead of above them.
    assert!(the_note_beside_the_limits(&format!("[Socket]\n{limits}{both}Accept=yes\n")).is_err());
    // The two limits parted by another directive, or one of them gone.
    assert!(
        the_note_beside_the_limits(&format!(
            "{both}MaxConnections=32\nAccept=yes\nMaxConnectionsPerSource=8\n"
        ))
        .is_err()
    );
    assert!(the_note_beside_the_limits(&format!("{both}MaxConnections=32\n")).is_err());
    assert!(the_note_beside_the_limits(&format!("{both}MaxConnectionsPerSource=8\n")).is_err());
}

#[test]
fn a_group_member_cannot_fail_the_socket_for_everyone_with_a_burst_of_connections() {
    // systemd's default trigger limit for an Accept=yes socket is 200
    // activations in 2 seconds. Before systemd 255, hitting it puts the socket
    // into a failed state until an administrator restarts it: a review on
    // systemd 252 opened 600 connections as one group member, the journal
    // said "Trigger limit hit, refusing further activation", and the next
    // client got "Connection refused". Zero turns the limit off; concurrency
    // stays bounded by MaxConnections and MaxConnectionsPerSource.
    let socket = parse(SOCKET);
    assert_eq!(value(&socket, "Socket", "TriggerLimitIntervalSec"), "0");
    let total: u32 = value(&socket, "Socket", "MaxConnections").parse().unwrap();
    assert!(total > 0, "zero would leave concurrency unbounded");
}

const SERVICE_KEYS: &[(&str, &[&str])] = &[
    ("Unit", &["Description", "Documentation", "CollectMode"]),
    (
        "Service",
        &[
            "ExecStart",
            "StandardInput",
            "StandardOutput",
            "StandardError",
            "RuntimeMaxSec",
            "CapabilityBoundingSet",
            "AmbientCapabilities",
            "UMask",
            "ProtectSystem",
            "ReadWritePaths",
            "ProtectHome",
            "PrivateTmp",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectControlGroups",
            "ProtectClock",
            "ProtectHostname",
            "PrivateNetwork",
            "RestrictAddressFamilies",
            "RestrictNamespaces",
            "RestrictRealtime",
            "RestrictSUIDSGID",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "SystemCallFilter",
            "SystemCallErrorNumber",
            "TasksMax",
            "LimitNOFILE",
        ],
    ),
];

#[test]
fn the_service_runs_the_installed_broker_with_the_connection_on_descriptor_zero() {
    let service = parse(SERVICE);
    only_known_keys(&service, SERVICE_KEYS);
    // The installed path, with no arguments: nothing on a command line for
    // the broker to parse.
    assert_eq!(
        value(&service, "Service", "ExecStart"),
        xudod::INSTALLED_PATH
    );
    assert_eq!(value(&service, "Service", "StandardInput"), "socket");
    // Left unset, standard output would be the socket too.
    assert_eq!(value(&service, "Service", "StandardOutput"), "journal");
    assert_eq!(value(&service, "Service", "StandardError"), "journal");
    assert_eq!(value(&service, "Unit", "CollectMode"), "inactive-or-failed");
}

#[test]
fn the_broker_is_root_without_a_single_capability() {
    let service = parse(SERVICE);
    // No User=: root, so the files it trusts are files it owns. Never a user
    // namespace, where "root-owned" stops meaning root.
    assert!(values(&service, "Service", "User").is_empty());
    assert!(values(&service, "Service", "PrivateUsers").is_empty());
    assert_eq!(value(&service, "Service", "CapabilityBoundingSet"), "");
    assert_eq!(value(&service, "Service", "AmbientCapabilities"), "");
    // systemd's NNP remount makes / nosuid and breaks the trust walk; xudod sets NNP itself.
    assert!(values(&service, "Service", "NoNewPrivileges").is_empty());
    assert_eq!(value(&service, "Service", "UMask"), "0077");
}

#[test]
fn the_only_writable_paths_are_confirmation_state_the_spool_and_audit_log() {
    let service = parse(SERVICE);
    assert_eq!(value(&service, "Service", "ProtectSystem"), "strict");
    // "-" lets the broker start, and refuse with a reason, when one is
    // missing; it widens nothing.
    assert_eq!(
        value(&service, "Service", "ReadWritePaths"),
        format!(
            "-{} -{} -{}",
            xudo_gate::SPOOL_DIR,
            CONFIRM_DIR,
            xudo_sys::AUDIT_DIR
        )
    );
    for key in [
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectControlGroups",
        "ProtectClock",
        "ProtectHostname",
    ] {
        assert_eq!(value(&service, "Service", key), "yes", "{key}");
    }
}

/// Proves three things only: the unit text sets no `ProcSubset=` (so it does
/// not hide the boot id), the X8 comment explaining why is present, and the
/// validator accepts the value the host reads. It runs in the cargo test
/// process, not in the unit's sandbox, so it says nothing about what the live
/// broker can read; the end-to-end proof is the systemd lane (`ci/systemd`).
#[cfg(target_os = "linux")]
#[test]
fn the_shipped_unit_does_not_hide_the_boot_id_and_the_host_reads_a_valid_one() {
    let service = parse(SERVICE);
    assert_eq!(value(&service, "Service", "ProtectKernelTunables"), "yes");
    assert_eq!(value(&service, "Service", "ProtectControlGroups"), "yes");
    assert!(values(&service, "Service", "ProcSubset").is_empty());
    assert!(SERVICE.contains("# X8: ProcSubset=pid hides the kernel boot id"));
    assert!(xudo_sys::HostSyscalls.boot_id().is_ok());
}

#[test]
fn the_broker_has_no_network_and_no_socket_but_a_unix_one() {
    let service = parse(SERVICE);
    assert_eq!(value(&service, "Service", "PrivateNetwork"), "yes");
    assert_eq!(
        value(&service, "Service", "RestrictAddressFamilies"),
        "AF_UNIX"
    );
}

#[test]
fn the_unit_never_puts_the_broker_in_a_pid_namespace_of_its_own() {
    // SO_PEERCRED reports pid 0 for a peer outside the receiver's pid
    // namespace. That is a clean refusal now (the safe decode, no undefined
    // behaviour), but a private pid namespace would make every caller such a
    // peer and every request a refusal, and the broker reads callers' /proc
    // entries by number, which it can do only from a namespace its callers
    // are visible in. This holds the unit, not the host: a peer the broker
    // cannot see is refused as PeerNotVisible, and whether systemd lets it
    // that far is a matter of where /run/xudo is shared, which no unit can
    // say (the socket unit's comment above MaxConnectionsPerSource=).
    let service = parse(SERVICE);
    assert!(values(&service, "Service", "PrivatePIDs").is_empty());
    // Nor may it hide other users' processes: the broker reads their /proc
    // entries by number.
    assert!(values(&service, "Service", "ProtectProc").is_empty());
}

#[test]
fn the_system_calls_are_filtered_and_a_filtered_call_fails_closed() {
    let service = parse(SERVICE);
    assert_eq!(
        values(&service, "Service", "SystemCallFilter"),
        ["@system-service", "~@privileged @resources"]
    );
    assert_eq!(value(&service, "Service", "SystemCallErrorNumber"), "EPERM");
    assert_eq!(
        value(&service, "Service", "SystemCallArchitectures"),
        "native"
    );
    for key in [
        "RestrictNamespaces",
        "RestrictRealtime",
        "RestrictSUIDSGID",
        "LockPersonality",
        "MemoryDenyWriteExecute",
    ] {
        assert_eq!(value(&service, "Service", key), "yes", "{key}");
    }
}

/// systemd's `RestrictSUIDSGID=` filter cannot read `openat2`'s flags, so it
/// answers every `openat2` with ENOSYS. The broker keeps the directive (a uid 0
/// broker owns `/var/lib/xudo` and could otherwise leave a setuid file there)
/// and tolerates ENOSYS instead: `xudo_sys::beneath` walks one component at a
/// time when `openat2` is missing. The systemd lane's grant and queue rows run
/// under this very unit, so losing either half shows there.
#[test]
fn the_broker_keeps_restrict_suidsgid_and_must_tolerate_enosys_from_openat2() {
    let service = parse(SERVICE);
    assert_eq!(value(&service, "Service", "RestrictSUIDSGID"), "yes");
    assert!(values(&service, "Service", "IPAddressDeny").is_empty());
}

#[test]
fn a_connection_ends_on_its_own_timeouts_before_the_unit_kills_it() {
    let service = parse(SERVICE);
    let runtime: u64 = value(&service, "Service", "RuntimeMaxSec").parse().unwrap();
    // One read and one write, each bounded by the socket timeout, fit with
    // room to spare, so a slow client is refused rather than killed.
    let io = xudod::IO_TIMEOUT.saturating_mul(2);
    assert!(Duration::from_secs(runtime) > io, "{runtime}s");
    assert!(runtime <= 60, "{runtime}s");
    let tasks: u32 = value(&service, "Service", "TasksMax").parse().unwrap();
    assert!((1..=8).contains(&tasks), "{tasks}");
}

#[test]
fn the_service_takes_nothing_from_an_environment() {
    // The broker reads no environment; a unit that set one would be
    // configuration nobody reviews.
    let service = parse(SERVICE);
    for key in ["Environment", "EnvironmentFile", "PassEnvironment"] {
        assert!(values(&service, "Service", key).is_empty(), "{key}");
    }
}

#[test]
fn tmpfiles_creates_private_confirmation_state_the_spool_and_audit_dir() {
    let lines: Vec<Vec<&str>> = TMPFILES
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        lines,
        [
            ["d", "/run/xudo", "0755", "root", "root", "-", "-"],
            ["d", xudo_gate::SPOOL_DIR, "0700", "root", "root", "-", "-"],
            ["d", CONFIRM_DIR, "0700", "root", "root", "-", "-"],
            [
                "d",
                xudod::unit_record::SESSIONS_DIR,
                "0700",
                "root",
                "root",
                "-",
                "-"
            ],
            ["d", "/run/xudo/rate", "0700", "root", "root", "-", "-"],
            ["d", xudo_sys::AUDIT_DIR, "0700", "root", "root", "-", "-"],
            ["d", "/var/lib/xudo/queue", "0700", "root", "root", "-", "-"],
            [
                "f",
                "/var/lib/xudo/audit.jsonl",
                "0600",
                "root",
                "root",
                "-",
                "-"
            ],
        ]
    );
    assert_eq!(
        std::path::Path::new(xudo_wire::BROKER_SOCKET).parent(),
        Some(std::path::Path::new("/run/xudo"))
    );
}

#[test]
fn deb_postinst_fallback_matches_tmpfiles_paths_modes_and_owners() {
    let fallback = POSTINST
        .split("else\n    # Same paths and modes as packaging/tmpfiles.d/xudo.conf.")
        .nth(1)
        .unwrap_or("")
        .split("\nfi")
        .next()
        .unwrap_or("");
    assert!(!fallback.is_empty(), "postinst fallback is missing");
    let rows: Vec<Vec<&str>> = TMPFILES
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert!(
        rows.iter().all(|row| row.len() >= 5),
        "tmpfiles row is missing type, path, mode, user, or group"
    );
    for row in &rows {
        let path = row[1];
        let mode = row[2];
        let user = row[3];
        let group = row[4];
        let line = fallback
            .lines()
            .find(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some("install") && words.any(|word| word == path)
            })
            .unwrap_or_else(|| panic!("fallback omits tmpfiles path {path}"));
        assert!(
            line.contains(&format!("-m {mode}")),
            "fallback mode for {path} is not {mode}: {line}"
        );
        assert!(
            line.contains(&format!("-o {user}")),
            "fallback owner for {path} is not {user}: {line}"
        );
        assert!(
            line.contains(&format!("-g {group}")),
            "fallback group for {path} is not {group}: {line}"
        );
    }
}

#[test]
fn deb_postinst_warns_when_a_kept_beta1_lifecycle_rule_remains() {
    let start = POSTINST
        .find("lt '0.1.0~beta.2'")
        .unwrap_or_else(|| panic!("version gate missing"));
    let end = POSTINST
        .find("systemd-tmpfiles")
        .unwrap_or_else(|| panic!("tmpfiles step missing"));
    let block = &POSTINST[start..end];
    assert!(
        block.contains(
            "if you kept /etc/xudo/rules.d/20-services.toml, check it with `xudo check`."
        ),
        "upgrade notice does not tell the operator to run xudo check"
    );
    assert!(
        block.contains(
            "if you kept /etc/xudo/rules.d/30-packages.toml, compare it with the new package file"
        ),
        "upgrade notice does not name the kept packages rule"
    );
    assert!(
        !block.contains("xudo.svc.lifecycle"),
        "upgrade notice still keys off the action id"
    );
    assert!(
        block.contains("find -P /run/xudo/confirm"),
        "confirm cleanup left the version gate"
    );
}

#[test]
fn the_parser_this_test_relies_on_refuses_what_it_cannot_read() {
    // A test that parsed nothing would pass everything.
    assert!(parse(SOCKET).len() > 8);
    assert!(parse(SERVICE).len() > 30);
    let parsed = parse("# comment\n; also\n[A]\nKey = value\n");
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        (
            parsed[0].section.as_str(),
            parsed[0].key.as_str(),
            parsed[0].value.as_str()
        ),
        ("A", "Key", "value")
    );
    let outside = std::panic::catch_unwind(|| parse("Key=value\n"));
    assert!(outside.is_err());
    let garbage = std::panic::catch_unwind(|| parse("[A]\nnot a directive\n"));
    assert!(garbage.is_err());
    let unknown = std::panic::catch_unwind(|| {
        only_known_keys(&parse("[Service]\nNoNewPrivilege=yes\n"), SERVICE_KEYS);
    });
    assert!(
        unknown.is_err(),
        "a misspelled directive must fail the test"
    );
}

const PASBAN_SERVICE_KEYS: &[(&str, &[&str])] = &[
    ("Unit", &["Description", "Documentation"]),
    (
        "Service",
        &[
            "Type",
            "ExecStart",
            "StandardOutput",
            "StandardError",
            "SyslogLevelPrefix",
            "TimeoutStartSec",
            "ExecStopPost",
            "CapabilityBoundingSet",
            "AmbientCapabilities",
            "NoNewPrivileges",
            "UMask",
            "ProtectSystem",
            "ProtectHome",
            "PrivateTmp",
            "PrivateDevices",
            "ProcSubset",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectControlGroups",
            "ProtectClock",
            "ProtectHostname",
            "PrivateNetwork",
            "RestrictAddressFamilies",
            "RestrictNamespaces",
            "RestrictRealtime",
            "RestrictSUIDSGID",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "SystemCallFilter",
            "SystemCallErrorNumber",
            "TasksMax",
            "LimitNOFILE",
        ],
    ),
];

const PASBAN_TIMER_KEYS: &[(&str, &[&str])] = &[
    ("Unit", &["Description", "Documentation"]),
    ("Timer", &["OnCalendar", "Persistent", "RandomizedDelaySec"]),
    ("Install", &["WantedBy"]),
];

#[test]
fn pasban_runs_the_audit_check_and_nothing_is_writable() {
    let service = parse(PASBAN_SERVICE);
    only_known_keys(&service, PASBAN_SERVICE_KEYS);
    assert_eq!(value(&service, "Service", "Type"), "oneshot");
    assert_eq!(
        value(&service, "Service", "ExecStart"),
        format!(
            "/usr/bin/xudo audit --log {}/{} --against-journal",
            xudo_sys::AUDIT_DIR,
            xudo_sys::AUDIT_FILE_NAME
        )
    );
    // No User=: root, so the log it reads is a file it owns. Never a user
    // namespace, where "root-owned" stops meaning root.
    assert!(values(&service, "Service", "User").is_empty());
    assert!(values(&service, "Service", "PrivateUsers").is_empty());
    assert_eq!(value(&service, "Service", "CapabilityBoundingSet"), "");
    assert_eq!(value(&service, "Service", "AmbientCapabilities"), "");
    // The broker omits this because systemd's remount makes the ruleset
    // nosuid. Pasban never reads the ruleset.
    assert_eq!(value(&service, "Service", "NoNewPrivileges"), "yes");
    assert_eq!(value(&service, "Service", "UMask"), "0077");
    assert_eq!(value(&service, "Service", "ProtectSystem"), "strict");
    assert!(
        values(&service, "Service", "ReadWritePaths").is_empty(),
        "the check only reads"
    );
    assert_eq!(value(&service, "Service", "ProcSubset"), "pid");
    for key in [
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectControlGroups",
        "ProtectClock",
        "ProtectHostname",
    ] {
        assert_eq!(value(&service, "Service", key), "yes", "{key}");
    }
}

#[test]
fn pasban_has_no_network_and_the_same_syscall_filter_as_the_broker() {
    let service = parse(PASBAN_SERVICE);
    assert_eq!(value(&service, "Service", "PrivateNetwork"), "yes");
    assert_eq!(
        value(&service, "Service", "RestrictAddressFamilies"),
        "AF_UNIX"
    );
    let broker = parse(SERVICE);
    assert_eq!(
        values(&service, "Service", "SystemCallFilter"),
        values(&broker, "Service", "SystemCallFilter")
    );
    assert_eq!(value(&service, "Service", "SystemCallErrorNumber"), "EPERM");
    // One process for xudo and one for journalctl, with room for a thread.
    // Unbounded is a fork bomb sitting on the audit log.
    let tasks: u32 = value(&service, "Service", "TasksMax").parse().unwrap();
    assert!((1..=8).contains(&tasks), "{tasks}");
    let nofile: u32 = value(&service, "Service", "LimitNOFILE").parse().unwrap();
    assert!((65_536..=1_048_576).contains(&nofile), "{nofile}");
    assert_eq!(
        value(&service, "Service", "SystemCallArchitectures"),
        "native"
    );
    for key in [
        "RestrictNamespaces",
        "RestrictRealtime",
        "RestrictSUIDSGID",
        "LockPersonality",
        "MemoryDenyWriteExecute",
    ] {
        assert_eq!(value(&service, "Service", key), "yes", "{key}");
    }
}

#[test]
fn a_pasban_failure_is_a_critical_journal_line() {
    // SyslogLevel= would raise the clean result too. LogLevelMax= only drops
    // lines. The program writes <2>, and this prefix is what stores it at
    // priority 2. Both have to stay or the failure is an ordinary info line.
    let service = parse(PASBAN_SERVICE);
    assert_eq!(value(&service, "Service", "StandardOutput"), "journal");
    assert_eq!(value(&service, "Service", "StandardError"), "journal");
    assert_eq!(value(&service, "Service", "SyslogLevelPrefix"), "yes");
    assert!(value(&service, "Service", "ExecStopPost").contains("SERVICE_RESULT"));
    assert!(value(&service, "Service", "ExecStopPost").contains("EXIT_STATUS"));
    assert!(
        PASBAN_SERVICE.contains("<2>"),
        "the unit must say why the prefix is load-bearing"
    );
    let timeout: u64 = value(&service, "Service", "TimeoutStartSec")
        .parse()
        .unwrap();
    assert!((1..=300).contains(&timeout), "{timeout}");
    for key in ["Environment", "EnvironmentFile", "PassEnvironment"] {
        assert!(values(&service, "Service", key).is_empty(), "{key}");
    }
}

#[test]
fn pasban_runs_daily_and_the_operator_changes_the_period_with_a_drop_in() {
    let timer = parse(PASBAN_TIMER);
    only_known_keys(&timer, PASBAN_TIMER_KEYS);
    assert_eq!(value(&timer, "Timer", "OnCalendar"), "daily");
    assert_eq!(value(&timer, "Timer", "Persistent"), "true");
    assert_eq!(value(&timer, "Timer", "RandomizedDelaySec"), "1h");
    assert_eq!(value(&timer, "Install", "WantedBy"), "timers.target");
    // The sentence is the whole instruction. A comment that no longer names
    // the command is a period the operator cannot change without editing the
    // packaged unit.
    assert!(
        PASBAN_TIMER.contains("systemctl edit xudo-pasban.timer"),
        "{PASBAN_TIMER}"
    );
    assert!(PASBAN_TIMER.contains("OnCalendar="));
    assert!(PASBAN_TIMER.contains("OnCalendar=weekly"));
}

/// The directives that sandbox a unit or give it a mount namespace of its own.
/// An enrolled agent's template carries none: sudo is setuid and the gate runs
/// a command in the caller's mount namespace and refuses a private one.
const SANDBOX_KEYS: &[&str] = &[
    "NoNewPrivileges",
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "PrivateMounts",
    "PrivateNetwork",
    "PrivatePIDs",
    "ProtectProc",
    "ProcSubset",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ProtectClock",
    "ProtectHostname",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "InaccessiblePaths",
    "TemporaryFileSystem",
    "BindPaths",
    "BindReadOnlyPaths",
    "RootDirectory",
    "RootImage",
    "MountAPIVFS",
    "MountFlags",
    "RestrictNamespaces",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SystemCallFilter",
    "RestrictSUIDSGID",
];

const SLICE_KEYS: &[(&str, &[&str])] =
    &[("Unit", &["Description", "Documentation"]), ("Slice", &[])];

#[test]
fn the_slice_delegates_nothing_and_sets_no_limit() {
    // Delegate= would let the harness make cgroups and move into them.
    let slice = parse(SLICE);
    only_known_keys(&slice, SLICE_KEYS);
    for key in ["Delegate", "DelegateSubgroup", "Slice", "TasksMax"] {
        assert!(values(&slice, "Slice", key).is_empty(), "{key}");
    }
    assert!(
        !SLICE
            .lines()
            .any(|l| l.trim_start().starts_with("Delegate"))
    );
    // The name the attestor looks for, `0::/xudo.slice/...`, is the file's name.
    assert!(
        include_str!("../../xudo-gate/src/classify.rs").contains("0::/xudo.slice/"),
        "the attestor no longer names xudo.slice"
    );
}

const AGENT_KEYS: &[(&str, &[&str])] = &[
    ("Unit", &["Description", "Documentation"]),
    (
        "Service",
        &[
            "Slice",
            "Delegate",
            "EnvironmentFile",
            "ExecStartPre",
            "ExecStopPost",
        ],
    ),
    ("Install", &["WantedBy"]),
];

#[test]
fn the_agent_template_is_enabled_for_multi_user_only_by_enrol_and_never_by_the_package() {
    let unit = parse(AGENT_SERVICE);
    assert_eq!(values(&unit, "Install", "WantedBy"), ["multi-user.target"]);
    for key in ["RequiredBy", "Alias", "Also", "DefaultInstance"] {
        assert!(values(&unit, "Install", key).is_empty(), "{key}");
    }
}

#[test]
fn the_agent_template_is_placed_in_the_slice_and_cannot_delegate() {
    let unit = parse(AGENT_SERVICE);
    only_known_keys(&unit, AGENT_KEYS);
    assert_eq!(value(&unit, "Service", "Slice"), "xudo.slice");
    assert_eq!(value(&unit, "Service", "Delegate"), "no");
}

#[test]
fn the_agent_template_runs_nothing_and_names_no_account() {
    // ExecStart= and User= are written by enrol into a root-owned drop-in: a
    // shipped template that ran something, or ran it as root, is the exploit.
    let unit = parse(AGENT_SERVICE);
    for key in ["ExecStart", "ExecStop", "ExecStartPost", "User", "Group"] {
        assert!(values(&unit, "Service", key).is_empty(), "{key}");
    }
}

#[test]
fn the_agent_template_has_no_sandbox_directive_and_says_why() {
    // The exemption in ci/units/check.sh is honest only while this holds.
    let unit = parse(AGENT_SERVICE);
    for key in SANDBOX_KEYS {
        assert!(values(&unit, "Service", key).is_empty(), "{key}");
        assert!(values(&unit, "Unit", key).is_empty(), "{key}");
    }
    assert!(AGENT_SERVICE.contains("sudo is setuid"));
    assert!(AGENT_SERVICE.contains("mount namespace"));
    let check = include_str!("../../../ci/units/check.sh");
    assert!(check.contains("xudo-agent@.service) return 0"));
    assert_eq!(check.matches(") return 0 ;;").count(), 1, "one exemption");
}

#[test]
fn the_agent_template_records_and_voids_as_root_through_the_installed_helper() {
    let unit = parse(AGENT_SERVICE);
    // "+": full privileges whatever User= later says, one record per instance
    // name, from the one helper the package installs.
    assert_eq!(
        values(&unit, "Service", "ExecStartPre"),
        ["+/usr/libexec/xudo/xudod unit-record record %i"]
    );
    assert_eq!(
        values(&unit, "Service", "ExecStopPost"),
        ["+/usr/libexec/xudo/xudod unit-record void %i"]
    );
}

#[test]
fn the_agent_template_takes_credentials_only_from_an_optional_env_file() {
    let unit = parse(AGENT_SERVICE);
    assert_eq!(
        values(&unit, "Service", "EnvironmentFile"),
        ["-/etc/xudo/agents/%i.env"]
    );
    for key in ["Environment", "PassEnvironment", "UnsetEnvironment"] {
        assert!(values(&unit, "Service", key).is_empty(), "{key}");
    }
}

#[test]
fn the_agent_template_uses_no_specifier_but_the_instance_name() {
    // %u, %h, %t and the rest name the user, a home or a runtime directory the
    // label could be mistaken for; only %i is the label.
    for line in parse(AGENT_SERVICE) {
        let mut chars = line.value.chars();
        while let Some(c) = chars.next() {
            if c == '%' {
                assert_eq!(chars.next(), Some('i'), "{}={}", line.key, line.value);
            }
        }
    }
}

#[test]
fn the_package_ships_no_nopasswd_line_and_no_passwordless_gate() {
    // Nothing in packaging/ may grant a password-free run: not a sudoers text,
    // not a unit. Comments may say the words. The one line that may name the
    // `-nopass` gate are the one that places the inert file (no sudoers text
    // names it, and nothing mints the entry it requires) and the lintian
    // override for that same file, each exactly.
    const OVERRIDES_THE_INERT_FILE: &str =
        "xudo: shared-library-lacks-prerequisites [usr/libexec/xudo/xudo-gate-nopass]";
    const PLACES_THE_INERT_FILE: &str =
        "install -m 0755 \"$bin/xudo-gate\" \"$stage/usr/libexec/xudo/xudo-gate-nopass\"";
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, hits);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                let lower = line.to_lowercase();
                if (line.trim() == PLACES_THE_INERT_FILE && path.ends_with("deb/build.sh"))
                    || (line.trim() == OVERRIDES_THE_INERT_FILE
                        && path.ends_with("deb/lintian-overrides"))
                {
                    continue;
                }
                if lower.contains("nopasswd") || lower.contains("xudo-gate-nopass") {
                    hits.push(format!("{}: {line}", path.display()));
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging"),
        &mut hits,
    );
    assert!(hits.is_empty(), "{hits:?}");
}

#[test]
fn the_deb_installs_the_broker_root_only_writable_and_no_separate_session_helper() {
    // The record helper is `xudod unit-record`: one privileged binary, not two.
    assert!(DEB_BUILD.contains("install -m 0755 \"$bin/xudod\" \"$stage/usr/libexec/xudo/\""));
    assert!(!DEB_BUILD.contains("xudo-session"));
    // The units come in by glob, so a new file under packaging/systemd is shipped.
    assert!(DEB_BUILD.contains("install -m 0644 \"$root\"/packaging/systemd/*"));
}
