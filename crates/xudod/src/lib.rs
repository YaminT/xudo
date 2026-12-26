//! `xudod`, the root broker: the only thing that mints the requests the gate
//! acts on.
//!
//! The gate refuses with `NoPendingRequest` unless a root-minted entry exists
//! under `/run/xudo/req`, so without this broker nothing `xudo` decides can be
//! executed — the human path included. For each connection it:
//!
//! 1. takes the connection from systemd, as descriptor 0;
//! 2. identifies the peer from the kernel, by the attestation ladder;
//! 3. classifies the peer from kernel facts and the root registry. A live
//!    service harness in a root-registered scope is an enrolled agent; every
//!    other caller takes the password path;
//! 4. evaluates the request against root's ruleset, with the same function
//!    `xudo explain` uses;
//! 5. runs the optional human-path confirmation (`confirm_human_path`, off by
//!    default) through `xudo watch`;
//! 6. on a permitted decision, mints the spool entry the gate reads, and
//!    answers with the decision and, if one was minted, the nonce, the
//!    deadline, and the gate to run.
//!
//! In the design a verified harness never waits for a live approval: root's
//! rules decide, and a command that needs a human goes to the `ido` queue.
//!
//! # Trust
//!
//! The broker runs as root and trusts nothing it is sent. The request carries
//! only the question; who asked comes from `SO_PEERCRED` and a pidfd, and what
//! is allowed comes from root's ruleset, read through verified descriptors.
//! Every syscall is behind a seam in `xudo-sys`, so every refusal below is
//! reached by a test on a laptop, without root.
//!
//! | Module | Answers |
//! |---|---|
//! | [`identify`] | Who is on the other end of the socket? |
//! | [`policy`] | What does root's policy decide about this command? |
//! | [`mint`] | What does the gate's entry say, and what may stay in the spool? |
//! | [`record`] | What does the audit trail say about this answer? |

//! | [`refusal`] | What is the client told when the answer is no answer? |
//! | [`serve`] | In what order, and what happens when a step fails? |

#![forbid(unsafe_code)]

/// Runtime directory holding per-user watcher and confirmation state.
pub const CONFIRM_DIR: &str = "/run/xudo/confirm";

pub mod confirm;
pub mod identify;
pub mod mint;
pub mod policy;
pub mod queue;
pub mod record;
pub mod refusal;
pub mod serve;
pub mod unit_record;

/// Parser entry points exposed only to the separate fuzz crate.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::serve::{ConfirmData, parse_confirm_data};
}

use std::os::fd::BorrowedFd;
use std::path::Path;
use std::time::Duration;

use xudo_sys::{
    AuditSink, HostCgroup, HostClock, HostEntropy, HostHygiene, HostPeer, HostSyscalls, Hygiene,
    SpoolDir, UnixConnection,
};
use xudo_wire::RefusalCode;

pub use identify::{Fault, Identified, IdentifyError, PeerIdentity, identify};
pub use policy::{HostPolicy, LoadedPolicy, PolicyError, PolicySource};
pub use refusal::Refusal;
pub use serve::{Platform, Served, UNUSABLE, serve};

/// Where the broker is installed.
pub const INSTALLED_PATH: &str = "/usr/libexec/xudo/xudod";

/// What one start of `xudod` is asked to do, from its argv alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// No argument: serve the connection on descriptor 0. This is how
    /// `xudod@.service` starts it, so it is what every start did before the
    /// subcommand existed.
    Broker,
    /// `unit-record record|void <label>`: the record helper an enrolled unit
    /// runs as root. The slice starts at `unit-record`, which
    /// [`unit_record::run`] skips as its program name.
    UnitRecord(&'a [std::ffi::OsString]),
    /// Anything else. Nothing is served and nothing is written.
    Unknown,
}

/// The subcommand of [`Command::UnitRecord`].
pub const UNIT_RECORD: &str = "unit-record";

/// Reads `argv` (program name first). A first argument that is not exactly
/// `unit-record`, bytes and all, is [`Command::Unknown`]: an argv that merely
/// resembles a subcommand never falls back to serving descriptor 0.
#[must_use]
pub fn command(argv: &[std::ffi::OsString]) -> Command<'_> {
    let [_, rest @ ..] = argv else {
        return Command::Broker;
    };
    match rest {
        [] => Command::Broker,
        [sub, ..] if sub == UNIT_RECORD => Command::UnitRecord(rest),
        _ => Command::Unknown,
    }
}

/// What the entry point prints and exits with for [`Command::Unknown`].
#[must_use]
pub fn unknown_command() -> unit_record::Exit {
    unit_record::Exit {
        status: 2,
        message: format!(
            "xudod: usage: xudod (no argument, from systemd) | xudod {UNIT_RECORD} record <label> | xudod {UNIT_RECORD} void <label>"
        ),
    }
}

/// How long the broker waits on one read or one write of its connection.
///
/// The front-end writes its whole request the moment it connects, so five
/// seconds is generous for a client that means to talk; a client that does
/// not is cut off, and the unit's `RuntimeMaxSec=` cuts off anything this
/// does not.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Serves the connection on `socket` — descriptor 0, from systemd — against
/// this host, and returns the exit status.
///
/// A descriptor that is not a connected `AF_UNIX` stream socket is refused
/// with [`UNUSABLE`]: there is nobody to answer. Nothing is minted unless its
/// record lands on `audit` first.
pub fn run(socket: BorrowedFd<'_>, audit: &mut dyn AuditSink) -> u8 {
    run_with_hygiene(socket, audit, &HostHygiene)
}

fn run_with_hygiene(
    socket: BorrowedFd<'_>,
    audit: &mut dyn AuditSink,
    hygiene: &dyn Hygiene,
) -> u8 {
    match UnixConnection::adopt(socket, IO_TIMEOUT) {
        Ok(conn) => {
            let spool = SpoolDir::open(Path::new(xudo_gate::SPOOL_DIR));
            let confirmations = SpoolDir::open(Path::new(crate::CONFIRM_DIR));
            let freeze_file = SpoolDir::open(Path::new("/var/lib/xudo"));
            let queue_store = SpoolDir::open_beneath(Path::new("/var/lib/xudo/queue"));
            let cgroups = open_cgroups(audit, HostCgroup::open());
            let policy = HostPolicy::system();
            let mut platform = Platform {
                hygiene,
                syscalls: &HostSyscalls,
                cgroups: as_calls(cgroups.as_ref()),
                peers: &HostPeer,
                clock: &HostClock,
                entropy: &HostEntropy,
                policy: &policy,
                audit,
                confirmations: xudo_sys::as_seam(&confirmations).ok(),
                freeze_file: xudo_sys::as_seam(&freeze_file).ok(),
                queue: xudo_sys::as_seam(&queue_store).ok(),
            };
            serve(&conn, &mut platform, xudo_sys::as_seam(&spool)).exit_status()
        }
        Err(error) => {
            let refusal = Refusal::broker(RefusalCode::BrokerUnusable, error.to_string());
            let _ = audit.append(&|previous| record::refused(previous, &refusal, None, None));
            UNUSABLE
        }
    }
}

/// The opened seam as the trait object `serve` takes. A function of its own so
/// a test can run the `Some` path on a host where the real seam never opens.
fn as_calls<T: xudo_sys::CgroupCalls>(opened: Option<&T>) -> Option<&dyn xudo_sys::CgroupCalls> {
    opened.map(|calls| calls as &dyn xudo_sys::CgroupCalls)
}

/// Records why cgroup classification could not be initialized. The broker
/// still serves only as Unattested when this host capability is unavailable.
fn open_cgroups<T>(audit: &mut dyn AuditSink, result: Result<T, xudo_sys::SysError>) -> Option<T> {
    match result {
        Ok(cgroups) => Some(cgroups),
        Err(error) => {
            let refusal = Refusal::broker(
                RefusalCode::BrokerUnusable,
                format!("cgroup classification unavailable: {error}"),
            );
            let _ = audit.append(&|previous| record::refused(previous, &refusal, None, None));
            None
        }
    }
}

#[cfg(test)]
mod cgroup_open_audit_tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn a_cgroup_open_failure_is_named_in_the_audit_trail() {
        let mut audit = xudo_sys::FakeAuditSink::new();
        let error = xudo_sys::SysError::read("/sys/fs/cgroup", "mount unavailable");

        let cgroups = open_cgroups::<u8>(&mut audit, Err(error));

        assert!(cgroups.is_none());
        assert_eq!(audit.records().len(), 1);
        let record = &audit.records()[0];
        assert_eq!(record.classification, "unattested");
        assert!(record.evidence.iter().any(|line| {
            line.contains("cgroup classification unavailable") && line.contains("mount unavailable")
        }));
    }

    #[test]
    fn an_opened_cgroup_seam_is_handed_to_serve_as_a_trait_object() {
        assert!(as_calls(Some(&crate::serve::NoCgroups)).is_some());
        assert!(as_calls::<crate::serve::NoCgroups>(None).is_none());
    }

    #[test]
    fn an_opened_cgroup_seam_is_kept_and_nothing_is_audited() {
        let mut audit = xudo_sys::FakeAuditSink::new();

        let cgroups = open_cgroups(&mut audit, Ok(7_u8));

        assert_eq!(cgroups, Some(7));
        assert!(audit.records().is_empty());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    /// The records a request produced. On a host without cgroup2 (macOS) the
    /// broker also audits why classification is unavailable; that record is
    /// not what these tests count.
    macro_rules! served {
        ($audit:expr) => {
            $audit
                .records()
                .iter()
                .filter(|record| {
                    !record
                        .evidence
                        .iter()
                        .any(|line| line.contains("cgroup classification unavailable"))
                })
                .collect::<Vec<_>>()
        };
    }

    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;

    use xudo_sys::{FakeAuditSink, FakeHygiene, HygieneCall, SysError};
    use xudo_wire::{Answer, BrokerRequest, BrokerResponse};

    use super::*;

    /// What a socketpair client is refused with on this host, as a test user:
    /// Linux reaches the untrusted spool; other platforms cannot set broker hygiene.
    #[cfg(target_os = "linux")]
    const EXPECTED: RefusalCode = RefusalCode::SpoolUnusable;
    #[cfg(not(target_os = "linux"))]
    const EXPECTED: RefusalCode = RefusalCode::BrokerUnusable;
    #[cfg(target_os = "linux")]
    const AFTER_HYGIENE: RefusalCode = RefusalCode::SpoolUnusable;
    #[cfg(not(target_os = "linux"))]
    const AFTER_HYGIENE: RefusalCode = RefusalCode::PeerUnidentified;

    fn code_of(answer: &Answer) -> Option<RefusalCode> {
        match answer {
            Answer::Refused { code, .. } => Some(*code),
            Answer::Decided { .. }
            | Answer::Pending { .. }
            | Answer::Watching { .. }
            | Answer::QueueListed { .. }
            | Answer::Done => None,
        }
    }

    #[test]
    fn descriptor_zero_that_is_not_a_socket_is_refused_with_a_record() {
        let file = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).unwrap();
        let mut audit = FakeAuditSink::new();
        assert_eq!(run(file.as_fd(), &mut audit), UNUSABLE);
        let record = &served!(audit)[0];
        assert_eq!(record.denial.as_deref(), Some("broker_unusable"));
        assert!(record.evidence.join(" ").contains("not a socket"));
    }

    #[test]
    fn a_broker_that_cannot_set_no_new_privs_serves_nothing() {
        let (broker, mut client) = UnixStream::pair().unwrap();

        let hygiene =
            FakeHygiene::new(1).with_privileges_error(SysError::unsupported("PR_SET_NO_NEW_PRIVS"));
        let mut audit = FakeAuditSink::new();
        assert_eq!(
            run_with_hygiene(broker.as_fd(), &mut audit, &hygiene),
            UNUSABLE
        );
        drop(broker);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        let response = BrokerResponse::parse(&answer).unwrap();
        assert_eq!(code_of(&response.answer), Some(RefusalCode::BrokerUnusable));
        assert_eq!(hygiene.calls(), [HygieneCall::ForbidNewPrivileges]);
        assert_eq!(served!(audit).len(), 1);
        assert_eq!(served!(audit)[0].denial.as_deref(), Some("broker_unusable"));
        assert!(
            served!(audit)[0]
                .evidence
                .join(" ")
                .contains("PR_SET_NO_NEW_PRIVS")
        );
    }

    #[test]
    fn a_broker_that_sets_no_new_privs_reaches_request_serving() {
        let (broker, mut client) = UnixStream::pair().unwrap();
        let request = BrokerRequest::new("/usr/bin/id", vec!["-u".to_owned()], "unattested");
        client.write_all(request.to_json().as_bytes()).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let hygiene = FakeHygiene::new(1);
        let mut audit = FakeAuditSink::new();
        assert_eq!(
            run_with_hygiene(broker.as_fd(), &mut audit, &hygiene),
            UNUSABLE
        );
        drop(broker);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        let response = BrokerResponse::parse(&answer).unwrap();
        assert_eq!(code_of(&response.answer), Some(AFTER_HYGIENE));
        assert_eq!(hygiene.calls(), [HygieneCall::ForbidNewPrivileges]);
        assert_eq!(served!(audit).len(), 1);
        assert_eq!(
            served!(audit)[0].denial.as_deref(),
            Some(AFTER_HYGIENE.as_str())
        );
    }

    #[test]
    fn a_real_connection_is_served_end_to_end_and_refused_as_this_host_must() {
        let (broker, mut client) = UnixStream::pair().unwrap();
        let request = BrokerRequest::new(
            "/usr/bin/systemctl",
            vec!["restart".to_owned(), "nginx.service".to_owned()],
            "unattested",
        );
        client.write_all(request.to_json().as_bytes()).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let mut audit = FakeAuditSink::new();
        assert_eq!(run(broker.as_fd(), &mut audit), UNUSABLE);
        drop(broker);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        let response = BrokerResponse::parse(&answer).unwrap();
        assert_eq!(code_of(&response.answer), Some(EXPECTED));
        assert_eq!(
            code_of(
                &BrokerResponse::decided(
                    xudo_policy::Decision::deny(
                        xudo_policy::DenialCode::UnknownAction,
                        Vec::new(),
                        Vec::new()
                    ),
                    None
                )
                .answer
            ),
            None
        );
        assert_eq!(served!(audit)[0].denial.as_deref(), Some(EXPECTED.as_str()));
    }

    fn os(word: &str) -> std::ffi::OsString {
        std::ffi::OsString::from(word)
    }

    #[test]
    fn no_argument_serves_descriptor_zero_as_every_start_did_before() {
        // `xudod@.service` runs `/usr/libexec/xudo/xudod` with no argument.
        assert_eq!(command(&[]), Command::Broker);
        assert_eq!(command(&[os(INSTALLED_PATH)]), Command::Broker);
    }

    #[test]
    fn unit_record_hands_the_rest_of_argv_to_the_record_helper() {
        let argv = [os("xudod"), os(UNIT_RECORD), os("record"), os("codex")];
        assert_eq!(command(&argv), Command::UnitRecord(&argv[1..]));
        let bare = [os("xudod"), os(UNIT_RECORD)];
        assert_eq!(command(&bare), Command::UnitRecord(&bare[1..]));
    }

    #[test]
    fn an_argument_that_only_resembles_the_subcommand_serves_nothing() {
        use std::os::unix::ffi::OsStrExt as _;
        let near = [
            "unit-record ",
            " unit-record",
            "Unit-Record",
            "unit_record",
            "--unit-record",
            "record",
            "void",
            "",
            "--",
        ];
        for word in near {
            assert_eq!(
                command(&[os("xudod"), os(word)]),
                Command::Unknown,
                "{word:?}"
            );
        }
        let bytes = std::ffi::OsStr::from_bytes(b"unit-record\xff").to_owned();
        assert_eq!(command(&[os("xudod"), bytes]), Command::Unknown);
        // A later word never makes an unknown first one acceptable.
        let late = [
            os("xudod"),
            os("x"),
            os(UNIT_RECORD),
            os("record"),
            os("codex"),
        ];
        assert_eq!(command(&late), Command::Unknown);
    }

    #[test]
    fn an_unknown_command_is_a_usage_error_that_names_both_forms() {
        let exit = unknown_command();
        assert_eq!(exit.status, 2);
        assert!(exit.message.starts_with("xudod: usage: xudod (no argument"));
        assert!(exit.message.contains("xudod unit-record record <label>"));
        assert!(exit.message.contains("xudod unit-record void <label>"));
    }

    #[test]
    fn the_installed_path_and_timeout_are_the_documented_ones() {
        assert_eq!(INSTALLED_PATH, "/usr/libexec/xudo/xudod");
        assert_eq!(IO_TIMEOUT, Duration::from_secs(5));
        assert_eq!(
            i32::from(UNUSABLE),
            xudo_policy::ExitCode::Unusable.as_i32()
        );
    }
}
