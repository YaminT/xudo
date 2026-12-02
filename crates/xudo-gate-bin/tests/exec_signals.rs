//! What a granted program inherits from the gate's signal state, on a real
//! kernel, through a real `execveat`.
//!
//! `xudo_sys::exec_granted` is the gate's last step. Its order is tested
//! against a fake in `xudo-sys` and `xudo-gate`; what only a kernel shows is
//! what the program actually starts with, and what a `SIGPIPE` left pending
//! while the gate decided does to each order. So this file runs that function
//! in a child of its own, set up as a hostile caller would leave the gate:
//!
//! * `SIGPIPE` ignored, as Rust's runtime leaves it before `main`;
//! * `SIGTERM` (with every held signal) and `SIGCHLD` blocked, the mask a
//!   caller can hand `sudo` and `sudo` hands the gate;
//! * a `SIGPIPE` pending, blocked, sent to itself.
//!
//! The child execs `cat /proc/self/status`, so the program's own view of its
//! mask, its ignored set and its pending set comes back on standard output.
//!
//! Its own harness (`harness = false`): the signals are the process's and the
//! mask is a thread's, and libtest's other threads would take a process-wide
//! `SIGPIPE` the test thread blocks. Here the child has one thread.
//! Excluded from coverage with the rest of this package; the function it runs
//! is measured in `xudo-sys`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::disallowed_methods,
    clippy::print_stdout,
    clippy::print_stderr
)]

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    // Every call refuses off Linux; `xudo-sys` tests that refusal.
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CStr;
    use std::os::fd::AsFd as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Output};

    use rustix::process::{Signal, getpid, kill_process};
    use xudo_sys::{HELD_SIGNALS, HostSyscalls, MaskHow, SignalSet, Syscalls as _};

    const CHILD_MODE: &str = "XUDO_EXEC_SIGNALS_CHILD";
    const CAT: &CStr = c"/usr/bin/cat";
    const STATUS: &CStr = c"/proc/self/status";

    fn bit(signal: Signal) -> SignalSet {
        1 << (signal.as_raw() - 1)
    }

    /// The hex set on the `key:` line of a `status` text.
    fn field(status: &str, key: &str) -> SignalSet {
        let line = status
            .lines()
            .find(|line| line.starts_with(key))
            .unwrap_or_else(|| panic!("no {key} in {status}"));
        SignalSet::from_str_radix(line.trim_start_matches(key).trim(), 16).unwrap()
    }

    fn own_status() -> String {
        std::fs::read_to_string("/proc/self/status").unwrap()
    }

    /// Leaves this (single-threaded) process as a hostile caller leaves the
    /// gate: SIGTERM and SIGCHLD blocked by the caller, every held signal
    /// blocked by the gate's first step, SIGPIPE ignored and one pending.
    fn as_the_gate_is_left() {
        let status = own_status();
        assert_ne!(
            field(&status, "SigIgn:") & bit(Signal::PIPE),
            0,
            "Rust's runtime should have ignored SIGPIPE"
        );
        let caller = bit(Signal::TERM) | bit(Signal::CHILD);
        HostSyscalls.signal_mask(MaskHow::Set, caller).unwrap();
        HostSyscalls
            .signal_mask(MaskHow::Block, HELD_SIGNALS)
            .unwrap();
        kill_process(getpid(), Signal::PIPE).unwrap();
        let status = own_status();
        assert_ne!(
            field(&status, "ShdPnd:") & bit(Signal::PIPE),
            0,
            "a blocked SIGPIPE is queued even while ignored: {status}"
        );
        assert_ne!(field(&status, "SigBlk:") & bit(Signal::TERM), 0);
    }

    fn child(mode: &str) -> ! {
        as_the_gate_is_left();
        let cat = std::fs::File::open(CAT.to_str().unwrap()).unwrap();
        let error = match mode {
            "granted" => xudo_sys::exec_granted(&HostSyscalls, cat.as_fd(), &[CAT, STATUS], &[]),
            // The other order, to show why it is not the one taken: the
            // pending SIGPIPE meets its default action when the mask clears.
            "reset-first" => {
                HostSyscalls.default_sigpipe().unwrap();
                HostSyscalls.signal_mask(MaskHow::Set, 0).unwrap();
                HostSyscalls.exec_fd(cat.as_fd(), &[CAT, STATUS], &[])
            }
            other => panic!("unknown child mode {other}"),
        };
        eprintln!("exec failed: {error}");
        std::process::exit(3);
    }

    fn run_child(mode: &str) -> Output {
        Command::new(std::env::current_exe().unwrap())
            .env(CHILD_MODE, mode)
            .output()
            .unwrap()
    }

    /// The granted program starts with an empty mask (SIGTERM deliverable,
    /// though the caller blocked it), SIGPIPE at its default, and the SIGPIPE
    /// that was pending dropped rather than delivered to the gate.
    fn a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default() {
        let output = run_child("granted");
        assert!(output.status.success(), "{output:?}");
        let status = String::from_utf8(output.stdout).unwrap();
        assert!(status.contains("Name:\tcat"), "{status}");
        assert_eq!(field(&status, "SigBlk:"), 0, "{status}");
        assert_eq!(field(&status, "SigIgn:") & bit(Signal::PIPE), 0, "{status}");
        assert_eq!(field(&status, "SigPnd:"), 0, "{status}");
        assert_eq!(field(&status, "ShdPnd:"), 0, "{status}");
    }

    /// Resetting before unmasking lets a SIGPIPE pending since the decision
    /// kill the gate after the run was recorded: the order `exec_granted`
    /// does not take, run here so the reason is a fact, not a claim.
    fn resetting_first_would_let_a_pending_sigpipe_kill_the_gate() {
        let output = run_child("reset-first");
        assert_eq!(
            output.status.signal(),
            Some(Signal::PIPE.as_raw()),
            "{output:?}"
        );
        assert!(output.stdout.is_empty(), "{output:?}");
    }

    pub(super) fn main() {
        if let Some(mode) = std::env::var_os(CHILD_MODE) {
            child(mode.to_str().unwrap());
        }
        // `just no-ignored-passes` runs every test binary with `--ignored`;
        // this one has nothing ignored, and must report nothing there.
        if std::env::args().any(|arg| arg == "--ignored" || arg == "--list") {
            return;
        }
        a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default();
        println!("a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default: passed");
        resetting_first_would_let_a_pending_sigpipe_kill_the_gate();
        println!("resetting_first_would_let_a_pending_sigpipe_kill_the_gate: passed");
    }
}
