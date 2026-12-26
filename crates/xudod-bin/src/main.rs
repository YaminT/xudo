//! The `xudod` entry point.
//!
//! systemd starts one of these per accepted connection with the connection as
//! standard input (`StandardInput=socket`) and no argument, so descriptor 0 is
//! borrowed from `std::io::stdin()`: no `LISTEN_FDS` to read from an
//! environment a privileged process must not trust.
//!
//! `xudod unit-record record|void <label>` is the record helper an enrolled
//! unit runs as root (`ExecStartPre=+`, `ExecStopPost=+`); it never touches
//! descriptor 0. Any other argument is a usage error that serves nothing.
//! `xudod::command` reads argv, and everything else is the `xudod` library;
//! `tests/` runs this binary as a process. It reads no environment; `args_os`,
//! not `args`, because argv is bytes and one that is not UTF-8 must be refused
//! as what it is, not abort here.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::os::fd::AsFd as _;

fn main() -> std::process::ExitCode {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let exit = match xudod::command(&argv) {
        xudod::Command::Broker => {
            let mut trail = xudo_sys::AuditTrail::system("xudod");
            return std::process::ExitCode::from(xudod::run(std::io::stdin().as_fd(), &mut trail));
        }
        xudod::Command::UnitRecord(words) => xudod::unit_record::run(words),
        xudod::Command::Unknown => xudod::unknown_command(),
    };
    // Ignored on purpose: the refusal stands whether or not anyone can read it.
    if !exit.message.is_empty() {
        let _ = writeln!(std::io::stderr(), "{}", exit.message);
    }
    std::process::ExitCode::from(exit.status)
}
