//! The seven system calls that need `unsafe`, behind a trait with a fake.
//!
//! rustix wraps almost every call the broker and the gate make, safely. Seven
//! it does not: `close_range`, `rt_sigprocmask` and `rt_sigaction` (which
//! rustix offers only as `unsafe`), `getsockopt(SO_PEERPIDFD)`, `getsockopt(SO_PEERCRED)`
//! (which rustix wraps, but decodes with a pid that cannot be zero, so a peer
//! the kernel reports as pid 0 is undefined behaviour), `ioctl(PIDFD_GET_INFO)`,
//! and `execveat` (which rustix offers only as `unsafe`). Those live in the
//! `xudo-sys-raw` crate, the one crate in the workspace allowed `unsafe`, and
//! reach the rest of the code only through [`Syscalls`].
//!
//! The trait is the seam. [`HostSyscalls`] is the real thing on Linux and
//! answers [`SysError::Unsupported`] everywhere else, so a macOS developer
//! cannot exercise a privileged path by accident. [`FakeSyscalls`] scripts the
//! answer to each of the seven calls and records every call, so the broker and
//! the gate can be tested on any platform, including the answers a real kernel
//! will not produce on demand.
//!
//! It covers these seven calls and nothing more. The lower rungs of the
//! attestation ladder also need `pidfd_open` and a liveness check on a pidfd,
//! both safe in rustix; they get a seam of their own with the broker that uses
//! them (M2b step 2), and this trait stays the list of calls that need
//! `unsafe`.

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

pub use xudo_sys_raw::{
    Creds, HELD_SIGNALS, MaskHow, PIDFD_INFO_CGROUPID, PIDFD_INFO_CREDS, PIDFD_INFO_PID, PeerCred,
    PidfdInfo, ProcessIds, SignalSet,
};

use crate::error::SysError;
use xudo_wire::is_boot_id;

/// The system calls that need `unsafe`, as a seam.
pub trait Syscalls {
    /// Reads the kernel boot id from the fixed procfs interface.
    ///
    /// This is used only to scope cgroup ids, which may be reused after a
    /// reboot. Implementations must not consult the process environment.
    ///
    /// # Errors
    ///
    /// Returns an error when the boot id cannot be read or is malformed.
    fn boot_id(&self) -> Result<String, SysError>;

    /// The live `kernel.yama.ptrace_scope`, from [`PTRACE_SCOPE_PATH`].
    ///
    /// The passwordless path rests on it: at 0, or on a kernel without Yama,
    /// any process of a harness's account can attach to the harness and run
    /// what the harness may run. The broker and the gate read it on every
    /// `via = harness` run, so a later `sysctl` back to 0 turns the path off
    /// (see [`ptrace_contained`]). Implementations must not consult the
    /// process environment.
    ///
    /// # Errors
    ///
    /// When the file is missing (no Yama), unreadable, or not one of `0` to
    /// `3`.
    fn ptrace_scope(&self) -> Result<u8, SysError>;

    /// Marks every descriptor numbered `first` or above close-on-exec.
    ///
    /// `close_range(first, ~0, CLOSE_RANGE_CLOEXEC)`. It does not close them:
    /// closing a descriptor some `OwnedFd` in this process still holds is a
    /// use-after-close, so a safe function cannot do it. Marking closes nothing
    /// now and every marked descriptor at this process's next exec. A process
    /// that forks and waits instead keeps them open in the waiting parent.
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with `EINVAL` before Linux 5.11 (no `CLOSE_RANGE_CLOEXEC`)
    /// or `ENOSYS` before 5.9 (no `close_range`).
    fn mark_cloexec_from(&self, first: u32) -> Result<(), SysError>;

    /// Changes the calling thread's blocked signals: adds `set` to them
    /// ([`MaskHow::Block`]) or makes them `set` ([`MaskHow::Set`]). Returns
    /// the blocked set as it was, to be put back with [`MaskHow::Set`].
    ///
    /// `rt_sigprocmask`. A blocked signal stays pending, and is delivered when
    /// it is unblocked; `SIGKILL` and `SIGSTOP` are never blocked. The mask is
    /// the thread's, and a thread started afterwards inherits it.
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with the kernel's errno, of which none is expected.
    fn signal_mask(&self, how: MaskHow, set: SignalSet) -> Result<SignalSet, SysError>;

    /// Puts `SIGPIPE` back to its default action, for the whole process.
    ///
    /// `rt_sigaction(SIGPIPE, SIG_DFL)`. Rust's runtime ignores `SIGPIPE` before
    /// `main`, and an ignored disposition survives `execve`: without this, every
    /// program the gate runs starts with it ignored, and a root program that
    /// does not check its writes keeps running after its reader is gone. A
    /// `SIGPIPE` already pending is not dropped; it is delivered, with the
    /// default action, when it is next unblocked. See [`exec_granted`] for the
    /// order that makes that harmless.
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with the kernel's errno, of which none is expected, or
    /// `Unsupported` where the kernel's `struct sigaction` layout is unchecked
    /// (any architecture but `x86_64` and `aarch64`, and any OS but Linux).
    fn default_sigpipe(&self) -> Result<(), SysError>;

    /// The pidfd of the process at the other end of a Unix socket.
    ///
    /// `getsockopt(SO_PEERPIDFD)`. It names the thread group that called
    /// `connect()`, as the kernel recorded it at that moment, and goes on
    /// naming that process: across an `execve`, and no matter who holds the
    /// socket later. It pins the process, not its pid number — once the
    /// process is reaped the number can be reissued, so anything read from
    /// `/proc/<pid>` must be confirmed through the pidfd afterwards (see
    /// [`crate::Attestation::needs_recheck_after_pinning`]). Credentials as
    /// they were at connect time come from `SO_PEERCRED`. The pidfd is always
    /// close-on-exec.
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with:
    ///
    /// * `ENOPROTOOPT` before Linux 6.5: the kernel lacks the option. Drop a
    ///   rung. This is the only error that does not mean deny.
    /// * `ENOTSOCK` if `socket` is not one, and `ENODATA` if it has no peer.
    ///   Deny.
    /// * `EINVAL` on 6.5 to 6.15 if the peer has already exited and been
    ///   reaped. Deny; never drop a rung on it, because the rung below would
    ///   look the peer up by a pid number that may now name someone else.
    /// * `EMFILE` or `ENFILE` if this process cannot be given another
    ///   descriptor. Deny.
    ///
    /// From 6.16 a reaped peer is not an error here: the kernel hands out a
    /// pidfd for a process that no longer exists, and [`Self::pidfd_info`] on
    /// it answers `ESRCH`. A pidfd from this call is therefore not proof that
    /// the peer is alive.
    fn peer_pidfd(&self, socket: BorrowedFd<'_>) -> Result<OwnedFd, SysError>;

    /// The pid, uid and gid the kernel recorded for the other end of a Unix
    /// socket when the connection was made.
    ///
    /// `getsockopt(SO_PEERCRED)`. Plain integers: the pid is an `i32` that can
    /// be 0, which the kernel reports for a socket that keeps no peer
    /// credentials (a datagram socket, with uid and gid `u32::MAX`) and for a
    /// peer outside the caller's pid namespace. A pid of 0 is an answer here,
    /// not an error and not a panic; it names no process, so a caller must
    /// never look it up or treat it as one, and a uid and gid of `u32::MAX`
    /// are no identity either. The numbers are a snapshot taken at connect time and
    /// a pid number can be reissued once its process is reaped, so they pin
    /// nothing: pin the peer with [`Self::peer_pidfd`].
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with:
    ///
    /// * `ENOTSOCK` if `socket` is not a socket, and `EBADF` if it is not open.
    ///   Deny.
    /// * No errno at all if the call reported success without writing the
    ///   record (a syscall filter returning 0 without running it). Deny.
    ///
    /// Every error means deny.
    fn peer_cred(&self, socket: BorrowedFd<'_>) -> Result<PeerCred, SysError>;

    /// Asks the kernel about the process a pidfd refers to.
    ///
    /// `ioctl(PIDFD_GET_INFO)`. Read the returned record through its
    /// accessors: the kernel may report less than was asked for. What it
    /// reports is the process's state at the moment of the call, not at
    /// connect time.
    ///
    /// A process that has exited but not been reaped still answers, with its
    /// last credentials and cgroup.
    ///
    /// # Errors
    ///
    /// [`SysError::Os`] with:
    ///
    /// * `ESRCH` if the process has been reaped, or cannot be seen from the
    ///   caller's pid namespace. Deny.
    /// * `ENOTTY` on a descriptor that is not a pidfd. [`HostSyscalls`] checks
    ///   this before the call, on the filesystem the descriptor is open on,
    ///   rather than trusting the ioctl to: from 6.12 a mount-namespace
    ///   descriptor answers this request number as `NS_MNT_GET_NEXT`, which
    ///   with `CAP_SYS_ADMIN` installs a new descriptor in the caller. Deny.
    /// * On a kernel without the call, one of two errnos: `ENOTTY` before Linux
    ///   6.11, and `EINVAL` on 6.11 and 6.12, whose pidfd ioctl handler refuses
    ///   any non-zero argument before it looks at the command. Both mean "drop
    ///   a rung", never "retry".
    /// * No errno at all if the call reported success but returned no process
    ///   (see [`PidfdInfo::is_answer`]). Deny.
    ///
    /// Those are the answers of upstream and stable kernels, by version. A
    /// distribution kernel can carry the call earlier — RHEL 9 and 10 do — so
    /// a broker decides the rung by asking the kernel once, not by reading the
    /// version.
    fn pidfd_info(&self, pidfd: BorrowedFd<'_>, mask: u64) -> Result<PidfdInfo, SysError>;

    /// Replaces this process with the program open on `program`.
    ///
    /// `execveat(program, "", argv, envp, AT_EMPTY_PATH)`: the descriptor that
    /// was validated is the thing executed, so there is no window in which the
    /// path can be swapped. A `#!` script cannot be run this way through a
    /// close-on-exec descriptor — the kernel refuses with `ENOENT` rather than
    /// let the interpreter reopen the script by path — so only a binary format
    /// the kernel itself loads ever runs. Returns only on failure, which is why
    /// the return type is the error itself — and only on a failure before the
    /// kernel commits to the new image. A failure after that point kills the
    /// process instead, so not every failed exec is ever seen as an error.
    fn exec_fd(&self, program: BorrowedFd<'_>, argv: &[&CStr], envp: &[&CStr]) -> SysError;
}

/// Where the kernel reports `kernel.yama.ptrace_scope`.
pub const PTRACE_SCOPE_PATH: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Whether a [`Syscalls::ptrace_scope`] answer keeps a harness's account from
/// attaching to the harness: 1, 2 or 3. Zero, no Yama, and a value that
/// cannot be read are not, and turn the passwordless path off.
pub fn ptrace_contained(scope: &Result<u8, SysError>) -> bool {
    matches!(scope, Ok(1..=3))
}

/// Refuses a record no kernel answered.
///
/// Applied by every implementation, real and fake alike, so no caller of
/// [`Syscalls::pidfd_info`] is ever handed a record that would read as root.
fn answered(info: PidfdInfo) -> Result<PidfdInfo, SysError> {
    if info.is_answer() {
        Ok(info)
    } else {
        Err(SysError::Os {
            operation: "ioctl(PIDFD_GET_INFO)".to_owned(),
            code: None,
            reason: "the call reported success but returned no process, so nothing it says \
                     about one can be read"
                .to_owned(),
        })
    }
}

/// `PID_FS_MAGIC`: the filesystem every pidfd lives on, since Linux 6.9.
#[cfg(target_os = "linux")]
const PID_FS_MAGIC: u32 = 0x5049_4446;

/// Refuses, before the ioctl, a descriptor that is not a pidfd.
///
/// The request number `PIDFD_GET_INFO` uses is also `NS_MNT_GET_NEXT` to a
/// mount-namespace descriptor, so the kernel's own refusal cannot be relied on.
/// The call only exists on kernels where every pidfd is on pidfs, so asking the
/// filesystem loses nothing.
#[cfg(target_os = "linux")]
fn on_pidfs(fd: BorrowedFd<'_>) -> Result<(), SysError> {
    let pidfs = rustix::fs::fstatfs(fd)
        .is_ok_and(|stat| i128::from(stat.f_type) == i128::from(PID_FS_MAGIC));
    if pidfs {
        Ok(())
    } else {
        Err(SysError::Os {
            operation: "ioctl(PIDFD_GET_INFO)".to_owned(),
            code: Some(rustix::io::Errno::NOTTY.raw_os_error()),
            reason: "not a pidfd: the descriptor is not on pidfs, so the request was not sent"
                .to_owned(),
        })
    }
}

/// [`HELD_SIGNALS`], held on this thread until the guard is dropped, then
/// the blocked set put back as it was. The audit writer holds them for as
/// long as it holds the log's lock: a writer a relayed `SIGTSTP` stops while
/// it holds the lock stops every other writer, and a `SIGTERM` between the
/// pages of a record tears it.
///
/// Best effort: where the set cannot be changed (never on Linux, always on
/// other platforms) nothing is held and nothing is put back. Holding is a
/// guard against a stop, never a condition of writing.
pub struct HeldSignals<'a> {
    syscalls: &'a dyn Syscalls,
    before: Option<SignalSet>,
}

impl<'a> HeldSignals<'a> {
    /// Holds [`HELD_SIGNALS`] through `syscalls`.
    pub fn hold(syscalls: &'a dyn Syscalls) -> Self {
        Self {
            syscalls,
            before: syscalls.signal_mask(MaskHow::Block, HELD_SIGNALS).ok(),
        }
    }
}

impl std::fmt::Debug for HeldSignals<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldSignals")
            .field("before", &self.before)
            .finish_non_exhaustive()
    }
}

impl Drop for HeldSignals<'_> {
    fn drop(&mut self) {
        if let Some(before) = self.before {
            let _ = self.syscalls.signal_mask(MaskHow::Set, before);
        }
    }
}

/// Executes `program` as the granted command, with the signal state a
/// program started by a shell would have, and returns only if it could not.
///
/// The steps, in this order, with nothing held between them (the gate has
/// released the audit log's lock and never takes the spool's):
///
/// 1. **The empty mask.** Not the mask the gate was handed: that is the
///    caller's, and the program runs as root. A caller that blocks `SIGTERM`
///    or `SIGCHLD` before `sudo` would otherwise choose what a root program
///    can be told. Every signal held since the gate's first step is delivered
///    here: a stop stops a gate that holds no lock, and a `SIGTERM` ends it
///    before the program starts. A `SIGPIPE` pending meanwhile is delivered
///    while the gate still ignores it, and so is dropped.
/// 2. **`SIGPIPE` to its default.** After the mask, on purpose. `sudo`
///    relays a `SIGPIPE` from the caller's side, and one that arrived while
///    the gate decided is pending, blocked. Reset first, and it would kill
///    the gate the moment the mask cleared, after the run was recorded as
///    authorized and before the program started: fail-closed, but a run
///    ended by a signal meant for nobody in particular. Reset second, it is
///    dropped, and the program meets a closed pipe itself if it writes to
///    one. Only a `SIGPIPE` sent in the instructions between the reset and
///    `execveat` still ends the gate, exactly as a `SIGTERM` there does. Both
///    orders are run against a real kernel by
///    `xudo-gate-bin/tests/exec_signals.rs`.
/// 3. **`execveat`.**
///
/// Any failure refuses: a mask that will not clear or a `SIGPIPE` that will
/// not reset runs nothing. Whatever failed, the held signals are blocked again
/// before this returns, so the refusal is recorded with them held.
pub fn exec_granted(
    syscalls: &dyn Syscalls,
    program: BorrowedFd<'_>,
    argv: &[&CStr],
    envp: &[&CStr],
) -> SysError {
    let error = match syscalls
        .signal_mask(MaskHow::Set, 0)
        .and_then(|_| syscalls.default_sigpipe())
    {
        Ok(()) => syscalls.exec_fd(program, argv, envp),
        Err(error) => error,
    };
    let _ = syscalls.signal_mask(MaskHow::Block, HELD_SIGNALS);
    error
}

/// The running kernel.
///
/// On Linux every call goes to the kernel. On any other platform every call
/// answers [`SysError::Unsupported`], so nothing privileged can happen there.
#[derive(Clone, Copy, Debug)]
pub struct HostSyscalls;

#[cfg(target_os = "linux")]
impl Syscalls for HostSyscalls {
    fn boot_id(&self) -> Result<String, SysError> {
        parse_boot_id(std::fs::read("/proc/sys/kernel/random/boot_id"))
    }

    fn ptrace_scope(&self) -> Result<u8, SysError> {
        parse_ptrace_scope(std::fs::read(PTRACE_SCOPE_PATH))
    }

    fn mark_cloexec_from(&self, first: u32) -> Result<(), SysError> {
        xudo_sys_raw::sys::mark_cloexec_from(first).map_err(SysError::from)
    }

    fn signal_mask(&self, how: MaskHow, set: SignalSet) -> Result<SignalSet, SysError> {
        xudo_sys_raw::sys::signal_mask(how, set).map_err(SysError::from)
    }

    fn default_sigpipe(&self) -> Result<(), SysError> {
        xudo_sys_raw::sys::default_sigpipe().map_err(SysError::from)
    }

    fn peer_pidfd(&self, socket: BorrowedFd<'_>) -> Result<OwnedFd, SysError> {
        xudo_sys_raw::sys::peer_pidfd(socket).map_err(SysError::from)
    }

    fn peer_cred(&self, socket: BorrowedFd<'_>) -> Result<PeerCred, SysError> {
        xudo_sys_raw::sys::peer_cred(socket).map_err(SysError::from)
    }

    fn pidfd_info(&self, pidfd: BorrowedFd<'_>, mask: u64) -> Result<PidfdInfo, SysError> {
        on_pidfs(pidfd)?;
        xudo_sys_raw::sys::pidfd_info(pidfd, mask)
            .map_err(SysError::from)
            .and_then(answered)
    }

    fn exec_fd(&self, program: BorrowedFd<'_>, argv: &[&CStr], envp: &[&CStr]) -> SysError {
        SysError::from(xudo_sys_raw::sys::exec_fd(program, argv, envp))
    }
}

#[cfg(target_os = "linux")]
fn parse_boot_id(read: std::io::Result<Vec<u8>>) -> Result<String, SysError> {
    let bytes = read.map_err(|error| SysError::Os {
        operation: "read kernel boot id".to_owned(),
        code: error.raw_os_error(),
        reason: "the live boot id could not be read".to_owned(),
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| SysError::Os {
        operation: "read kernel boot id".to_owned(),
        code: None,
        reason: "the live boot id was not UTF-8".to_owned(),
    })?;
    let id = text.trim_end_matches('\n');
    if !is_boot_id(id) {
        return Err(SysError::Os {
            operation: "read kernel boot id".to_owned(),
            code: None,
            reason: "the live boot id was malformed".to_owned(),
        });
    }
    Ok(id.to_owned())
}

/// `kernel.yama.ptrace_scope` as the file holds it: one digit, 0 to 3, and
/// a newline. Anything else, a missing file included, is an error.
#[cfg(target_os = "linux")]
fn parse_ptrace_scope(read: std::io::Result<Vec<u8>>) -> Result<u8, SysError> {
    let refused = |code: Option<i32>, reason: &str| SysError::Os {
        operation: format!("read {PTRACE_SCOPE_PATH}"),
        code,
        reason: reason.to_owned(),
    };
    let bytes = read.map_err(|error| {
        refused(
            error.raw_os_error(),
            "kernel.yama.ptrace_scope could not be read (a kernel without Yama has none)",
        )
    })?;
    ptrace_scope_digit(&bytes)
        .ok_or_else(|| refused(None, "kernel.yama.ptrace_scope is not 0 to 3"))
}

/// The one reading of `kernel.yama.ptrace_scope`'s text, shared by the broker
/// and `xudo doctor`: exactly `0` to `3`, with at most one trailing newline.
#[must_use]
pub fn ptrace_scope_digit(bytes: &[u8]) -> Option<u8> {
    match bytes.strip_suffix(b"\n").unwrap_or(bytes) {
        b"0" => Some(0),
        b"1" => Some(1),
        b"2" => Some(2),
        b"3" => Some(3),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
impl Syscalls for HostSyscalls {
    fn boot_id(&self) -> Result<String, SysError> {
        Err(SysError::unsupported(
            "kernel boot id on a non-Linux platform",
        ))
    }

    fn ptrace_scope(&self) -> Result<u8, SysError> {
        Err(SysError::unsupported(
            "kernel.yama.ptrace_scope on a non-Linux platform",
        ))
    }

    fn mark_cloexec_from(&self, _first: u32) -> Result<(), SysError> {
        Err(SysError::unsupported("close_range on a non-Linux platform"))
    }

    fn signal_mask(&self, _how: MaskHow, _set: SignalSet) -> Result<SignalSet, SysError> {
        Err(SysError::unsupported(
            "rt_sigprocmask on a non-Linux platform",
        ))
    }

    fn default_sigpipe(&self) -> Result<(), SysError> {
        Err(SysError::unsupported(
            "rt_sigaction on a non-Linux platform",
        ))
    }

    fn peer_pidfd(&self, _socket: BorrowedFd<'_>) -> Result<OwnedFd, SysError> {
        Err(SysError::unsupported(
            "SO_PEERPIDFD on a non-Linux platform",
        ))
    }

    fn peer_cred(&self, _socket: BorrowedFd<'_>) -> Result<PeerCred, SysError> {
        Err(SysError::unsupported("SO_PEERCRED on a non-Linux platform"))
    }

    fn pidfd_info(&self, _pidfd: BorrowedFd<'_>, _mask: u64) -> Result<PidfdInfo, SysError> {
        Err(SysError::unsupported(
            "PIDFD_GET_INFO on a non-Linux platform",
        ))
    }

    fn exec_fd(&self, _program: BorrowedFd<'_>, _argv: &[&CStr], _envp: &[&CStr]) -> SysError {
        SysError::unsupported("execveat on a non-Linux platform")
    }
}

/// One call a [`FakeSyscalls`] received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FakeCall {
    /// [`Syscalls::boot_id`].
    BootId,
    /// [`Syscalls::ptrace_scope`].
    PtraceScope,
    /// [`Syscalls::mark_cloexec_from`] with this lower bound.
    MarkCloexecFrom(u32),
    /// [`Syscalls::signal_mask`] with this change and set.
    SignalMask(MaskHow, SignalSet),
    /// [`Syscalls::default_sigpipe`].
    DefaultSigpipe,
    /// [`Syscalls::peer_pidfd`].
    PeerPidfd,
    /// [`Syscalls::peer_cred`].
    PeerCred,
    /// [`Syscalls::pidfd_info`] with this mask.
    PidfdInfo(u64),
    /// [`Syscalls::exec_fd`].
    Exec {
        /// The `(st_dev, st_ino)` of the file the descriptor was open on, so a
        /// test can assert that the file executed is the file validated.
        program: Option<(u64, u64)>,
        /// The argument vector, `argv[0]` included.
        argv: Vec<CString>,
        /// The environment, as `KEY=value` strings.
        envp: Vec<CString>,
    },
}

/// A scripted kernel, for tests.
///
/// Unscripted, it answers like the oldest kernel the ladder knows: no
/// `close_range` (`ENOSYS`), no `SO_PEERPIDFD` (`ENOPROTOOPT`), no
/// `PIDFD_GET_INFO` (`ENOTTY`), and no peer credentials (`SO_PEERCRED`,
/// `ENOPROTOOPT`), each with the errno a real one would give, so a
/// test that forgets to script an answer takes the branch a real old kernel
/// would send it down. `exec_fd` never replaces anything; it records the call
/// and returns the scripted error.
#[derive(Debug)]
pub struct FakeSyscalls {
    calls: RefCell<Vec<FakeCall>>,
    cloexec: Result<(), SysError>,
    blocked: RefCell<SignalSet>,
    mask_error: Option<(MaskHow, SysError)>,
    sigpipe: Result<(), SysError>,
    boot_id: Result<String, SysError>,
    ptrace_scope: Result<u8, SysError>,
    peer: RefCell<Option<Result<OwnedFd, SysError>>>,
    cred: Result<PeerCred, SysError>,
    info: Result<PidfdInfo, SysError>,
    exec: SysError,
}

/// A fake's answer for a call the oldest kernel does not have.
fn missing(operation: &str, errno: rustix::io::Errno, reason: &str) -> SysError {
    SysError::Os {
        operation: operation.to_owned(),
        code: Some(errno.raw_os_error()),
        reason: format!("fake: {reason}"),
    }
}

impl FakeSyscalls {
    /// A fake with nothing scripted.
    pub fn new() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            blocked: RefCell::new(0),
            mask_error: None,
            sigpipe: Ok(()),
            boot_id: Err(SysError::unsupported("fake: no boot id scripted")),
            // A host as Ubuntu ships it: a process cannot attach to another
            // that is not its descendant.
            ptrace_scope: Ok(1),
            cloexec: Err(missing(
                "close_range",
                rustix::io::Errno::NOSYS,
                "no close_range scripted",
            )),
            peer: RefCell::new(None),
            cred: Err(missing(
                "getsockopt(SO_PEERCRED)",
                rustix::io::Errno::NOPROTOOPT,
                "no peer credentials scripted",
            )),
            info: Err(missing(
                "ioctl(PIDFD_GET_INFO)",
                rustix::io::Errno::NOTTY,
                "no pidfd info scripted",
            )),
            exec: SysError::unsupported("fake: exec recorded, nothing replaced"),
        }
    }

    /// Scripts [`Syscalls::boot_id`].
    #[must_use]
    pub fn with_boot_id(mut self, answer: Result<String, SysError>) -> Self {
        self.boot_id = answer;
        self
    }

    /// Scripts [`Syscalls::ptrace_scope`]. Unscripted, it answers 1.
    #[must_use]
    pub fn with_ptrace_scope(mut self, answer: Result<u8, SysError>) -> Self {
        self.ptrace_scope = answer;
        self
    }

    /// Scripts every [`Syscalls::mark_cloexec_from`] answer.
    #[must_use]
    pub fn with_cloexec(mut self, answer: Result<(), SysError>) -> Self {
        self.cloexec = answer;
        self
    }

    /// Makes every [`Syscalls::signal_mask`] call of kind `how` fail with
    /// `error`. Unscripted, the fake keeps a blocked set the way a thread does.
    #[must_use]
    pub fn with_mask_error(mut self, how: MaskHow, error: SysError) -> Self {
        self.mask_error = Some((how, error));
        self
    }

    /// Scripts every [`Syscalls::default_sigpipe`] answer. Unscripted, it
    /// succeeds, as the real call does on every kernel xudo runs on.
    #[must_use]
    pub fn with_sigpipe(mut self, answer: Result<(), SysError>) -> Self {
        self.sigpipe = answer;
        self
    }

    /// The blocked set the fake's thread has now.
    pub fn blocked(&self) -> SignalSet {
        *self.blocked.borrow()
    }

    /// Scripts the next [`Syscalls::peer_pidfd`] answer. It is handed out
    /// once, because a descriptor can only be owned once.
    #[must_use]
    pub fn with_peer(self, peer: Result<OwnedFd, SysError>) -> Self {
        self.peer.replace(Some(peer));
        self
    }

    /// Scripts every [`Syscalls::peer_cred`] answer. A record is passed through
    /// as scripted, a pid of 0 included, as the real call does.
    #[must_use]
    pub fn with_peer_cred(mut self, answer: Result<PeerCred, SysError>) -> Self {
        self.cred = answer;
        self
    }

    /// Scripts every [`Syscalls::pidfd_info`] answer. A record that is not an
    /// answer is refused exactly as [`HostSyscalls`] refuses one.
    #[must_use]
    pub fn with_info(mut self, info: Result<PidfdInfo, SysError>) -> Self {
        self.info = info;
        self
    }

    /// Scripts the error [`Syscalls::exec_fd`] returns.
    #[must_use]
    pub fn with_exec_error(mut self, error: SysError) -> Self {
        self.exec = error;
        self
    }

    /// Every call received so far, in order.
    pub fn calls(&self) -> Vec<FakeCall> {
        self.calls.borrow().clone()
    }

    fn record(&self, call: FakeCall) {
        self.calls.borrow_mut().push(call);
    }
}

impl Default for FakeSyscalls {
    fn default() -> Self {
        Self::new()
    }
}

/// The `(st_dev, st_ino)` of the file a descriptor is open on.
fn identity(fd: BorrowedFd<'_>) -> Option<(u64, u64)> {
    fd.try_clone_to_owned()
        .ok()
        .map(std::fs::File::from)
        .and_then(|file| file.metadata().ok())
        .map(|meta| (meta.dev(), meta.ino()))
}

impl Syscalls for FakeSyscalls {
    fn boot_id(&self) -> Result<String, SysError> {
        self.record(FakeCall::BootId);
        self.boot_id.clone().and_then(|id| {
            if is_boot_id(&id) {
                Ok(id)
            } else {
                Err(SysError::unsupported("fake: malformed boot id"))
            }
        })
    }

    fn ptrace_scope(&self) -> Result<u8, SysError> {
        self.record(FakeCall::PtraceScope);
        self.ptrace_scope.clone()
    }

    fn mark_cloexec_from(&self, first: u32) -> Result<(), SysError> {
        self.record(FakeCall::MarkCloexecFrom(first));
        self.cloexec.clone()
    }

    fn signal_mask(&self, how: MaskHow, set: SignalSet) -> Result<SignalSet, SysError> {
        self.record(FakeCall::SignalMask(how, set));
        if let Some((_, error)) = self
            .mask_error
            .as_ref()
            .filter(|(failing, _)| *failing == how)
        {
            return Err(error.clone());
        }
        let before = self.blocked();
        *self.blocked.borrow_mut() = match how {
            MaskHow::Block => before | set,
            MaskHow::Set => set,
        };
        Ok(before)
    }

    fn default_sigpipe(&self) -> Result<(), SysError> {
        self.record(FakeCall::DefaultSigpipe);
        self.sigpipe.clone()
    }

    fn peer_pidfd(&self, _socket: BorrowedFd<'_>) -> Result<OwnedFd, SysError> {
        self.record(FakeCall::PeerPidfd);
        self.peer.take().unwrap_or_else(|| {
            Err(missing(
                "getsockopt(SO_PEERPIDFD)",
                rustix::io::Errno::NOPROTOOPT,
                "no peer pidfd scripted, or it was already taken",
            ))
        })
    }

    fn peer_cred(&self, _socket: BorrowedFd<'_>) -> Result<PeerCred, SysError> {
        self.record(FakeCall::PeerCred);
        self.cred.clone()
    }

    fn pidfd_info(&self, _pidfd: BorrowedFd<'_>, mask: u64) -> Result<PidfdInfo, SysError> {
        self.record(FakeCall::PidfdInfo(mask));
        self.info.clone().and_then(answered)
    }

    fn exec_fd(&self, program: BorrowedFd<'_>, argv: &[&CStr], envp: &[&CStr]) -> SysError {
        self.record(FakeCall::Exec {
            program: identity(program),
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            envp: envp.iter().map(|s| (*s).to_owned()).collect(),
        });
        self.exec.clone()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use rustix::io::Errno;

    use super::*;

    const ROOT: Creds = Creds {
        ruid: 0,
        rgid: 0,
        euid: 0,
        egid: 0,
        suid: 0,
        sgid: 0,
        fsuid: 0,
        fsgid: 0,
    };

    const SOME_PROCESS: ProcessIds = ProcessIds {
        pid: 412,
        tgid: 412,
        ppid: 1,
    };

    #[cfg(target_os = "linux")]
    #[test]
    fn boot_id_read_errors_and_malformed_values_are_refused() {
        assert!(parse_boot_id(Err(std::io::Error::other("unreadable"))).is_err());
        assert!(parse_boot_id(Ok(vec![0xff])).is_err());
        assert!(parse_boot_id(Ok(b"not-a-boot-id\n".to_vec())).is_err());
        assert!(parse_boot_id(Ok(b"abcdef0x-2345-6789-abcd-ef0123456789\n".to_vec())).is_err());
        assert_eq!(
            parse_boot_id(Ok(b"abcdef01-2345-6789-abcd-ef0123456789\n".to_vec())).unwrap(),
            "abcdef01-2345-6789-abcd-ef0123456789"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_ptrace_scope_that_is_missing_or_not_a_digit_is_refused() {
        // No Yama: the file is not there.
        let missing = parse_ptrace_scope(Err(std::io::Error::from_raw_os_error(2))).unwrap_err();
        assert!(missing.to_string().contains("without Yama"), "{missing}");
        for bad in [
            &b""[..],
            b"\n",
            b"4\n",
            b"01\n",
            b"1\n\n",
            b"-1\n",
            b" 1\n",
            b"x",
        ] {
            assert!(parse_ptrace_scope(Ok(bad.to_vec())).is_err(), "{bad:?}");
        }
        for (text, scope) in [(&b"0\n"[..], 0), (b"1\n", 1), (b"2\n", 2), (b"3", 3)] {
            assert_eq!(parse_ptrace_scope(Ok(text.to_vec())).unwrap(), scope);
        }
    }

    #[test]
    fn ptrace_scope_text_is_one_digit_zero_to_three_and_an_optional_newline() {
        for (text, scope) in [(&b"0\n"[..], 0), (b"1", 1), (b"2\n", 2), (b"3", 3)] {
            assert_eq!(ptrace_scope_digit(text), Some(scope));
        }
        for bad in [
            &b""[..],
            b"\n",
            b"4",
            b"01",
            b"1\n\n",
            b" 1",
            b"1 ",
            b"1\r\n",
            b"\xff",
        ] {
            assert_eq!(ptrace_scope_digit(bad), None, "{bad:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_hosts_ptrace_scope_is_read_or_refused_never_guessed() {
        // Whatever this host says, the answer is the file's, or an error.
        assert_eq!(
            HostSyscalls.ptrace_scope().ok(),
            parse_ptrace_scope(std::fs::read(PTRACE_SCOPE_PATH)).ok()
        );
    }

    #[test]
    fn only_a_ptrace_scope_of_one_to_three_contains_a_harness() {
        for scope in 1..=3 {
            assert!(ptrace_contained(&Ok(scope)), "{scope}");
        }
        for scope in [0, 4, u8::MAX] {
            assert!(!ptrace_contained(&Ok(scope)), "{scope}");
        }
        assert!(!ptrace_contained(&Err(SysError::unsupported("no Yama"))));
        let fake = FakeSyscalls::new();
        assert_eq!(fake.ptrace_scope().unwrap(), 1);
        let fake = fake.with_ptrace_scope(Ok(0));
        assert_eq!(fake.ptrace_scope().unwrap(), 0);
        assert_eq!(
            fake.calls(),
            vec![FakeCall::PtraceScope, FakeCall::PtraceScope]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_uppercase_boot_id_is_refused_everywhere() {
        let uppercase = "ABCDEF01-2345-6789-ABCD-EF0123456789";
        assert!(!is_boot_id(uppercase));
        assert!(parse_boot_id(Ok(format!("{uppercase}\n").into_bytes())).is_err());
        assert!(
            FakeSyscalls::new()
                .with_boot_id(Ok(uppercase.to_owned()))
                .boot_id()
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_reads_the_live_boot_id_through_the_fixed_kernel_path() {
        let id = HostSyscalls.boot_id().unwrap();
        assert!(is_boot_id(&id));
    }

    #[test]
    fn the_fake_keeps_a_blocked_set_like_a_thread_and_fails_as_scripted() {
        let fake = FakeSyscalls::new();
        assert_eq!(fake.signal_mask(MaskHow::Block, HELD_SIGNALS), Ok(0));
        assert_eq!(fake.blocked(), HELD_SIGNALS);
        assert_eq!(fake.signal_mask(MaskHow::Block, 1), Ok(HELD_SIGNALS));
        assert_eq!(fake.signal_mask(MaskHow::Set, 0), Ok(HELD_SIGNALS | 1));
        assert_eq!(fake.blocked(), 0);
        let failing = FakeSyscalls::new()
            .with_mask_error(MaskHow::Set, SysError::unsupported("fake: no restore"));
        assert_eq!(failing.signal_mask(MaskHow::Block, 4), Ok(0));
        assert!(failing.signal_mask(MaskHow::Set, 0).is_err());
        assert_eq!(failing.blocked(), 4);
        assert_eq!(
            failing.calls(),
            vec![
                FakeCall::SignalMask(MaskHow::Block, 4),
                FakeCall::SignalMask(MaskHow::Set, 0)
            ]
        );
    }

    #[test]
    fn a_held_guard_puts_back_exactly_the_set_it_found() {
        let fake = FakeSyscalls::new();
        fake.signal_mask(MaskHow::Set, 1 << 30).unwrap();
        {
            let _held = HeldSignals::hold(&fake);
            assert_eq!(fake.blocked(), (1 << 30) | HELD_SIGNALS);
        }
        assert_eq!(fake.blocked(), 1 << 30);
        // Nothing held, nothing put back.
        let failing = FakeSyscalls::new()
            .with_mask_error(MaskHow::Block, SysError::unsupported("fake: no mask"));
        drop(HeldSignals::hold(&failing));
        assert_eq!(
            failing.calls(),
            [FakeCall::SignalMask(MaskHow::Block, HELD_SIGNALS)]
        );
        assert!(format!("{:?}", HeldSignals::hold(&fake)).contains("HeldSignals"));
    }

    /// The signal calls a fake received, in order, and where the exec fell.
    fn signal_story(fake: &FakeSyscalls) -> Vec<String> {
        fake.calls()
            .iter()
            .filter_map(|call| match call {
                FakeCall::SignalMask(how, set) => Some(format!("{how:?} {set:#x}")),
                FakeCall::DefaultSigpipe => Some("sigpipe".to_owned()),
                FakeCall::Exec { .. } => Some("exec".to_owned()),
                _ => None,
            })
            .collect()
    }

    /// A program for [`exec_granted`] to be handed: the fake never runs it.
    fn some_program() -> std::fs::File {
        std::fs::File::open(".").unwrap()
    }

    #[test]
    fn a_granted_program_gets_an_empty_mask_then_sigpipe_then_exec() {
        // Attack: the caller blocks SIGTERM (or anything) before `sudo`, which
        // hands that mask to the gate; given back, it would choose what a root
        // program can be told. The gate empties the mask, not restores it.
        let fake = FakeSyscalls::new().with_cloexec(Ok(()));
        let handed = (1 << (15 - 1)) | (1 << (17 - 1));
        fake.signal_mask(MaskHow::Set, handed).unwrap();
        fake.signal_mask(MaskHow::Block, HELD_SIGNALS).unwrap();
        // The gate's next step, which is no signal call and leaves the story
        // as it was.
        fake.mark_cloexec_from(3).unwrap();
        let program = some_program();
        let error = exec_granted(&fake, program.as_fd(), &[c"/usr/bin/id"], &[c"A=b"]);
        assert!(error.to_string().contains("exec recorded"), "{error}");
        let held = format!("Block {HELD_SIGNALS:#x}");
        assert_eq!(
            signal_story(&fake),
            [
                format!("Set {handed:#x}"),
                held.clone(),
                "Set 0x0".to_owned(),
                "sigpipe".to_owned(),
                "exec".to_owned(),
                held,
            ]
        );
        // The exec failed, so the held set is back, and the caller's extra
        // bits are not: they were the caller's, never the gate's to restore.
        assert_eq!(fake.blocked(), HELD_SIGNALS);
    }

    #[test]
    fn a_sigpipe_that_will_not_reset_runs_nothing_and_holds_again() {
        let fake =
            FakeSyscalls::new().with_sigpipe(Err(SysError::unsupported("fake: no sigaction")));
        fake.signal_mask(MaskHow::Block, HELD_SIGNALS).unwrap();
        let program = some_program();
        let error = exec_granted(&fake, program.as_fd(), &[c"/usr/bin/id"], &[]);
        assert!(error.to_string().contains("no sigaction"), "{error}");
        assert!(
            !fake
                .calls()
                .iter()
                .any(|call| matches!(call, FakeCall::Exec { .. })),
            "a program ran with SIGPIPE still ignored"
        );
        assert_eq!(fake.blocked(), HELD_SIGNALS);
        assert_eq!(
            signal_story(&fake).last().map(String::as_str),
            Some(format!("Block {HELD_SIGNALS:#x}").as_str())
        );
    }

    #[test]
    fn a_mask_that_will_not_clear_runs_nothing_and_resets_nothing() {
        let fake = FakeSyscalls::new()
            .with_mask_error(MaskHow::Set, SysError::unsupported("fake: no unmask"));
        fake.signal_mask(MaskHow::Block, HELD_SIGNALS).unwrap();
        let program = some_program();
        let error = exec_granted(&fake, program.as_fd(), &[c"/usr/bin/id"], &[]);
        assert!(error.to_string().contains("no unmask"), "{error}");
        let held = format!("Block {HELD_SIGNALS:#x}");
        assert_eq!(
            signal_story(&fake),
            [held.clone(), "Set 0x0".to_owned(), held]
        );
        assert_eq!(fake.blocked(), HELD_SIGNALS);
    }

    #[test]
    fn an_unscripted_fake_resets_sigpipe_and_a_scripted_one_refuses() {
        let fake = FakeSyscalls::new();
        assert_eq!(fake.default_sigpipe(), Ok(()));
        assert_eq!(fake.calls(), [FakeCall::DefaultSigpipe]);
        let failing = FakeSyscalls::new().with_sigpipe(Err(SysError::unsupported("fake: no")));
        assert!(failing.default_sigpipe().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn the_host_resets_sigpipe_to_its_default_in_a_child() {
        // The disposition is the process's, and this test binary writes to
        // pipes (to children's standard input): a SIGPIPE at its default would
        // end the suite instead of failing one write. So the reset is made in
        // a fresh child of this binary, which reports back by its status.
        const CHILD_MARKER: &str = "XUDO_SIGPIPE_TEST_CHILD";
        fn sigpipe_ignored() -> bool {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status
                .lines()
                .find(|line| line.starts_with("SigIgn:"))
                .unwrap();
            let set = u64::from_str_radix(line.trim_start_matches("SigIgn:").trim(), 16).unwrap();
            set & (1 << (13 - 1)) != 0
        }
        if std::env::var_os(CHILD_MARKER).is_some() {
            // Rust's runtime ignored it before `main`, as in the gate.
            assert!(sigpipe_ignored());
            HostSyscalls.default_sigpipe().unwrap();
            assert!(!sigpipe_ignored());
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "syscall::tests::the_host_resets_sigpipe_to_its_default_in_a_child",
            ])
            .env(CHILD_MARKER, "1")
            .status()
            .unwrap();
        assert!(status.success(), "sigpipe child failed: {status}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_host_blocks_and_restores_this_threads_signals() {
        // Each test runs on a thread of its own, and the mask is the thread's.
        let before = HostSyscalls
            .signal_mask(MaskHow::Block, HELD_SIGNALS)
            .unwrap();
        let held = HostSyscalls.signal_mask(MaskHow::Set, before).unwrap();
        assert_eq!(held & HELD_SIGNALS, HELD_SIGNALS);
    }

    #[test]
    fn fake_boot_id_is_scripted_through_the_syscall_seam() {
        let id = "abcdef01-2345-6789-abcd-ef0123456789".to_owned();
        let fake = FakeSyscalls::new().with_boot_id(Ok(id.clone()));
        assert_eq!(fake.boot_id(), Ok(id));
        assert_eq!(fake.calls(), vec![FakeCall::BootId]);
        assert!(
            FakeSyscalls::new()
                .with_boot_id(Ok("bad".to_owned()))
                .boot_id()
                .is_err()
        );
    }

    #[test]
    fn an_unscripted_fake_answers_like_the_oldest_kernel_with_its_errnos() {
        // Forgetting to script an answer must land a test on the branch a real
        // old kernel takes — and that is decided by the errno, so the fake
        // carries the real one.
        let fake = FakeSyscalls::default();
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(
            fake.mark_cloexec_from(3).unwrap_err().os_code(),
            Some(Errno::NOSYS.raw_os_error())
        );
        assert_eq!(
            fake.peer_pidfd(a.as_fd()).unwrap_err().os_code(),
            Some(Errno::NOPROTOOPT.raw_os_error())
        );
        assert_eq!(
            fake.peer_cred(a.as_fd()).unwrap_err().os_code(),
            Some(Errno::NOPROTOOPT.raw_os_error())
        );
        assert_eq!(
            fake.pidfd_info(a.as_fd(), PidfdInfo::ATTESTATION_MASK)
                .unwrap_err()
                .os_code(),
            Some(Errno::NOTTY.raw_os_error())
        );
        let err = fake.exec_fd(a.as_fd(), &[c"/usr/bin/true"], &[c"PATH=/usr/bin"]);
        assert!(err.to_string().contains("nothing replaced"), "{err}");
        assert_eq!(
            fake.calls(),
            vec![
                FakeCall::MarkCloexecFrom(3),
                FakeCall::PeerPidfd,
                FakeCall::PeerCred,
                FakeCall::PidfdInfo(PidfdInfo::ATTESTATION_MASK),
                FakeCall::Exec {
                    program: identity(a.as_fd()),
                    argv: vec![c"/usr/bin/true".to_owned()],
                    envp: vec![c"PATH=/usr/bin".to_owned()],
                },
            ]
        );
        assert!(format!("{fake:?}").contains("FakeSyscalls"));
    }

    #[test]
    fn a_fake_exec_records_which_file_was_executed() {
        // The gate's promise is that the file it validated is the file it
        // runs. A fake that dropped the descriptor could not hold a gate test
        // to that.
        let fake = FakeSyscalls::new();
        let validated = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).unwrap();
        let other = std::fs::File::open("/").unwrap();
        let _ = fake.exec_fd(validated.as_fd(), &[c"x"], &[]);
        let meta = validated.metadata().unwrap();
        let validated_identity = Some((meta.dev(), meta.ino()));
        assert_eq!(
            fake.calls(),
            vec![FakeCall::Exec {
                program: validated_identity,
                argv: vec![c"x".to_owned()],
                envp: Vec::new(),
            }]
        );
        assert_ne!(identity(other.as_fd()), validated_identity);
    }

    #[test]
    fn a_scripted_fake_hands_a_peer_out_once() {
        // A descriptor can be owned once. A second ask must fail rather than
        // quietly hand out something the test did not script.
        let (a, b) = UnixStream::pair().unwrap();
        let fake = FakeSyscalls::new().with_peer(Ok(OwnedFd::from(b)));
        assert!(fake.peer_pidfd(a.as_fd()).is_ok());
        let again = fake.peer_pidfd(a.as_fd()).unwrap_err();
        assert!(again.to_string().contains("already taken"), "{again}");
    }

    #[test]
    fn a_fake_reports_a_peer_pid_of_zero_as_zero_not_as_a_panic() {
        // The kernel reports pid 0 for a socket with no peer and for a peer
        // outside the caller's pid namespace. rustix decodes that into a
        // NonZeroI32, which is undefined behaviour; here it is a number.
        let (a, _b) = UnixStream::pair().unwrap();
        let nobody = PeerCred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let fake = FakeSyscalls::new().with_peer_cred(Ok(nobody));
        assert_eq!(fake.peer_cred(a.as_fd()), Ok(nobody));
        assert_eq!(
            fake.peer_cred(a.as_fd()),
            Ok(nobody),
            "scripted for every ask"
        );
        assert_eq!(fake.calls(), vec![FakeCall::PeerCred, FakeCall::PeerCred]);
    }

    #[test]
    fn a_fake_returns_a_scripted_peer_cred_error_unchanged() {
        let (a, _b) = UnixStream::pair().unwrap();
        let enotsock = SysError::os(
            "getsockopt(SO_PEERCRED)",
            &std::io::Error::from_raw_os_error(88),
        );
        let fake = FakeSyscalls::new().with_peer_cred(Err(enotsock.clone()));
        assert_eq!(fake.peer_cred(a.as_fd()), Err(enotsock));
    }

    #[test]
    fn a_scripted_fake_returns_what_it_was_given() {
        let (a, _b) = UnixStream::pair().unwrap();
        let info = PidfdInfo::empty().with_ids(SOME_PROCESS).with_creds(ROOT);
        let eacces = SysError::os("execveat", &std::io::Error::from_raw_os_error(13));
        let fake = FakeSyscalls::new()
            .with_cloexec(Ok(()))
            .with_info(Ok(info))
            .with_exec_error(eacces.clone());
        assert_eq!(fake.mark_cloexec_from(3), Ok(()));
        assert_eq!(fake.pidfd_info(a.as_fd(), 0), Ok(info));
        assert_eq!(fake.exec_fd(a.as_fd(), &[], &[]), eacces);
    }

    #[test]
    fn a_record_no_kernel_answered_is_refused_by_the_fake_and_the_host_alike() {
        // Scripted or real, a record without the process ids is a call that
        // did not happen. Read as an answer, its zeroed credentials are root.
        let (a, _b) = UnixStream::pair().unwrap();
        for unanswered in [PidfdInfo::empty(), PidfdInfo::empty().with_creds(ROOT)] {
            let fake = FakeSyscalls::new().with_info(Ok(unanswered));
            let err = fake
                .pidfd_info(a.as_fd(), PidfdInfo::ATTESTATION_MASK)
                .unwrap_err();
            assert_eq!(err.os_code(), None);
            assert!(err.to_string().contains("returned no process"), "{err}");
        }
        assert_eq!(
            answered(PidfdInfo::empty().with_ids(SOME_PROCESS))
                .unwrap()
                .pid(),
            Some(412)
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_host_refuses_every_call_off_linux() {
        // Nothing privileged may happen on a development host, so every call
        // is the fail-closed answer, whatever descriptor it is handed.
        let (a, _b) = UnixStream::pair().unwrap();
        let host = HostSyscalls;
        let refusals = [
            host.boot_id().unwrap_err(),
            host.ptrace_scope().unwrap_err(),
            host.mark_cloexec_from(3).unwrap_err(),
            host.signal_mask(MaskHow::Block, HELD_SIGNALS).unwrap_err(),
            host.default_sigpipe().unwrap_err(),
            host.peer_pidfd(a.as_fd()).unwrap_err(),
            host.peer_cred(a.as_fd()).unwrap_err(),
            host.pidfd_info(a.as_fd(), PidfdInfo::ATTESTATION_MASK)
                .unwrap_err(),
            host.exec_fd(a.as_fd(), &[c"/bin/true"], &[]),
        ];
        for err in &refusals {
            assert!(err.to_string().contains("not supported"), "{err}");
        }
        assert!(format!("{host:?}").contains("HostSyscalls"));
    }

    /// The real kernel. Written without a branch on what the kernel supports:
    /// what each kernel should do is computed from the attestation ladder and
    /// compared, so the same test passes on 6.12 and on 6.17 and a ladder that
    /// disagrees with the kernel fails it.
    #[cfg(target_os = "linux")]
    mod linux {
        #![allow(clippy::disallowed_methods)]

        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::PathBuf;
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;

        use rustix::fs::{CWD, Mode, OFlags, open, openat};
        use rustix::io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd};
        use rustix::net::sockopt::{Timeout, set_socket_timeout};

        use super::super::*;
        use crate::kernel::{Attestation, KernelSupport};

        fn running_kernel() -> KernelSupport {
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
            KernelSupport::parse(release.trim())
        }

        #[test]
        fn these_tests_run_on_a_kernel_with_so_peerpidfd() {
            // Every test here that needs a peer pidfd unwraps one, so on a
            // kernel older than 6.5 they would fail with ENOPROTOOPT rather
            // than say why. This says why. What such a kernel answers is
            // pinned by the ladder's own tests, in kernel.rs.
            assert!(
                running_kernel().attestation >= Attestation::PeerPidfd,
                "the Linux tests need SO_PEERPIDFD, Linux 6.5 or later"
            );
        }

        fn cloexec(fd: impl AsFd) -> bool {
            fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC)
        }

        /// A fresh directory under the workspace `target/`, never `/tmp`.
        fn scratch(name: &str) -> PathBuf {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/test-tmp")
                .join(format!("sc-{name}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        /// A listener, and a separate process connected to it that holds the
        /// connection open until its stdin closes.
        ///
        /// A real second process, because a socketpair records its creator as
        /// the peer of both ends: every socketpair test can only ever expect
        /// the test process itself, and so cannot tell a pidfd for the peer
        /// from a pidfd for anything else.
        fn connected_peer(name: &str) -> (Child, UnixStream) {
            let path = scratch(name).join("peer.sock");
            let listener = UnixListener::bind(&path).unwrap();
            // A connector that fails must fail the test, not hang it.
            set_socket_timeout(&listener, Timeout::Recv, Some(Duration::from_secs(20))).unwrap();
            let child = Command::new("/usr/bin/perl")
                .args([
                    "-MSocket",
                    "-e",
                    "socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die \"socket: $!\"; \
                     connect($s, pack_sockaddr_un($ARGV[0])) or die \"connect: $!\"; \
                     sysread(STDIN, my $b, 1); exit 0;",
                ])
                .arg(&path)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            (child, stream)
        }

        #[test]
        fn marking_from_a_floor_reaches_every_descriptor_above_it_and_none_below() {
            // Opened without O_CLOEXEC on purpose: std sets it on everything,
            // which would make this test pass with the call deleted.
            let plain = || open("/proc/self/status", OFlags::RDONLY, Mode::empty()).unwrap();
            let mut fds = [plain(), plain(), plain()];
            fds.sort_by_key(AsRawFd::as_raw_fd);
            let [below, floor, above] = fds;
            // Far above the rest, so a bound that stops short of ~0 is caught.
            let high = fcntl_dupfd_cloexec(&below, 1000).unwrap();
            fcntl_setfd(&high, FdFlags::empty()).unwrap();
            assert!(![&below, &floor, &above, &high].into_iter().any(cloexec));

            let first = u32::try_from(floor.as_raw_fd()).unwrap();
            HostSyscalls.mark_cloexec_from(first).unwrap();

            assert!(
                !cloexec(&below),
                "a descriptor below the floor must be left alone"
            );
            assert!([&floor, &above, &high].into_iter().all(cloexec));
        }

        #[test]
        fn the_peer_pidfd_of_a_socketpair_names_this_process() {
            let (a, _b) = UnixStream::pair().unwrap();
            let pidfd = HostSyscalls.peer_pidfd(a.as_fd()).unwrap();
            let fdinfo =
                std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
                    .unwrap();
            let expected = format!("Pid:\t{}\n", std::process::id());
            assert!(fdinfo.contains(&expected), "{fdinfo}");
            assert!(cloexec(&pidfd), "a pidfd must never leak into a command");
        }

        #[test]
        fn the_pidfd_names_the_connecting_process_not_this_one() {
            let (mut child, stream) = connected_peer("peer-alive");
            let pidfd = HostSyscalls.peer_pidfd(stream.as_fd()).unwrap();
            let fdinfo =
                std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
                    .unwrap();
            assert!(
                fdinfo.contains(&format!("Pid:\t{}\n", child.id())),
                "{fdinfo}"
            );
            assert!(!fdinfo.contains(&format!("Pid:\t{}\n", std::process::id())));
            assert!(cloexec(&pidfd), "a pidfd must never leak into a command");

            // Where the kernel answers PIDFD_GET_INFO, it names the same
            // process, and this one as its parent.
            let expect_answer = running_kernel().attestation == Attestation::PeerPidfdInfo;
            let answer = HostSyscalls.pidfd_info(pidfd.as_fd(), PidfdInfo::ATTESTATION_MASK);
            assert_eq!(
                answer.as_ref().ok().and_then(PidfdInfo::ids),
                expect_answer.then_some(ProcessIds {
                    pid: child.id(),
                    tgid: child.id(),
                    ppid: std::process::id(),
                }),
                "{answer:?}"
            );

            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }

        #[test]
        fn a_peer_that_exited_is_refused_or_reported_stale_by_kernel_version() {
            // Until 6.16 the kernel refuses a pidfd for a reaped peer with
            // EINVAL; from 6.16 it hands one out for a process that no longer
            // exists, and PIDFD_GET_INFO on it answers ESRCH. The broker must
            // deny on both, so both are pinned here.
            let (mut child, stream) = connected_peer("peer-exited");
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());

            let stale = running_kernel().version.at_least(6, 16);
            let pidfd = HostSyscalls.peer_pidfd(stream.as_fd());
            assert_eq!(pidfd.is_ok(), stale, "{pidfd:?}");
            assert_eq!(
                pidfd.as_ref().err().and_then(SysError::os_code),
                (!stale).then_some(Errno::INVAL.raw_os_error())
            );
            let info = pidfd
                .as_ref()
                .ok()
                .map(|fd| HostSyscalls.pidfd_info(fd.as_fd(), PidfdInfo::ATTESTATION_MASK));
            assert_eq!(
                info.and_then(Result::err)
                    .as_ref()
                    .and_then(SysError::os_code),
                stale.then_some(Errno::SRCH.raw_os_error())
            );
        }

        #[test]
        fn a_socketpair_reports_this_process_as_its_own_peer_cred() {
            let (a, b) = UnixStream::pair().unwrap();
            let expected = PeerCred {
                pid: i32::try_from(std::process::id()).unwrap(),
                uid: status_ids("Uid:")[1],
                gid: status_ids("Gid:")[1],
            };
            assert_eq!(HostSyscalls.peer_cred(a.as_fd()), Ok(expected));
            assert_eq!(HostSyscalls.peer_cred(b.as_fd()), Ok(expected));
        }

        #[test]
        fn a_peer_cred_names_the_connecting_process_not_this_one() {
            let (mut child, stream) = connected_peer("peer-cred");
            let cred = HostSyscalls.peer_cred(stream.as_fd()).unwrap();
            assert_eq!(cred.pid, i32::try_from(child.id()).unwrap());
            assert_ne!(cred.pid, i32::try_from(std::process::id()).unwrap());
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }

        #[test]
        fn a_peer_cred_is_refused_on_something_that_is_not_a_socket() {
            let file = std::fs::File::open("/proc/self/status").unwrap();
            let err = HostSyscalls.peer_cred(file.as_fd()).unwrap_err();
            assert_eq!(err.os_code(), Some(Errno::NOTSOCK.raw_os_error()));
        }

        #[test]
        fn a_peer_cred_pid_of_zero_is_reported_as_zero_never_a_panic() {
            // A datagram socket keeps no connection credentials, so the kernel
            // answers success with pid 0 and uid and gid -1. rustix decodes
            // that pid into a NonZeroI32 with assume_init, which is undefined
            // behaviour; here it is a record, and it names no one.
            let dir = scratch("peer-cred-dgram");
            let server = std::os::unix::net::UnixDatagram::bind(dir.join("s.sock")).unwrap();
            let client = std::os::unix::net::UnixDatagram::unbound().unwrap();
            client.connect(dir.join("s.sock")).unwrap();
            let expected = PeerCred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            assert_eq!(HostSyscalls.peer_cred(client.as_fd()), Ok(expected));
            assert_eq!(HostSyscalls.peer_cred(server.as_fd()), Ok(expected));
        }

        #[test]
        fn a_peer_cred_is_refused_on_a_directory_and_on_a_device() {
            for path in ["/", "/dev/null"] {
                let file = std::fs::File::open(path).unwrap();
                let err = HostSyscalls.peer_cred(file.as_fd()).unwrap_err();
                assert_eq!(err.os_code(), Some(Errno::NOTSOCK.raw_os_error()), "{path}");
            }
        }

        #[test]
        fn a_peer_pidfd_is_refused_on_something_that_is_not_a_socket() {
            let file = std::fs::File::open("/proc/self/status").unwrap();
            let err = HostSyscalls.peer_pidfd(file.as_fd()).unwrap_err();
            assert_eq!(err.os_code(), Some(Errno::NOTSOCK.raw_os_error()));
        }

        /// The ids `/proc/self/status` lists after `key`: real, effective,
        /// saved, filesystem.
        fn status_ids(key: &str) -> Vec<u32> {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            status
                .lines()
                .find(|line| line.starts_with(key))
                .unwrap()
                .split_whitespace()
                .skip(1)
                .map(|id| id.parse().unwrap())
                .collect()
        }

        /// The inode of this process's cgroup directory, which is the id the
        /// kernel reports for it.
        fn own_cgroup_inode() -> Option<u64> {
            let cgroups = std::fs::read_to_string("/proc/self/cgroup").unwrap();
            cgroups
                .lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(|path| PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/')))
                .and_then(|dir| std::fs::metadata(dir).ok())
                .as_ref()
                .map(MetadataExt::ino)
        }

        #[test]
        fn pidfd_info_answers_exactly_when_the_ladder_says_it_should() {
            let kernel = running_kernel();
            let expect_answer = kernel.attestation == Attestation::PeerPidfdInfo;
            // Which errno a kernel without the call gives depends on whether
            // it has the 6.11 pidfd ioctl handler. Indexed, not branched, so
            // every kernel covers the same lines.
            let missing = [Errno::NOTTY, Errno::INVAL][usize::from(kernel.version.at_least(6, 11))]
                .raw_os_error();
            let (a, _b) = UnixStream::pair().unwrap();
            let pidfd = HostSyscalls.peer_pidfd(a.as_fd()).unwrap();
            let answer = HostSyscalls.pidfd_info(pidfd.as_fd(), PidfdInfo::ATTESTATION_MASK);

            assert_eq!(answer.is_ok(), expect_answer, "{answer:?}");
            assert_eq!(
                answer.as_ref().err().map(SysError::os_code),
                (!expect_answer).then_some(Some(missing)),
            );

            // Every field the record reports, checked against what this
            // process can see of itself, so a field declared out of order is
            // caught on the first kernel that answers.
            let me = std::process::id();
            assert_eq!(
                answer.as_ref().ok().and_then(PidfdInfo::ids),
                expect_answer.then_some(ProcessIds {
                    pid: me,
                    tgid: me,
                    ppid: std::os::unix::process::parent_id(),
                }),
            );
            let (uid, gid) = (status_ids("Uid:"), status_ids("Gid:"));
            assert_eq!(
                answer.as_ref().ok().and_then(PidfdInfo::creds),
                expect_answer.then_some(Creds {
                    ruid: uid[0],
                    euid: uid[1],
                    suid: uid[2],
                    fsuid: uid[3],
                    rgid: gid[0],
                    egid: gid[1],
                    sgid: gid[2],
                    fsgid: gid[3],
                }),
            );
            assert_eq!(
                answer.as_ref().ok().and_then(PidfdInfo::cgroup_id),
                expect_answer.then_some(own_cgroup_inode()).flatten(),
            );
        }

        #[test]
        fn pidfd_info_is_refused_on_something_that_is_not_a_pidfd() {
            let file = std::fs::File::open("/proc/self/status").unwrap();
            let err = HostSyscalls
                .pidfd_info(file.as_fd(), PidfdInfo::ATTESTATION_MASK)
                .unwrap_err();
            assert_eq!(err.os_code(), Some(Errno::NOTTY.raw_os_error()));
        }

        #[test]
        fn a_namespace_descriptor_never_reaches_the_ioctl_it_shares_a_number_with() {
            // From 6.12 this request number is also NS_MNT_GET_NEXT to a mount
            // namespace descriptor, which answers success with a mask that is
            // not pidfd_info's, and with CAP_SYS_ADMIN hands back a new
            // descriptor. Refused before the call, the same way on every
            // kernel and for every caller.
            let ns = std::fs::File::open("/proc/self/ns/mnt").unwrap();
            let err = HostSyscalls
                .pidfd_info(ns.as_fd(), PidfdInfo::ATTESTATION_MASK)
                .unwrap_err();
            assert_eq!(err.os_code(), Some(Errno::NOTTY.raw_os_error()));
            assert!(err.to_string().contains("not on pidfs"), "{err}");
        }

        #[test]
        fn exec_runs_the_descriptor_it_is_handed_not_the_working_directory() {
            // ENOEXEC can only come from the file behind this descriptor: a
            // regular file, executable by mode, on a filesystem that permits
            // exec, whose bytes are no format the kernel loads. Executing the
            // working directory instead would fail with EACCES, and that is
            // the answer this test exists to refuse.
            //
            // The kernel checks for open writers before it looks at the file's
            // format. Another test in this process can fork while the write
            // below has the file open, and the child holds a copy of that
            // descriptor until it execs, so the answer is ETXTBSY instead:
            // seen once under `just linux-test`, on 6.12, the same race the
            // script test below records. ETXTBSY says nothing about which
            // file was meant, and EACCES still fails, so accepting it keeps
            // the discrimination and drops the flake.
            let path = scratch("exec-not-a-program").join("not-a-program");
            std::fs::write(&path, b"plain text, no interpreter line\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            let err = HostSyscalls.exec_fd(file.as_fd(), &[c"not-a-program"], &[]);
            let from_the_file = [Errno::NOEXEC, Errno::TXTBSY].map(|e| Some(e.raw_os_error()));
            assert!(from_the_file.contains(&err.os_code()), "{err}");
        }

        #[test]
        fn a_script_cannot_be_exec_d_through_a_close_on_exec_descriptor() {
            // The interpreter would be handed the script as /dev/fd/N, a path
            // that is gone once the close-on-exec descriptor closes, so the
            // kernel refuses with ENOENT rather than let anything reopen the
            // script by name. If it ever ran, the exit status would fail the
            // suite instead of passing it silently.
            //
            // The kernel checks for open writers before it looks at the
            // interpreter line. Another test in this process can hold a write
            // descriptor open across a fork at the moment this exec runs, and
            // then the answer is ETXTBSY instead: seen once on a CI runner,
            // never locally. Both refuse the script before anything runs, so
            // both are the property under test.
            let path = scratch("exec-script").join("script");
            std::fs::write(&path, b"#!/bin/sh\nexit 97\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            assert!(cloexec(&file));
            let err = HostSyscalls.exec_fd(file.as_fd(), &[c"script"], &[]);
            let refused = [Errno::NOENT, Errno::TXTBSY].map(|e| Some(e.raw_os_error()));
            assert!(refused.contains(&err.os_code()), "{err}");
        }

        #[test]
        fn exec_of_a_directory_descriptor_fails_and_returns() {
            // EACCES for root too: no execute bit is ever honoured on a
            // directory.
            let dir = openat(
                CWD,
                "/",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let err = HostSyscalls.exec_fd(dir.as_fd(), &[c"/"], &[]);
            assert_eq!(err.os_code(), Some(Errno::ACCESS.raw_os_error()));
        }

        #[test]
        fn exec_refuses_a_file_on_a_noexec_mount() {
            // /proc is mounted noexec, which the kernel checks before it looks
            // at the file's mode, so this holds for root as well.
            let file = std::fs::File::open("/proc/self/status").unwrap();
            let err = HostSyscalls.exec_fd(file.as_fd(), &[c"status"], &[c"A=b"]);
            assert_eq!(err.os_code(), Some(Errno::ACCESS.raw_os_error()));
            assert!(format!("{HostSyscalls:?}").contains("HostSyscalls"));
        }
    }
}
