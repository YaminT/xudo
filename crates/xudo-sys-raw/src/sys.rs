//! The only `unsafe` code in the workspace.
//!
//! Six system calls, each because rustix 1.1 cannot make it safely:
//!
//! | Call | Why it is here |
//! |---|---|
//! | `close_range(first, ~0, CLOSE_RANGE_CLOEXEC)` | not wrapped by rustix |
//! | `rt_sigprocmask` | rustix wraps it only as an `unsafe` runtime call, and neither std nor any other crate in the tree has a safe one |
//! | `getsockopt(SO_PEERPIDFD)` | not wrapped by rustix |
//! | `getsockopt(SO_PEERCRED)` | rustix decodes pid 0 into a `NonZeroI32`: undefined behaviour |
//! | `ioctl(PIDFD_GET_INFO)` | not wrapped by rustix |
//! | `execveat(fd, "", AT_EMPTY_PATH)` | rustix wraps it, but as `unsafe` |
//!
//! The first five are the ones the broker and the gate were known to need.
//! `rt_sigprocmask` came with the red-team finding that `sudo` relays a
//! caller's `SIGTSTP` to the gate: a gate stopped while it holds the audit log's
//! lock stops every other writer, so the gate and the audit writer hold the
//! catchable signals, and the gate lets them go again just before `execveat`. Two more are
//! foreseeable and deliberately not here yet: `fork`, if the gate is built to
//! outlive the command it runs rather than to exec in place, and a per-
//! descriptor `fcntl` fallback for kernels before 5.11, if the gate is to run
//! there. Both are decided with the gate (M2b step 4); either one is a change to
//! the budget below, reviewed as such.
//!
//! **Budget: 7 `unsafe` blocks.** One per call, plus one to take ownership of
//! the descriptor `SO_PEERPIDFD` returns. Each block holds exactly one unsafe
//! operation (`clippy::multiple_unsafe_ops_per_block`) and a `SAFETY` comment
//! (`clippy::undocumented_unsafe_blocks`). There is no `unsafe fn` and no
//! `unsafe impl`. `tests/unsafe_budget.rs` reads the number from this paragraph
//! and counts the blocks as tokens, so raising it means editing this sentence in
//! a reviewed change.
//!
//! Nothing here interprets a result. Each function returns the kernel's answer
//! or an [`OsError`], and every decision about what an answer means lives in
//! `xudo-sys`, behind a trait with a fake.

#![allow(unsafe_code)]

use std::ffi::CStr;
use std::io;
use std::mem::offset_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use libc::{c_char, c_int, c_long, c_uint};

use crate::{MaskHow, OsError, PeerCred, PidfdInfo, SignalSet};

// The ioctl number encodes the size of the struct it writes, and the kernel
// writes each field at its own offset. A `PidfdInfo` that differed from the
// kernel's struct in either would hand the broker one credential in another's
// place, so both are asserted against the headers.
const _: () = assert!(size_of::<PidfdInfo>() == size_of::<libc::pidfd_info>());
const _: () = assert!(size_of::<PidfdInfo>() == 64);
const _: () = {
    assert!(offset_of!(PidfdInfo, mask) == offset_of!(libc::pidfd_info, mask));
    assert!(offset_of!(PidfdInfo, cgroupid) == offset_of!(libc::pidfd_info, cgroupid));
    assert!(offset_of!(PidfdInfo, pid) == offset_of!(libc::pidfd_info, pid));
    assert!(offset_of!(PidfdInfo, tgid) == offset_of!(libc::pidfd_info, tgid));
    assert!(offset_of!(PidfdInfo, ppid) == offset_of!(libc::pidfd_info, ppid));
    assert!(offset_of!(PidfdInfo, ruid) == offset_of!(libc::pidfd_info, ruid));
    assert!(offset_of!(PidfdInfo, rgid) == offset_of!(libc::pidfd_info, rgid));
    assert!(offset_of!(PidfdInfo, euid) == offset_of!(libc::pidfd_info, euid));
    assert!(offset_of!(PidfdInfo, egid) == offset_of!(libc::pidfd_info, egid));
    assert!(offset_of!(PidfdInfo, suid) == offset_of!(libc::pidfd_info, suid));
    assert!(offset_of!(PidfdInfo, sgid) == offset_of!(libc::pidfd_info, sgid));
    assert!(offset_of!(PidfdInfo, fsuid) == offset_of!(libc::pidfd_info, fsuid));
    assert!(offset_of!(PidfdInfo, fsgid) == offset_of!(libc::pidfd_info, fsgid));
    assert!(offset_of!(PidfdInfo, _exit_code) == offset_of!(libc::pidfd_info, exit_code));
};

// `SO_PEERCRED` fills a `struct ucred`; the kernel writes each field at its own
// offset and the length is passed as the struct's size, so a `PeerCred` that
// differed in either would hand the broker one id in another's place.
const _: () = {
    assert!(size_of::<PeerCred>() == size_of::<libc::ucred>());
    assert!(size_of::<PeerCred>() == 12);
    assert!(offset_of!(PeerCred, pid) == offset_of!(libc::ucred, pid));
    assert!(offset_of!(PeerCred, uid) == offset_of!(libc::ucred, uid));
    assert!(offset_of!(PeerCred, gid) == offset_of!(libc::ucred, gid));
};

// The SO_PEERPIDFD option is an `int`; its length is passed as a literal.
const C_INT_LEN: libc::socklen_t = 4;
const _: () = assert!(size_of::<c_int>() == 4);

// The length of the `struct ucred` `SO_PEERCRED` writes.
const CRED_LEN: libc::socklen_t = 12;

/// Turns a raw return value into a result, reading `errno` immediately.
fn check(operation: &'static str, rc: c_long) -> Result<(), OsError> {
    if rc == -1 {
        Err(OsError {
            operation,
            error: io::Error::last_os_error(),
        })
    } else {
        Ok(())
    }
}

/// `close_range(first, ~0, CLOSE_RANGE_CLOEXEC)`.
///
/// # Errors
///
/// The kernel's errno: `EINVAL` before Linux 5.11, `ENOSYS` before 5.9.
pub fn mark_cloexec_from(first: u32) -> Result<(), OsError> {
    // SAFETY: three integer arguments, no pointers. CLOSE_RANGE_CLOEXEC closes
    // nothing: it sets a flag the kernel acts on at the next exec, so no
    // descriptor an `OwnedFd` in this process holds changes meaning.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            c_long::from(first),
            c_long::from(c_uint::MAX),
            c_long::from(libc::CLOSE_RANGE_CLOEXEC),
        )
    };
    check("close_range", rc)
}

/// The bytes of the kernel's own `sigset_t` on every 64-bit Linux: the size
/// `rt_sigprocmask` takes, which is not glibc's 128-byte `sigset_t`.
const KERNEL_SIGSET_BYTES: c_long = 8;
const _: () = assert!(size_of::<SignalSet>() == 8);

/// `rt_sigprocmask(how, set, old)` on the calling thread, with the kernel's
/// 64-bit set. Returns the blocked set as it was before. The kernel never
/// blocks `SIGKILL` or `SIGSTOP`, whatever the set says.
///
/// # Errors
///
/// The kernel's errno. With these arguments there is none to expect.
pub fn signal_mask(how: MaskHow, set: SignalSet) -> Result<SignalSet, OsError> {
    let how = match how {
        MaskHow::Block => libc::SIG_BLOCK,
        MaskHow::Set => libc::SIG_SETMASK,
    };
    let mut old: SignalSet = 0;
    // SAFETY: `set` and `old` are live locals of exactly the eight bytes the
    // size argument states, which is the kernel's `sigset_t` on 64-bit Linux.
    // The kernel reads `set` and writes only `old`; changing the mask changes
    // no memory this process owns.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            c_long::from(how),
            &raw const set,
            &raw mut old,
            KERNEL_SIGSET_BYTES,
        )
    };
    check("rt_sigprocmask", rc).and(Ok(old))
}

/// `getsockopt(socket, SOL_SOCKET, SO_PEERPIDFD)`.
///
/// # Errors
///
/// The kernel's errno, or an error with no errno if the kernel reported
/// success without writing a descriptor.
pub fn peer_pidfd(socket: BorrowedFd<'_>) -> Result<OwnedFd, OsError> {
    let operation = "getsockopt(SO_PEERPIDFD)";
    let mut pidfd: c_int = -1;
    let mut len = C_INT_LEN;
    // SAFETY: `pidfd` and `len` are live locals for the whole call, `len`
    // states the size of `pidfd` exactly, and `socket` is a borrowed, open
    // descriptor. The kernel writes at most `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut pidfd).cast(),
            &raw mut len,
        )
    };
    check(operation, c_long::from(rc))?;
    // A success that wrote nothing — a syscall filter returning 0 without
    // running the call — would leave `-1` behind, and adopting `-1` panics.
    // Checked without an early return, because no real kernel takes it, and a
    // return no test can reach is a region no test can cover.
    let written = pidfd >= 0 && len == C_INT_LEN;
    let unwritten = OsError {
        operation,
        error: io::Error::new(
            io::ErrorKind::InvalidData,
            "the kernel reported success without writing a descriptor",
        ),
    };
    written.then_some(pidfd).ok_or(unwritten).map(|fd| {
        // SAFETY: the kernel installed a new descriptor in this process's
        // table and returned its number, which was just checked to be one.
        // Nothing else owns it, so taking ownership here is the only ownership
        // there is.
        unsafe { OwnedFd::from_raw_fd(fd) }
    })
}

/// `getsockopt(socket, SOL_SOCKET, SO_PEERCRED)`.
///
/// Returns what the kernel wrote, as plain integers: a pid of 0 is a value here,
/// not a panic. Whether it is an identity is the caller's to decide.
///
/// # Errors
///
/// The kernel's errno, or an error with no errno if the kernel reported
/// success without writing the record.
pub fn peer_cred(socket: BorrowedFd<'_>) -> Result<PeerCred, OsError> {
    let operation = "getsockopt(SO_PEERCRED)";
    // Started as a record the kernel never reports: it never writes a negative
    // pid, so a success that wrote nothing is told from an answer instead of
    // reading as root. (A datagram socket reports pid 0 with uid and gid
    // `u32::MAX`, which differs in the pid.)
    let unwritten = PeerCred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut cred = unwritten;
    let mut len = CRED_LEN;
    // SAFETY: `cred` and `len` are live locals for the whole call, `len` states
    // the size of `cred` exactly (asserted against `libc::ucred` above), and
    // `socket` is a borrowed, open descriptor. The kernel writes at most `len`
    // bytes, and every bit pattern is a valid `PeerCred`: plain integers.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    check(operation, c_long::from(rc))?;
    // Checked without an early return, for the reason `peer_pidfd` gives: no
    // real kernel takes it, and a return no test can reach is a region no test
    // can cover.
    let written = len == CRED_LEN && cred != unwritten;
    let refusal = OsError {
        operation,
        error: io::Error::new(
            io::ErrorKind::InvalidData,
            "the kernel reported success without writing the credentials",
        ),
    };
    written.then_some(cred).ok_or(refusal)
}

/// `ioctl(pidfd, PIDFD_GET_INFO)`.
///
/// Branch-free after the call on purpose: the success path needs Linux 6.13,
/// and the coverage gate must not depend on which kernel the CI runner has.
/// Whether the record is an answer at all is the caller's to check, with
/// [`PidfdInfo::is_answer`].
///
/// # Errors
///
/// The kernel's errno.
pub fn pidfd_info(pidfd: BorrowedFd<'_>, mask: u64) -> Result<PidfdInfo, OsError> {
    let mut info = PidfdInfo::with_mask(mask);
    // SAFETY: `info` is a live `#[repr(C)]` struct of exactly the size and
    // layout the request number encodes (asserted at compile time above), so
    // the kernel's write stays inside it. Every bit pattern is a valid
    // `PidfdInfo`: the fields are plain integers.
    let rc = unsafe { libc::ioctl(pidfd.as_raw_fd(), libc::PIDFD_GET_INFO, &raw mut info) };
    check("ioctl(PIDFD_GET_INFO)", c_long::from(rc)).and(Ok(info))
}

/// `execveat(program, "", argv, envp, AT_EMPTY_PATH)`. Returns only on failure.
pub fn exec_fd(program: BorrowedFd<'_>, argv: &[&CStr], envp: &[&CStr]) -> OsError {
    let argv = null_terminated(argv);
    let envp = null_terminated(envp);
    // SAFETY: the path is a NUL-terminated literal, and `argv` and `envp` are
    // NULL-terminated arrays of pointers into `&CStr`s the caller keeps alive
    // for this whole call. On success the process image is replaced and none
    // of this memory is read again; on failure the call returns and nothing was
    // written.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            c_long::from(program.as_raw_fd()),
            c"".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            c_long::from(libc::AT_EMPTY_PATH),
        )
    };
    OsError {
        operation: "execveat",
        error: io::Error::last_os_error(),
    }
}

fn null_terminated(strings: &[&CStr]) -> Vec<*const c_char> {
    strings
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use crate::{
        HELD_SIGNALS, MaskHow, PIDFD_INFO_CGROUPID, PIDFD_INFO_CREDS, PIDFD_INFO_PID, SignalSet,
    };

    fn bit(signal: libc::c_int) -> SignalSet {
        1 << (signal - 1)
    }

    #[test]
    fn the_held_signals_are_the_kernels_numbers() {
        let named = [
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGUSR1,
            libc::SIGUSR2,
            libc::SIGPIPE,
            libc::SIGALRM,
            libc::SIGTERM,
            libc::SIGTSTP,
            libc::SIGTTIN,
            libc::SIGTTOU,
            libc::SIGXFSZ,
        ];
        assert_eq!(
            named.iter().fold(0, |set, signal| set | bit(*signal)),
            HELD_SIGNALS
        );
        // Never one that cannot be caught, nor one a fault raises.
        for signal in [libc::SIGKILL, libc::SIGSTOP, libc::SIGSEGV, libc::SIGBUS] {
            assert_eq!(HELD_SIGNALS & bit(signal), 0, "{signal}");
        }
    }

    /// The `SigBlk:` line of this thread's `status`, as the kernel shows it.
    fn blocked_in_proc() -> SignalSet {
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let line = status
            .lines()
            .find(|line| line.starts_with("SigBlk:"))
            .unwrap();
        SignalSet::from_str_radix(line.trim_start_matches("SigBlk:").trim(), 16).unwrap()
    }

    #[test]
    fn a_held_set_is_blocked_and_the_old_mask_comes_back() {
        // Each test runs on its own thread, and the mask is the thread's.
        let before = super::signal_mask(MaskHow::Block, HELD_SIGNALS).unwrap();
        assert_eq!(blocked_in_proc() & HELD_SIGNALS, HELD_SIGNALS);
        // Asking for KILL and STOP changes nothing: the kernel refuses to
        // block them, silently.
        let held = super::signal_mask(MaskHow::Block, bit(libc::SIGKILL) | bit(libc::SIGSTOP));
        assert_eq!(held.unwrap() & HELD_SIGNALS, HELD_SIGNALS);
        assert_eq!(
            blocked_in_proc() & (bit(libc::SIGKILL) | bit(libc::SIGSTOP)),
            0
        );
        let restored = super::signal_mask(MaskHow::Set, before).unwrap();
        assert_eq!(restored & HELD_SIGNALS, HELD_SIGNALS);
        assert_eq!(blocked_in_proc(), before);
    }

    #[test]
    fn the_mask_bits_are_the_kernels() {
        // Defined in safe code so a fake can use them on any platform, and
        // checked here against the headers on the platform that has them.
        assert_eq!(PIDFD_INFO_PID, u64::from(libc::PIDFD_INFO_PID));
        assert_eq!(PIDFD_INFO_CREDS, u64::from(libc::PIDFD_INFO_CREDS));
        assert_eq!(PIDFD_INFO_CGROUPID, u64::from(libc::PIDFD_INFO_CGROUPID));
    }
}
