//! The hash-chained log on disk: the trail's authority.
//!
//! # Where, and why not `/var/log`
//!
//! [`AUDIT_DIR`]`/`[`AUDIT_FILE_NAME`] — `/var/lib/xudo/audit.jsonl`, mode
//! `0600`, in the root directory that holds the broker's other state (`0700`
//! as packaged; the writer itself demands only what the walk demands, that no
//! group or other can write it). The mode keeps other users out of the file;
//! the same records also reach the journal, which `adm` and `systemd-journal`
//! can read. Not `/var/log/xudo`, which the design plan first named:
//!
//! * On Ubuntu `/var/log` is `root:syslog 0775`: rsyslog's package makes it
//!   group-writable. A directory beneath it fails the ancestor walk every
//!   privileged write target must pass, and rightly so — the `syslog` group can
//!   rename `/var/log/xudo` aside and put its own directory in its place.
//! * `/var/log` is where rotation truncates and renames, and where RAM-backed
//!   setups (log2ram) keep files that never reach a disk. A chain must survive
//!   the first, and `fdatasync` on a RAM disk persists nothing.
//! * The log a person reads is the journal. This file is evidence.
//!
//! # How a record is appended
//!
//! 1. The directory is opened by the descriptor walk from `/`
//!    ([`open_trusted`]): every component root's, none writable by group or
//!    world, none a link.
//! 2. The log is opened relative to that descriptor with
//!    `O_RDWR|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC` and mode `0600`. A link
//!    planted where the log should be — dangling or not — is refused, never
//!    written through and never used to create a file elsewhere.
//! 3. `fstat` on that descriptor: a regular file, owned by root, with no
//!    access for group or other, and exactly one name. A second name
//!    (`st_nlink > 1`) is a path to the log that skips the walk.
//! 4. An exclusive `flock`, waited for within a bound, so the broker's
//!    instances and the gate append one at a time. Past the bound: refuse.
//!    Once it is held, `fstat` again and `statat` the name without following
//!    it: the file locked must still have exactly one name, and the directory
//!    must still name it (same device and inode). In the seconds a writer can
//!    wait, the log can be moved aside — as the damaged-tail refusal tells an
//!    operator to do — or deleted, and a record appended then would land in a
//!    file that is no longer the chain, or in none. When it is not, the
//!    writer closes it and opens the log again, within the same bound.
//! 5. The last record is found from the end of the log
//!    ([`xudo_audit::continuation`]); the caller's record is built after it,
//!    checked to follow it and to pass the caller's own check, and refused if
//!    it is longer than [`xudo_audit::MAX_RECORD_BYTES`].
//! 6. One `write` of the whole line. A short count is a failure, so the
//!    cut-back below runs while this process is still alive: looping into a
//!    second `write` is how `RLIMIT_FSIZE` delivers `SIGXFSZ` and kills the
//!    writer before a torn tail can be repaired. That holds for
//!    `RLIMIT_FSIZE`. The writer holds the catchable signals from before it
//!    takes the lock until after it lets it go ([`crate::HeldSignals`]), so a
//!    relayed `SIGTERM`, `SIGHUP` or `SIGINT` cannot stop a `write` between
//!    pages, nor a `SIGTSTP` stop the writer while it holds the lock; only
//!    `SIGKILL` can, which also releases the lock. `EINTR` means that call wrote nothing, so it is tried once more;
//!    a second interrupt is a failure too.
//!    Then `fdatasync` — and, for a log's first record, `fsync` of the
//!    directory too, since `fdatasync` makes the data durable but not the name
//!    the file was just created under.
//! 7. The record goes to the trail's mirrors (journald), the lock still held.
//!
//! Any failure from the write on — the write itself, `fdatasync`, the
//! directory `fsync`, a mirror — cuts the log back to where it ended and syncs
//! the cut, before the lock is released. So the next writer never finds a torn
//! tail from a full disk, and never chains onto a record nobody holds a
//! receipt for: not one whose `fdatasync` failed (on Linux that error is
//! reported once, so its own `fdatasync` could succeed while the earlier page
//! never reached the disk), and not a first record whose directory entry may
//! not survive a crash (the cut leaves the log without a record, so the next
//! writer syncs the directory itself). If the cut fails too, the error says
//! the log may now be damaged and that recovery is to move the log aside. The
//! gate prints that recovery on stderr as a fixed line, with no path and no
//! bytes from the log. The broker puts the error text in its refusal message.
//! The refusal still stands. The next writer finds what is left: a torn tail,
//! which it refuses, or a whole record, which it continues from — the case
//! this cannot close.
//!
//! A receipt is made only after step 7. A log that ends in damage stops the
//! writer at step 5, for the reasons in [`xudo_audit::tail`].
//!
//! On macOS, the development host, several writers *creating* the log at once
//! can see `openat(O_CREAT)` fail with `ENOENT` for all but one of them — an
//! XNU behaviour that path-based `open` does not share. That fails closed, and
//! Linux creates under the directory's lock, where it cannot happen.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, flock, fstat, openat, statat};
use rustix::io::Errno;
use xudo_audit::{
    Chain, ChainReadError, Record, ScanError, TAIL_WINDOW, TailError, continuation, scan_bounded,
    window_start,
};

use super::{AuditError, next_record};
use crate::trust::{Kind, PathFacts, TRUSTED_UID, TrustError, facts_of, open_trusted};

/// The directory the chain lives in.
pub const AUDIT_DIR: &str = "/var/lib/xudo";

/// The chain's file name within [`AUDIT_DIR`].
pub const AUDIT_FILE_NAME: &str = "audit.jsonl";

/// How long a writer waits for another to finish before refusing.
///
/// An append holds the lock for one read, one write, one `fdatasync`, and the
/// mirrors' sends, journald's bounded at 2 s. A holder that keeps it longer is
/// stuck, and waiting on it forever would hang every privileged request behind
/// it.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// The pause between attempts to take the lock.
const LOCK_RETRY: Duration = Duration::from_millis(5);

/// The permission bits the log must not have: any access by group or other.
const FOREIGN_ACCESS_BITS: u32 = 0o077;

/// The hash-chained log.
#[derive(Debug)]
pub struct JsonlLog {
    dir: LogDir,
    lock_wait: Duration,
}

/// How the log's directory is reached.
#[derive(Debug)]
enum LogDir {
    /// Walked from `/` on every append, each component checked root's.
    Walk(PathBuf),
    /// A directory a test opened itself, and the owner the test expects in
    /// place of root.
    #[cfg(test)]
    Opened {
        fd: OwnedFd,
        path: PathBuf,
        owner: u32,
    },
}

impl JsonlLog {
    /// The broker's and the gate's chain: [`AUDIT_FILE_NAME`] in [`AUDIT_DIR`].
    pub fn system() -> Self {
        Self::in_dir(AUDIT_DIR)
    }

    /// A chain in `dir`, which must pass the same walk as the system one.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: LogDir::Walk(dir.into()),
            lock_wait: LOCK_WAIT,
        }
    }

    /// Changes how long an append waits for another writer.
    #[must_use]
    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    /// A chain in a directory the test owns, checked against the test's own
    /// uid where production checks root's.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn opened_for_test(dir: &Path) -> Self {
        let owner = rustix::fs::stat(dir).unwrap().st_uid;
        Self::opened_for_test_as(dir, owner)
    }

    /// As [`Self::opened_for_test`], expecting `owner` to own the log.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    fn opened_for_test_as(dir: &Path, owner: u32) -> Self {
        let fd = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        Self {
            dir: LogDir::Opened {
                fd,
                path: dir.to_path_buf(),
                owner,
            },
            lock_wait: LOCK_WAIT,
        }
    }

    /// [`Self::write`] for a directory reached by `open`, with `owner` expected
    /// to own the log. Production passes the root-owned walk and root; the
    /// walk is a parameter so a test can run everything after it, on every
    /// platform, without a host whose every ancestor is root's.
    fn walked(
        &self,
        dir: &Path,
        open: &dyn Fn(&Path) -> Result<OwnedFd, TrustError>,
        owner: u32,
        build: &dyn Fn(Option<&Record>) -> Record,
        check: &dyn Fn(&Record) -> Result<(), AuditError>,
        publish: &mut dyn FnMut(&Record) -> Result<(), AuditError>,
    ) -> Result<Record, AuditError> {
        let fd = open(dir).map_err(AuditError::Untrusted)?;
        append_in(
            fd.as_fd(),
            dir,
            owner,
            self.lock_wait,
            build,
            check,
            publish,
        )
    }

    /// Appends the record `build` makes from the chain's last record, once
    /// `check` accepts it, synced to disk; hands it to `publish` while the log
    /// is still locked; and returns it. When `publish` fails, the record is
    /// cut back.
    pub(super) fn write(
        &self,
        build: &dyn Fn(Option<&Record>) -> Record,
        check: &dyn Fn(&Record) -> Result<(), AuditError>,
        publish: &mut dyn FnMut(&Record) -> Result<(), AuditError>,
    ) -> Result<Record, AuditError> {
        match &self.dir {
            LogDir::Walk(dir) => {
                self.walked(dir, &open_trusted, TRUSTED_UID, build, check, publish)
            }
            #[cfg(test)]
            LogDir::Opened { fd, path, owner } => append_in(
                fd.as_fd(),
                path,
                *owner,
                self.lock_wait,
                build,
                check,
                publish,
            ),
        }
    }

    /// Reads the chain. A missing file is an empty chain. The file is not created.
    pub(super) fn read_snapshot(&self) -> Result<Vec<Record>, AuditError> {
        match &self.dir {
            LogDir::Walk(dir) => read_walked(dir, &|path| open_trusted(path), TRUSTED_UID),
            #[cfg(test)]
            LogDir::Opened { fd, path, owner } => read_opened(fd.as_fd(), path, *owner),
        }
    }

    /// The record `accept` wants, read from the end in bounded windows.
    ///
    /// Holds the log's exclusive lock so a writer mid-append is not observed
    /// as a torn line. Each read is capped at [`MAX_AUDIT_SNAPSHOT`] plus one
    /// byte. A log larger than that still yields a record written at its start.
    pub(super) fn matching_record(
        &self,
        accept: &mut dyn FnMut(&Record) -> bool,
    ) -> Result<Option<Record>, AuditError> {
        match &self.dir {
            LogDir::Walk(dir) => find_walked(
                dir,
                &|path| open_trusted(path),
                TRUSTED_UID,
                self.lock_wait,
                accept,
            ),
            #[cfg(test)]
            LogDir::Opened { fd, path, owner } => find_opened(
                fd.as_fd(),
                path,
                *owner,
                self.lock_wait,
                &|fd| fstat(fd),
                accept,
            ),
        }
    }
}

/// Largest audit log a snapshot will allocate. A larger file is refused first.
const MAX_AUDIT_SNAPSHOT: u64 = 8 * 1024 * 1024;

/// [`JsonlLog::read_snapshot`] for a directory reached by `open`.
fn read_walked(
    dir: &Path,
    open: &dyn Fn(&Path) -> Result<OwnedFd, TrustError>,
    owner: u32,
) -> Result<Vec<Record>, AuditError> {
    let fd = open(dir).map_err(AuditError::Untrusted)?;
    read_opened(fd.as_fd(), dir, owner)
}

/// Reads `audit.jsonl` in an already-open directory. `ENOENT` is an empty chain.
fn read_opened(
    dir: BorrowedFd<'_>,
    dir_path: &Path,
    owner: u32,
) -> Result<Vec<Record>, AuditError> {
    let path = dir_path.join(AUDIT_FILE_NAME);
    let name = OsStr::new(AUDIT_FILE_NAME);
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(errno) if errno == Errno::NOENT => return Ok(Vec::new()),
        Err(errno) => return Err(open_failure(dir, name, &path, errno)),
    };
    // Stat and the size bound run before any read, so a failed `fstat` or an
    // oversized log never allocates the file.
    prepare_snapshot(audited_fstat(fd.as_fd(), &path), &path, owner)?;
    parse_snapshot(read_owned(fd, &path, MAX_AUDIT_SNAPSHOT), &path)
}

/// [`JsonlLog::matching_record`] for a directory reached by `open`.
fn find_walked(
    dir: &Path,
    open: &dyn Fn(&Path) -> Result<OwnedFd, TrustError>,
    owner: u32,
    wait: Duration,
    accept: &mut dyn FnMut(&Record) -> bool,
) -> Result<Option<Record>, AuditError> {
    let fd = open(dir).map_err(AuditError::Untrusted)?;
    find_opened(fd.as_fd(), dir, owner, wait, &|fd| fstat(fd), accept)
}

/// Finds `accept`'s record under the log lock, one bounded window at a time.
fn find_opened(
    dir: BorrowedFd<'_>,
    dir_path: &Path,
    owner: u32,
    wait: Duration,
    stat_of: &dyn Fn(BorrowedFd<'_>) -> Result<rustix::fs::Stat, Errno>,
    accept: &mut dyn FnMut(&Record) -> bool,
) -> Result<Option<Record>, AuditError> {
    let path = dir_path.join(AUDIT_FILE_NAME);
    let name = OsStr::new(AUDIT_FILE_NAME);
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(errno) if errno == Errno::NOENT => return Ok(None),
        Err(errno) => return Err(open_failure(dir, name, &path, errno)),
    };
    let stat = io_errno("fstat", &path, stat_of(fd.as_fd()))?;
    check_log(&facts_of(&stat), links(&stat), &path, owner)?;
    let patience = Patience::from_now(wait);
    lock_within(fd.as_fd(), patience).map_err(|errno| AuditError::Busy {
        path: path.display().to_string(),
        waited_ms: patience.wait.as_millis(),
        reason: errno.to_string(),
    })?;
    // The size after the lock is the one a writer is no longer changing.
    let stat = io_errno("fstat", &path, stat_of(fd.as_fd()))?;
    check_log(&facts_of(&stat), links(&stat), &path, owner)?;
    let len = file_len(stat.st_size);
    let mut file = File::from(fd);
    bounded_scan(&path, len, &mut file, accept)
}

/// File size as a byte length. A negative `st_size` is refused.
fn file_len(size: i64) -> Result<u64, AuditError> {
    match u64::try_from(size) {
        Ok(size) => Ok(size),
        Err(_) => Err(snapshot_too_large(0)),
    }
}

/// Scans `len` once it is known. A length that could not be read is returned
/// as that error, so the conversion's failure is not a branch only a negative
/// `st_size` could reach.
fn bounded_scan(
    path: &Path,
    len: Result<u64, AuditError>,
    file: &mut File,
    accept: &mut dyn FnMut(&Record) -> bool,
) -> Result<Option<Record>, AuditError> {
    let len = len?;
    scan_bounded(
        len,
        MAX_AUDIT_SNAPSHOT,
        &mut |start, want| window_bytes(read_limited(file, path, start, want)),
        accept,
    )
    .map_err(|error| scan_error(path, error))
}

/// One window's bytes, or the read error as a scan error.
fn window_bytes(read: Result<Vec<u8>, AuditError>) -> Result<Vec<u8>, ScanError> {
    match read {
        Ok(bytes) => Ok(bytes),
        Err(error) => Err(ScanError::Source(error.to_string())),
    }
}

/// Maps a pure scan failure onto the log it was read from.
fn scan_error(path: &Path, error: ScanError) -> AuditError {
    match error {
        ScanError::Tail(reason) => AuditError::DamagedTail {
            path: path.display().to_string(),
            reason,
        },
        ScanError::Chain(error) => AuditError::NotChained(error),
        ScanError::Overread { got, max: _ } => snapshot_too_large(got),
        ScanError::Source(reason) => AuditError::Io {
            op: "read",
            path: path.display().to_string(),
            reason,
        },
    }
}

/// Checks an opened log before its bytes are read.
///
/// A failed `fstat` stops here. The caller does not read the descriptor.
fn prepare_snapshot(
    stat: Result<rustix::fs::Stat, AuditError>,
    path: &Path,
    owner: u32,
) -> Result<(), AuditError> {
    let stat = stat?;
    check_log(&facts_of(&stat), links(&stat), path, owner)?;
    audit_snapshot_len(stat.st_size)?;
    Ok(())
}

/// Parses bytes that [`prepare_snapshot`] has already bounded.
fn parse_snapshot(
    bytes: Result<Vec<u8>, AuditError>,
    path: &Path,
) -> Result<Vec<Record>, AuditError> {
    let bytes = bytes?;
    parse_log_bounded(path, &bytes)
}

fn audited_fstat(fd: BorrowedFd<'_>, path: &Path) -> Result<rustix::fs::Stat, AuditError> {
    io_errno("fstat", path, fstat(fd))
}

fn io_errno<T>(op: &'static str, path: &Path, result: Result<T, Errno>) -> Result<T, AuditError> {
    match result {
        Ok(value) => Ok(value),
        Err(errno) => Err(AuditError::Io {
            op,
            path: path.display().to_string(),
            reason: errno.to_string(),
        }),
    }
}

/// The length a snapshot may read. A negative size is refused as too large.
fn audit_snapshot_len(size: i64) -> Result<u64, AuditError> {
    let Ok(size) = u64::try_from(size) else {
        return Err(snapshot_too_large(0));
    };
    if size > MAX_AUDIT_SNAPSHOT {
        return Err(snapshot_too_large(size));
    }
    Ok(size)
}

fn snapshot_too_large(size: u64) -> AuditError {
    AuditError::TooLarge {
        size: usize::try_from(size).unwrap_or(usize::MAX),
        max: usize::try_from(MAX_AUDIT_SNAPSHOT).unwrap_or(usize::MAX),
    }
}

fn read_owned(fd: OwnedFd, path: &Path, limit: u64) -> Result<Vec<u8>, AuditError> {
    let file = File::from(fd);
    let mut bytes = Vec::new();
    let cap = limit.saturating_add(1);
    match file.take(cap).read_to_end(&mut bytes) {
        Ok(_) => {
            let got = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if got > limit {
                Err(snapshot_too_large(got))
            } else {
                Ok(bytes)
            }
        }
        Err(error) => Err(io_message("read", path, &error)),
    }
}

/// Reads at most `want + 1` bytes from `offset`. A longer read is truncated
/// to `want` by the caller that is walking windows; [`read_owned`] refuses it.
fn read_limited(
    file: &mut File,
    path: &Path,
    offset: u64,
    want: u64,
) -> Result<Vec<u8>, AuditError> {
    let seeked = file.seek(io::SeekFrom::Start(offset));
    let mut bytes = Vec::new();
    let cap = want.saturating_add(1);
    let read = file.take(cap).read_to_end(&mut bytes);
    limited_window(path, seeked, read, bytes, want)
}

/// Keeps at most `want` bytes. A failed seek or read is the error, and a
/// longer buffer is cut down so a window never looks like an overread.
fn limited_window(
    path: &Path,
    seeked: Result<u64, std::io::Error>,
    read: Result<usize, std::io::Error>,
    mut bytes: Vec<u8>,
    want: u64,
) -> Result<Vec<u8>, AuditError> {
    if let Err(error) = seeked {
        return Err(io_message("seek", path, &error));
    }
    if let Err(error) = read {
        return Err(io_message("read", path, &error));
    }
    let got = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if got > want {
        let keep = usize::try_from(want).unwrap_or(bytes.len());
        bytes.truncate(keep);
    }
    Ok(bytes)
}

fn io_message(op: &'static str, path: &Path, error: &std::io::Error) -> AuditError {
    AuditError::Io {
        op,
        path: path.display().to_string(),
        reason: error.to_string(),
    }
}

/// Parses a bounded log. Empty bytes are an empty chain.
fn parse_log_bounded(path: &Path, bytes: &[u8]) -> Result<Vec<Record>, AuditError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    match Chain::from_jsonl_bytes(bytes) {
        Ok(chain) => Ok(chain.records().to_vec()),
        Err(ChainReadError::Malformed { reason, .. }) => Err(AuditError::DamagedTail {
            path: path.display().to_string(),
            reason: TailError::NotARecord { reason },
        }),
        Err(ChainReadError::Inconsistent(error)) => Err(AuditError::NotChained(error)),
    }
}

/// Steps 2 to 7, in a directory already walked.
fn append_in(
    dir: BorrowedFd<'_>,
    dir_path: &Path,
    owner: u32,
    wait: Duration,
    build: &dyn Fn(Option<&Record>) -> Record,
    check: &dyn Fn(&Record) -> Result<(), AuditError>,
    publish: &mut dyn FnMut(&Record) -> Result<(), AuditError>,
) -> Result<Record, AuditError> {
    // Held before the lock is taken and let go after it is released: `file`
    // is dropped first. See [`crate::HeldSignals`].
    let _held = crate::HeldSignals::hold(&crate::HostSyscalls);
    let path = dir_path.join(AUDIT_FILE_NAME);
    let mut file = open_log(dir, &path, owner, wait)?;
    write_record(&mut file, &path, build, check, publish)
}

/// Opens, checks, and locks the log. Steps 2 to 4.
fn open_log<'dir>(
    dir: BorrowedFd<'dir>,
    path: &Path,
    owner: u32,
    wait: Duration,
) -> Result<HostLogFile<'dir>, AuditError> {
    let patience = Patience::from_now(wait);
    until_current(patience, path, &mut || {
        open_once(dir, path, owner, patience)
    })
}

/// One attempt at step 2 to 4: the log, opened, checked, and locked — or
/// `None` when the file this writer locked is no longer the one the directory
/// names.
fn open_once<'dir>(
    dir: BorrowedFd<'dir>,
    path: &Path,
    owner: u32,
    patience: Patience,
) -> Result<Option<HostLogFile<'dir>>, AuditError> {
    let name = OsStr::new(AUDIT_FILE_NAME);
    let flags = OFlags::RDWR | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let (fd, stat) = openat(dir, name, flags, Mode::RUSR | Mode::WUSR)
        .and_then(|fd| fstat(&fd).map(|stat| (fd, stat)))
        .map_err(|errno| open_failure(dir, name, path, errno))?;
    check_log(&facts_of(&stat), links(&stat), path, owner)?;
    lock_within(fd.as_fd(), patience).map_err(|errno| AuditError::Busy {
        path: path.display().to_string(),
        waited_ms: patience.wait.as_millis(),
        reason: errno.to_string(),
    })?;
    if still_named(dir, name, fd.as_fd()) {
        Ok(Some(HostLogFile {
            file: File::from(fd),
            dir,
        }))
    } else {
        // Dropping the descriptor releases the lock on the file that left.
        Ok(None)
    }
}

/// Repeats `attempt` until it yields the log, and refuses once `patience` has
/// run out with the log still changing under the writer.
///
/// Takes the attempt as a trait object rather than a generic, so the one copy
/// of this loop that ships is the copy the tests measure.
fn until_current<'dir>(
    patience: Patience,
    path: &Path,
    attempt: &mut dyn FnMut() -> Result<Option<HostLogFile<'dir>>, AuditError>,
) -> Result<HostLogFile<'dir>, AuditError> {
    loop {
        if let Some(log) = attempt()? {
            return Ok(log);
        }
        if patience.exhausted() {
            return Err(refused(
                path,
                "it was moved, replaced, or removed each time this writer took its lock, until \
                 the wait ran out; a record appended then would land in a file that is no longer \
                 the log",
            ));
        }
    }
}

/// Whether the file locked through `fd` is still the log: its only name, and
/// the one the directory holds now.
///
/// A failed `fstat` or `statat` answers "no", and the next attempt's open
/// reports what is wrong with the name.
fn still_named(dir: BorrowedFd<'_>, name: &OsStr, fd: BorrowedFd<'_>) -> bool {
    let named = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW);
    fstat(fd).is_ok_and(|locked| {
        links(&locked) == 1
            && named
                .is_ok_and(|named| (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino))
    })
}

/// How long a writer may still wait, from when it started.
#[derive(Clone, Copy, Debug)]
struct Patience {
    started: Instant,
    wait: Duration,
}

impl Patience {
    /// A wait of `wait`, starting now.
    fn from_now(wait: Duration) -> Self {
        Self {
            started: Instant::now(),
            wait,
        }
    }

    /// Whether the wait is over.
    fn exhausted(self) -> bool {
        self.started.elapsed() >= self.wait
    }
}

/// How many names the file has.
///
/// `st_nlink` is a `u64`, a `u32`, or a `u16` depending on the platform, so
/// the widening is a real conversion on some and an identity on others.
#[allow(clippy::useless_conversion)]
fn links(stat: &rustix::fs::Stat) -> u64 {
    u64::from(stat.st_nlink)
}

/// Explains a failed open, examining the name without following it, so a
/// planted link is reported as one rather than as a bare `ELOOP`.
fn open_failure(dir: BorrowedFd<'_>, name: &OsStr, path: &Path, errno: Errno) -> AuditError {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map(|stat| facts_of(&stat).kind) {
        Ok(Kind::Symlink) => refused(
            path,
            "it is a symbolic link; the log is opened without following links, so one planted \
             where it belongs is refused rather than written through",
        ),
        _ => AuditError::Io {
            op: "open",
            path: path.display().to_string(),
            reason: errno.to_string(),
        },
    }
}

/// Checks what `fstat` reports for the opened log.
fn check_log(facts: &PathFacts, links: u64, path: &Path, owner: u32) -> Result<(), AuditError> {
    if facts.kind != Kind::File {
        return Err(refused(path, "it is not a regular file"));
    }
    if facts.uid != owner {
        return Err(refused(
            path,
            &format!(
                "it is owned by uid {}, and only uid {owner} may own it: a log someone else can \
                 rewrite is not evidence",
                facts.uid
            ),
        ));
    }
    if facts.mode & FOREIGN_ACCESS_BITS != 0 {
        return Err(refused(
            path,
            &format!(
                "it has mode {:04o}; only its owner may read or write it (0600), because it \
                 records what root ran and who asked",
                facts.mode
            ),
        ));
    }
    if links != 1 {
        return Err(refused(
            path,
            &format!(
                "it has {links} names; a second name reaches the log without the walk that \
                 guards this one, and none means it was deleted"
            ),
        ));
    }
    Ok(())
}

/// A refusal of the log file itself.
fn refused(path: &Path, reason: &str) -> AuditError {
    AuditError::Refused {
        path: path.display().to_string(),
        reason: reason.to_owned(),
    }
}

/// Takes the exclusive lock, retrying until `patience` runs out. Always tries
/// at least once.
fn lock_within(fd: BorrowedFd<'_>, patience: Patience) -> Result<(), Errno> {
    loop {
        let attempt = flock(fd, FlockOperation::NonBlockingLockExclusive);
        if attempt != Err(Errno::WOULDBLOCK) || patience.exhausted() {
            return attempt;
        }
        std::thread::sleep(LOCK_RETRY);
    }
}

/// The operations an append needs from an opened, locked log.
///
/// A seam rather than a convenience: the order of the write and the
/// `fdatasync`, and what happens when either fails, are the claims this module
/// makes, and a fake is what lets a test watch them happen.
trait LogFile {
    /// The log's length in bytes.
    fn size(&mut self) -> io::Result<u64>;
    /// Fills `buf` from `offset`.
    fn read_exact_at(&mut self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    /// One `write` of `bytes`. Returns how many bytes that call wrote.
    ///
    /// # Errors
    ///
    /// The `write` error. `EINTR` is returned as [`io::ErrorKind::Interrupted`]
    /// and means nothing was written.
    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize>;
    /// Writes `bytes` with one `write`. A short count is an error, so the
    /// caller can cut the log back. `EINTR` is tried once more, because that
    /// call wrote nothing; a second interrupt is an error.
    ///
    /// # Errors
    ///
    /// A short count, a second `EINTR`, or any other `write` error.
    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let first = self.write_once(bytes);
        let attempt = if first
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::Interrupted)
        {
            self.write_once(bytes)
        } else {
            first
        };
        match attempt {
            Ok(written) if written == bytes.len() => Ok(()),
            Ok(_) => Err(io::Error::other("short write of an audit record")),
            Err(error) => Err(error),
        }
    }
    /// Cuts the log back to `len` bytes.
    fn truncate(&mut self, len: u64) -> io::Result<()>;
    /// `fdatasync`: the data is on disk when this returns.
    fn sync_data(&mut self) -> io::Result<()>;
    /// `fsync` on the log's directory, so the name the log was created under
    /// is on disk too. `fdatasync` covers a file's data, not its directory
    /// entry, and a first record whose file can vanish in a crash is not on
    /// disk at all.
    fn sync_dir(&mut self) -> io::Result<()>;
}

/// The log, opened, and the directory it was opened in.
#[derive(Debug)]
struct HostLogFile<'dir> {
    file: File,
    dir: BorrowedFd<'dir>,
}

impl LogFile for HostLogFile<'_> {
    fn size(&mut self) -> io::Result<u64> {
        self.file.metadata().map(|meta| meta.len())
    }

    fn read_exact_at(&mut self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        FileExt::read_exact_at(&self.file, buf, offset)
    }

    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut self.file, bytes)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        // `fdatasync` on Linux; on macOS the standard library issues
        // `F_FULLFSYNC`, the only call there that reaches the disk.
        self.file.sync_data()
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        rustix::fs::fsync(self.dir).map_err(io::Error::from)
    }
}

/// Steps 5 to 7: continue the chain from the end of `file`, and hand the
/// record to `publish` before the caller lets go of the lock.
fn write_record(
    file: &mut impl LogFile,
    path: &Path,
    build: &dyn Fn(Option<&Record>) -> Record,
    check: &dyn Fn(&Record) -> Result<(), AuditError>,
    publish: &mut dyn FnMut(&Record) -> Result<(), AuditError>,
) -> Result<Record, AuditError> {
    let failed = |op: &'static str| {
        move |error: io::Error| AuditError::Io {
            op,
            path: path.display().to_string(),
            reason: error.to_string(),
        }
    };

    let size = file.size().map_err(failed("measure"))?;
    // The window the verifier's `continuation_of` reads too, through the same
    // function, so the two can never judge different bytes.
    let start = window_start(size);
    let take = usize::try_from(size.saturating_sub(start)).unwrap_or(TAIL_WINDOW);
    let mut window = vec![0; take];
    file.read_exact_at(&mut window, start)
        .map_err(failed("read"))?;
    let tail = continuation(&window, start == 0).map_err(|reason| AuditError::DamagedTail {
        path: path.display().to_string(),
        reason,
    })?;

    let (record, line) = next_record(tail.last.as_ref(), build, check)?;

    let mut bytes = Vec::with_capacity(line.len().saturating_add(2));
    if tail.needs_newline {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    let first = tail.last.is_none();
    let committed = file
        .append(&bytes)
        .map_err(failed("write"))
        .and_then(|()| file.sync_data().map_err(failed("fdatasync")))
        .and_then(|()| {
            if first {
                file.sync_dir()
                    .map_err(failed("fsync the directory holding"))
            } else {
                Ok(())
            }
        })
        .and_then(|()| publish(&record));
    match committed {
        Ok(()) => Ok(record),
        Err(error) => Err(cut_back(file, path, size, error)),
    }
}

/// Cuts the log back to `len` bytes and syncs the cut, while the caller still
/// holds the lock and so keeps every other writer out.
///
/// The caller's refusal stands either way. A cut that itself fails is not
/// silent: the error says the log may now be damaged and names the recovery,
/// which is to move the log aside. There is nothing left to try.
fn cut_back(file: &mut impl LogFile, path: &Path, len: u64, error: AuditError) -> AuditError {
    match file.truncate(len).and_then(|()| file.sync_data()) {
        Ok(()) => error,
        Err(cut) => AuditError::Io {
            op: super::CUT_BACK_FAILED_OP,
            path: path.display().to_string(),
            reason: format!(
                "{error}; cutting the log back failed ({cut}); the log may now be damaged; move the log aside to recover"
            ),
        },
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

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use xudo_audit::{Chain, Decision, MAX_RECORD_BYTES, Outcome, Sequence, verify, verify_log};

    use super::*;
    use crate::audit::{AuditSink, FakeAuditSink};

    // --- the logic, against a fake file -------------------------------------

    /// One operation on the fake.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Op {
        Size,
        Read,
        Append,
        Truncate,
        Sync,
        SyncDir,
    }

    /// A log in memory that records what was done to it, and fails on demand.
    #[derive(Debug, Default)]
    struct FakeLogFile {
        bytes: Vec<u8>,
        calls: Vec<(Op, u64)>,
        failing: Vec<Op>,
        /// How much of a failing append reaches the file first.
        partial: usize,
        /// `write` calls that return `EINTR` and write nothing, before a real
        /// attempt. One is retried; a second refuses.
        interrupts: usize,
        /// When set, the real `write` returns this many bytes and stops.
        short: Option<usize>,
    }

    impl FakeLogFile {
        fn holding(bytes: &[u8]) -> Self {
            Self {
                bytes: bytes.to_vec(),
                ..Self::default()
            }
        }

        fn failing(mut self, op: Op) -> Self {
            self.failing.push(op);
            self
        }

        fn step(&mut self, op: Op, arg: u64) -> io::Result<()> {
            self.calls.push((op, arg));
            if self.failing.contains(&op) {
                Err(io::Error::other(format!("{op:?} failed")))
            } else {
                Ok(())
            }
        }

        fn ops(&self) -> Vec<Op> {
            self.calls.iter().map(|(op, _)| *op).collect()
        }
    }

    impl LogFile for FakeLogFile {
        fn size(&mut self) -> io::Result<u64> {
            let len = self.bytes.len() as u64;
            self.step(Op::Size, len).map(|()| len)
        }

        fn read_exact_at(&mut self, buf: &mut [u8], offset: u64) -> io::Result<()> {
            self.step(Op::Read, offset)?;
            let start = usize::try_from(offset).unwrap();
            buf.copy_from_slice(&self.bytes[start..start + buf.len()]);
            Ok(())
        }

        fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts = self.interrupts.saturating_sub(1);
                self.calls.push((Op::Append, 0));
                return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
            }
            if let Some(short) = self.short {
                let n = short.min(bytes.len());
                self.bytes.extend_from_slice(&bytes[..n]);
                self.calls.push((Op::Append, n as u64));
                return Ok(n);
            }
            if self.failing.contains(&Op::Append) {
                let n = self.partial.min(bytes.len());
                self.bytes.extend_from_slice(&bytes[..n]);
            }
            self.step(Op::Append, bytes.len() as u64)?;
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            self.step(Op::Truncate, len)
                .map(|()| self.bytes.truncate(usize::try_from(len).unwrap()))
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.step(Op::Sync, 0)
        }

        fn sync_dir(&mut self) -> io::Result<()> {
            self.step(Op::SyncDir, 0)
        }
    }

    fn refusal(previous: Option<&Record>) -> Record {
        Record::after(previous, Decision::Denied, Vec::new(), "unattested")
            .with_denial("gate_no_pending_request")
    }

    fn log_of(n: usize) -> Vec<u8> {
        let mut chain = Chain::new();
        for i in 0..n {
            chain.append(Decision::Allowed, vec![format!("cmd{i}")], "human");
        }
        chain.to_jsonl().into_bytes()
    }

    fn write(file: &mut FakeLogFile) -> Result<Record, AuditError> {
        write_built(file, &refusal)
    }

    /// An append of what `build` makes, with no check and no mirror. One copy
    /// of each pass-through, so every one of them runs in some test.
    fn write_built(
        file: &mut FakeLogFile,
        build: &dyn Fn(Option<&Record>) -> Record,
    ) -> Result<Record, AuditError> {
        write_record(
            file,
            Path::new("/var/lib/xudo/audit.jsonl"),
            build,
            &|_| Ok(()),
            &mut |_| Ok(()),
        )
    }

    /// What a journald that is not there answers.
    fn journal_gone() -> AuditError {
        AuditError::Journal {
            socket: "/run/systemd/journal/socket".to_owned(),
            reason: "No such file or directory".to_owned(),
        }
    }

    #[test]
    fn the_first_record_starts_the_chain_and_reaches_the_disk() {
        let mut file = FakeLogFile::default();
        let record = write(&mut file).unwrap();
        assert_eq!(record.seq.get(), 1);
        assert_eq!(file.bytes, format!("{}\n", record.to_jsonl()).into_bytes());
        assert_eq!(
            file.ops(),
            [Op::Size, Op::Read, Op::Append, Op::Sync, Op::SyncDir],
            "fdatasync must follow the write, and a new log's name must reach the disk too"
        );
    }

    #[test]
    fn a_record_continues_the_chain_from_the_last_one_in_the_log() {
        let mut file = FakeLogFile::holding(&log_of(3));
        let record = write(&mut file).unwrap();
        assert_eq!(record.seq.get(), 4);
        let chain = Chain::from_jsonl(std::str::from_utf8(&file.bytes).unwrap()).unwrap();
        assert_eq!(chain.len(), 4);
        // The directory entry was made durable with the first record.
        assert_eq!(file.ops(), [Op::Size, Op::Read, Op::Append, Op::Sync]);
    }

    #[test]
    fn a_first_record_whose_directory_sync_fails_is_cut_back_so_the_next_writer_syncs_it() {
        // Left in place, record 1 sits in a file whose name may not survive a
        // crash, and the next writer — seeing a record — would never sync the
        // directory, so every receipt after it could vanish with the file. Cut
        // back to nothing, the log has no record again, and the next writer
        // makes the name durable itself.
        let mut file = FakeLogFile::default().failing(Op::SyncDir);
        let err = write(&mut file).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("cannot fsync the directory holding the audit log"),
            "{err}"
        );
        assert!(file.bytes.is_empty());
        assert_eq!(file.calls[5..], [(Op::Truncate, 0), (Op::Sync, 0)]);

        let mut next = FakeLogFile::holding(&file.bytes);
        let record = write(&mut next).unwrap();
        assert_eq!(record.seq.get(), 1);
        assert_eq!(
            next.ops(),
            [Op::Size, Op::Read, Op::Append, Op::Sync, Op::SyncDir]
        );
    }

    #[test]
    fn a_record_whose_fdatasync_fails_is_cut_back_before_any_writer_chains_on_it() {
        // The bytes may be in the page cache, but nothing says they reached
        // the disk. Linux reports a writeback error once, so the next writer's
        // own fdatasync could succeed while this page never lands: chained
        // onto, it would leave a receipted record after a hole. It is cut back
        // under the lock. This fake refuses every sync, so the cut's sync
        // fails too and the error names the damage; truncate has already put
        // the bytes back, and the next record follows the last one on disk.
        let before = log_of(2);
        // This fake refuses every sync, so the cut-back's own sync fails too.
        // Truncate still puts the bytes back; the error must say the log may
        // now be damaged, because that sync did not land.
        let mut file = FakeLogFile::holding(&before).failing(Op::Sync);
        let err = write(&mut file).unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("cannot repair"), "{text}");
        assert!(text.contains("cannot fdatasync"), "{text}");
        assert!(text.contains("the log may now be damaged"), "{text}");
        assert!(text.contains("move the log aside to recover"), "{text}");
        assert_eq!(file.bytes, before);
        assert_eq!(
            file.ops(),
            [
                Op::Size,
                Op::Read,
                Op::Append,
                Op::Sync,
                Op::Truncate,
                Op::Sync
            ]
        );

        let mut next = FakeLogFile::holding(&file.bytes);
        let record = write(&mut next).unwrap();
        let chain = Chain::from_jsonl(std::str::from_utf8(&before).unwrap()).unwrap();
        assert_eq!(record.seq.get(), 3);
        assert_eq!(record.prev_hash, chain.records()[1].hash);
    }

    #[test]
    fn a_mirror_that_refuses_gets_the_record_cut_back_under_the_lock() {
        // The trail sends to journald inside the write, so a refusal there
        // undoes the append before any other writer can see it.
        let before = log_of(2);
        let mut file = FakeLogFile::holding(&before);
        let mut offered = Vec::new();
        let err = write_record(
            &mut file,
            Path::new("/log"),
            &refusal,
            &|_| Ok(()),
            &mut |record| {
                offered.push(record.seq.get());
                Err(journal_gone())
            },
        )
        .unwrap_err();
        assert_eq!(err, journal_gone());
        assert_eq!(offered, [3]);
        assert_eq!(file.bytes, before);
        assert_eq!(
            file.ops(),
            [
                Op::Size,
                Op::Read,
                Op::Append,
                Op::Sync,
                Op::Truncate,
                Op::Sync
            ]
        );
    }

    #[test]
    fn a_write_that_fails_part_way_is_cut_back_to_where_the_log_ended() {
        // A full disk mid-line. Leaving the fragment would make every later
        // writer refuse; cutting it back under the lock leaves the chain as it
        // was.
        let before = log_of(2);
        let mut file = FakeLogFile {
            partial: 17,
            ..FakeLogFile::holding(&before).failing(Op::Append)
        };
        let err = write(&mut file).unwrap_err();
        assert!(err.to_string().starts_with("cannot write"), "{err}");
        assert_eq!(file.bytes, before);
        assert_eq!(
            file.calls[2..],
            [
                (Op::Append, file.calls[2].1),
                (Op::Truncate, before.len() as u64),
                (Op::Sync, 0)
            ]
        );
    }

    #[test]
    fn a_short_audit_write_is_cut_back() {
        // `write` returned fewer bytes than the record and no error. That is
        // how `RLIMIT_FSIZE` truncates the first call. The fragment must not
        // stay: the count is a failure, and the cut-back runs.
        let before = log_of(2);
        let mut file = FakeLogFile {
            short: Some(4),
            ..FakeLogFile::holding(&before)
        };
        let err = write(&mut file).unwrap_err();
        assert!(err.to_string().contains("short write"), "{err}");
        assert_eq!(file.bytes, before);
        assert!(verify_log(&file.bytes).is_ok());
        assert_eq!(
            file.calls[2..],
            [
                (Op::Append, 4),
                (Op::Truncate, before.len() as u64),
                (Op::Sync, 0)
            ]
        );
    }

    #[test]
    fn an_interrupted_audit_write_is_retried_or_refused() {
        // `EINTR` wrote nothing, so the same record is tried once more. A
        // second interrupt is a refusal and the log is unchanged. A short
        // count on the retry is the same failure as a short first write.
        let before = log_of(1);
        let mut once = FakeLogFile {
            interrupts: 1,
            ..FakeLogFile::holding(&before)
        };
        let record = write(&mut once).unwrap();
        assert_eq!(record.seq.get(), 2);
        assert!(verify_log(&once.bytes).is_ok());
        assert_eq!(append_calls(&once), 2);

        let mut twice = FakeLogFile {
            interrupts: 2,
            ..FakeLogFile::holding(&before)
        };
        let err = write(&mut twice).unwrap_err();
        assert!(err.to_string().starts_with("cannot write"), "{err}");
        assert_eq!(twice.bytes, before);
        assert!(verify_log(&twice.bytes).is_ok());
        assert_eq!(append_calls(&twice), 2);

        let mut then_short = FakeLogFile {
            interrupts: 1,
            short: Some(3),
            ..FakeLogFile::holding(&before)
        };
        let err = write(&mut then_short).unwrap_err();
        assert!(err.to_string().contains("short write"), "{err}");
        assert_eq!(then_short.bytes, before);
        assert!(verify_log(&then_short.bytes).is_ok());
    }

    fn append_calls(file: &FakeLogFile) -> usize {
        file.calls
            .iter()
            .filter(|(op, _)| *op == Op::Append)
            .count()
    }

    #[test]
    fn a_cut_back_that_also_fails_leaves_a_tail_the_next_writer_refuses() {
        let before = log_of(2);
        let mut file = FakeLogFile {
            partial: 17,
            ..FakeLogFile::holding(&before)
                .failing(Op::Append)
                .failing(Op::Truncate)
        };
        let err = write(&mut file).unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("cannot repair"), "{text}");
        assert!(text.contains("cannot write"), "{text}");
        assert!(text.contains("cutting the log back failed"), "{text}");
        assert!(text.contains("the log may now be damaged"), "{text}");
        assert!(text.contains("move the log aside to recover"), "{text}");
        assert_eq!(file.bytes.len(), before.len() + 17);
        assert_eq!(file.ops().last(), Some(&Op::Truncate), "nothing to sync");
        let mut next = FakeLogFile::holding(&file.bytes);
        let err = write(&mut next).unwrap_err();
        assert!(err.to_string().contains("ends in damage"), "{err}");
    }

    #[test]
    fn a_torn_tail_stops_the_writer_before_anything_is_written() {
        let mut torn = log_of(3);
        torn.truncate(torn.len() - 25);
        let mut file = FakeLogFile::holding(&torn);
        let err = write(&mut file).unwrap_err();
        assert!(err.to_string().contains("ends in damage"), "{err}");
        assert!(
            err.to_string()
                .contains("neither continues past damage nor starts a new chain"),
            "{err}"
        );
        assert_eq!(file.bytes, torn, "the evidence is left as it was");
        assert!(!file.ops().contains(&Op::Append));
    }

    #[test]
    fn a_complete_last_record_missing_its_newline_is_continued_on_a_new_line() {
        let mut unterminated = log_of(2);
        unterminated.pop();
        let mut file = FakeLogFile::holding(&unterminated);
        let record = write(&mut file).unwrap();
        assert_eq!(record.seq.get(), 3);
        let text = std::str::from_utf8(&file.bytes).unwrap();
        assert_eq!(Chain::from_jsonl(text).unwrap().len(), 3);
        assert_eq!(text.lines().count(), 3);
    }

    #[test]
    fn a_record_that_does_not_follow_the_chain_is_refused_unwritten() {
        let mut file = FakeLogFile::holding(&log_of(2));
        let err = write_built(&mut file, &|_| refusal(None)).unwrap_err();
        assert!(
            err.to_string().starts_with("the record does not follow"),
            "{err}"
        );
        assert!(!file.ops().contains(&Op::Append));
    }

    #[test]
    fn a_record_too_long_for_one_line_is_refused_before_anything_is_written() {
        let huge = |previous: Option<&Record>| {
            Record::after(
                previous,
                Decision::Denied,
                vec!["x".repeat(MAX_RECORD_BYTES)],
                "unattested",
            )
        };
        let mut file = FakeLogFile::default();
        let err = write_built(&mut file, &huge).unwrap_err();
        assert!(err.to_string().contains("is not carried out"), "{err}");
        assert!(file.bytes.is_empty());
    }

    #[test]
    fn a_log_that_cannot_be_measured_or_read_is_refused() {
        let mut file = FakeLogFile::default().failing(Op::Size);
        assert!(
            write(&mut file)
                .unwrap_err()
                .to_string()
                .starts_with("cannot measure")
        );
        let mut file = FakeLogFile::holding(&log_of(1)).failing(Op::Read);
        assert!(
            write(&mut file)
                .unwrap_err()
                .to_string()
                .starts_with("cannot read")
        );
    }

    #[test]
    fn a_blank_tail_the_writer_refuses_is_reported_by_the_verifier_too() {
        // The review's reproduction, inverted: past 128 KiB of blank space the
        // writer refused every decision while `xudo audit` called the log
        // intact, and the refusal sent the operator to it. Both now give the
        // writer's answer.
        let mut bytes = log_of(2);
        bytes.extend(std::iter::repeat_n(b' ', TAIL_WINDOW + 10));
        bytes.push(b'\n');
        let refusal = xudo_audit::TailError::Overlong {
            window: TAIL_WINDOW,
        };
        let mut file = FakeLogFile::holding(&bytes);
        assert_eq!(
            write(&mut file).unwrap_err(),
            AuditError::DamagedTail {
                path: "/var/lib/xudo/audit.jsonl".to_owned(),
                reason: refusal.clone()
            }
        );
        assert_eq!(
            xudo_audit::verify_log(&bytes),
            Err(xudo_audit::LogError::End(refusal))
        );
    }

    #[test]
    fn only_the_end_of_a_long_log_is_read() {
        // Each decision costs one window, not the life of the machine.
        let long = log_of(1000);
        assert!(long.len() > TAIL_WINDOW);
        let mut file = FakeLogFile::holding(&long);
        let record = write(&mut file).unwrap();
        let reads: Vec<u64> = file
            .calls
            .iter()
            .filter(|(op, _)| *op == Op::Read)
            .map(|(_, offset)| *offset)
            .collect();
        assert_eq!(reads, [(long.len() - TAIL_WINDOW) as u64]);
        let chain = Chain::from_jsonl(std::str::from_utf8(&file.bytes).unwrap()).unwrap();
        assert_eq!(chain.records().last(), Some(&record));
    }

    #[test]
    fn the_checks_on_the_opened_log_refuse_each_unsafe_shape() {
        let path = Path::new("/var/lib/xudo/audit.jsonl");
        let good = PathFacts {
            uid: 0,
            mode: 0o600,
            kind: Kind::File,
        };
        assert!(check_log(&good, 1, path, 0).is_ok());
        let cases: [(PathFacts, u64, &str); 6] = [
            (
                PathFacts {
                    kind: Kind::Other,
                    ..good
                },
                1,
                "not a regular file",
            ),
            (PathFacts { uid: 1000, ..good }, 1, "owned by uid 1000"),
            (
                PathFacts {
                    mode: 0o640,
                    ..good
                },
                1,
                "mode 0640",
            ),
            (
                PathFacts {
                    mode: 0o602,
                    ..good
                },
                1,
                "mode 0602",
            ),
            (good, 2, "it has 2 names"),
            (good, 0, "none means it was deleted"),
        ];
        for (facts, links, expect) in cases {
            let err = check_log(&facts, links, path, 0).unwrap_err();
            assert!(err.to_string().contains(expect), "{expect}: {err}");
        }
    }

    // --- the real file ------------------------------------------------------

    /// A fresh directory under the workspace `target/`, never `/tmp`.
    fn scratch(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp")
            .join(format!("audit-file-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn read_chain(dir: &Path) -> Vec<Record> {
        let text = std::fs::read_to_string(dir.join(AUDIT_FILE_NAME)).unwrap();
        Chain::from_jsonl(&text).unwrap().records().to_vec()
    }

    #[test]
    fn a_directory_the_walk_vouches_for_is_appended_to_and_one_it_refuses_is_not() {
        // The walk is a parameter of the production path, so this runs
        // everything after it on every platform.
        let dir = scratch("walked");
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let log = JsonlLog::in_dir(&dir);
        let open = |path: &Path| {
            Ok(rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap())
        };
        let accept = |_: &Record| Ok(());
        let mut publish = |_: &Record| Ok(());
        let record = log
            .walked(&dir, &open, owner, &refusal, &accept, &mut publish)
            .unwrap();
        assert_eq!(read_chain(&dir), vec![record]);
        // The same directory, refused by the walk: nothing more is written.
        let refuse = |_: &Path| {
            Err(TrustError::NotAbsolute {
                at: "refused".to_owned(),
            })
        };
        let err = log
            .walked(&dir, &refuse, owner, &refusal, &accept, &mut publish)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            AuditError::Untrusted(TrustError::NotAbsolute {
                at: "refused".to_owned()
            })
            .to_string()
        );
        assert_eq!(read_chain(&dir).len(), 1);
    }

    #[test]
    fn records_written_by_separate_opens_form_one_chain_in_a_private_file() {
        let dir = scratch("chain");
        for _ in 0..3 {
            let mut log = JsonlLog::opened_for_test(&dir);
            let _ = log.append(&refusal).unwrap();
        }
        let records = read_chain(&dir);
        assert_eq!(records.len(), 3);
        verify(&records).unwrap();
        let meta = std::fs::metadata(dir.join(AUDIT_FILE_NAME)).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
    }

    /// Four writers, each appending through its own open, at once.
    fn race(dir: &Path, appends: usize) {
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.to_path_buf();
                std::thread::spawn(move || {
                    for _ in 0..appends {
                        let mut log = JsonlLog::opened_for_test(&dir);
                        let _ = log.append(&refusal).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
    }

    #[test]
    fn concurrent_writers_never_fork_the_chain() {
        // The broker runs one instance per connection and the gate writes the
        // same file: without the lock, two writers read the same tail and both
        // append its successor. The log exists first, because macOS cannot
        // create one under concurrent `openat(O_CREAT)` (see the module docs).
        let dir = scratch("concurrent");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        race(&dir, 25);
        let records = read_chain(&dir);
        assert_eq!(records.len(), 101);
        verify(&records).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_writers_creating_the_log_never_fork_the_chain() {
        // Linux creates under the directory's lock: every racer opens the one
        // file, and exactly one of them writes record 1.
        let dir = scratch("concurrent-create");
        race(&dir, 10);
        let records = read_chain(&dir);
        assert_eq!(records.len(), 40);
        verify(&records).unwrap();
    }

    #[test]
    fn a_symlink_where_the_log_belongs_is_refused_not_written_through() {
        let dir = scratch("symlink");
        let victim = dir.join("victim");
        std::fs::write(&victim, "root's file\n").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(AUDIT_FILE_NAME)).unwrap();
        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "root's file\n");
    }

    #[test]
    fn a_dangling_symlink_cannot_make_the_writer_create_a_file_elsewhere() {
        // The classic: point the log's name at a path that does not exist yet,
        // and let root's O_CREAT make it.
        let dir = scratch("dangling");
        let target = dir.join("created-by-root");
        std::os::unix::fs::symlink(&target, dir.join(AUDIT_FILE_NAME)).unwrap();
        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!target.exists(), "the link's target was created");
    }

    #[test]
    fn a_log_with_a_second_name_is_refused() {
        let dir = scratch("hardlink");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        std::fs::hard_link(dir.join(AUDIT_FILE_NAME), dir.join("elsewhere")).unwrap();
        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        assert!(err.to_string().contains("it has 2 names"), "{err}");
        assert_eq!(read_chain(&dir).len(), 1);
    }

    #[test]
    fn a_log_others_can_read_or_write_is_refused() {
        for mode in [0o644, 0o620, 0o604] {
            let dir = scratch(&format!("mode-{mode:o}"));
            let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
            std::fs::set_permissions(
                dir.join(AUDIT_FILE_NAME),
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
            let err = JsonlLog::opened_for_test(&dir)
                .append(&refusal)
                .unwrap_err();
            assert!(err.to_string().contains("only its owner may"), "{err}");
        }
    }

    #[test]
    fn a_log_owned_by_someone_else_is_refused() {
        let dir = scratch("owner");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let me = std::fs::metadata(&dir).unwrap().uid();
        let mut log = JsonlLog::opened_for_test_as(&dir, me.wrapping_add(1));
        let err = log.append(&refusal).unwrap_err();
        assert!(err.to_string().contains("only uid"), "{err}");
        assert!(format!("{log:?}").contains("Opened"), "{log:?}");
    }

    #[test]
    fn a_directory_where_the_log_belongs_is_refused() {
        let dir = scratch("dir");
        std::fs::create_dir(dir.join(AUDIT_FILE_NAME)).unwrap();
        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        assert!(err.to_string().starts_with("cannot open"), "{err}");
    }

    #[test]
    fn a_torn_tail_on_disk_is_refused_by_the_writer_and_named_by_the_verifier() {
        let dir = scratch("torn");
        for _ in 0..2 {
            let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        }
        let path = dir.join(AUDIT_FILE_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 30);
        std::fs::write(&path, &bytes).unwrap();

        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        let message = err.to_string();
        assert!(
            message.starts_with(&format!("the audit log {} ends in damage", path.display())),
            "{message}"
        );
        assert!(message.contains("not an audit record"), "{message}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing was appended");
        let verified = Chain::from_jsonl(std::str::from_utf8(&bytes).unwrap());
        assert!(
            verified
                .unwrap_err()
                .to_string()
                .starts_with("line 2 is not an audit record")
        );
    }

    #[test]
    fn an_edited_last_record_on_disk_stops_the_writer_and_the_verifier_names_it() {
        // Someone with the file rewrote what the last record says ran, and
        // left its hash alone. Chaining a new record onto it would vouch for
        // the forgery; the writer refuses at the record the verifier reports.
        let dir = scratch("edited");
        for _ in 0..2 {
            let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        }
        let path = dir.join(AUDIT_FILE_NAME);
        let mut records = read_chain(&dir);
        records[1].argv.push("--smuggled".to_owned());
        let forged = format!("{}\n{}\n", records[0].to_jsonl(), records[1].to_jsonl());
        std::fs::write(&path, &forged).unwrap();

        let err = JsonlLog::opened_for_test(&dir)
            .append(&refusal)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("the last record, 2, was edited: its hash no longer covers"),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), forged);
        assert!(
            Chain::from_jsonl(&forged)
                .unwrap_err()
                .to_string()
                .starts_with("record 2 was edited")
        );
    }

    #[test]
    fn a_held_lock_makes_the_writer_wait_then_refuse() {
        let dir = scratch("busy");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let holder = File::options()
            .read(true)
            .open(dir.join(AUDIT_FILE_NAME))
            .unwrap();
        flock(&holder, FlockOperation::LockExclusive).unwrap();

        let started = Instant::now();
        let err = JsonlLog::opened_for_test(&dir)
            .with_lock_wait(Duration::from_millis(40))
            .append(&refusal)
            .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert!(err.to_string().contains("stayed locked for 40 ms"), "{err}");

        drop(holder);
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        assert_eq!(read_chain(&dir).len(), 2);
    }

    /// Holds the lock on the log while a second writer, with `wait` to spare,
    /// waits for it; runs `meanwhile` on the log's path; then lets go and
    /// returns what the waiting writer got.
    fn while_a_writer_waits(
        dir: &Path,
        meanwhile: impl FnOnce(&Path),
    ) -> Result<crate::audit::AuditReceipt, AuditError> {
        let path = dir.join(AUDIT_FILE_NAME);
        let holder = File::options().read(true).open(&path).unwrap();
        flock(&holder, FlockOperation::LockExclusive).unwrap();
        let waiting = dir.to_path_buf();
        let writer = std::thread::spawn(move || {
            JsonlLog::opened_for_test(&waiting)
                .with_lock_wait(Duration::from_secs(30))
                .append(&refusal)
        });
        // Long enough for the writer to be waiting on the lock. Were it not
        // yet, it would open whatever `meanwhile` left at the path, which is
        // the outcome these tests require anyway.
        std::thread::sleep(Duration::from_millis(300));
        meanwhile(&path);
        drop(holder);
        writer.join().unwrap()
    }

    #[test]
    fn a_log_deleted_while_a_writer_waits_never_takes_the_record_with_it() {
        // Locked after the delete, the old file had no name left: a record
        // appended there would vanish when it was closed, receipt and all.
        let dir = scratch("deleted-while-waiting");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let receipt =
            while_a_writer_waits(&dir, |path| std::fs::remove_file(path).unwrap()).unwrap();
        assert_eq!(receipt.seq(), Sequence::first());
        let live = read_chain(&dir);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].hash, receipt.hash());
    }

    #[test]
    fn a_log_moved_aside_while_a_writer_waits_keeps_its_evidence_untouched() {
        // What the damaged-tail refusal tells an operator to do. The moved log
        // is evidence and gains nothing; the record starts the chain at the
        // log's path, as the operator meant.
        let dir = scratch("moved-while-waiting");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let aside = dir.join("audit.jsonl.damaged");
        let receipt =
            while_a_writer_waits(&dir, |path| std::fs::rename(path, &aside).unwrap()).unwrap();
        assert_eq!(receipt.seq(), Sequence::first());
        let kept = std::fs::read_to_string(&aside).unwrap();
        assert_eq!(Chain::from_jsonl(&kept).unwrap().len(), 1);
        let live = read_chain(&dir);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].hash, receipt.hash());
    }

    #[test]
    fn a_log_replaced_while_a_writer_waits_is_written_in_its_replacement() {
        // A new file under the name: the directory names another inode than
        // the one locked, so the writer opens the replacement and starts its
        // chain there.
        let dir = scratch("replaced-while-waiting");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let aside = dir.join("old.jsonl");
        let receipt = while_a_writer_waits(&dir, |path| {
            std::fs::rename(path, &aside).unwrap();
            std::os::unix::fs::OpenOptionsExt::mode(
                File::options().write(true).create_new(true),
                0o600,
            )
            .open(path)
            .unwrap();
        })
        .unwrap();
        assert_eq!(receipt.seq(), Sequence::first());
        assert_eq!(read_chain(&dir).len(), 1);
        assert_eq!(std::fs::read_to_string(&aside).unwrap().lines().count(), 1);
    }

    #[test]
    fn a_log_that_keeps_changing_under_the_writer_is_refused_once_the_wait_runs_out() {
        // Every attempt finds the log replaced: the writer gives up at its
        // bound rather than looping, and it does not start the bound over.
        // Within the bound, it tries until the log holds still: the three
        // races above.
        let path = Path::new("/var/lib/xudo/audit.jsonl");
        let mut attempts = 0;
        let err = until_current(Patience::from_now(Duration::ZERO), path, &mut || {
            attempts += 1;
            Ok(None)
        })
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert!(
            err.to_string()
                .contains("each time this writer took its lock"),
            "{err}"
        );
    }

    #[test]
    fn the_record_reaches_the_mirrors_while_the_log_is_still_locked() {
        // Sent after the lock was released, a record could be chained onto by
        // the next writer before its mirror refused it — and the cut back to
        // where the log ended would then take the other writer's receipted
        // record too.
        let dir = scratch("publish-locked");
        let path = dir.join(AUDIT_FILE_NAME);
        let mut seen_lock = None;
        let record = JsonlLog::opened_for_test(&dir)
            .write(&refusal, &|_| Ok(()), &mut |_| {
                let other = File::open(&path).unwrap();
                seen_lock = Some(flock(&other, FlockOperation::NonBlockingLockExclusive));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen_lock, Some(Err(Errno::WOULDBLOCK)));
        assert_eq!(read_chain(&dir), [record]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_relayed_stop_cannot_land_while_the_log_is_locked() {
        // Attack: `sudo` relays the caller's SIGTSTP or SIGTERM to the gate
        // while the gate holds the log's lock. Held, they stay pending. The
        // kernel's own view of this thread's blocked set, read inside the
        // lock, shows them held; once the append returns they are let go.
        fn blocked() -> u64 {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let line = status
                .lines()
                .find(|line| line.starts_with("SigBlk:"))
                .unwrap();
            u64::from_str_radix(line.trim_start_matches("SigBlk:").trim(), 16).unwrap()
        }
        let dir = scratch("held-signals");
        let before = blocked();
        let mut inside = None;
        JsonlLog::opened_for_test(&dir)
            .write(&refusal, &|_| Ok(()), &mut |_| {
                inside = Some(blocked());
                Ok(())
            })
            .unwrap();
        let held = inside.unwrap();
        assert_eq!(held & crate::HELD_SIGNALS, crate::HELD_SIGNALS);
        assert_eq!(blocked(), before);
    }

    #[test]
    fn a_failed_append_on_the_real_file_is_cut_back() {
        // The cut-back itself, on a real descriptor: the fake shows when it is
        // called, this shows what it does.
        let dir = scratch("truncate");
        let _ = JsonlLog::opened_for_test(&dir).append(&refusal).unwrap();
        let path = dir.join(AUDIT_FILE_NAME);
        let before = std::fs::read(&path).unwrap();
        let dir_fd = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mut file = HostLogFile {
            file: File::options().append(true).read(true).open(&path).unwrap(),
            dir: dir_fd.as_fd(),
        };
        file.append(b"{\"partial").unwrap();
        file.truncate(before.len() as u64).unwrap();
        file.sync_dir().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(format!("{file:?}").contains("HostLogFile"));
    }

    /// What the walk says first on this platform. On Linux it reaches the
    /// components, so the component's own fault is reported. Off Linux there
    /// is no mount table, and the walk refuses on that before it looks at any
    /// component: the fail-closed answer, and the only one these tests can
    /// observe there. The walk itself is tested against a fake mount table in
    /// `trust.rs`, on every platform.
    #[cfg(target_os = "linux")]
    fn first_refusal<'a>(on_linux: &'a str, _elsewhere: &'a str) -> &'a str {
        on_linux
    }
    #[cfg(not(target_os = "linux"))]
    fn first_refusal<'a>(_on_linux: &'a str, elsewhere: &'a str) -> &'a str {
        elsewhere
    }

    const NO_MOUNT_TABLE: &str = "mount table cannot be checked";

    #[test]
    fn the_directory_must_pass_the_walk_from_the_root() {
        // A checkout is the developer's, not root's.
        let err = JsonlLog::in_dir(env!("CARGO_MANIFEST_DIR"))
            .append(&refusal)
            .unwrap_err();
        let expected = first_refusal("not root", NO_MOUNT_TABLE);
        assert!(err.to_string().contains(expected), "{err}");
        // A path through a link is refused at the link: merged-/usr Linux has
        // /bin -> usr/bin, macOS has /tmp -> private/tmp.
        let through_link = ["/bin", "/tmp"]
            .into_iter()
            .find(|candidate| {
                std::fs::symlink_metadata(candidate).is_ok_and(|meta| meta.is_symlink())
            })
            .expect("this host has neither /bin nor /tmp as a link");
        let err = JsonlLog::in_dir(through_link).append(&refusal).unwrap_err();
        let expected = first_refusal("symbolic link", NO_MOUNT_TABLE);
        assert!(err.to_string().contains(expected), "{err}");
        // Not absolute is refused before any walk, on every platform.
        let err = JsonlLog::in_dir("relative/dir")
            .append(&refusal)
            .unwrap_err();
        assert!(err.to_string().contains("not absolute"), "{err}");
    }

    /// A root-owned directory nobody, root included, can create a file in:
    /// `/proc` on Linux, the sealed system volume on macOS.
    #[cfg(target_os = "linux")]
    const NO_CREATE_DIR: &str = "/proc";
    #[cfg(not(target_os = "linux"))]
    const NO_CREATE_DIR: &str = "/usr/bin";

    #[test]
    fn a_trusted_directory_the_log_cannot_be_created_in_fails_closed() {
        // On Linux the walk passes, so this is the system path end to end:
        // open, refused by the kernel, reported, nothing written. Off Linux
        // the walk refuses first, so nothing is opened at all.
        let err = JsonlLog::in_dir(NO_CREATE_DIR)
            .append(&refusal)
            .unwrap_err();
        let expected = first_refusal("cannot open", NO_MOUNT_TABLE);
        assert!(err.to_string().contains(expected), "{err}");
    }

    #[test]
    fn the_system_log_is_under_var_lib_xudo_where_the_configuration_says() {
        assert_eq!(AUDIT_DIR, "/var/lib/xudo");
        assert_eq!(AUDIT_FILE_NAME, "audit.jsonl");
        assert_eq!(
            Path::new(AUDIT_DIR).join(AUDIT_FILE_NAME),
            xudo_config::SystemPaths::default().audit_log()
        );
        let rendered = format!("{:?}", JsonlLog::system());
        assert!(rendered.contains("/var/lib/xudo"), "{rendered}");
        assert!(rendered.contains("5s"), "{rendered}");
    }

    #[test]
    fn the_fake_sink_and_the_real_log_agree_on_what_follows() {
        // A consumer's tests use the fake; production uses the log. A builder
        // that passes one and fails the other would be found late.
        let dir = scratch("agree");
        let mut real = JsonlLog::opened_for_test(&dir);
        let mut fake = FakeAuditSink::new();
        for _ in 0..2 {
            assert_eq!(
                real.append(&refusal).unwrap().seq(),
                fake.append(&refusal).unwrap().seq()
            );
        }
        let restart = |_: Option<&Record>| refusal(None);
        assert_eq!(
            real.append(&restart).unwrap_err(),
            fake.append(&restart).unwrap_err()
        );
        assert_eq!(read_chain(&dir), fake.records());
        let finished =
            |previous: Option<&Record>| refusal(previous).with_outcome(Outcome::Exited { code: 0 });
        assert!(real.append(&finished).is_ok());
    }

    /// A refusal whose line is `MAX_RECORD_BYTES + extra` bytes long, after
    /// whatever record comes before it.
    fn padded_to_the_limit(extra: usize) -> impl Fn(Option<&Record>) -> Record {
        move |previous| {
            let bare = Record::after(
                previous,
                Decision::Denied,
                vec![String::new()],
                "unattested",
            );
            let room = MAX_RECORD_BYTES - bare.to_jsonl().len() + extra;
            Record::after(
                previous,
                Decision::Denied,
                vec!["x".repeat(room)],
                "unattested",
            )
        }
    }

    #[test]
    fn the_fake_sink_refuses_exactly_the_records_too_long_for_the_real_log() {
        // A builder padded by a long argv passed every test against the fake
        // and failed with TooLarge only in production. The two now share one
        // check, and agree at the byte.
        let dir = scratch("agree-size");
        let mut real = JsonlLog::opened_for_test(&dir);
        let mut fake = FakeAuditSink::new();
        let at_limit = padded_to_the_limit(0);
        assert_eq!(
            real.append(&at_limit).unwrap().seq(),
            fake.append(&at_limit).unwrap().seq()
        );
        let over = padded_to_the_limit(1);
        let refused = real.append(&over).unwrap_err();
        assert_eq!(
            refused,
            AuditError::TooLarge {
                size: MAX_RECORD_BYTES + 1,
                max: MAX_RECORD_BYTES
            }
        );
        assert_eq!(fake.append(&over).unwrap_err(), refused);
        assert_eq!(read_chain(&dir), fake.records());
        assert_eq!(fake.records().len(), 1);
    }

    /// Both arms run: a duplicated record is not chained, and a size refusal is.
    fn is_not_chained(error: &AuditError) -> bool {
        matches!(error, AuditError::NotChained(_))
    }

    /// File length when `path` exists. Called for a real file and a missing one.
    fn snapshot_refuses_overflow_and_does_not_touch_the_system_log(dir: &Path) {
        let huge = dir.join(AUDIT_FILE_NAME);
        std::fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_AUDIT_SNAPSHOT + 1)
            .unwrap();
        std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            AuditSink::snapshot(&JsonlLog::opened_for_test(dir)).unwrap_err(),
            snapshot_too_large(MAX_AUDIT_SNAPSHOT + 1)
        );

        let directory = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let read_err = read_owned(directory, dir, MAX_AUDIT_SNAPSHOT).unwrap_err();
        assert!(read_err.to_string().contains("cannot read"), "{read_err}");

        let present = dir.join("len-probe");
        std::fs::write(&present, b"xy").unwrap();
        assert_eq!(metadata_len(&present), Some(2));
        assert_eq!(metadata_len(&dir.join("no-such-len")), None);
        let system = Path::new(AUDIT_DIR).join(AUDIT_FILE_NAME);
        let before = metadata_len(&system);
        let _ = AuditSink::snapshot(&JsonlLog::in_dir(AUDIT_DIR));
        assert_eq!(metadata_len(&system), before);
    }

    fn metadata_len(path: &Path) -> Option<u64> {
        match std::fs::metadata(path) {
            Ok(meta) => Some(meta.len()),
            Err(_) => None,
        }
    }

    #[test]
    fn a_snapshot_parses_a_bounded_log_and_refuses_damage() {
        let path = Path::new("audit.jsonl");
        assert!(parse_log_bounded(path, b"").unwrap().is_empty());
        let record = Record::after(None, Decision::Denied, Vec::new(), "human");
        let mut one = record.to_jsonl().into_bytes();
        one.push(b'\n');
        assert_eq!(parse_log_bounded(path, &one).unwrap(), vec![record.clone()]);
        let malformed = parse_log_bounded(path, b"not json\n").unwrap_err();
        assert!(
            malformed.to_string().contains("not an audit record"),
            "{malformed}"
        );
        let mut duplicated = one.clone();
        duplicated.extend_from_slice(&one);
        let inconsistent = parse_log_bounded(path, &duplicated).unwrap_err();
        assert!(is_not_chained(&inconsistent), "{inconsistent}");
        assert!(!is_not_chained(&snapshot_too_large(0)));
        assert_eq!(audit_snapshot_len(0).unwrap(), 0);
        assert_eq!(audit_snapshot_len(-1).unwrap_err(), snapshot_too_large(0));
        assert_eq!(
            audit_snapshot_len(
                i64::try_from(MAX_AUDIT_SNAPSHOT.saturating_add(1)).unwrap_or(i64::MAX)
            )
            .unwrap_err(),
            snapshot_too_large(MAX_AUDIT_SNAPSHOT + 1)
        );
        let stat_err = io_errno::<rustix::fs::Stat>("fstat", path, Err(Errno::IO)).unwrap_err();
        assert!(stat_err.to_string().contains("fstat"), "{stat_err}");
        assert_eq!(
            prepare_snapshot(Err(stat_err.clone()), path, 0).unwrap_err(),
            stat_err
        );
        let dir = scratch("snapshot-check");
        let probe = dir.join("probe");
        std::fs::write(&probe, b"ok").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = std::fs::metadata(&probe).unwrap().uid();
        let stat = fstat(std::fs::File::open(&probe).unwrap()).unwrap();
        assert!(prepare_snapshot(Ok(stat), &probe, owner).is_ok());
        let read_err = AuditError::Io {
            op: "read",
            path: probe.display().to_string(),
            reason: "io".into(),
        };
        assert_eq!(
            parse_snapshot(Err(read_err.clone()), &probe).unwrap_err(),
            read_err
        );
        assert!(parse_snapshot(Ok(Vec::new()), &probe).unwrap().is_empty());
    }

    #[test]
    fn a_snapshot_reads_a_private_log_and_does_not_create_one() {
        let dir = scratch("snapshot");
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let open = |path: &Path| {
            Ok(rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap())
        };
        assert!(read_walked(&dir, &open, owner).unwrap().is_empty());
        let refused = read_walked(
            &dir,
            &|_| {
                Err(TrustError::NotAbsolute {
                    at: "refused".to_owned(),
                })
            },
            owner,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            AuditError::Untrusted(TrustError::NotAbsolute {
                at: "refused".to_owned(),
            })
        );

        let log = JsonlLog::opened_for_test(&dir);
        assert!(AuditSink::snapshot(&log).unwrap().is_empty());
        let mut writer = JsonlLog::opened_for_test(&dir);
        let _ = writer.append(&refusal).unwrap();
        let written = AuditSink::snapshot(&JsonlLog::opened_for_test(&dir)).unwrap();
        assert_eq!(written.len(), 1);
        let trail = crate::audit::AuditTrail::new(JsonlLog::opened_for_test(&dir));
        assert_eq!(AuditSink::snapshot(&trail).unwrap(), written);

        std::fs::write(dir.join(AUDIT_FILE_NAME), b"").unwrap();
        std::fs::set_permissions(
            dir.join(AUDIT_FILE_NAME),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            AuditSink::snapshot(&JsonlLog::opened_for_test(&dir))
                .unwrap()
                .is_empty()
        );

        std::fs::write(dir.join(AUDIT_FILE_NAME), b"not json\n").unwrap();
        std::fs::set_permissions(
            dir.join(AUDIT_FILE_NAME),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            AuditSink::snapshot(&JsonlLog::opened_for_test(&dir))
                .unwrap_err()
                .to_string()
                .contains("not an audit record")
        );
        assert!(
            JsonlLog::opened_for_test(&dir)
                .matching_record(&mut |_| true)
                .unwrap_err()
                .to_string()
                .contains("not an audit record")
        );

        std::fs::set_permissions(
            dir.join(AUDIT_FILE_NAME),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(
            AuditSink::snapshot(&JsonlLog::opened_for_test(&dir))
                .unwrap_err()
                .to_string()
                .contains("mode")
        );

        std::fs::remove_file(dir.join(AUDIT_FILE_NAME)).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join(AUDIT_FILE_NAME)).unwrap();
        assert!(
            AuditSink::snapshot(&JsonlLog::opened_for_test(&dir))
                .unwrap_err()
                .to_string()
                .contains("symbolic link")
        );
        std::fs::remove_file(dir.join(AUDIT_FILE_NAME)).unwrap();

        snapshot_refuses_overflow_and_does_not_touch_the_system_log(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_half_written_audit_tail_is_not_corruption() {
        let dir = scratch("torn-tail");
        let mut writer = JsonlLog::opened_for_test(&dir);
        let denial = |previous: Option<&Record>| {
            Record::after(previous, Decision::Denied, vec!["kept".into()], "human")
        };
        let _ = writer.append(&denial).unwrap();
        let kept = AuditSink::snapshot(&JsonlLog::opened_for_test(&dir)).unwrap();
        let path = dir.join(AUDIT_FILE_NAME);
        let good_len = std::fs::metadata(&path).unwrap().len();
        let mut torn = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut torn, br#"{"seq":1,"torn":"#).unwrap();
        drop(torn);
        let found = JsonlLog::opened_for_test(&dir)
            .matching_record(&mut |record| record.argv.first().is_some_and(|arg| arg == "kept"))
            .unwrap();
        assert_eq!(found.as_ref(), kept.first());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(good_len)
            .unwrap();

        let second = Record::after(
            kept.first(),
            Decision::Allowed,
            vec!["bound".into()],
            "human",
        );
        let line = second.to_jsonl();
        let split = line.len().saturating_div(2);
        let mut held = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        flock(held.as_fd(), FlockOperation::NonBlockingLockExclusive).unwrap();
        std::io::Write::write_all(&mut held, &line.as_bytes()[..split]).unwrap();
        let dir_for_reader = dir.clone();
        let reader = std::thread::spawn(move || {
            JsonlLog::opened_for_test(&dir_for_reader).matching_record(&mut |record| {
                record.argv.first().is_some_and(|arg| arg == "bound")
            })
        });
        std::thread::sleep(Duration::from_millis(200));
        std::io::Write::write_all(&mut held, &line.as_bytes()[split..]).unwrap();
        std::io::Write::write_all(&mut held, b"\n").unwrap();
        drop(held);
        let bound = reader.join().unwrap().unwrap();
        assert_eq!(bound.unwrap().argv, vec!["bound".to_owned()]);

        let blocked = JsonlLog::opened_for_test(&dir).with_lock_wait(Duration::ZERO);
        let guard = std::fs::File::open(&path).unwrap();
        flock(guard.as_fd(), FlockOperation::NonBlockingLockExclusive).unwrap();
        let busy = blocked.matching_record(&mut |_| true).unwrap_err();
        assert!(busy.to_string().contains("stayed locked"), "{busy}");
        drop(guard);

        let owner = std::fs::metadata(&dir).unwrap().uid();
        let untrusted = find_walked(
            &dir,
            &|_| {
                Err(TrustError::NotAbsolute {
                    at: "refused".to_owned(),
                })
            },
            owner,
            LOCK_WAIT,
            &mut |_| true,
        )
        .unwrap_err();
        assert!(
            untrusted.to_string().contains("cannot be trusted"),
            "{untrusted}"
        );

        let missing = scratch("no-audit-file");
        assert!(
            JsonlLog::opened_for_test(&missing)
                .matching_record(&mut |_| true)
                .unwrap()
                .is_none()
        );

        let capped = std::fs::File::open(&path).unwrap();
        let too_big = read_owned(OwnedFd::from(capped), &path, 1).unwrap_err();
        assert!(too_big.to_string().contains("bytes"), "{too_big}");

        let trail = crate::audit::AuditTrail::new(JsonlLog::opened_for_test(&dir));
        let via_trail = AuditSink::find_record(&trail, &mut |record| {
            record.argv.first().is_some_and(|arg| arg == "kept")
        })
        .unwrap();
        assert_eq!(via_trail.unwrap().argv, vec!["kept".to_owned()]);

        let mut fake = FakeAuditSink::new();
        let _ = fake.append(&denial).unwrap();
        assert!(
            AuditSink::find_record(&fake, &mut |_| true)
                .unwrap()
                .is_some()
        );
        assert!(
            AuditSink::find_record(&fake, &mut |_| false)
                .unwrap()
                .is_none()
        );
        let failed = AuditSink::find_record(&FindSnapshotFails, &mut |_| true).unwrap_err();
        assert!(failed.to_string().contains("snapshot"), "{failed}");
        let mut sink = FindSnapshotFails;
        let appended = AuditSink::append(&mut sink, &denial).unwrap_err();
        assert!(appended.to_string().contains("no"), "{appended}");

        let walked = AuditSink::find_record(&JsonlLog::in_dir(&dir), &mut |_| true).unwrap_err();
        assert!(walked.to_string().contains("cannot be trusted"), "{walked}");
        let opened = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let found = find_walked(
            &dir,
            &|_| Ok(opened.try_clone().unwrap()),
            owner,
            LOCK_WAIT,
            &mut |record| record.argv.first().is_some_and(|arg| arg == "kept"),
        )
        .unwrap();
        assert_eq!(found.unwrap().argv, vec!["kept".to_owned()]);

        let calls = std::cell::Cell::new(0_u8);
        for fail_on in [0_u8, 1] {
            calls.set(0);
            let stat_fails = find_opened(
                opened.as_fd(),
                &dir,
                owner,
                LOCK_WAIT,
                &|fd| {
                    calls.set(calls.get() + 1);
                    if calls.get() > fail_on {
                        Err(Errno::IO)
                    } else {
                        rustix::fs::fstat(fd)
                    }
                },
                &mut |_| true,
            )
            .unwrap_err();
            assert!(stat_fails.to_string().contains("fstat"), "{stat_fails}");
        }

        let where_ = Path::new("scan");
        assert!(
            scan_error(where_, ScanError::Overread { got: 9, max: 4 })
                .to_string()
                .contains('9'),
        );
        assert!(
            scan_error(where_, ScanError::Source("short read".to_owned()))
                .to_string()
                .contains("short read")
        );
        assert!(
            scan_error(where_, ScanError::Tail(TailError::Edited { seq: 1 }))
                .to_string()
                .contains("damage")
        );
        assert!(
            scan_error(
                where_,
                ScanError::Chain(xudo_audit::ChainError::Edited { seq: 2 })
            )
            .to_string()
            .contains("follow")
        );
    }

    #[test]
    fn a_bounded_read_reports_seek_read_and_length_failures() {
        let path = Path::new("window");
        let seek = limited_window(
            path,
            Err(std::io::Error::other("seek")),
            Ok(0),
            Vec::new(),
            4,
        )
        .unwrap_err();
        assert!(seek.to_string().contains("seek"), "{seek}");
        let read = limited_window(
            path,
            Ok(0),
            Err(std::io::Error::other("read")),
            Vec::new(),
            4,
        )
        .unwrap_err();
        assert!(read.to_string().contains("read"), "{read}");
        let kept = limited_window(path, Ok(0), Ok(4), b"abcdef".to_vec(), 4).unwrap();
        assert_eq!(kept, b"abcd");
        let exact = limited_window(path, Ok(0), Ok(2), b"ab".to_vec(), 2).unwrap();
        assert_eq!(exact, b"ab");
        assert_eq!(file_len(4).unwrap(), 4);
        assert_eq!(file_len(-1).unwrap_err(), snapshot_too_large(0));
        let source = window_bytes(Err(snapshot_too_large(3))).unwrap_err();
        assert_eq!(source, ScanError::Source(snapshot_too_large(3).to_string()));
        assert_eq!(window_bytes(Ok(b"z".to_vec())).unwrap(), b"z");
        let mut dummy = std::fs::File::open("/dev/null").unwrap();
        let refused =
            bounded_scan(path, Err(snapshot_too_large(0)), &mut dummy, &mut |_| true).unwrap_err();
        assert_eq!(refused, snapshot_too_large(0));
    }

    #[test]
    fn a_log_that_is_not_a_regular_file_is_not_a_trail() {
        let dir = scratch("audit-not-a-file");
        std::fs::create_dir(dir.join(AUDIT_FILE_NAME)).unwrap();
        let directory = JsonlLog::opened_for_test(&dir)
            .matching_record(&mut |_| true)
            .unwrap_err();
        assert!(
            directory.to_string().contains("not a regular file"),
            "{directory}"
        );
        std::fs::remove_dir(dir.join(AUDIT_FILE_NAME)).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join(AUDIT_FILE_NAME)).unwrap();
        let link = JsonlLog::opened_for_test(&dir)
            .matching_record(&mut |_| true)
            .unwrap_err();
        assert!(link.to_string().contains("symbolic link"), "{link}");
    }

    #[test]
    fn a_mode_change_while_the_audit_lock_is_held_is_refused() {
        let dir = scratch("mode-while-locked");
        let mut writer = JsonlLog::opened_for_test(&dir);
        let _ = writer
            .append(&|previous| {
                Record::after(previous, Decision::Denied, vec!["kept".into()], "human")
            })
            .unwrap();
        let path = dir.join(AUDIT_FILE_NAME);
        let guard = std::fs::File::open(&path).unwrap();
        flock(guard.as_fd(), FlockOperation::NonBlockingLockExclusive).unwrap();
        let dir_for_reader = dir.clone();
        let reader = std::thread::spawn(move || {
            JsonlLog::opened_for_test(&dir_for_reader).matching_record(&mut |_| true)
        });
        std::thread::sleep(Duration::from_millis(200));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(guard);
        let error = reader.join().unwrap().unwrap_err();
        assert!(error.to_string().contains("mode"), "{error}");
    }

    struct FindSnapshotFails;

    impl AuditSink for FindSnapshotFails {
        fn append_checked(
            &mut self,
            _build: &dyn Fn(Option<&Record>) -> Record,
            _check: &dyn Fn(&Record) -> Result<(), AuditError>,
        ) -> Result<crate::audit::AuditReceipt, AuditError> {
            Err(AuditError::Unavailable {
                reason: "no".to_owned(),
            })
        }

        fn snapshot(&self) -> Result<Vec<Record>, AuditError> {
            Err(AuditError::Unavailable {
                reason: "snapshot".to_owned(),
            })
        }
    }
}
