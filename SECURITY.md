# Security

## Status

**Beta. Not externally audited.** Do not deploy xudo where compromise would
have unacceptable consequences. The CLI, rule format, and service enrollment
may change before 1.0.

The package and plain `xudo install` install only the password-authenticated
gate rule. The passwordless agent path is off until an operator enrolls a
service harness, grants it an exact rule, and explicitly runs
`sudo xudo install --agent-path` on sudo or sudo-rs. OpenDoas does not support
that opt-in path. Enrollment alone grants no command. A registry entry with
`way = "session"` (a harness running in the human's own account) is refused
at load, and the whole registry then fails closed. A harness sharing the
human's uid cannot be separated from the human at
`kernel.yama.ptrace_scope = 0` (a process of that uid can read a typed
password, and `xudo watch` accepts a same-uid watcher on another tty), and one
person cannot review themselves. Run every harness as a separate service
account (`xudo agent enrol`). A service harness's own account is trusted exactly like the
harness: a process of that account outside the unit (an SSH key login, a cron
or at job, a lingering user manager) is not in the scope, but it can edit the
harness's home directory and configuration, or kill the harness so the unit
restarts it with edited settings inside the scope. Give the service account no
logins, no SSH keys, no cron or at jobs and no lingering user manager. At 0
such a process can also attach to the harness and act from inside its scope,
so `sudo xudo install --agent-path` refuses while the live
`kernel.yama.ptrace_scope` is 0 or cannot be read, and the broker and the gate
read the live value again on every passwordless run: at 0, with no Yama, or
when it cannot be read, they refuse with `ptrace_scope_open` and mint and run
nothing, and `xudo doctor` shows the agent path as `disabled`. At 0,
`--raise-ptrace-scope` writes only a sysctl drop-in and leaves the agent path
off; it takes effect only after `sudo sysctl --system` or reboot, and then the
install turns the path on.

The human decisions the agent path depends on are made where the requester
cannot answer them: never its stdin, stdout or `/dev/tty`, and never a uid it
controls. These are the password the machine's own `sudo` asks of the reviewer
or root (xudo never sees it; an enrolled harness account has no usable
password), a reviewer account that is never a harness account, and root
through the machine's own `sudo`. "Needs a human" never resolves by itself;
with no human, it does not run. `xudo watch`
(`confirm_human_path`) is an optional extra on the human path, off by default,
and the agent path never depends on it. It requires only a different session,
a different terminal and a pty or virtual console for a watcher of the
requester's own uid: a process of that uid can open a pty in a new session and
answer its own prompt. Treat a watch approval as an extra check on the human
path; the password at `-auth` still applies.

## Security boundary

The policy boundary is the root-owned rules and their argument matchers. The
compiled-in deny-list is defense in depth; the broker and gate both check
policy. A
passwordless run additionally requires kernel-attested membership in a live
root-created cgroup scope, a matching root-owned harness registry entry, an
exact rule for that harness, and the installed opt-in backend rule. Caller
names, environment variables, command-line text, and process ancestry are
audit hints only. Any missing, stale, unreadable, or mismatched state fails
closed.

The deny-list is defense in depth; it cannot enumerate every program or
configuration that can become a root shell. Keep rules narrow and review every
argument matcher. `path-under` is a lexical comparison, not filesystem
containment, and must not be used for a program that opens an argument path as
root. The `remove-path` operation is separate: it walks a fixed configured
tree with ownership checks and depth and entry-count bounds.

The service account and its systemd scope authenticate the harness; they do not
confine malicious code inside the account. Do not give that account unrelated
privileges or credentials it should not use. xudo does not provide Landlock
confinement. The account's access to files, networks, and services remains a
host configuration responsibility.

## Limits

- xudo controls only requests routed through xudo. `sudo`, root shells,
  privileged groups, daemons, containers, and other host mechanisms remain
  separate paths to root. `xudo doctor` reports paths it can inspect but
  cannot prove that no other path exists.
- A root user or compromised kernel can alter xudo, its rules, registry, queue,
  service, or audit state. The hash-chained audit file and journal copies can
  expose some edits; they are not an external trust anchor or protection from
  malicious root.
- Audit hints include a bounded, caller-controlled `argv[0]`, argument count,
  and argument length, but no later arguments and no digest. A process can
  rewrite its title, and a failed read is recorded as `unavailable`. Hints
  never change an authorization decision.
- An `ask-human` entry is The human decisions the agent path depends on are made where the requester
cannot answer them: never its stdin, stdout or `/dev/tty`, and never a uid it
controls. These are the password the machine's own `sudo` asks of the reviewer
or root (xudo never sees it; an enrolled harness account has no usable
password), a reviewer account that is never a harness account, and root
through the machine's own `sudo`. "Needs a human" never resolves by itself;
with no human, it does not run. `xudo watch` Root-held `ask-human` entries are written by the broker and read through it;
  the requester can see its own entry but cannot edit, claim, release, or
  answer it. `ido` asks the broker to release or run an entry; it does not
  rewrite queue files. The reviewer rechecks policy and enters the host
  backend's password before a queued command runs.
- Root's thaw lifts every freeze marker. A reviewer's thaw removes only their
  uid marker, not `frozen-h-<label>`. An attested harness cannot freeze or thaw;
  a harness account outside its scope can freeze its own uid marker. Only
  `sudo xudo thaw` lifts a harness marker.
- A broad rule can grant broad root access. Rule packs are previewed and bound
  to the reviewed bytes and policy generation; installation still requires a
  root reviewer. Read the preview, especially any GTFOBins waiver.
- `sudo xudo rules add --reviewed` opens a path the operator names. An
  agent-owned FUSE mount with `allow_other` under that path can stall the root
  step (`O_NONBLOCK` does not help); the operator can interrupt it. Review
  packs from a directory you own.
- The system uses systemd and journald on Debian 13, Ubuntu 24.04, and Ubuntu
  26.04, amd64 and arm64. Other releases and distributions are not supported.

- A caller can make xudo stop by having the gate killed while it writes an
  audit record. The gate and the audit writer hold the catchable signals
  `sudo` relays, so a relayed stop, `SIGTERM`, `SIGHUP` or `SIGINT` waits
  until the record is written and the log's lock released. `SIGKILL` cannot
  be held: a caller that sends `SIGALRM` to its own `sudo` gets `SIGHUP` and
  `SIGTERM` sent to the gate and, about 2.5 seconds later, `SIGKILL`. The kill
  releases the lock. If it lands inside a record's `write`, the log can end
  in a partial record. That cut has been reasoned about from how the kernel
  stops a write, not reproduced, and the window is narrow: one write of one
  record, and passwordless refusals from an agent stop being appended past
  60 a minute.
  - **It fails closed.** Every later writer, the broker and the gate alike,
    finds a last line it cannot continue from and refuses every xudo request,
    the human path included, until an operator acts. Nothing is granted and
    no record is skipped. The machine's own `sudo` is not affected.
  - **xudo does not repair it by itself.** A partial last line looks the same
    as an edited one, and cutting it back automatically would remove the
    evidence of either.
  - **To recover,** keep the damaged log and let a new chain start:
    1. `sudo mv /var/lib/xudo/audit.jsonl /var/lib/xudo/audit.jsonl.damaged-$(date +%s)`.
       A writer that was waiting checks the name again once it holds the
       lock, so nothing is appended to the moved file.
    2. `sudo xudo audit --log /var/lib/xudo/audit.jsonl.damaged-<time> --against-journal`
       names the damaged line and compares the records before it with the
       ones journald received.
    3. Copy the damaged file to your incident records: purging the package
       deletes `/var/lib/xudo`.

    The next request starts a new chain at `/var/lib/xudo/audit.jsonl`.

The broker and gate both fail closed on policy, registry, queue, or audit
errors. That can make xudo unavailable until an operator fixes the host; it
does not grant a fallback command.

## Reporting a vulnerability

Open a **private security advisory** in the GitHub repository. Do not open a
public issue for anything that could be exploited. Include the affected
version, host and backend, the exact rule and request shape, and a minimal
reproduction that does not expose real credentials or customer data.

Design feedback is welcome as well. The product invariants are in
[`howiwork.md`](howiwork.md); a report that identifies a violation of one of
them is especially useful.
