# howiwork.md — the source of truth

This file describes the product that ships in xudo `0.1.0-beta.4`. The README,
site, man pages, and generated harness instructions derive from it. Keep their
claims consistent with this file and with the implementation.

## What xudo does

xudo is a Linux privilege broker for unattended agents running as dedicated
service accounts on persistent Debian/Ubuntu hosts. A harness calls `xudo exec`
with a program and its exact argument vector. xudo checks the request against
root-owned rules and their argument matchers, with a compiled-in deny-list as
defense in depth, then either runs it, queues it for a human, or refuses it.
The host's `sudo`, `sudo-rs`, or `doas` performs the
uid transition. xudo has no setuid binary.

The default install grants no passwordless execution. A verified, registered
harness can run a rule-allowed command without a password only when an operator
also enables the opt-in agent path. A normal human request uses the host's
password-authenticated path. An `ask-human` harness request enters a root-held
queue; a separate reviewer uses `ido` to review it and run it through the
password-authenticated path.

## The three invariants

1. **Agent detection is not a security boundary.** Authorization comes only from kernel-attested facts (`SO_PEERPIDFD` + a root-created cgroup scope under `xudo.slice`). `CLAUDECODE`, `argv[0]`, `comm`, `cmdline`, `/proc/<pid>/exe`, and process ancestry are *unauthenticated hints*: record them in the audit trail, never branch authorization on them. A **verified harness** means exactly two things together: the kernel attests the caller is inside a live root-created scope, and a root-written registry entry names that scope's harness. Never a program name, an environment variable, or anything the caller sends.
2. **No caller gets passwordless root by mistake or by default.** A command runs without a password only when the kernel attests the caller is inside a root-registered harness scope **and** a root-written rule allows that exact command for that harness. Everything else (a human, an unattested caller, a process that left its scope, a command no rule allows) takes the human path, where the machine's own `sudo` asks the password, or is denied. Misclassification may only withhold. Nothing the agent may run is closed to the human path.
3. **A human decision the agent path depends on is made where the requester cannot answer it.** Every such decision is made on a channel the requesting process tree cannot answer: never its stdin, stdout or `/dev/tty`, and never a uid it controls. These are: the password the machine's own `sudo` asks of the reviewer or root (xudo never sees it; an enrolled harness account has no usable password), a reviewer account that is never a harness account (an `ido` entry), or root through the machine's own `sudo` (`thaw`, `rules add --reviewed`, `install --agent-path`). "Needs a human" never resolves by itself; with no human, it does not run. `xudo watch` (`confirm_human_path`) is an optional extra on the human path, off by default: it does not claim to separate a same-uid requester, and the agent path never depends on it.

`xudo watch` checks only this: the broker accepts a watcher of the
requester's own uid in a different session on a different terminal (a pty or a
virtual console), and nothing more. A process of that uid can open a pty in a
new session and answer its own prompt. A watch approval is an extra check, not
proof of a human; on the human path the password at `-auth` still applies, and
the requester cannot supply it without the secret.

## Components and trust

- `xudo` is the unprivileged CLI used by people and harnesses.
- `xudod` is the root broker. It authenticates the connected process from
  kernel facts, checks root-owned policy, writes the audit trail, and manages
  the root-held review queue.
- `xudo-gate` is the separately invoked root executor. It independently checks
  the request and current policy, consumes the one-use request, and executes
  the validated file descriptor.
- The host privilege backend performs the uid transition. The `-auth` gate
  always follows the password path. The `-nopass` gate works only for an
  attested harness with a matching rule and only if root has explicitly
  installed its backend rule.
- `ido` reads the broker queue through the broker and asks the broker to release
  or run an entry. It does not rewrite the queue files. The requester can see
  its own entry, but cannot edit, claim, release, or answer it.

Authorization relies on a connected Unix socket peer and the kernel's
pidfd/cgroup evidence, plus a root-owned harness registry. User-controlled
names, environment, process ancestry, and command-line hints do not authorize.
The broker and gate both make decisions; any mismatch, stale generation,
missing state, or error fails closed.

"Verified harness" means only that the request came from a registered,
root-created scope. It says nothing about whether that agent, its prompts or
its inputs can be trusted: the rules alone bound what it may do.

## Harness enrollment and passwordless execution

The only enrollment path is the **service way**. An operator runs
`sudo xudo agent enrol LABEL --account ACCOUNT --reviewer USER -- PROGRAM ARGS`
for an existing dedicated account. Enrollment checks the account and its
privilege paths, then creates a root-owned registry record, a systemd service
drop-in, and a private environment file, adds the account to xudo's groups, and
enables `xudo-agent@LABEL.service`. Credentials for the harness may be stored
in the root-only environment file. Enrollment itself authorizes no command.

Only a process running inside the live scope created by that root-managed unit,
with a matching registry record, is a verified harness. A similarly named
process is not. A process of the service account outside the unit (an SSH key
login, a cron or at job, a lingering user manager) is not in the scope, so the
broker does not treat it as the harness, but it can still act through the
harness: it can edit the harness's home directory and configuration, or kill
the harness so the unit restarts it with edited settings inside the scope. So
the service account must have no logins, no SSH keys, no cron or at jobs and
no lingering user manager, and its home and configuration are trusted exactly
like the harness itself. At `kernel.yama.ptrace_scope = 0` such a process can
also attach to the harness directly, so `sudo xudo install --agent-path`
refuses while the live value is 0 or cannot be read, and the broker and the
gate read the live value again on every passwordless run: at 0, with no Yama,
or when it cannot be read, they refuse with `ptrace_scope_open`, mint and run
nothing, and `xudo doctor` shows the agent path as `disabled`. Root-created
cgroups and registry state are the authentication basis; display names are
not.

The registry field `max-sessions` is required (1 to 1024), stored and hashed,
but reserved and **not enforced**; it does not limit concurrent sessions.

A registry entry with `way = "session"` (a harness running in the human's own
account) is refused at load: the whole registry then fails closed as a
registry fault and no harness is armed. While the registry faults, the gate
treats every non-root member of the `xudo-agent` group (every non-root caller,
if `/etc/group` cannot be read) as an agent's account, which needs a
reviewer's approval on the password path. A harness sharing the human's uid
cannot be separated from the human at `kernel.yama.ptrace_scope = 0` (a process
of that uid can read a typed password, and `xudo watch` accepts a same-uid
watcher on another tty), and one person cannot review themselves. Run every
harness as a separate service account (`xudo agent enrol`). At a live value of 0, `--raise-ptrace-scope` writes only a sysctl
drop-in and leaves the agent path off; it takes effect only after
`sudo sysctl --system` or reboot, and then `sudo xudo install --agent-path`
turns the path on.

The package and plain `xudo install` install only the password-authenticated
backend rule. After enrollment and after installing rules that grant the
harness, an operator may opt in on sudo or sudo-rs hosts with
`sudo xudo install --agent-path`. This writes the narrowly scoped passwordless
rule for the agent group and the no-argument helper. The helper still rejects
unattested callers. OpenDoas does not support this agent-path installation.
An upgrade or plain `xudo install` turns the agent path off. `--uninstall`
removes only exact files xudo manages; an edited ptrace-scope file is left in
place with a warning.

Removing the package (`apt remove`) runs `xudo install --uninstall`, then stops
and disables every `xudo-agent@<label>` unit and names the enrolled harnesses;
their drop-ins and registry entries stay. A rule file someone edited is not
xudo's to delete: the removal leaves it, names it in a warning, and finishes,
as it does when the uninstall did not run or failed.
`apt purge` then removes what xudo wrote and nobody edited: the ptrace-scope
drop-in (kept while a rule of xudo's is still in place), each enrolled drop-in,
registry entry and untouched credentials stub, `/var/lib/xudo` with the audit
log (a remove keeps the log), and the `xudo` group if the package created it.
Each pack `xudo rules add` installed goes by its marker line alone, as with
`xudo rules remove`, even if an operator added lines below it. Purge follows
no link in place of a drop-in directory, `/etc/xudo` or a directory in it. It
keeps, and names, every other file under `/etc/xudo` (an operator's own, an
edited one, a credentials file, an interrupted enrol's `.candidate`), every
account (xudo never creates one), a `xudo` group that was there before
install, and the `xudo-agent` group, whose gid a deleted group would free for
reuse. Remove a harness completely with
`sudo xudo agent remove <label>` before removing xudo.

## Rules and outcomes

Rules are TOML files owned by root under `/etc/xudo/rules.d`. Each action names
one absolute executable and constrains its arguments position by position
using typed matchers. A harness allow requires both an exact command match and
the harness label in the rule. The policy boundary is the root-owned rules and
their argument matchers. The compiled-in deny-list is defense in depth and
cannot be overridden by rules. `path-under` is lexical
only; it does not enforce filesystem containment for programs that open paths
as root.
A rule file's `[[test]]` tables may ask as a human or, with
`as = "harness:<label>"`, as that verified harness through the broker's own
engine call, so `xudo check` and `xudo rules add` test the agent path too; a
test never changes policy, and a test table never authorizes a broker
request.

There are three outcomes:

1. **Allow.** A matching rule may run for a verified harness. It runs without
   a password only if the opt-in agent path is installed. Everyone else takes
   the human path or is refused.
2. **Ask human.** A matching `outcome = "ask-human"` rule for a verified,
   listed harness places the request in the broker's root-held queue. A
   configured reviewer sees it in `ido`, reviews it, and runs it with
   `xudo exec --queued ID`. The broker rechecks the saved request against the
   current rules, then the host asks for the reviewer's password. Queue entries
   are bounded, expire, and are invalidated when relevant policy changes.
   The requester can see its own entry, but cannot edit, claim, release, or
   answer it.
3. **Deny.** A deny rule, the compiled-in deny-list, a missing match, a failed
   check, or a required human decision with no available human stops the
   request. Denied commands never run.

Human requests that match ordinary allow rules use the password-authenticated
gate. The optional `xudo watch` flow, off by default, adds a watch approval
where policy requires one. The typed `remove-path` harness grant is withheld
while this setting is on; the gate relies on that policy check for this
operation.
A process of the requester's own uid can open a pty in a new session and
answer a watch prompt, so a watch approval is not proof of a human; the
password at `-auth` still applies.

### Typed `remove-path`

The `remove-path` operation is performed by xudo itself, not by running `rm`.
The rule fixes the allowed tree. The implementation enforces ownership and
trust of the path's ancestors, refuses mount boundaries, and bounds the walk
by depth and entry count; it does not follow symlinks. Harness rules can grant this typed operation with
the same verified-harness and optional passwordless gates. The shipped example
is `rules/examples/50-remove-path.toml.example`. A harness `remove-path` rule
must set `owners` or it fails to load; the any-non-root default is not accepted.
`ask-human` is not a supported operation outcome and fails to load.
When `confirm_human_path` is enabled, a `remove-path` harness grant is withheld
and stays on the password path. The gate does not repeat this setting check for
`remove-path`, so the policy coupling is required.

## Rule packs

A rule pack is a local TOML file with a `[pack]` header. `xudo rules add FILE`
previews the policy and effects without writing. The preview returns a token
bound to the reviewed pack bytes, the current rule set and registry generation,
and the selected waiver setting. A reviewer installs it by passing that token
back with `sudo xudo rules add FILE --reviewed TOKEN`; the root side recomputes
the review and refuses if anything changed. Packs are not downloaded or
updated automatically. Removal uses the same preview and review token flow.

## Extending xudo

The extension seams are rule packs, the harness registry, and the supported
audit schema range. Code plugins are not supported by design.

## G1 rate ledger, freeze, and audit limits

The passwordless gate keeps a root-owned rate ledger keyed by account and
harness under `/run/xudo/rate`. Every invocation counts, including a refusal.
It allows at most 60 invocations in a minute and 600 retained stamps in an
hour; reaching a ceiling refuses the request and records the refusal with
bounded coalescing. A missing, corrupt, unreadable, or busy ledger also
refuses the request. Root can freeze all harnesses; a human reviewer's
freeze stops the harnesses that name them as a reviewer and writes their own
uid marker. An attested harness cannot freeze or thaw; a process of a harness
account outside its scope can freeze only its own uid marker. The
broker, gate, queue, freeze controls, and decision records use bounded
root-owned state. Root's thaw lifts every freeze marker. A reviewer's thaw
removes only that reviewer's uid marker, not any `frozen-h-<label>` marker.
Only `sudo xudo thaw` can lift a harness marker.

`xudo audit` defaults to `$HOME/.local/state/ido/log.jsonl`, the user-side ido
log, not the broker log. Check the broker with
`sudo xudo audit --log /var/lib/xudo/audit.jsonl --against-journal`.

The audit trail is hash-chained and the system journal receives root-written
records. `xudo audit --against-journal` can compare the local file to the
journal records it can read. This is tamper evidence, not an external audit or
a guarantee against a malicious root user. Audit hints are bounded and
audit-only. They include a bounded, caller-controlled `argv[0]`, the argument
count, and the argument length; they include no later arguments and no digest.
A process can rewrite its title, so `argv[0]` is not proof of the executable.
A failed read is recorded as `unavailable`.

## Install and supported hosts

The supported package targets are Debian 13, Ubuntu 24.04 LTS, and Ubuntu
26.04 LTS, on amd64 and arm64. The service broker uses systemd and journald.
Other distributions and releases are not supported.

Download `xudo-install.sh`, `SHA256SUMS`, and `SHA256SUMS.cosign.bundle` from
the matching GitHub Release. Verify the signed checksums and the installer's
checksum entry before running `bash ./xudo-install.sh --tag <tag>`. The script requires an explicit tag,
checks the exact host-architecture package against `SHA256SUMS`, verifies both
the sums and package bundles, and only then asks sudo to install the package.
It stops if `cosign` is missing; Ubuntu 24.04 users must first install and
independently verify cosign from its [official releases](https://github.com/sigstore/cosign/releases).
GitHub renders `~` as `.` in Debian package filenames, while `SHA256SUMS`
keeps the `~`; the script handles that spelling when checking the exact asset.

```sh
curl -fL --remote-name-all https://github.com/YaminT/xudo/releases/download/<tag>/xudo-install.sh https://github.com/YaminT/xudo/releases/download/<tag>/SHA256SUMS https://github.com/YaminT/xudo/releases/download/<tag>/SHA256SUMS.cosign.bundle
cosign verify-blob --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity https://github.com/YaminT/xudo/.github/workflows/release.yml@refs/tags/<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS && grep -F '  xudo-install.sh' SHA256SUMS | sha256sum --check && bash ./xudo-install.sh --tag <tag>
```

Replace `<tag>` with the selected Git tag. For setup, run
`sudo xudo setup --user "$USER"`; the shell expands `$USER` before sudo starts,
and xudo never infers the human account from the environment. This installs the
human-only rule and adds that existing account to `xudo`. A harness account is
refused; enrolment and the passwordless agent path remain separate opt-ins.
If the human-only install was written but its functional probe could not run,
setup still completes the explicitly requested safe group and enrollment
steps, reports that the install was not verified, and exits 19.

## Limits

This is beta software and has not had an external security audit. xudo protects
only commands routed through xudo; it does not remove other ways to obtain
root. `xudo doctor` reports paths it can inspect, but cannot prove that no
other root path exists. The deny-list is defense in depth; narrow root-owned
rules are the policy boundary. `path-under` does not provide filesystem
containment. Landlock confinement and an external audit are not implemented.

`sudo xudo rules add --reviewed` opens a path the operator names. An agent-owned
FUSE mount with `allow_other` under that path can stall the root step
(`O_NONBLOCK` does not help); the operator can interrupt it. Review packs from a
directory you own.

For the security reporting route and details of the limits, see
[`SECURITY.md`](SECURITY.md).
