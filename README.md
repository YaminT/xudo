# xudo

Scoped host administration for operators of **persistent Debian/Ubuntu hosts**
running unattended agents as **dedicated service accounts**. xudo checks exact
commands against root-owned rules, grants selected actions to registered service
scopes, and queues exceptions for a separate reviewer in `ido`.

**Not for:** an interactive assistant sharing your own account, general agent
containment, or disposable CI. For a fixed handful of commands, exact sudoers
entries are simpler: use those.

- **vs sudoers/polkit:** they grant exact commands or D-Bus actions per user; xudo adds per-argument typed rules, registered agent scopes, a reviewer queue and freeze.
- **vs containers:** they isolate a workload from the host; xudo grants scoped root *on* the host and contains nothing else.

**Beta; not externally audited.** Read the [security limits](SECURITY.md).
Supported: Debian 13, Ubuntu 24.04 and 26.04, amd64 and arm64, with systemd.

## First useful action

Follow [QUICKSTART.md](QUICKSTART.md) to verify and install the package, enroll
`codex` as a dedicated service, review the web-ops starter pack, and explicitly
enable the agent path. Then, **inside that enrolled service**:

```sh
xudo explain -- /usr/bin/systemctl --no-pager --no-ask-password restart example-web.service
xudo exec -- /usr/bin/systemctl --no-pager --no-ask-password restart example-web.service
```

The second command runs without a password only for the registered scope named
by the rule. A human uses the host's password path. An `ask-human` request waits
for its separate reviewer in `ido`; an unmatched or denied command never runs.
The default install grants no passwordless action. Upgrades turn the agent path
off until the operator explicitly enables it again. The agent path refuses while
`kernel.yama.ptrace_scope` is 0; broker and gate recheck the live value on every
passwordless run.

## How it works

The broker authenticates the service scope from kernel facts and a root-owned
registry, checks policy and writes the audit trail. The gate checks policy again
before executing the validated file descriptor. Narrow root-owned rules are the
boundary; the compiled-in deny-list is defense in depth. xudo does not constrain
other credentials, network access, or commands that bypass it.

- [Quickstart and recovery](QUICKSTART.md)
- [Product source of truth](howiwork.md)
- [Security and reporting](SECURITY.md)
- [Command manual](docs/man/xudo.1)
- [Rule file manual](docs/man/xudo-rules.5)
- [Human queue manual](docs/man/ido.1)
