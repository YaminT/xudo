# One host, one dedicated agent

For a recoverable Debian 13 or Ubuntu 24.04/26.04 host (amd64/arm64), systemd,
sudo or sudo-rs, and an operator with sudo access. Budget a separate service
account; do not run the agent as the reviewer. This demo uses `codex` as a
registry label, not a particular executable. Replace the demo with your real
headless harness only after reviewing its configuration and credentials.

## Install and set up the operator

Install curl, CA certificates and cosign first. Ubuntu 24.04 does not package
cosign: independently verify it from [Sigstore releases](https://github.com/sigstore/cosign/releases).
Choose a published release whose package ships all three starter packs
(`/usr/share/xudo/examples/pack-*.toml`); v0.1.0-beta.4 and older ship only
the web-ops pack. Replace `<tag>` below. Never run a script downloaded from a
release before checking its signed checksum.

```sh
# quickstart: install
 tag='<tag>'
 curl -fL --remote-name-all "https://github.com/YaminT/xudo/releases/download/$tag/xudo-install.sh" "https://github.com/YaminT/xudo/releases/download/$tag/SHA256SUMS" "https://github.com/YaminT/xudo/releases/download/$tag/SHA256SUMS.cosign.bundle"
 cosign verify-blob --bundle SHA256SUMS.cosign.bundle --certificate-identity "https://github.com/YaminT/xudo/.github/workflows/release.yml@refs/tags/$tag" --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS &&
 grep -F '  xudo-install.sh' SHA256SUMS | sha256sum --check &&
 bash ./xudo-install.sh --tag "$tag"
```

In your operator terminal (the shell expands `$USER` before sudo):

```sh
# quickstart: setup
sudo xudo setup --user "$USER"
```

Log out and back in for the new `xudo` group. Setup grants only the human
password path. A failure saying `NOT VERIFIED` needs investigation; use
`xudo doctor`. Do not continue with a failed setup.

## Create the demo service and dedicated account

Keep the account locked, without logins, SSH keys, cron/at jobs, a lingering
user manager or unrelated privileged groups. Its files and configuration are
trusted inputs. This demo waits for a root-created marker, then restarts a
named service and queues a stop for review. The harness never answers sudo.

```sh
# quickstart: account
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin xudoagent
sudo install -d -m 0755 /usr/local/lib/xudo-quickstart
sudo tee /etc/systemd/system/example-web.service >/dev/null <<'UNIT'
[Service]
ExecStart=/usr/bin/sleep infinity
UNIT
sudo tee /usr/local/lib/xudo-quickstart/agent.sh >/dev/null <<'AGENT'
#!/bin/sh
while [ ! -e /run/xudo-quickstart-go ]; do sleep 1; done
xudo explain -- /usr/bin/systemctl --no-pager --no-ask-password restart example-web.service
xudo exec -- /usr/bin/systemctl --no-pager --no-ask-password restart example-web.service
xudo exec -- /usr/bin/systemctl --no-pager --no-ask-password stop example-web.service
exec /usr/bin/sleep infinity
AGENT
sudo chmod 0755 /usr/local/lib/xudo-quickstart/agent.sh
sudo systemctl daemon-reload
sudo xudo agent enrol codex --account xudoagent --reviewer "$USER" -- /bin/sh /usr/local/lib/xudo-quickstart/agent.sh
xudo agent list
```

## Preview and install the starter packs

Copy the packs from the matching source checkout's `rules/examples/` to a
directory **you own**. The package also carries them in
`/usr/share/xudo/examples/`. Review each executable, argument, waiver and test.
The web pack grants restart and queues stop of `example-web.service` only;
review that unit's executable, configuration and hooks before using a real app.
The triage pack reads that unit's last 1–200 journal lines and host-wide listener
metadata (both may reveal secrets). The package pack installs only `ripgrep`
and `jq`, without recommends or removals; their dependency maintainer scripts
still execute as root from the configured repositories.

On a fresh install, archive the two broad human-only rule files these packs
replace. Overlapping human-only rules correctly withhold a harness grant;
`00-protect.toml` stays active. On an existing host, review the effects on its
other users before replacing policy. An upgrade may restore these conffiles;
review the effective rules and rearm explicitly after upgrading.

```sh
# quickstart: packs
mkdir -p "$HOME/xudo-packs"
cp /usr/share/xudo/examples/pack-*.toml "$HOME/xudo-packs/"
sudo install -d -m 0700 /etc/xudo/quickstart-backup
sudo mv /etc/xudo/rules.d/10-diagnostics.toml /etc/xudo/quickstart-backup/
sudo mv /etc/xudo/rules.d/30-packages.toml /etc/xudo/quickstart-backup/
xudo rules add --allow-waivers "$HOME/xudo-packs/pack-web-ops.toml"
```

Read the full preview, including its GTFOBins waiver. Paste its review token
in place of `TOKEN`; do not automate the human review. Keep the same waiver
flag for preview and installation. Repeat the preview/review flow for triage
and packages, each with its **own** token:

```sh
# quickstart: web
sudo xudo rules add --allow-waivers --reviewed TOKEN "$HOME/xudo-packs/pack-web-ops.toml"
```

```sh
# quickstart: triage-preview
xudo rules add --allow-waivers "$HOME/xudo-packs/pack-triage.toml"
```

```sh
# quickstart: triage
sudo xudo rules add --allow-waivers --reviewed TOKEN "$HOME/xudo-packs/pack-triage.toml"
```

```sh
# quickstart: packages-preview
xudo rules add --allow-waivers "$HOME/xudo-packs/pack-packages.toml"
```

```sh
# quickstart: packages
sudo xudo rules add --allow-waivers --reviewed TOKEN "$HOME/xudo-packs/pack-packages.toml"
xudo check --tests-only
```

## Enable, run and review

The live `kernel.yama.ptrace_scope` must be at least 1. If it is 0,
`sudo xudo install --agent-path --raise-ptrace-scope` writes a drop-in and
**fails with the path off**; apply it with `sudo sysctl --system` or reboot,
then retry the enable command. Missing Yama also refuses. Do not lower a
higher value. Enrollment and pack installation alone never enable this path.

```sh
# quickstart: enable
sudo xudo install --agent-path
sudo touch /run/xudo-quickstart-go
```

The enrolled service now runs the guide's `explain` and `exec` commands.
Inspect `sudo journalctl -u xudo-agent@codex.service --no-pager`: restart
succeeds without a password, and stop returns a queued request ID without
stopping the service. In the **operator's separate terminal**, open the picker:

```sh
# quickstart: review
ido
```

Select the root-held stop request, inspect the exact unit/argv, press Enter,
type `run` at the confirmation(s), and enter **your** sudo password. The broker
rechecks current policy before executing it. No reviewer means it stays queued.
Check the broker log explicitly; plain `xudo audit` checks your user-side ido
log instead:

```sh
# quickstart: audit
sudo xudo audit --log /var/lib/xudo/audit.jsonl --against-journal
```

## Freeze and recovery

```sh
# quickstart: freeze
xudo freeze --reason 'operator maintenance'
```

This stops new agent requests, not commands already running or their effects.
A reviewer freeze creates a harness marker as well as a uid marker; only root
lifts the harness marker. Root thaw lifts **all** freezes, including other
operators' markers:

```sh
# quickstart: thaw
sudo xudo thaw
```

For audit corruption, preserve evidence and follow [SECURITY.md](SECURITY.md).
An upgrade turns the passwordless path off; review the rules, registry and
unit inputs before explicitly enabling it again.

## Remove or purge

There is no top-level `xudo remove`: remove the harness with `agent remove`,
then uninstall the backend rules and package. Review/audit data survives
package removal. Purge destroys `/var/lib/xudo`, including audit evidence;
archive what you need first.

```sh
# quickstart: remove
sudo xudo agent remove codex
sudo xudo install --uninstall
sudo apt remove -y xudo
```

```sh
# quickstart: purge
sudo apt purge -y xudo
```

Purge keeps accounts, edited configuration, credentials and `xudo-agent`.
The root-owned backup directory and this demo unit/script/marker are operator
files; remove them explicitly once no longer needed. See the [manual](docs/man/xudo.1)
for the exact preservation rules.

The systemd CI lane executes these fenced blocks on the built candidate in
all three supported distributions, using a local release-transport/signature
fixture for the unpublished installer assets. It does not claim that fixture
verifies a public release signature; `install-script-test` separately verifies
the published package. CLI help checks in the binary tests catch stale verbs.
