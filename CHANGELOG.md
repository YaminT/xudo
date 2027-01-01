# Changelog

All notable changes to xudo are documented here. This project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- A `[[test]]` table may name `as = "harness:<label>"` and expect `allow`,
  `deny` or `ask-human`: it is decided for that verified harness through the
  engine call the broker makes and read with the broker's own predicates, so
  the agent path is testable in a rule file. A harness the rule does not list
  is `deny`; `confirm` on a harness test, or `ask-human` on a human one, is a
  test error. `xudo check` names the harness in a failed test and exits 22
  (`a_harness_test_for_an_unlisted_harness_is_denied`,
  `a_harness_test_cannot_flip_a_deny_rule_to_allow`,
  `a_test_outcome_ask_human_matches_the_engine_not_a_copy`,
  `check_reports_the_harness_in_a_failed_test`). A test without `as` is
  decided exactly as before (`a_human_test_is_unchanged`). The shipped rule
  files and the three starter packs carry harness tests.

## 0.1.0-beta.4 - 2026-12-27

0.1.0-beta.3 was never tagged or published; its notes below apply to beta.4
users.

### Breaking

- The `pattern` matcher is gone. A rule file that still uses
  `matcher = { pattern = "..." }` fails to load, the whole file as for any
  parse error, with "the pattern matcher was removed in 0.1.0-beta.4: list
  the exact names with one-of, or use a name matcher". No shipped rule or
  example used it. Rewrite such a rule with `one-of` (the exact values) or a
  `name` kind, and run `xudo check` (`a_pattern_rule_is_refused_with_a_migration_hint`).
  A rule file without `pattern` keeps its generation hash
  (`the_generation_of_a_rule_file_without_pattern_is_unchanged`). The harness
  refusal "cannot use a pattern matcher" is gone with it, and the shipped
  binaries no longer link the `regex` crate.

### Security

- `sudo xudo setup --user NAME` is an ordered root-only setup path. It installs
  the human-only backend rule, adds only a verified non-system local human
  account to `xudo`, and optionally enrols a separate harness and enables the
  agent path only when both flags were requested. It never infers the human
  from the environment, and each refusal stops with the completed steps named
  (`setup_never_adds_root_or_an_unknown_user`,
  `setup_never_adds_a_harness_account_to_the_group`).
- The release includes a verified install script. It requires a tag, checks the
  exact Debian asset against signed `SHA256SUMS`, verifies both signatures with
  the pinned release identity, then invokes sudo apt; it does not execute the
  downloaded package contents before installation.

- The `any-deb-name` clause no longer runs the `regex` crate on an `apt-get`
  operand. A hand-written reader takes the only syntax that can reach it
  (`.` any byte, `+` one or more of the byte before, a run of `+` one `+`,
  every other byte itself, ASCII case folded, searched anywhere in the name)
  in one pass with no backtracking, at most one step per pattern byte per
  name byte. It answers what the regex answered: `su.o`, `sud+o` and
  `openssh-s.rver` still select protected packages, `g++` under `apt-get`
  still matches the shipped protect rule as beta.3 documented, and an operand
  the regex could not compile (a leading `+`) still counts as a match. One
  narrowing: an operand longer than 64 bytes is a match without being read
  (the regex already refused 66 dots under its size limit), so a dotted or
  plus-bearing `apt-get` operand over 64 bytes is refused under a protect
  rule. The clause's tests check it against a naive backtracking reference
  written in the test itself
  (`the_hand_matcher_agrees_with_the_reference_on_every_plain_name`,
  `the_reference_reads_the_cases_apt_get_was_seen_to_read`,
  `su_o_and_sud_plus_o_still_select_sudo`,
  `a_leading_plus_operand_counts_as_a_match`,
  `a_long_dot_plus_run_stays_linear`), the `apt_regex` fuzz target checks it
  against the `regex` crate it replaced, which only the separate fuzz
  workspace still depends on, and a deb-lane row shows real
  `apt-get -s remove su.o` selecting sudo and xudo refusing it.
- The same clause now also counts as a match an `apt-get` operand with `.`
  or `+` and any byte outside ASCII letters, digits, `.`, `_`, `@`, `+` and
  `-`: glibc reads `\`, `{` and `}` as more than themselves (`g\wg+v` and
  `gpg+v{1}` select gpgv), and under a UTF-8 locale folds the case of a byte
  above ASCII (`libſepol.` selects libsepol2). On either front end it counts
  an operand whose `:arch` qualifier is anything but lowercase letters,
  digits and `-` as a match: apt keeps `zzz:a|gpgv` whole and apt-get reads
  it as a regex that selects gpgv; `x:|` selects every package. Both only
  add matches, and no name a shipped action accepts changes decision
  (`a_backslash_operand_counts_as_a_match`, `a_brace_operand_counts_as_a_match`,
  `a_non_ascii_operand_counts_as_a_match`,
  `a_pipe_after_a_colon_counts_as_a_match`,
  `every_operand_the_old_reader_selected_is_still_selected`,
  `a_dotted_or_plus_name_keeps_its_decision_through_the_shipped_rules`).

### Fixed

- The dependency list each shipped binary embeds (cargo-auditable) named
  `regex-automata`, `regex-syntax` and `aho-corasick`, which no binary links,
  so the SBOM check failed. The test-only `assert_cmd` asked for `bstr` with
  its default features, and `cargo metadata` merges features across test and
  shipped code, so the audit data saw `bstr`'s optional `regex-automata`
  edge. The binary tests now run their binary with `std::process::Command`.
  `assert_cmd`, `predicates`, `predicates-core`, `predicates-tree`,
  `difflib`, `float-cmp`, `normalize-line-endings`, `termtree`, `regex`,
  `regex-automata` and `aho-corasick` are gone from `Cargo.lock`, and their
  cargo-vet exemptions with them. `regex-syntax` stays, for `proptest` only.

- The shipped sysctl actions (`xudo.sysctl.max-map-count`,
  `xudo.sysctl.inotify-watches`) granted `sysctl -q -w KEY VALUE`, which
  procps reads as a syntax error: it exits 1 and writes nothing on Debian 13
  and Ubuntu 24.04 and 26.04. They now grant the one operand `KEY=VALUE`
  (`a_shipped_sysctl_rule_grants_the_form_procps_accepts`,
  `a_split_key_value_argv_no_longer_matches`).

### Added

- Audit-chain verification now accepts a supported schema-version range. The
  shipped range is still only version 1, so verification behavior is
  unchanged.
- `deny.toml` bans crates that provide dynamic loading and code-plugin
  mechanisms. xudo does not support code plugins.
- `packaging/apt` now contains build tooling for signed apt repository
  metadata. This is build-side tooling only; no apt repository was published.
- `int-range` takes an optional `prefix`: a fixed string the argument starts
  with, followed by the integer. It is part of the ruleset generation; a range
  without one keeps its generation. `k=1=2` is refused
  (`a_prefix_range_refuses_a_second_equals`).

### Changed

- The record helper is now `xudod unit-record record|void <label>`, and
  `/usr/libexec/xudo/xudo-session` is gone: one privileged binary fewer, and
  a smaller package (amd64 1,892,564 to 1,811,680 bytes, arm64 1,665,072 to
  1,591,620; the size ratchet is lowered to match). `xudo-agent@.service` runs
  `+/usr/libexec/xudo/xudod unit-record record %i` and `... void %i`; every
  refusal stays (uid 0, parent pid 1, pid 1's namespaces, the unit's own
  cgroup, the registry, the environment file, the account). `xudod` with no
  argument, as `xudod@.service` starts it, serves descriptor 0 as before;
  any other first argument is a usage error (exit 2) that never reads or
  answers descriptor 0
  (`a_connection_on_descriptor_zero_is_never_served_when_there_is_an_argument`,
  `an_argument_that_only_resembles_the_subcommand_serves_nothing`,
  `a_user_running_unit_record_is_refused_and_nothing_is_written`). A running
  agent unit picks up the new `ExecStopPost=` at the package's
  `daemon-reload`.

- `apt remove` no longer fails when `xudo install --uninstall` stops at a
  rule file that is no longer xudo's text. The prerm says the uninstall
  failed, the postrm names each sudo or doas rule still in place in a
  warning, and the removal finishes; before, it exited 1 and asked for the
  file to be deleted by hand. The file is never deleted: it is not xudo's
  (`remove_runs_uninstall_and_never_fails_dpkg`). When `/usr/bin/xudo` is
  missing or not executable the prerm says the uninstall did not run, and the
  warning says the rule is still in place "edited, or the uninstall did not
  run or failed", not that it was edited
  (`remove_without_the_binary_says_the_uninstall_did_not_run`).
- `apt purge` removes only what xudo wrote and nobody edited: the ptrace-scope
  drop-in, byte for byte, and only once no rule of xudo's is left
  (`purge_removes_the_ptrace_drop_in_it_wrote`,
  `purge_keeps_an_operator_edited_drop_in`); each enrolled unit drop-in,
  registry entry and untouched credentials stub, rebuilt from its fields in
  enrol's format and compared; and each pack `xudo rules add` installed,
  which goes by its marker line alone, as with `xudo rules remove`: a pack
  body cannot be rebuilt, so a line an operator added below the header does
  not keep it. Every other file under `/etc/xudo`, such as an operator's
  `config.toml` or own rule file, is now kept and named; before, purge
  deleted all of `/etc/xudo` but the credentials files. A `.candidate` file an
  interrupted enrol or `rules add` left is named and kept
  (`purge_names_an_interrupted_enrols_candidate`), and a link in place of a
  drop-in directory, `/etc/xudo` or a directory in it is never followed
  (`purge_follows_no_linked_drop_in_dir`). No account is deleted, because
  `xudo agent enrol` never creates one
  (`purge_never_deletes_a_preexisting_account`).
- `apt purge` deletes the `xudo` group only when the package created it:
  postinst now leaves `/var/lib/xudo/created-group-xudo` when it runs
  `groupadd`, and purge reads it before deleting `/var/lib/xudo`. A `xudo`
  group that was there before install is kept and named; before, purge
  deleted it with its members (`purge_keeps_a_group_it_did_not_create`,
  `purge_deletes_the_group_it_created`). When `groupdel` refuses, because the
  group is an account's primary group, purge says so and finishes; before, it
  failed dpkg (`purge_finishes_when_the_group_is_an_accounts_primary_group`).
  The deb lane compares the file list before the first install with the one
  after the last purge, both ways (`remove_then_purge_leaves_no_xudo_path`,
  `purge_deletes_nothing_that_was_there_before`), and
  `crates/xudo-backend/tests/purge_script.rs` runs the postrm's recognisers on
  the bytes `xudo install` and `xudo agent enrol` write.

### Upgrading

- A `xudo` group made by an earlier package (earlier beta releases wrote no
  marker) is kept by `apt purge`, which says so: purge cannot tell it from an
  operator's group. Delete it with `sudo groupdel xudo` once nothing uses it.
  `upgrade-from-published` asserts this for a host upgraded from beta.2.
- A unit that stops during the upgrade, before the package's
  `daemon-reload`, runs the old `ExecStopPost=` path, which the upgrade
  removed, so its record stays in `/run/xudo/sessions` until the unit starts
  again or the machine reboots. The record is bound to the unit's cgroup id,
  the boot id and its process's start time, so nothing else can use it (from
  the code; no lane tests this window).
- `40-tunables.toml` changed (a conffile: the sysctl rules now match
  `KEY=VALUE`). An unedited copy is replaced; an edited one is yours to merge,
  and a rule of your own that lists `sysctl -w KEY VALUE` as two operands still
  grants an argv that sysctl rejects.

## 0.1.0-beta.3 - 2026-11-30

### Summary

- This beta ships the **agent path**, off by default. A harness that root
  enrolled as its own service account, running in its root-made unit
  `xudo-agent@<label>.service`, may run a command an exact root-written rule
  grants it without a password, once root opts in with
  `sudo xudo install --agent-path`. Everyone and everything else takes the
  password the machine's own `sudo` asks, waits in the root-held `ido` queue
  for a reviewer, or is denied.
- Not in this release: the session way (a harness in the human's own
  account), an attach mode for a running harness, Landlock confinement, and
  an external security audit. A `way = "session"` registry entry is refused
  at load and the whole registry fails closed.
- The agent path requires `kernel.yama.ptrace_scope` 1 or more. A package
  upgrade turns the path off; root must explicitly opt in again.
- The gate holds catchable signals while deciding and writing audit records;
  a granted program starts with an empty signal mask and `SIGPIPE` at its
  default action. `SIGKILL` can still cut an audit record: later requests
  fail closed until an operator preserves the damaged log and starts a new
  chain. See `SECURITY.md` for the residual risk and recovery steps.

### Breaking

- A rule that lists a harness must set `outcome`; there is no default.
- A harness `[[operation]]` rule (`remove-path`) must set `owners` and
  `outcome = "allow"`.
- A harness registry file with `way = "session"` is refused at load with "the
  session way is not supported: run the harness as a separate service account
  (xudo agent enrol)", and the whole registry then fails closed: no harness is
  armed until the file is gone. `xudo agent remove` refuses while the registry
  does not load, so delete it (`sudo rm /etc/xudo/harnesses.d/<label>.toml`)
  and enrol the harness again as its own account with `sudo xudo agent enrol`.
- New broker refusal codes 18 (`harness_not_granted`) and 19
  (`ptrace_scope_open`), and a new denial code `ask_human` for an
  `outcome = "ask-human"` rule.
- Audit records gain `hint_comm`, `hint_exe`, `hint_cmdline` and
  `hint_claudecode` evidence lines. They are recorded, never decided on, and
  a beta.2 chain still verifies with beta.3 records after it.
- The broker unit drops `ProcSubset=pid`.
- A new conffile, `/etc/xudo/rules.d/00-protect.toml`, refuses apt and dpkg
  removal of xudo, sudo, sudo-rs, apparmor and other core packages, whatever
  an operator rule allows.
- The shipped install and dry-run actions run `/usr/bin/apt` instead of
  `/usr/bin/apt-get`, so the same argv through `apt-get` now matches no rule.
- The agent path needs `kernel.yama.ptrace_scope` 1 or more.
- An enrolled harness account must keep a locked password and no logins, SSH
  keys or cron jobs.

### Upgrading

- A package upgrade runs a plain `xudo install`, which turns the agent path
  off. Run `sudo xudo install --agent-path` again after every upgrade.
- `--agent-path` refuses while `kernel.yama.ptrace_scope` is 0 or cannot be
  read; `--raise-ptrace-scope` writes a sysctl drop-in that takes effect after
  `sudo sysctl --system` or a reboot.
- `30-packages.toml` changed (install through `apt`). An unedited copy is
  replaced; an edited one is yours to merge: dpkg asks, and a non-interactive
  upgrade keeps your file, whose install rule still runs `apt-get`.
- `00-protect.toml` installs silently. `xudo doctor` says when a shipped
  protect rule is missing.
- Join the `xudo` group (`sudo usermod -aG xudo "$USER"`, log in again) and
  run `xudo doctor`: the package adds nobody.

### Off by default

- Nothing the package installs names a `NOPASSWD` line. The passwordless
  sudoers line exists only after `sudo xudo install --agent-path`.
- `/usr/libexec/xudo/xudo-gate-nopass` ships inert: no sudoers text names it
  until that opt-in, and run directly it refuses everything.
- `xudo watch` (`confirm_human_path`) is off.

### Tests

- A new lane, `just upgrade-from-published` (CI job `upgrade-published`, on
  amd64 and arm64), tests the upgrade users really do: it downloads the
  published `v0.1.0-beta.2` package, checks it against `SHA256SUMS` and both
  against their cosign bundles with the release identity, installs it under
  systemd in Debian 13, Ubuntu 24.04 and 26.04, runs `xudo exec` as a group
  member, upgrades to the package built from the tree, and asserts the
  human-only sudoers text naming an existing gate file, the socket and timer,
  `xudo exec` and `xudo doctor` again, the upgrade's notice, and an audit
  chain that verifies across beta.2 and new records; then remove, purge and a
  fresh install. It needs Docker and the network, so it is not in
  `just verify`, and it fails rather than skips when the release cannot be
  fetched. `ci/deb/run.sh` still builds its old package from the tree.

- Test fixtures under `target/test-tmp` get a directory of their own per call
  (`<name>-<pid>-<n>`, removed on drop): four doctor tests shared
  `doctor-rules-4` and deleted it from under each other in parallel, which
  made main's CI flaky. The same fixed-name pattern is gone from the doctor,
  agent-path and `ido` fixtures; 20 copies of the `xudo` and `ido` test
  binaries run in parallel all pass.

### Documentation

- Updated the product, install, security, site, and manual text to describe the shipped beta behavior.
- Invariant 3 now names the decisions the agent path depends on and the
  channels they are made on: never the requester's stdin, stdout or
  `/dev/tty`, and never a uid it controls. These are the password the
  machine's own `sudo` asks of the reviewer or root (xudo never sees it), a
  reviewer account that is never a harness account, and root through `sudo`.
  An enrolled harness account must keep a locked password and no logins, SSH
  keys or cron jobs; `xudo agent enrol` checks the lock only at enrolment. `xudo watch` (`confirm_human_path`) is an
  optional extra on the human path, off by default, and does not claim to
  separate a same-uid requester: a process of that uid can open a pty in a new
  session and answer its own prompt. The agent path never depends on it.
  Pinned by `invariant_three_names_the_channels_the_agent_path_depends_on`
  and, where the local contributor file exists,
  `the_invariants_in_howiwork_match_the_contributor_rules`.
- The first-install notice and the package description no longer say there
  is no agent path; they say it is off until root turns it on, and the notice
  adds that it needs `kernel.yama.ptrace_scope` 1 or more and to run
  `xudo doctor` after joining the group. `xudo doctor` no longer says "agent
  path not in this build" or "This build performs no privileged operation".
  The README's Install section adds the group step (`sudo usermod -aG xudo
  "$USER"`, log in again, `xudo doctor`), and its example reads
  `systemd-journald.service`, which every supported host has, instead of
  `nginx.service`, which made `systemctl` exit 4 on most hosts.

### Added

- `xudo install --agent-path`, the opt-in that turns the passwordless agent path on (E8). Opt-in only: nothing ships it, the package never runs it, and the default install is unchanged (`install_without_agent_path_writes_no_nopasswd`). sudo and sudo-rs only; doas is refused (`the_agent_path_refuses_doas`). It writes `/etc/sudoers.d/xudo` with one more line, `%xudo-agent ALL=(root) NOPASSWD: XUDO_NOPASS`, for `/usr/libexec/xudo/xudo-gate-nopass` with no arguments, built by the same generator enrol's scan exempts byte for byte (`nopass_rule_names_only_the_nopass_file`, `the_auth_rule_never_carries_nopasswd`). Before it writes anything it runs the helper through `sudo -n` as a caller it cannot attest and stops unless the helper prints its own refusal and nothing else (`the_probe_failing_writes_nothing`). It stops, naming the line, when any other sudo or doas line names `%xudo-agent` (or its gid), the helper, or an include it cannot follow, in any file and include order (`a_preexisting_agent_group_line_blocks_the_agent_path`, `a_line_granting_the_nopass_helper_to_xudo_blocks_the_agent_path`). It creates the `xudo-agent` group empty if missing and adds nobody. The candidate is validated by the backend's parser before the rename, as for every install.
- `--raise-ptrace-scope` (OD9 f-b): with `--agent-path`, on a host at `kernel.yama.ptrace_scope = 0`, prints the diff and writes `/etc/sysctl.d/05-xudo-ptrace-scope.conf` setting it to 1. Written only with the flag and only while the live value is 0, so it never lowers a higher value (`the_drop_in_never_lowers_a_higher_value`); the `05-` name lets any later file win. Without the flag, `--agent-path` on a host at 0 refuses and names the flag. The value takes effect at the next boot or with `sysctl --system`.
- `xudo doctor` reports `agent path`: `on` (byte for byte xudo's text), `off`, `edited`, or `unknown` (a new `agent_path` field in the `--json` envelope).
- The operator's whole journey under real systemd, with the real installer and no lane-only sudoers line (E9, `ci/systemd/e2e.sh`, sourced last by `row.sh` on Debian 13 and Ubuntu 24.04 with sudo, Ubuntu 26.04 with sudo-rs, each asserted from `sudo --version`: `e2e_the_image_runs_sudo`, `e2e_the_image_runs_sudo-rs`). It purges what the earlier rows left and starts from a host with no xudo line and `/etc/pam.d/sudo` matching its package's checksum (no E7 hook left), installs the package (its postinst's `xudo install`: the human path only, `e2e_the_package_installs_the_human_path_only`), and every root step after that is an administrator in the image's own `%sudo` rule typing the password on a pty: `sudo xudo agent enrol`, a pack reviewed as the administrator and installed with `sudo xudo rules add --reviewed`, `sudo xudo install --agent-path` (run twice; the second leaves the same bytes, `e2e_a_second_agent_path_install_leaves_the_same_bytes`), `sudo xudo thaw`, `sudo xudo install --uninstall`, `sudo xudo rules remove --reviewed`, `sudo xudo agent remove`. `xudo doctor --json` reads the agent path `off`, `on`, then `off` after uninstall. Rows: before `--agent-path` the broker mints the granted command's and remove-path's entry, `sudo -n` refuses the door in its own words (sudo's `a password is required`, sudo-rs's `I'm sorry <user>. I'm afraid I can't do that`), and the one entry stays in the spool unconsumed (`e2e_before_the_agent_path_sudo_refuses_a_granted_command`); after it, `id --user` prints uid 0 with a gate record `gate_mode=Nopass via=harness` (`e2e_the_harness_runs_its_granted_command_as_root_with_no_password`), and remove-path empties directories the account owns but cannot write (0555), so only root can have done it, with the gate's intent and result records `via=harness` (`e2e_the_harness_removes_its_own_files_as_root_with_no_password`); an unruled command is `argv_rejected`; an `ask-human` request waits in the root-held queue, the reviewer approves it in the real `ido` picker with their password, it runs as root once, and a second `xudo exec --queued` is refused `RequestUnknown` with exit 19 (`e2e_the_reviewer_approves_it_in_ido_and_it_runs_as_root`, `e2e_an_approved_entry_runs_once`); the reviewer's freeze stops the harness, which cannot thaw itself (exit 17, the broker's `ChannelUntrusted` for a harness's account, which names `sudo xudo thaw`), the reviewer's thaw lifts only their own marker, and root's thaw lifts the harness's; the human path still asks the password and a human calling the passwordless door is refused by sudo; after `--uninstall` no sudoers line names xudo, enrol's group memberships stay, and sudo refuses the harness again (`e2e_after_uninstall_sudo_refuses_the_harness_again`); and after the pack and the harness are removed the host is as it was (`e2e_the_host_is_as_it_was_before_the_journey`: `/etc/sudoers` and every `/etc/sudoers.d` file byte for byte, no registry entry, pack, unit, enabled-unit link, record or group membership, `/etc/pam.d/sudo` as shipped; the environment file is kept, as `agent remove` says). Commands on a pty keep their status and standard output in files, and an administrator's step runs in a unit stopped after 290 s, before its 300 s bound. Test-only: no code path changes. `xudo agent --help` now says an enrolled harness runs nothing as root until a rule grants it the command and root has run `xudo install --agent-path`, and that anything else is refused or queued for a human, never retried with a password.

- Attack rows under real systemd (E7, `ci/systemd/attack.sh`, sourced by `grant.sh` with the lane-only line in place, on Debian 13, Ubuntu 24.04 and 26.04). Each row tries a way around the grant and asserts the exact refusal. **Enter:** the harness, a human login and a process of the agent account outside its unit each get `EACCES` writing a pid into a harness unit, the other harness, `xudo.slice` or the root cgroup, and making a cgroup there (`a_harness_cannot_write_or_make_a_cgroup_under_the_slice` and its `human` and `outsider` rows); the system manager refuses `AttachProcessesToUnit` into the harness unit from either side, with a sub-cgroup too (`systemd_will_not_move_a_process_into_a_harness_unit`), and `systemd-run --scope --slice=xudo.slice` without polkit (`an_unprivileged_caller_cannot_start_a_scope_under_the_slice`). **Leave:** the harness can leave through its own user manager by a user scope, a user `StartTransientUnit` and a delegated user unit, and is then human, a password entry and never the door (`a_harness_that_leaves_by_a_user_{scope,transient,delegated}_unit_is_human`); a plain user unit is refused (`a_harness_cannot_leave_by_a_plain_user_unit`); on Ubuntu 24.04, whose `StartTransientUnit` cell is not pinned yet, a refused call is accepted too if the process is then still the harness; a leaver cannot move back (`a_leaver_cannot_move_back_into_the_harness_unit`, `a_leaver_that_tried_to_return_is_still_human`), and the door refuses it (`a_scope_leaver_asking_the_passwordless_door_is_refused`, `gate_no_pending_request`); each of these rows first asserts the process left. A leaver that gets a real `auth` entry from `xudo exec` on a pty, and calls `sudo -n xudo-gate-nopass` from inside its own process tree while sudo asks the password (a lane-only PAM `auth` hook), is refused `gate_mode_wrong_via` and nothing runs (`a_leaver_with_a_password_entry_is_refused_at_the_passwordless_door`). **Lookalikes:** `xudo-agent@lane.service` in the account's user manager is human (`a_user_manager_unit_named_like_the_harness_is_not_one`); a scope and a service under the real slice with no record are unattested (`a_root_made_{scope,service}_under_the_slice_without_a_record_is_unattested`; root stands in for a human who authenticated to polkit); a copy of the driver, bound over the real one's path so its command line is the harness's to the byte, run as the account with `CLAUDECODE=1` and the live parent of the request, is human (`an_unregistered_process_of_the_agent_uid_is_human`), and `xudo doctor` counts the hint and trusts none (`doctor_counts_the_claudecode_hint_and_trusts_none`); a copy of xudo named `claude` is recorded by the broker as `hint_comm=claude` with its command line as `hint_cmdline`, by the gate with its path as `hint_exe`, and decided as before, human from the impostor and the harness from its unit (`an_impostors_comm_and_cmdline_are_recorded_and_not_trusted`, `a_harness_named_claude_is_still_only_its_scope`); an SSH login as the account is human, and with an `auth` entry minted for the login the door refuses it `gate_mode_wrong_via` (`an_ssh_login_as_the_agent_account_is_human`, `..._cannot_use_the_door`). **Between mint and gate:** another process of the account cannot consume the harness's entry (`a_same_uid_process_outside_the_unit_cannot_consume_a_harness_entry`), and a requester moved out through its user manager is refused (`a_requester_moved_out_through_its_user_manager_after_the_mint_is_refused`, `gate_mode_not_an_enrolled_agent`). **Rule escapes:** 19 injected spellings of granted commands (`-rf`, `--` before and after, joined and split long and short options, a flag-shaped value, a trailing argument) are each `argv_rejected` with nothing minted (`an_injected_option_is_never_granted`), and a lone trailing `--` runs exactly the canonical argv that matched (`a_trailing_separator_runs_the_argv_that_matched`); `remove-path` refuses a link in the account's home to a file outside or into the tree, `..`, an absolute target outside, `/`, the tree root, `//`, `/./`, a trailing slash, a relative target and `-rf`, never follows a link inside the tree to a directory outside and never crosses a bind mount as the target, a parent or inside a recursive removal, each refused `gate_walk_escape` at severity high with nothing removed, also when the account swaps a directory for a link between the mint and the gate (`a_link_swapped_in_after_the_mint_is_never_followed`), and leaves everything outside the tree (`remove_path_escapes_leave_everything_outside_the_tree`). **Load:** a global and a harness freeze each hold under ten concurrent requests (the socket serves eight per uid; the rest are never served), root's freeze stops the second harness too and the harness's own does not (`a_{global,harness}_freeze_reaches_the_other_harness_as_it_should`), neither the harness nor an SSH login can thaw (both exit 17), and the human password path runs meanwhile; real grants stop at the ceiling, the minute's or, on a slow runner, the hour's (`a_granted_command_over_the_ceiling_is_refused_and_runs_nothing`). `attack.sh` refuses to run outside a container, bounds every `ssh` and `systemd-run --wait`, and stops the units, the SSH service and the key it made. **Rule packs:** the operator (`xudotest`, with a password, through a lane-only sudoers line for `/usr/bin/xudo`) reviews a pack as themself and installs it with `sudo xudo rules add --reviewed`; it lands `root:root 0644` with xudo's marker, `rules list` shows it, and its grant runs through the passwordless door for the harness it names and no other (`a_human_installs_a_reviewed_pack_with_the_password`, `rules_list_shows_the_installed_pack`, `the_packs_grant_runs_through_the_passwordless_door`, `the_packs_grant_is_only_for_the_harness_it_names`). The agent cannot install or remove one (no password: `an_agent_cannot_install_a_pack_without_a_password`, `an_agent_cannot_remove_a_pack`), nor can root's own xudo in a unit under `xudo.slice` or whose parent is in one (`root_inside_the_slice_cannot_install_a_pack`, `root_whose_parent_is_in_the_slice_cannot_install_a_pack`). A token reviewed against other rules is refused at the sudo step (`a_pack_reviewed_against_other_rules_is_refused_at_the_sudo_step`); a failing `[[test]]`, an unregistered harness and a waiver without `--allow-waivers` are refused by the review and again by root's (`a_pack_with_a_failing_test_is_never_installed`, `a_pack_naming_an_unregistered_harness_is_never_installed`, `a_waiver_is_refused_without_allow_waivers`, `a_waiver_reviewed_with_the_flag_needs_it_at_the_sudo_step_too`). The removal preview shows the dropped `[[deny]]` as a gain for everyone and the grant lost (`a_pack_removal_that_widens_is_shown_in_the_preview`); after `sudo xudo rules remove --reviewed` the harness is denied again (`removing_the_pack_restores_the_refusal`). The lane's own grant file is set aside while packs are judged: it allows `id -un`, which a shipped `[[test]]` denies, and has no near-miss tests, so every review refuses it, as it should. Nothing ships a grant: the `NOPASSWD` line is still the lane's own, written and removed inside the throwaway container.
- Rule packs and `xudo rules add|list|remove` (P1). A pack is a rule file with a `[pack]` header (`name`, `version`, `for`; unknown keys refused). `for` fills the `harness` of every action and operation that names none; one that names a label outside `for` fails to load (`an_action_cannot_widen_its_pack_for`), and a pack with no `for` gives no harness anything (`a_pack_without_for_grants_no_harness`). The outcome and dangerous-shape load errors apply as to any harness rule. Name and version enter the generation; two files with one pack name fail to load. `xudo rules add <file>` runs as the operator and writes nothing: it judges the installed rules plus the pack (every `[[test]]`, a near-miss deny test per harness action, unregistered labels, a registry fault and the lint errors of `xudo check`), refuses on any failure, and prints what each harness and the password path gain and lose (`the_diff_names_every_new_capability`) and the pack's SHA-256. `sudo xudo rules add --reviewed <sha256> <file>` installs it: the root side refuses a process inside `xudo.slice` (`an_agent_cannot_install_a_pack`), refuses bytes whose digest is not the reviewed one, re-runs every check from root's own trusted reading of `/etc/xudo` (`the_root_side_re_validates_before_rename`), and renames the pack into `/etc/xudo/rules.d/pack-<name>.toml` (`root:root 0644`, xudo's marker), never over a file xudo did not write. `a_pack_with_a_failing_test_is_never_installed`. `rules list` shows each pack and who wrote it; `sudo xudo rules remove <name>` removes only a pack `rules add` installed, and only if the rules left still pass. Nothing is fetched or updated. New fuzz target `rule_pack`; example `rules/examples/pack-web-ops.toml.example`, not installed. Installing goes through the machine's own sudo (like `xudo install` and `xudo agent enrol`), not the `-auth` gate: that sudoers line is open to every `xudo` member, and writing policy is root's authority. Nothing here grants a run or arms the `-nopass` gate.
- Rule-pack review fixes (P1 review). The diff the operator approves now shows everything that widens access: an action's `env-allow`, `confirm`, `agent-allowed` and critical tier, an operation's `recursive`, `max-depth`, `max-entries` and `owners` (`an_upgrade_that_adds_env_allow_shows`, `every_operation_limit_change_shows`); every `[[deny]]` rule is a capability of everyone, so dropping one is a gain (`removing_a_pack_of_deny_rules_is_a_loud_gain_for_everyone`); a lost rule that another on the same program still overlaps says "may widen" and which now applies, and the engine itself is asked, before and after, about every `[[test]]` command and a few each action accepts (`removing_a_stricter_overlapping_ask_human_prints_as_a_gain`). The review prints every `gtfobins-waiver`, and a pack with one is refused unless `--allow-waivers` is given to both the review and the sudo step (`a_waiver_is_refused_unless_allowed_and_always_shown`, `a_waiver_needs_the_flag_at_the_sudo_step_too`). The token replaces the pack's digest: it binds the pack's bytes or the name removed, the flag, and the generation of the rules and registry judged, and root refuses when its own differs (`rules_that_changed_between_review_and_install_refuse`). `xudo rules remove` previews like `add`; `sudo xudo rules remove --reviewed <token> <name>` removes. Root also refuses when an ancestor process is in `xudo.slice` (`a_sudo_that_pam_moved_out_of_the_box_is_caught_by_its_parent`; a double fork defeats it, so it is a hint), in a cgroup namespace other than pid 1's, or at a bare `/` cgroup; the sudoers drop-in now sets `Defaults!XUDO_SELF timestamp_timeout=0` for `/usr/bin/xudo` so `sudo xudo rules add|remove` asks the password even with a cached credential (`xudo_itself_never_rides_a_cached_sudo_credential`). That is a speed bump, not the wall: a harness that shares the human's account and terminal can still use a warm ticket through `sudo env xudo`, `sudo -s` or a copy of the binary. The real boundary is that an enrolled harness account has no password; run harnesses as separate accounts, or at least in separate terminals (`timestamp_type=tty`). Root takes a lock on the rules directory (`two_pack_installs_cannot_judge_the_rules_directory_at_once`), the preview prints the lint warnings a pack adds, and packs carry their own marker line, `# Managed by xudo. Rule pack:`.
- Rule-pack review, second round. A pack holds at most 256 actions, operations and deny rules, and a review that would ask the engine about more than 4096 commands, draw them from more than 4096 example arguments or cost more than 2^28 matcher steps is refused as too large to review, by the operator's review and by root's under the rules lock alike (`a_pack_over_the_rule_cap_is_refused_as_too_large_to_review`, `long_commands_against_many_positions_are_too_large_to_review`, `root_refuses_a_pack_too_large_to_review_before_writing`); the example dictionary is built once per side, not once per action, so a 256-action pack reviews in well under a second (`a_pack_at_the_rule_cap_reviews_quickly`), and at most 64 engine lines print, gains first, with the rest counted. A harness that keeps a rule on the program of a lost password-only rule now gets its own `may widen` line (`removing_a_password_only_rule_that_bound_a_harness_says_so_on_its_line`). `action_text` names every field of `Action`, so a new field cannot drop out of the diff unseen (`every_field_of_an_action_is_in_its_line_or_named_as_not_what_it_allows`). The agent-box check no longer refuses cgroup v1 or hybrid hosts, whose controller lines sit at `/` (`a_cgroup_v1_or_hybrid_host_is_not_refused_for_its_root_hierarchies`); only the unified `0::` line's bare `/` refuses, and the ancestor walk stops below pid 1 (`a_host_without_systemd_is_not_refused_for_pid_1_at_the_root`). Root warns, without blocking, when `/etc/sudoers.d/xudo` predates `Defaults!XUDO_SELF timestamp_timeout=0` (`a_drop_in_without_xudo_self_is_reported_and_does_not_block`).

- The systemd lane proves the passwordless grant end to end (G1f, `ci/systemd/grant.sh`, sourced by `row.sh` on Debian 13, Ubuntu 24.04 and 26.04). Two service harnesses are enrolled with the real `xudo agent enrol` (`lane` and `other`, each its own account, running a small driver inside its unit), and a rule grants `lane` alone. Rows: `the_default_install_refuses_nopass_with_a_password_required` (no sudoers line names `-nopass`: `sudo -n` refuses, nothing runs); `a_granted_command_runs_as_root_through_a_live_harness_scope` (prints `root`, and the gate's record says `gate_mode=Nopass via=harness`); `granted_remove_path_runs_as_root_through_a_live_harness_scope` (the account's files under the rule's tree go, a symlink is removed and its target outside the tree kept, a sibling and the tree root stay) and `a_granted_remove_path_leaves_what_the_account_does_not_own`; `a_command_no_rule_allows_is_denied_for_a_harness`; `an_unlisted_harness_is_refused_and_nothing_is_minted` (`harness_not_granted`); `a_process_moved_out_of_its_scope_is_not_the_harness` (root moves a unit process into another cgroup: a password entry, and sudo asks) and `a_login_as_the_agent_account_is_asked_the_password` (what ssh would give it, on a pty); `a_frozen_harness_is_refused_with_a_minted_entry` and `a_registry_file_removed_after_the_mint_refuses_the_entry` (a PAM hook, lane only, writes `frozen-h-lane` or moves the registry file between the broker's mint and the gate), `a_removed_harness_is_human_at_once`, `the_restored_registry_file_grants_again`; `two_hundred_nopass_refusals_leave_a_bounded_trail` (at most 63 records, the rest `gate_rate_ceiling`, chain intact) and `the_human_password_path_runs_after_an_agent_flood`; and the negative control `the_lane_only_nopasswd_line_is_gone_after_the_row`. Also `a_reviewers_thaw_leaves_a_harness_freeze_in_place` (the reviewer's own marker goes, `frozen-h-lane` stays) and the queue rows under Security below. `a_removed_harness_is_human_at_once` asserts the new entry and its record are `via=auth`, not only "not harness"; the mixed remove-path row asserts its exit status and `via=harness`; the default-install row asserts no sudoers line names `-nopass`; the flood's bound scales with the minutes the 200 calls took, so a slow runner cannot flake it. `grant.sh` refuses to run outside a container (`systemd-detect-virt --container`), and `row.sh` removes the lane-only line and restores `/etc/pam.d/sudo` from an `EXIT` trap if the script aborts first. **Nothing ships a grant:** the `%xudo-agent ... NOPASSWD` line these rows need is written by the row inside the throwaway container, after both enrolments, and deleted before the row ends; the package and every install path still write none, so the grant stays opt-in and unreachable until the opt-in install (E8) exists, which is not built. Not covered here: a `systemd-run --user` unit of the agent account (the login row covers a process of the account outside the slice).
- G1e review fixes. An `[[operation]]` that lists a `harness` must set `owners`, or it fails to load (`a_harness_operation_without_owners_fails_to_load`): a grant without a password no longer falls back to "any owner except root". The final `remove-path` audit record now carries `planned_digest=` and `matches_plan=true|false`, the gate's dry-run digest against the executed one (`a_tree_that_gains_an_entry_after_the_dry_run_is_recorded_as_off_plan`). The gate's `-nopass` grant check stays in the gate and never moves into the broker. **G1f must include a named exit criterion, `granted_remove_path_runs_as_root_through_a_live_harness_scope`, in a systemd-test row**: today the root lane proves only refusals.

- `xudo op remove-path <target>` removes a path under an `[[operation]]` rule
  through the password-authenticated gate (or, for a harness the rule grants,
  the `-nopass` gate: see Changed). `--dry-run` lists the paths and removes
  nothing. The audit line `planned_sha256`
  is a trace of the gate's own dry-run, not a digest the broker approved. The
  walk refuses a bind mount used as the tree on every kernel with openat2
  (`RESOLVE_NO_XDEV` on the last component, plus `st_dev` and `MOUNT_ROOT`).
- `xudo-session record <label>` and `void <label>`, the record helper an enrolled service's unit will run as root (`ExecStartPre=+`, `ExecStopPost=+`), in the new crate `xudo-session-bin` (library logic in `xudod::unit_record`), which the `.deb` ships as `/usr/libexec/xudo/xudo-session`. A service harness has no scope xudo made: its cgroup is `xudo.slice/xudo-agent@<label>.service` and its record is `/run/xudo/sessions/svc-<label>`, which the cgroup attestor and the gate now accept beside `agent-<32 hex>`. The label in the unit name, the record and the registry entry must be the same, and a record with no deadline (`u64::MAX`) or a lifetime over 12 hours is accepted only under a `svc-<label>` name: an `agent-<32 hex>` scope record always expires within 12 hours of its creation, whatever its `way` says (a scope has no stop hook to void it). The helper refuses unless it is uid 0, its parent is pid 1, its own cgroup is exactly that unit under `xudo.slice` (root-owned, not group- or other-writable, populated), the registry has the label with `way = service`, and its account resolves in `/etc/passwd` to a non-zero uid; it also needs its user, pid, cgroup and mount namespaces to be pid 1's (the gate's check, reused); it replaces any old record by removing it and then publishing the new one (there is no record in between, so the unit is unattested and the gap fails closed), clears a stale `.tmp.svc-<label>` left by a crash first, and writes nothing it could not read back as attesting. `void` also needs parent pid 1, so H2c's `agent remove` must stop the unit and let its `ExecStopPost` void the record, not call the helper. A successful run no longer writes a blank stderr line. Tests `a_scope_name_with_the_service_way_and_no_deadline_is_refused`, `a_root_in_a_user_namespace_of_its_own_is_refused_by_both_verbs`, `a_host_with_no_proc_refuses_and_a_stale_temporary_record_is_cleared`. Nothing installs or runs it yet (packaging is a later step) and it grants no run: no caller skips the sudo password because of it.

- Gate mode and the `-nopass` gate file, inert (G1a). The gate now reads which gate file it is from the executed inode: `/proc/self/exe` is compared by `(st_dev, st_ino)` with `/usr/libexec/xudo/xudo-gate-auth` and `xudo-gate-nopass`, each opened through the trust walk (the executed file is opened through the verified `/proc` handle, not by path); `-nopass` must have one name (`st_nlink == 1`) and must not be the same inode as `-auth`, while a second name for `-auth` alone is allowed because it adds no privilege and refusing it would let any local user close the human path; and `argv[0]` must agree with the file or the gate refuses at the invocation (`xudo_sys::GateFiles`; tests `the_mode_comes_from_the_executed_file_not_argv0`, `argv0_and_the_executed_file_disagreeing_is_refused`, `a_hardlinked_or_replaced_gate_file_is_refused`, in the library, in `xudo-gate-bin/tests/binary.rs` and in the root lane). The `.deb` therefore ships the gate as two files of its own, copies of one binary, `0755 root`, instead of one file; the `-nopass` file is named by no sudoers text, so `sudo` cannot reach it, and a direct run refuses everything (`direct_nopass_invocation_with_no_entry_does_nothing`). The spool entry is schema 5 with a required `via` (`auth` or `harness`; a schema 4 entry is refused as a schema, never read with a default). The `-auth` gate runs only an `auth` entry (`the_auth_gate_refuses_a_harness_entry`), and the `-nopass` gate refuses unless every one of these holds: a `harness` entry (`nopass_refuses_an_auth_entry`); a stored and a live class that are both an enrolled agent in the same scope (`nopass_refuses_a_human_entry_in_every_state`, `nopass_refuses_a_live_class_that_differs_from_the_stored_one`); the live label equal to the label the entry was minted for; and a decision that is a plain `Allow` naming a harness grant, so an `AllowWithConfirmation` is refused whatever the entry's `confirmed` says (`nopass_ignores_a_confirmed_flag`, `nopass_refuses_an_ask_human_rule`, `nopass_refuses_a_rule_without_this_harness`; the test `nopass_refuses_any_entry_that_is_not_a_live_granted_harness` covers all 432 cases of class, via, scope, label, verdict and grant). A harness entry that carries any part of a human approval is refused at validation. The broker still writes only `via = auth` and the engine still answers `AllowWithConfirmation` for a granted agent, so nothing can satisfy the `-nopass` requirements today (`nopass_stays_inert_while_the_engine_still_confirms_a_granted_harness`): **no caller skips the sudo password because of this change.** The deb lane row `sudo_n_on_the_nopass_file_asks_a_password_until_e8` proves a group member's `sudo -n` on the `-nopass` file is refused for want of a rule. The tests `every_action_nopass_can_run_auth_can_run_too`, `weakening_any_live_fact_never_adds_a_grant` and `nopass_refuses_a_registry_change_after_mint` need a broker that mints `harness` entries and belong to G1b. The live grant (the broker minting `harness`, the client's `sudo -n`, the sudoers line, the ledger and freeze markers) is a later step the owner has not approved.

- Packaging for enrolled agents, inert: `xudo.slice` (no `Delegate=`), the template `xudo-agent@.service` (`Slice=xudo.slice`, `Delegate=no`, `EnvironmentFile=-/etc/xudo/agents/%i.env`, `ExecStartPre=+` and `ExecStopPost=+` running `xudo-session record` and `void` for the instance name), tmpfiles rows for `/run/xudo/sessions` and `/run/xudo/rate` (`0700 root`), and `xudo-session` in the `.deb` as `/usr/libexec/xudo/xudo-session` (`0755 root`). The template has no `ExecStart=` and no `User=` (enrolment will write both into a drop-in), no credential, and no sandbox directive on purpose: sudo is setuid and the gate refuses a private mount namespace, so the boundary is the account's uid and the rules. `just units` exempts that one template, by name, from the exposure ceiling; `systemd-analyze verify` still applies to it in full. Nothing enables, starts or enrols anything, and no caller skips the sudo password because of this. `xudo-session record` also refuses unless `/etc/xudo/agents/<label>.env` is absent or a root-owned regular file (`lstat`, never followed) with no group or other permission bit, in a root-owned directory nobody else can write: systemd applies that file to the root `ExecStartPre=+` helper unchecked. The helper stays a static binary (the deb lane fails on a `PT_INTERP`), and the systemd lane removes the package while an `xudo-agent@t` instance runs and requires it stopped and its record gone. H2c must refuse a drop-in with no `User=` equal to the registry account (such a unit would run as root and still be attested), with a test. Tests `the_slice_delegates_nothing_and_sets_no_limit`, `the_agent_template_has_no_sandbox_directive_and_says_why`, `the_agent_template_runs_nothing_and_names_no_account`, `the_agent_template_records_and_voids_as_root_through_the_installed_helper`, `the_agent_template_uses_no_specifier_but_the_instance_name`, `the_agent_template_takes_credentials_only_from_an_optional_env_file`, `the_agent_template_is_placed_in_the_slice_and_cannot_delegate`, `the_package_ships_no_nopasswd_line_and_no_passwordless_gate`, `the_deb_installs_the_session_helper_as_root_only_writable_beside_the_broker`, `an_env_file_root_did_not_make_and_protect_is_refused_before_any_record`, `a_root_private_env_file_in_a_root_directory_is_accepted`, `an_env_file_that_cannot_be_inspected_refuses_the_record`.

- `xudo agent enrol <label> --account <name> --reviewer <name> [--dry-run] -- <program> [args]`, `xudo agent list` and `xudo agent remove <label>` (headless only; the account must already exist, `--create-account` is not built). `enrol` runs as root (through the machine's own `sudo`, which asks the password; xudo never sees it), prints the three files it will write and then writes them: the registry entry `/etc/xudo/harnesses.d/<label>.toml` (`way = "service"`), the drop-in `/etc/systemd/system/xudo-agent@<label>.service.d/10-xudo.conf` (`User=` and `ExecStart=`) and an empty `/etc/xudo/agents/<label>.env` (`0600 root`, kept if it exists), each starting with xudo's marker and renamed into place atomically; then `daemon-reload`, asks systemd for `User=` and stops unless it is the registry account, and enables the unit. A failure takes back everything this run wrote. It refuses uid or primary group 0, an account missing from `/etc/passwd` or named twice, a usable password (an empty or non-`!`/`*` field, or an unreadable `/etc/shadow`), the groups `sudo wheel root docker lxd incus libvirt disk shadow adm systemd-journal`, any other path to root found by the `doctor` scan with the account as subject (a passwordless sudo or doas rule, sudo's own listing for it, an unreadable sudoers file), the account as its own or another harness's reviewer, an account another label runs as or lists in `users`, a label already enrolled, and a drop-in directory that is not root's alone or already holds files (so no other drop-in can set `User=` after it). `ExecStart=` is written one-way: every word double-quoted, `\` and `"` escaped, `%` and `$` doubled, a control character refused, the program an absolute path. `remove` stops the unit (its `ExecStopPost` voids the record; the helper needs pid 1 as its parent, so `remove` never runs it), removes the drop-in and then the registry entry last, refuses an entry xudo did not write, and keeps the environment file (it may hold credentials). Enrolling grants nothing: no rule names the harness, so every command it asks for still asks for the sudo password. The shipped template `xudo-agent@.service` gains `[Install] WantedBy=multi-user.target` so `enable` has something to enable; nothing enables an instance on package install. Tests `enrol_refuses_an_account_with_a_usable_password`, `enrol_refuses_the_account_as_its_own_reviewer`, `enrol_refuses_an_account_with_any_sudo_rule`, `enrol_refuses_an_account_in_a_root_equivalent_group`, `enrol_refuses_an_account_used_by_another_label`, `enrol_refuses_a_drop_in_directory_that_could_override_user`, `a_drop_in_elsewhere_that_changes_user_stops_the_enrol`, `exec_start_escapes_specifiers`, `a_hostile_argument_cannot_leave_its_quotes`, `remove_stops_the_unit_first_and_deletes_the_registry_entry_last`.

- A per-harness freeze marker, `frozen-h-<label>` in `/var/lib/xudo` (G1d). `xudo freeze` from a peer the broker positively classes human, whose uid is named in a registered harness's `reviewers` (names resolved through `/etc/passwd`), now also writes one `frozen-h-<label>` for each harness it reviews, beside its own `frozen-<uid>`; root's freeze stays the global `frozen`. A reviewer's freeze is never refused for room in a full state directory, and the audit record names the harnesses (`harness_markers=`). The gate reads the marker for the live label (from the registry and the kernel's scope, never the entry's claim) on both gate files, beside `frozen` and `frozen-<uid>`, and refuses an enrolled agent at once; a marker that is not root's (another owner, a symlink, malformed, unreadable) freezes, and a label that is not a registry label names no path. The broker's early refusal reads it too. Only root lifts a harness marker: root's thaw (`sudo xudo thaw`, the password through sudo) removes every marker, and a non-root peer's thaw removes only its own `frozen-<uid>`, never a harness's. **Deviation from the design, recorded:** the design said a thaw goes through the password gate; that is not built. A non-root `xudo thaw` removes only the caller's own `frozen-<uid>`; a harness marker is lifted only by root's `sudo xudo thaw` (the password through sudo), which lifts every marker. Not built: a typed thaw minted as `via = auth` and run at the `-auth` gate, and a per-label thaw (the wire has no label field). This is a usability gap (a reviewer without sudo cannot thaw their harness; `sudo xudo thaw` lifts all), not a safety gap: only root removes `frozen-h-*`, an agent cannot thaw (`refuse_attested_agent`, `refuse_harness_uid_thaw`), and a marker only withholds. No caller skips the sudo password because of this. Reviewer markers skip the 128-name user bound but stop at twice that, and root's thaw and the freeze readers list to the same bound, so reviewer markers cannot lock root's thaw out (`reviewer_markers_cannot_lock_roots_thaw_out`, `a_reviewers_markers_stop_at_the_listing_bound`). A uid that is a harness's account or user gets only its own uid marker, never a harness marker, even under a second passwd name named as a reviewer (`a_harness_uid_under_a_reviewers_name_gets_no_harness_marker`). The marker also stops a typed remove-path and is counted once by the `-nopass` ledger (`a_harness_marker_stops_a_typed_remove_path_for_that_harness`, `a_frozen_refusal_at_the_nopass_gate_is_counted_once_by_the_ledger`). Tests `a_reviewer_freeze_stops_that_harness_only`, `a_marker_for_label_a_does_not_freeze_label_b`, `a_harness_freeze_marker_stops_that_harness_at_the_nopass_gate`, `a_harness_marker_name_is_built_only_from_a_valid_label`, `a_harness_marker_that_is_malformed_unreadable_or_untrusted_freezes_the_harness`, `a_harness_uid_cannot_thaw_a_harness_marker`, `root_thaw_lifts_every_harness_marker_and_no_other_name`, `a_reviewers_freeze_is_not_refused_for_room`, and the root-lane test `the_root_lane_reads_and_thaws_real_harness_freeze_markers`.

### Changed

- A plain `xudo install` over an agent-path file writes the human-only file and says it turned the agent path off. A package upgrade runs a plain install, so it turns the agent path off too; run `sudo xudo install --agent-path` again after one.
- `xudo install --uninstall` also removes the ptrace drop-in, and refuses (exit 19, nothing removed) when `/etc/sudoers.d/xudo` names the agent path but is not byte for byte xudo's text, or the drop-in was edited (`uninstall_removes_the_agent_path_and_nothing_else`, `an_edited_agent_file_is_never_replaced_or_removed`). A human-only file from an older xudo is still removed by its marker, as before.

- `remove-path` on the passwordless gate for a listed harness (G1e). An `[[operation]]` rule now takes `outcome` beside `harness`, with the action rules' discipline: a rule that lists a harness must set it, only `allow` loads (no queue runs an operation, so `ask-human` is a load error, and so is an `outcome` with no `harness`), the outcome is part of the ruleset generation (only when set, so an operation without one keeps its generation), and the tree bounds are unchanged for a harness rule (the refused system trees, nesting, `max-depth` 1..32, `max-entries` 1..100000, owners); an operation has no `agent-allowed`, `confirm` or `gtfobins-waiver` key, so a rule that tries one does not load. The engine's remove-path decision names a `harness_grant` (and a `harness_granted` trace step) only for a live enrolled agent the operation lists with `outcome = "allow"`, and never while `confirm_human_path` is on: that setting asks a watcher for every typed operation, which a harness cannot give, so the grant is withheld and a listed harness uses the password path (like `confirm = "always"` on an action). The broker's remove-path handler now goes through the same `exec_path` as runs: `via = harness` is minted only for a live harness on an `SO_PEERPIDFD` rung with a plain allow citing its grant (30 s, harness spool bucket, generation, label, scope, boot id and the one target bound); a service harness the operation does not grant gets `harness_not_granted`; everyone else is minted for the password gate as before. It also reads the harness's freeze marker for the early refusal. At the gate, `-nopass` runs a typed remove-path only for a `harness` entry whose live caller is that harness and whose re-decided grant names it; the walk is the same (`openat2` beneath the tree, no symlink, mount or bind crossed, owners, entry cap, the intent record before the first unlink), counted once by the ledger, stopped by every freeze marker, and refused on a stale generation, a target outside the tree, or an entry whose argv and operation name different paths. `-auth` still runs only `auth` entries, and the human path, with `confirm_human_path`, is unchanged. Both remove-path audit records now say `via=auth` or `via=harness`. `xudo op remove-path` accepts the `-nopass` gate the broker names, runs `sudo -n` on it as a child (never prompting, explaining a refusal as the agent path not being installed) and refuses it under doas. **No caller skips the sudo password because of this change:** no sudoers line names `-nopass` outside the root lane's own fixture (`/etc/sudoers.d/xudo-g1e-lane-only`, written and removed by one test in a throwaway container). Tests `a_listed_harness_runs_a_granted_remove_path_on_nopass`, `an_unlisted_harness_is_refused_a_remove_path_on_nopass`, `a_stale_registry_or_rule_generation_refuses_a_nopass_remove_path`, `a_nopass_remove_path_outside_its_tree_is_refused`, `a_symlink_or_mount_inside_the_tree_is_not_crossed_under_nopass`, `a_frozen_harness_cannot_remove_a_path_on_nopass`, `a_nopass_entry_for_one_path_cannot_remove_another`, `a_nopass_remove_path_is_withheld_under_confirm_human_path`, `the_wrong_gate_file_never_runs_a_remove_path_entry`, `a_nopass_remove_path_for_a_caller_that_left_its_scope_is_refused`, `a_live_listed_harness_gets_a_nopass_remove_path_entry`, `an_unlisted_harness_gets_no_nopass_remove_path_entry`, `a_remove_path_grant_is_withheld_from_nopass_under_confirm_human_path`, `a_harness_operation_without_outcome_fails_to_load`, `an_operation_outcome_is_allow_and_only_with_a_harness`, `an_operation_cannot_set_agent_allowed_or_any_action_key`, the proptest `a_remove_path_grant_implies_a_listed_label_and_a_human_allow`, the extended `only_the_exec_path_for_a_live_harness_mints_via_harness` (the remove-path row now mints `via = harness`), and the root-lane test `a_nopass_remove_path_needs_a_live_granted_harness_even_past_a_nopasswd_line` (real `sudo -n` past a lane-only `NOPASSWD` line: a caller the kernel does not attest is refused and nothing is removed; the same entry through the password gate removes the file). Not here: a granted remove-path run end to end on a real kernel needs a real agent scope, which the root lane's container cannot make; that row belongs to G1f's systemd lane.
- The broker mints `via = harness` for a granted harness, and `xudo` runs `sudo -n` on the `-nopass` gate (G1b). The engine now answers a plain `Allow` for an agent whose harness a rule grants (the line that turned a grant back into `AllowWithConfirmation` is gone), so `confirm_human_path` does not apply to a grant. The broker has one place that mints `via = harness`: its exec path, only for a live enrolled agent on an `SO_PEERPIDFD` rung, pinned, not diverged, in a live scope, whose decision is a plain allow citing its grant. Such an entry lives 30 seconds, goes in the harness spool bucket, binds the generation (rules and registry), label, scope, boot id and exact argv, and its audit record says `via=harness`; every other record now says `via=auth`. Queue claims, thaw and confirmations still mint `via = auth` (`remove-path` joined the harness path in G1e). A service harness that no rule grants gets the new refusal `harness_not_granted` (code 18) with the action id only, no decision and no trace, and nothing is minted; `xudo` exits 17. A session harness keeps the password path. The reply names the gate file; `xudo` accepts only the two compiled-in ones, runs `sudo -n /usr/libexec/xudo/xudo-gate-nopass` as a child, never prompts, never retries with a password, explains a refusal as the agent path not being installed, and refuses the agent path under doas. **No caller skips the sudo password because of this change:** the package installs no sudoers line naming `-nopass` (the snippet that would, `%xudo-agent ... NOPASSWD: XUDO_NOPASS`, is reachable from no install code, `nothing_outside_the_snippet_builds_the_agent_path`), and the root lane proves real `sudo -n` on that file is refused for a member of `xudo` and `xudo-agent` (`sudo_n_on_the_nopass_gate_asks_a_password_until_e8`). Tests `only_the_exec_path_for_a_live_harness_mints_via_harness`, `a_grant_is_unchanged_by_confirm_human_path`, `harness_not_granted_reply_carries_no_trace`, `no_generated_argv_escapes_a_harness_rule`, `hints_never_change_a_grant`, `claimed_classification_never_reaches_via`, `weakening_any_live_fact_never_adds_a_grant`, `every_action_nopass_can_run_auth_can_run_too`, `nopass_refuses_a_registry_change_after_mint`, `a_removed_harness_is_human_at_once`, `the_agent_path_refuses_doas`, `the_nopass_line_names_only_the_agent_group_and_the_nopass_file`, `a_request_naming_a_gate_or_a_via_is_rejected`; the `wire_request` fuzz target also asserts no request can carry a gate, a `via` or a grant. Known gap, recorded rather than built: the broker does not read the rate ledger before minting a harness entry (the advisory read of design B1.2), because the `xudo_sys::RateLedger` seam only has the counting `admit` and a read-only method would need a new seam in the broker's platform; a harness over its ceiling therefore still gets entries (at most 4 per uid, 30 s each) that the `-nopass` gate refuses, which is the enforcing check. The refusal record for a service harness no rule grants now carries `refused=harness_not_granted` (test in `a_service_harness_no_rule_grants_gets_harness_not_granted`), and the `xudo` client prints broker refusal text through `term-sanitize`.
- Enrolment joins the agent groups and re-checks the account (H2d). `xudo agent enrol` now adds the account to **both** `xudo` and `xudo-agent` as its last write, before the unit is enabled so the unit starts holding them: a group that does not exist is created (empty, `groupadd --system`), a group that exists keeps its definition and only gains a member, a membership the account already had is left alone, and a group whose gid is shared with a root-equivalent group (or is 0) is refused. The registry entry records which memberships enrol itself added (`# xudo-joined-groups:`, a root-written comment), and `agent remove` takes the account out of exactly those, after the unit has stopped and before the registry entry goes; it never deletes a group, an operator's membership or an operator's group. Enrol's own other-paths-to-root scan exempts only the managed passwordless snippet: `/etc/sudoers.d/xudo` when it holds, byte for byte, what `SudoersSnippet::with_agent_path` generates (and sudo's own listing for the account when it is exactly the `-nopass` helper); any other line naming `%xudo-agent` (by name or gid), the account, or the `-nopass` path is a blocker, a file that differs by one byte exempts nothing, and an absent file exempts nothing. `xudo doctor` re-runs the account checks for every registry entry (password, root-equivalent groups, other paths to root, the drop-in directory holding exactly our file, and the `User=` that file sets) and reports an enrolled account that has gained a root path (`enrolled_accounts` in the envelope, added field; `unverified` for what a non-root run cannot read, such as `/etc/shadow`). `enrol` refuses a doas machine: the agent path is sudo and sudo-rs only. The `create_group` seam now creates the group it is given. Still **no sudoers line is installed**, so no caller skips the sudo password because of this. Tests `enrol_exempts_only_the_byte_exact_managed_snippet`, `a_hand_written_xudo_agent_line_blocks_enrol`, `doctor_reports_an_enrolled_account_that_gained_a_root_path`, `the_agent_path_refuses_doas`, `enrol_joins_the_account_to_both_groups_as_its_last_write`, `remove_leaves_the_groups_an_operator_had_the_account_in`, and in the root lane `enrol_creates_and_joins_the_real_groups_and_remove_leaves_them_empty`, `enrol_adds_to_an_operators_groups_without_redefining_them_and_remove_leaves_them`, `a_real_sudo_lists_only_the_managed_helper_and_enrol_exempts_only_those_bytes`.
- The broker mints `via = harness` for a granted harness, and `xudo` runs `sudo -n` on the `-nopass` gate (G1b). The engine now answers a plain `Allow` for an agent whose harness a rule grants (the line that turned a grant back into `AllowWithConfirmation` is gone), so `confirm_human_path` does not apply to a grant. The broker has one place that mints `via = harness`: its exec path, only for a live enrolled agent on an `SO_PEERPIDFD` rung, pinned, not diverged, in a live scope, whose decision is a plain allow citing its grant. Such an entry lives 30 seconds, goes in the harness spool bucket, binds the generation (rules and registry), label, scope, boot id and exact argv, and its audit record says `via=harness`; every other record now says `via=auth`. Queue claims, thaw, confirmations and `remove-path` still mint `via = auth`. A service harness that no rule grants gets the new refusal `harness_not_granted` (code 18) with the action id only, no decision and no trace, and nothing is minted; `xudo` exits 17. A session harness keeps the password path. The reply names the gate file; `xudo` accepts only the two compiled-in ones, runs `sudo -n /usr/libexec/xudo/xudo-gate-nopass` as a child, never prompts, never retries with a password, explains a refusal as the agent path not being installed, and refuses the agent path under doas. **No caller skips the sudo password because of this change:** the package installs no sudoers line naming `-nopass` (the snippet that would, `%xudo-agent ... NOPASSWD: XUDO_NOPASS`, is reachable from no install code, `nothing_outside_the_snippet_builds_the_agent_path`), and the root lane proves real `sudo -n` on that file is refused for a member of `xudo` and `xudo-agent` (`sudo_n_on_the_nopass_gate_asks_a_password_until_e8`). Tests `only_the_exec_path_for_a_live_harness_mints_via_harness`, `a_grant_is_unchanged_by_confirm_human_path`, `harness_not_granted_reply_carries_no_trace`, `no_generated_argv_escapes_a_harness_rule`, `hints_never_change_a_grant`, `claimed_classification_never_reaches_via`, `weakening_any_live_fact_never_adds_a_grant`, `every_action_nopass_can_run_auth_can_run_too`, `nopass_refuses_a_registry_change_after_mint`, `a_removed_harness_is_human_at_once`, `the_agent_path_refuses_doas`, `the_nopass_line_names_only_the_agent_group_and_the_nopass_file`, `a_request_naming_a_gate_or_a_via_is_rejected`; the `wire_request` fuzz target also asserts no request can carry a gate, a `via` or a grant. Known gap, recorded rather than built: the broker does not read the rate ledger before minting a harness entry (the advisory read of design B1.2), because the `xudo_sys::RateLedger` seam only has the counting `admit` and a read-only method would need a new seam in the broker's platform; a harness over its ceiling therefore still gets entries (at most 4 per uid, 30 s each) that the `-nopass` gate refuses, which is the enforcing check. The refusal record for a service harness no rule grants now carries `refused=harness_not_granted` (test in `a_service_harness_no_rule_grants_gets_harness_not_granted`), and the `xudo` client prints broker refusal text through `term-sanitize`.
- An enrolled agent is confirmed unless a rule grants its harness: `confirm = "never"` no longer lifts the agent confirmation, only a rule that lists the agent's harness with `outcome = "allow"` does, and any stricter overlapping rule cancels it. A rule that lists a harness must now set `outcome` (no default; load error "a rule that lists a harness must set outcome"). The `confirm_agent_actions` engine setting is gone (the config key was already rejected). `Decision` gains the required field `harness_grant` (`ENVELOPE_SCHEMA_VERSION` stays 2: `deny_unknown_fields` makes a mixed client and broker fail closed) and the trace gains `harness_granted`; the agent confirmation reason text changed. A grant is recorded but the verdict still confirms, so `confirm_human_path` is not lifted. The grant opens no passwordless path: every command still asks the sudo password.
- Ask-human rules now use denial code `ask_human` and send a verified, explicitly listed harness request to the broker's root-held queue by default. The queue stores byte-exact argv and cwd, enforces per-uid and global bounds, uses boottime expiry, and returns entries only to their owner for status or to a Human-classified configured reviewer. Human-path denials are no longer written into the caller-owned `ido` queue. A human reviewer runs a queued entry with `xudo exec --queued ID`: the broker re-decides the stored argv, the password gate runs it in `/`, and the entry is completed only from that gate's audit record. `ido` lists the root-held queue separately from the agent-editable user queue. The passwordless gate is not in this release.
- `ido list --json` always prints one JSON object with `user` (the previous user-queue array), `root_held`, and `root_queue_unavailable`, including when the root-held list is empty.

### Security

- `apt remove` now disables every `xudo-agent@<label>` unit it stops, so no
  enablement link to the removed template stays, and names the enrolled
  harnesses with `sudo xudo agent remove <label>` as the way to clear one.
  `apt purge` removes each agent drop-in that still starts with xudo's marker
  (an operator's drop-in beside it stays) and any dangling enablement link,
  keeps the credentials files under `/etc/xudo/agents` (it used to delete
  them with `/etc/xudo`), and never deletes an account or the `xudo-agent`
  group. A remove keeps the audit log; a purge deletes it, as before. The deb
  and systemd lanes assert each leftover.

- A harness registry file with `way = "session"` is refused at load with
  "the session way is not supported: run the harness as a separate service
  account (xudo agent enrol)". A harness that shares the human's uid cannot
  be separated from the human at `ptrace_scope` 0, and one person cannot
  review themselves. The broker, the gate, `xudo check`, `xudo doctor`,
  `xudo agent enrol|list|remove` and `install --agent-path` all see a registry
  fault and arm no harness. A stray `agent-<hex>` session-scope record grants
  nothing: the attestor no longer reads that name
  (`a_stray_session_scope_record_is_unattested_whatever_it_says`). `way` stays
  a required field whose one value is `service`, and `max-sessions` stays
  required, so files `xudo agent enrol` wrote still load with unchanged entry
  hashes.
- The gate holds every catchable signal `sudo` relays from its caller
  (`TSTP`, `TERM`, `HUP`, `INT`, `QUIT`, `USR1`, `USR2`, `ALRM`, `PIPE`, and
  `TTIN`, `TTOU`, `XFSZ`) from its first step until just before `execveat`.
  The audit writer holds them for as
  long as it holds the log's lock. Before, a process of an agent's account
  could run `-nopass` with no entry, send a relayed `SIGTSTP` while the
  refusal's append held the log's global lock, and stop every other writer, so
  every broker request and every human `-auth` gate refused after 5 s until it
  sent `SIGCONT`; a `SIGTERM` between pages could tear the log's tail. Only
  `SIGKILL` (which `sudo` sends 2 s after a relayed `SIGALRM`) still ends a
  gate early, and that releases the lock. This adds one `unsafe` block
  (`rt_sigprocmask`, budget 6 to 7) in `xudo-sys-raw`: neither std nor rustix
  nor any crate in the tree blocks signals safely
  (`a_relayed_stop_or_term_cannot_stop_a_deciding_gate` runs the real gate,
  `a_relayed_stop_or_term_is_held_from_the_first_step_until_exec`,
  `a_relayed_stop_cannot_land_while_the_log_is_locked`). Refusals of `-nopass`
  with no entry count in the rate ledger like every other, so past 60 a minute
  they are coalesced and no longer appended.
- A program the gate runs starts with an empty signal mask and `SIGPIPE` at
  its default action. Before, it started with the mask the caller handed
  `sudo` (so a caller could start a root program with `SIGTERM` blocked) and
  with `SIGPIPE` ignored, as the gate's Rust runtime leaves it, so a root
  program kept running after its reader was gone. The gate empties the mask,
  then resets `SIGPIPE`, then execs: in that order a `SIGPIPE` relayed while
  it decided is dropped instead of killing it. A reset that fails runs
  nothing. This adds one `unsafe` block (`rt_sigaction`, budget 7 to 8) in
  `xudo-sys-raw`, for the reason `rt_sigprocmask` needed one
  (`a_granted_program_starts_with_an_empty_mask_and_sigpipe_at_default` runs
  the real gate as root; `tests/exec_signals.rs` runs both orders on a real
  kernel).
- `term-sanitize` (what `ido` shows a reviewer) now removes every character
  that renders as nothing or as blank space, by rule rather than a list of
  six: general categories `Cc`, `Cf`, `Co`, `Cn`, `Zl`, `Zp` and `Zs` (but
  the plain space), `Default_Ignorable_Code_Point`, variation selectors, bidi
  controls, the Hangul fillers and the braille blank, from the Unicode 16
  tables. Before, U+2028, U+3164, U+115F, U+2800, U+180E, U+034F, U+2064,
  U+FE0F and the tag characters U+E0000 to U+E007F passed with no finding, so
  a harness could hide text in a reason, a working directory or an argument
  from the reviewer. Display only: what runs is the stored argv, unchanged
  (`every_named_invisible_is_removed`, `every_range_boundary_is_exact`,
  `no_output_char_is_invisible`). NBSP, ideographic spaces and private-use
  glyphs are now removed and reported too.
- The shipped `xudo.pkg.install` and `xudo.pkg.dry-run-install` actions run
  `/usr/bin/apt` instead of `/usr/bin/apt-get`. `apt-get` reads a package name
  that is no exact package as an unanchored regular expression, so the
  allowed `install -- x.y+` planned hundreds of installs (Debian 13 and Ubuntu
  24.04) and `su.o` selected sudo (611 installs on Ubuntu 26.04), and
  `--no-remove` was the only thing that kept them from removals. `apt` turns
  `APT::Cmd::Pattern-Only` on, keyed on its argv[0], so it refuses those names
  and still installs exact ones such as `g++`, `libstdc++6` and `python3.13`
  (checked in Docker on Debian 13 apt 3.0.4, Ubuntu 24.04 apt 2.8.3 and
  Ubuntu 26.04 apt 3.2.0). The same argv through `apt-get` now matches no
  rule. A new GTFOBins waiver covers `/usr/bin/apt`
  (`install_actions_run_through_the_apt_front_end`,
  `apt_get_install_of_a_regex_looking_name_has_no_rule`).
- `any-deb-name` deny clauses also compare an `apt-get` operand as the regex
  `apt-get` reads it as: `su.o`, `sud+o` and `openssh-s.rver` were compared
  as literals and missed the protected `sudo` and `openssh-server`. Under
  `apt-get`, `g++` now matches the shipped protect rule (its stripped form
  `g+` would select `rsyslog`); use `apt`, which reads names literally
  (`denies_install_via_interior_dot_pattern_su_dot_o`,
  `denies_install_via_interior_plus_pattern_sud_plus_o`,
  `denies_install_via_openssh_s_dot_rver`).
- While the harness registry faults, the password gate still refuses an
  agent's account without a reviewer's approval. A faulted registry is empty,
  so it named no agent account and the `-auth` refusals for one lapsed; now
  the gate asks the `xudo-agent` group instead, and treats every non-root
  caller as an agent's account if that group cannot be read. A human outside
  the group keeps the password path
  (`auth_refuses_an_agent_account_while_the_registry_faults`,
  `every_refusal_of_an_agent_account_survives_a_registry_fault`).
- `sudo xudo rules add --reviewed` no longer follows a symbolic link anywhere on the pack's path, and never opens a device: an agent that swapped a reviewed directory for a link to `/dev` could make root open `/dev/watchdog`, and one to `/etc` made root hash a root-only file and print the hash. The path is resolved with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, the last name held `O_PATH | O_NOFOLLOW` and opened for reading only once `fstat` says it is a regular file; every refusal reads the same, and a token mismatch prints no token (`a_parent_directory_swapped_for_a_link_to_dev_never_opens_the_device`, `a_device_named_directly_is_held_but_never_opened_for_reading`, `a_refused_token_shows_neither_token`).
- The broker and the gate read the live `kernel.yama.ptrace_scope` on every passwordless run: at 0, with no Yama, or unreadable, the broker mints nothing and answers the new refusal code `ptrace_scope_open` (19), and `-nopass` refuses with `gate_mode_ptrace_scope_open`, so a `sysctl` back to 0 after `--agent-path` turns the path off. `xudo doctor` shows the live value and the agent path as `disabled` (`a_granted_harness_gets_no_entry_while_ptrace_scope_is_open`, `a_ptrace_scope_set_back_to_zero_stops_a_minted_harness_entry_at_the_gate`).

- The broker records the requester's `comm`, from the `/proc/<pid>/stat` it already reads while the peer is pinned, as `hint_comm=` evidence in every decision and refusal record, escaped so no byte can pose as another field (`the_peers_comm_is_recorded_as_a_hint`, `a_comm_posing_as_another_field_is_recorded_escaped_under_its_prefix`). It is a hint (invariant 1): no decision reads it. It sits with the other hints beside the identity the broker decides on, not in it, so classification cannot see it (`the_identity_decisions_are_handed_carries_no_hint`, `claudecode_env_and_agent_comm_without_a_scope_is_human`). The wire carries no other caller hint than `claimed_classification`, which the front end always sends as `unattested`.
- The broker and the gate also record the requester's `exe`, command line and `CLAUDECODE` as `hint_exe=`, `hint_cmdline=` and `hint_claudecode=` in every record they write. Audit only: nothing grants or refuses on them, and the human password path is unchanged. The broker reads them from `/proc/<pid>/{exe,cmdline,environ}` before its pidfd re-check, so a pid reissued meanwhile is refused as before; on the rung with no pidfd it reads none and records `unavailable`. Under the shipped `xudod@.service`, which has no capabilities, the kernel lets the broker read another user's command line but not its `exe` or `environ`, so the broker's records carry `hint_exe=unavailable` and `hint_claudecode=unavailable`; the unit is not widened for a hint, and the systemd lane fails if it ever can read them. The gate reads them for the requester its entry is pinned to (for `sudo`, its parent, when no entry matched) and keeps them only if `/proc/<pid>/stat` still shows the pinned start time afterwards. Each value is escaped and quoted (`hint_comm` too, so a process named `unavailable` is not read as the sentinel), and `exe` is cut at 1024 bytes with `…` after a cut. Hints record argv[0], the argument count and the length, never an argument and no digest of one (a short digest of a short secret confirms a guess offline), so a password on a command line is not copied to the audit trail or journal: `hint_cmdline=argv0:"/usr/bin/sudo" argc:3 len:41`. argv[0] is the caller's own and bounded to 256 bytes: a process that rewrote its title as one string records that string, so it is recorded as caller-controlled text, not as a program name (`a_guessed_password_cannot_be_confirmed_from_the_record`). Of the environment only `CLAUDECODE`'s presence is kept: `unset`, `set:"1"` when it is exactly `1`, or `set:other(len=N)`. Both files are looked at in their first 64 KiB only, and the broker reads at most one byte past that (the kernel lets a caller make a 6 MiB command line), so a hostile requester can neither make the root broker copy megabytes per request, pose as another field, nor swell a record past a few KiB; a file that cannot be read is `unavailable` and never fails a request (`a_read_peer_records_its_exe_argv0_and_claudecode`, `a_password_on_the_command_line_is_never_recorded`, `nothing_of_the_environment_but_claudecodes_presence_is_recorded`, `a_claudecode_other_than_one_records_only_its_length`, `a_six_mib_file_is_read_only_up_to_the_cap`, `hint_lines_stay_bounded_and_ascii_for_any_bytes`, `a_hostile_peers_hints_cannot_swell_any_record_toward_the_limit`, `a_requesters_largest_hints_cannot_swell_the_gate_record_toward_the_limit`, `no_hint_line_can_bind_a_gate_record_to_an_entry`, `a_recycled_pid_gives_no_hints_of_the_process_that_took_the_number`, `an_unpinned_peer_records_no_hints_read_by_its_number`, `a_peer_that_exits_while_its_hints_are_read_is_refused`, `the_gate_records_the_requesters_hints_and_decides_as_without_them`). No decision reads them. They are not part of the identity the broker decides on: the broker keeps them beside it, for the audit record only, and their `Debug` form prints no value. Serving a harness, a human and a recordless peer is identical, answer and records, with any hint, `claude`, `CLAUDECODE=1`, a path named like a harness or arbitrary bytes, for a run, a confirmed run, an unmatched command, an ask-human rule that queues, a remove-path, a confirmation answer and a freeze, so every serve path that writes a record is covered; a decision planted in the ask-human queue, the remove-path or the freeze that reads a hint back out of a record fails it (`hints_never_change_a_decision`, `hints_never_change_a_decision_for_any_bytes`), and a scan of every library source counts the hint words outside test modules and comments: a file not listed may name none, and a listed one exactly as many as listed, so a new read, alias or re-export fails until reviewed (`no_decision_code_reads_a_caller_hint`, `the_scan_catches_a_new_use_in_an_allowed_file`). `comm` is one of those words, and it moved out of the broker's identity into the hints beside it; a check of the identity's own fields fails if any hint is put back (`the_identity_decisions_are_handed_carries_no_hint`, `the_identity_check_catches_a_hint_put_back_into_the_identity`, `a_comm_is_quoted_capped_and_first_and_the_gate_records_none`). The older front-end hint collector read `/proc/<pid>/exe` as a file, copying the whole binary; it now reads the link's text.
- A `remove-path` walk that meets a planted symbolic link or a mount is now its own refusal, `gate_walk_escape` at severity high, and removes nothing. Before, a link as a parent of the target was recorded as `gate_failed_exec` at severity normal (Linux answers `ENOTDIR` for it, which the walk took for a broken host), and a bind mount as a parent, as the target, or inside a recursive removal was recorded as an allowed partial removal. The gate's dry run now refuses the whole operation when it meets either, so names the walk would have reached first stay too; an escape met only by the unlinking walk (the tree changed after the dry run) is recorded as partial at severity high, with the reason, and the caller's line names it (`partial remove of N paths, stopped by gate_walk_escape: ...`). A link swapped for a directory between the open that met it and the walk's look at it is still the escape, and a loop that is not a link fails as the open's error instead of a quiet partial stop. The password path refuses an escape the same way. The walk also treats a same-device bind mount (`STATX_ATTR_MOUNT_ROOT`) on the way to the target as a mount. Tests: `denies_a_symlink_planted_as_a_parent_of_the_target`, `denies_a_bind_mount_as_a_parent_of_the_target`, `denies_a_bind_mount_as_the_target`, `denies_a_granted_remove_path_through_a_planted_link_or_mount_as_a_walk_escape`, `a_planted_link_or_mount_is_a_loud_walk_escape_and_never_a_plain_exec_failure`, and, as root on a real kernel, `denies_a_real_symlink_planted_as_a_parent_of_the_target` `denies_a_real_mount_as_a_parent_or_as_the_target` and `denies_a_file_bind_mounted_over_a_name_in_the_tree`; also `denies_a_link_swapped_for_a_directory_before_the_lstat`, `an_escape_met_only_by_the_real_walk_is_named_in_the_message`, `denies_a_password_remove_path_through_a_planted_link_or_mount`.
- Under the shipped broker unit, every `openat2` failed, and it failed closed. `xudod@.service` sets `RestrictSUIDSGID=yes`, and systemd's filter for it cannot read `openat2`'s flags, so it answers every `openat2` with `ENOSYS`. The broker opens a peer's cgroup and its root-held queue through `openat2`. So every caller whose cgroup is not the namespace root was unattested: no enrolled harness was ever attested, and an ordinary login was "unattested" where it is human. Every `ask-human` request was refused too, because the queue could not be opened. Nothing was granted that should not have been; it only withheld. The in-process tests could not see it because they run without the unit; the systemd lane's grant rows (G1f) found it. The unit keeps `RestrictSUIDSGID=yes`: the broker is uid 0 and owns `/var/lib/xudo`, so without it a compromised broker could leave a setuid-root file there. Instead every `openat2` in `xudo-sys` falls back, on `ENOSYS` only, to opening one component at a time from the pinned descriptor with `O_NOFOLLOW` (`xudo_sys::beneath`, the walk `kernel.rs` calls equivalent). That covers the cgroup attestation, the session records, the queue and spool entries, and the gate's `remove-path` walk, which a gate started under such a unit inherits. The walk refuses `..`, a leading `/`, every link (`/proc`'s magic links included), and, where `RESOLVE_NO_XDEV` was asked, any mount crossing (another device, or `STATX_ATTR_MOUNT_ROOT`). It never opens what `openat2` refuses, and a component swapped after it was opened changes nothing. Tests `the_walk_is_openat2_or_withholds` (property, a tree in memory), `the_real_walk_is_openat2_or_withholds` (property, the real `openat2` against the real walk on a real tree), `the_walk_refuses_a_parent_component_even_one_that_stays_beneath`, `the_walk_refuses_an_absolute_path`, `the_walk_refuses_a_symlinked_component_anywhere`, `the_walk_refuses_a_magic_link_anywhere`, `the_real_walk_refuses_procs_magic_links`, `the_walk_with_no_xdev_refuses_every_mount_crossing`, `the_real_walk_with_no_xdev_refuses_a_real_mount`, `a_component_swapped_for_a_link_mid_walk_is_refused`, `a_parent_swapped_after_it_was_opened_changes_nothing`, `a_peers_cgroup_is_attested_where_openat2_is_enosys`, `the_queue_works_and_refuses_links_where_openat2_is_enosys`, `the_host_walk_holds_its_refusals_where_openat2_is_enosys`, `the_broker_keeps_restrict_suidsgid_and_must_tolerate_enosys_from_openat2`. The systemd lane now runs the queue under the real unit, so this cannot break silently again: `an_ask_human_request_is_queued_under_the_shipped_unit`, `the_reviewer_lists_the_queued_entry`, `the_reviewer_claims_and_runs_the_queued_entry_with_the_password`. A human's own `xudo thaw` in the systemd lane now succeeds and lifts only their marker (`a_human_users_thaw_lifts_only_their_own_marker`), where the lane had read the unattested refusal as the design.
- The `openat2` fallback walk now refuses what it cannot keep `openat2`'s promises for: `O_PATH` without `O_DIRECTORY` (a final link would be returned, not `ELOOP`) and, with `RESOLVE_NO_XDEV`, `O_CREAT`, `O_TRUNC` or write access (the walk opens before it compares mounts), both `EINVAL`. No caller passed either. Tests `the_walk_refuses_flags_it_cannot_keep_openat2s_promises_for`, `the_walk_refuses_o_path_on_a_possible_link_and_side_effects_under_no_xdev`, `the_fallback_runs_only_on_enosys`. **Known limit:** on kernels 5.6 and 5.7, which lack `STATX_ATTR_MOUNT_ROOT`, a `remove-path` run under a seccomp filter that answers `openat2` with `ENOSYS` fails closed with `EXDEV`, because the walk cannot tell a mount root. Kernels 5.8 and later, and any host where `openat2` works, are not affected.
- `xudo agent enrol` now refuses when sudo's PAM `auth` stack is not one it recognizes, and `xudo doctor` reports the same for an enrolled account (H2d). Enrol puts the account in `xudo`, so only PAM stands between it and root, and four review rounds each found a PAM spelling that passed real libpam 1.5.3 with no password while the old scan, a list of bad modules, missed it. The scan is now an allowlist. It reads `/etc/pam.d/sudo`, `sudo-i`, and `other` when a service is missing or has no `auth` line, looking in `/usr/lib/pam.d` after `/etc/pam.d`, and it follows `@include` and `include` in any case. It assembles lines the way libpam does: `\` joins the next line, blank and comment lines inside the join are skipped, and a `#` later in a line ends it. Every `auth` line must be a stock control (`required`, `requisite`, `sufficient`, `optional`, `[success=N|ok|done default=ignore]`, `[default=1 ignore=ignore success=ok]`, or `required` spelled out) on a stock module (`pam_unix`, `pam_deny`, `pam_permit` only after a `requisite pam_deny`, `pam_succeed_if` only `required`/`requisite`, `pam_env`, `pam_faildelay`, `pam_nologin`, `pam_limits`, `pam_systemd`, `pam_keyinit`, `pam_loginuid`, `pam_localuser`, `pam_usertype`, `pam_cap`). Every path through the stack is then walked, as libpam would take it, with `pam_unix` failing: if any path passes, enrol refuses. Anything else refuses with the file, the line and the reason: a module by path, an unknown type (libpam makes it a failing `auth` line whose jump still applies), `substack`, a continued line at the end of the file, or a byte xudo does not expect. The stock Debian 13, Ubuntu 24.04/26.04 and RHEL/Fedora `system-auth` stacks are accepted. `pam_u2f`, `pam_sss` and `pam_systemd_home` are refused, as is any stack an operator wrote. Tests `refuses_every_pam_stack_that_libpam_passed_without_a_password` (every probe from the second and third reviews, plus the unknown-type and user-type jumps), `accepts_the_stock_debian_ubuntu_and_rhel_pam_stacks`, `accepts_the_other_spellings_of_a_recognized_stack`, `the_walk_finds_a_pass_the_allowlist_would_never_let_through`.
- A service record is attested only for the unit it names: a record `svc-codex` in the unit `xudo-agent@claude.service`, a `.scope` spelled like a service, a unit outside `xudo.slice` and a unit under the slice with no record all stay unattested, and a stale record no longer attests once its registry entry changes. The record helper refuses to write one for any cgroup but its own. Tests `a_record_for_one_label_in_another_labels_unit_is_refused`, `the_record_helper_refuses_outside_its_own_unit`, `the_record_helper_refuses_when_not_started_by_pid_1`, `the_record_helper_refuses_a_label_with_no_service_entry`, `a_user_manager_unit_named_like_the_harness_is_not_one`, `a_unit_under_the_slice_without_a_record_is_unattested`, `a_session_record_with_no_deadline_is_refused`, `a_service_restart_gets_a_fresh_record`.
- The broker has one way to classify a live peer, `classify_with_registry`, against the registry loaded for that very request. `stored_caller` also builds a class, from a spool entry and with no registry; it only selects which rules apply when a human answers and never grants a harness anything (test `stored_caller_is_never_a_live_attestation`). The one-entry-point refactor defers handing `identify_classified(registry)` one policy snapshot: each handler classifies and decides against one snapshot, a registry change in between only withholds (the entry hash no longer matches), and the passwordless gate must mint from that same caller/policy pair, never from `stored_caller`. The empty-registry `classify` is gone (its tests use `classify_for_test`), and the kernel fact `CgroupAttestation::AgentScope` is renamed `UnregisteredScope`: a live agent scope names no harness until the registry says so. The `freeze` audit record and the `queue_listed` record named every caller `human`; they now record the class the broker attested (an unattested caller was logged as a human). No caller skips the password. Tests `an_unregistered_scope_is_never_a_harness_in_any_handler` (every `Question`), `a_real_harness_cannot_freeze`, `the_audit_names_the_class_the_broker_attested_not_human`.
- Dangerous harness rule shapes now fail at load (the deny-list version 8 in the snapshots comes from the multicall fix on main, not this change), so the broker and the gate refuse to arm them, not only `xudo check`: a rule that lists a harness may not use a `path-under` or `pattern` matcher, set `agent-allowed = false`, or run a program on the vendored GTFOBins list (matched by basename and name stem, so `python3.12` counts; `deny.rs` is the backstop for copies and renames) unless the rule carries `gtfobins-waiver = "<technique>: <why>"` (20 and 80 characters at least; part of the ruleset generation; an error where it waives nothing). The near-miss lint now needs a `deny` test pinned to the action that differs in exactly one operand from one of its own allow or confirm tests and that the matcher rejects; it stays a `check` error, not a load error. `harness_lints` no longer takes the GTFOBins waiver list (`ci/gtfobins-waivers.txt` still governs shipped rules). No caller skips the password. Tests `a_harness_rule_with_path_under_fails_to_load`, `a_harness_rule_with_pattern_fails_to_load`, `a_harness_rule_that_is_human_only_fails_to_load`, `a_harness_rule_on_a_gtfobin_without_waiver_fails_to_load`, `a_thin_or_misplaced_gtfobins_waiver_fails_to_load`, `a_deny_test_for_another_shape_is_not_a_near_miss`, `a_near_miss_differs_in_exactly_one_operand`, `a_waiver_is_part_of_the_generation`.
- A harness registry that fails the trust walk or does not parse no longer refuses every request, humans included. It yields an empty registry and a `registry_fault`: the rules load, the human path is unchanged, and every harness is disarmed. Removing a registry file disarms its harness the same way. A rule naming an unregistered label loads and grants nothing (it was a load error); `xudo check` reports it, and the fault, as a harness lint error (exit 21). While the registry is faulted a non-root `xudo thaw` is refused for every uid, since none can be ruled out as an agent's. `/etc/passwd` is still read lossily; `passwd_uid` now skips a line whose uid does not parse and takes the next one for the name, as glibc does, and a `passwd_fault` counts unusable and non-UTF-8 lines. Both faults are in the evidence of every gate and broker decision record and in `xudo doctor` (text and JSON). `/etc/passwd` only, no NSS. Tests `a_bad_registry_file_keeps_the_human_path_and_grants_nothing`, `removing_a_registry_file_makes_its_harness_human`, `a_rule_naming_an_unregistered_label_grants_nothing`, `a_non_utf8_passwd_line_is_reported_not_silent`, `passwd_skips_a_line_with_an_unparsable_uid_like_glibc`, `a_thaw_is_refused_to_every_non_root_uid_while_the_registry_is_faulted`, `a_registry_fault_is_in_the_evidence_of_every_gate_record`, `a_decision_record_carries_the_registry_and_passwd_faults`, `check_refuses_a_rule_naming_an_unregistered_harness_and_a_faulted_registry`. Also repairs the `harness_grant` snapshots, which still pinned deny-list v7.
- A rule for a multicall program (`coreutils`, `toybox`) whose applet argument is not pinned is now a `xudo check` lint error (exit 21): the self-denying check no longer flags `coreutils` (it only refuses an applet-less argv), so an open applet matcher would otherwise pass every gate. The deny-list (version 8) now also refuses, through a multicall, `sort`/`shuf` with an output file, `sort --compress-program`/`--files0-from`, `uniq` with two operands, `date -f`/`-s`, `ptx`, `csplit`, `runcon` and `kill`. Tests `a_coreutils_rule_with_an_unpinned_applet_is_flagged`, `a_coreutils_rule_pinning_a_safe_applet_is_not_flagged`, `a_one_of_with_a_dangerous_applet_is_flagged`, `denies_coreutils_sort_output_to_a_root_file`, `denies_coreutils_shuf_output`, `denies_coreutils_runcon`, `denies_coreutils_kill_of_pid_one`, `appending_an_argument_to_a_multicall_applet_never_allows`, `no_shipped_rule_exposes_an_unpinned_multicall_applet`, `check_rejects_an_unpinned_multicall_applet`.

- The `-nopass` gate counts every invocation, refusals included, in a rate ledger, and harness spool entries have a bucket of their own (G1c). With a `NOPASSWD` line an agent could call the passwordless door as often as it liked, and each refusal was an audit append: a trail the agent could fill is a trail that refuses every gate, a human's too. The ledger (`/run/xudo/rate/<uid>-<label>`, `<uid>` alone for a caller the kernel did not attest; `0700 root` directory, `0600` files; the new `xudo_sys::rate`) keeps up to 600 boottime stamps, drops those an hour old, and refuses at 60 in a minute or 600 kept. The key is the **live** uid read from the caller's own `/proc` and the live harness label, never the entry's; a caller no broker entry matches is counted under the real uid of the `sudo` above the gate (`chain[1]`, read from its own `status`), and only a refusal before the lineage is known counts under the unknown uid. It is counted **once**, before any audit append: after `decide` and before the entry is consumed for a request that got that far, and first thing in the refusal path for one that did not. Over the ceiling the refusal exits with its own code `gate_rate_ceiling` (high severity) and **nothing is queued or appended** except one audit record a minute per key, which says `suppressed=<n>` for the refusals it stands for. A ledger that cannot be used (unreadable, oversized, not private to root, unparsable, lock never won) refuses too, leaves the refusal that ended the run as it was, and leaves that refusal out of the trail, because with no count a loop of calls would be a loop of appends; the new stage code is `gate_failed_ledger`, for a request that was decided. Ledger writes are a temporary file renamed into place under a **per-key** `flock` (on `<key>.lock`, `0600` root, opened `O_NOFOLLOW` and trust-checked; no ledger name holds a `.`, so the two cannot collide), taken without blocking and retried for at most two seconds (`sudo` relays `SIGTSTP` and `SIGTERM` to the gate: a gate stopped while it holds its lock blocks that key's next calls and no other key's, and none waits forever); a temporary file a killed gate left is cleared under the lock. The broker keeps `via = harness` entries in their own bucket (16 entries, 4 per uid, 256 KiB: `MAX_HARNESS_ENTRIES`, `MAX_HARNESS_ENTRIES_PER_UID`, `MAX_HARNESS_BYTES`), apart from the 64 entries and 8 per uid of the password path, so no number of busy agent accounts uses up what a human's `sudo` needs. **Still inert:** nothing mints `via = harness` yet and no sudoers line names `xudo-gate-nopass`, so no caller skips the sudo password because of this change. Refusals a flood left unreported (it stopped before its minute was up) are written as `ledger_suppressed_before=<n>` evidence on the next record of that key. **Trail growth, accepted:** one key can write up to 600 refusal records an hour plus one coalesced record a minute, about 16 000 high-severity records a day, with no ceiling across keys; keys are bounded by the registry and the host's accounts, so a flood fills the log disk slowly and never locks it, which is why no global cap is added. The throttle exits 19 (`Unusable`, "could not operate now") and not 17 (`Denied`, policy's final no to a command): the ceiling says nothing about the command and passes with the clock. Tests `a_held_lock_for_one_key_does_not_block_another_key`, `a_stopped_gate_holding_one_key_blocks_that_key_and_no_other`, `a_caller_with_no_entry_is_counted_under_the_real_uid_of_sudo_not_the_shared_one`, `refusals_a_flood_left_unreported_are_evidence_on_the_next_admitted_record`, `four_harness_entries_of_one_uid_leave_its_eighth_password_entry_free`, `a_full_harness_bucket_leaves_the_sixty_fourth_password_entry_free`, `the_harness_byte_limit_admits_exactly_the_limit_and_refuses_one_byte_over`, `the_rate_ceiling_refusal_is_pinned`, `a_nopass_refusal_flood_writes_one_record_per_minute`, `a_flood_that_goes_on_for_minutes_writes_a_bounded_trail`, `an_agent_flood_leaves_the_human_path_running` (root lane, the real gate and the real `sudo`), `a_gate_killed_mid_ledger_write_leaves_a_valid_ledger`, `the_sixty_first_run_in_a_minute_is_refused`, `a_lock_that_stays_busy_is_tried_a_bounded_number_of_times_then_refused`, `an_unreadable_ledger_refuses`, `an_executed_nopass_file_counts_even_when_argv0_says_auth`, `harness_entries_cannot_consume_the_password_paths_capacity`, `a_full_password_path_does_not_stop_the_harness_bucket`.

- The gate now reads its own facts instead of the spool entry's. It reads the matched ancestor's uid from that process's live `/proc/<pid>/status` (the real uid, since the pinned `xudo` has exec'd the setuid `sudo`, and the process must still be the pinned `(pid, starttime)`), and refuses the run (`request_wrong_caller_uid`, high severity) when it is not the uid the entry was minted for or cannot be read; the live uid, not the entry's, now picks the freeze marker. The ancestor and the gate itself must also be in PID 1's user, pid, cgroup and mount namespaces (inodes compared through the pinned procfs descriptor and proven to be on nsfs), have one `NSpid` level and the identity `uid_map`; any difference or failed read makes the caller unattested, so a mount namespace made before `sudo` cannot show the gate a different host. The effective class is the live class only when it equals the broker's record, otherwise `Unattested` (never an upgrade, never a relabel), and a queued run (`xudo exec --queued`) needs an effective `Human`; one that does not is refused with its own code, `request_queue_needs_attested_human`, distinct from `request_queue_not_claimed` (a human whose session is in another mount namespace, via `pam_namespace` or a snap, gets it on `ido` and `xudo exec --queued`; the password path still runs). The trust boundary is PID 1 of the pid namespace of the pinned `/proc`: "PID 1's namespaces" means that init's. On a normal host that is the host's. Inside a container, or a setuid sandbox with its own pid and mount namespaces and a fresh `/proc` (firejail), the checks compare against that namespace's init and pass; containers are not a supported deployment, no upgrade was found there (cgroup membership does not change and an unprivileged user cannot build that layout without a setuid helper), and a stricter check would compare the fixed init inodes (user `0xEFFFFFFD`, pid `0xEFFFFFFC`, cgroup `0xEFFFFFFB`). `xudo-sys` gains `ProcSource::namespace_inode`, `MapSource::with_inode` and the shared `parse_nspid_count`, `is_identity_uid_map` (moved from `xudod`). No caller skips the password. Tests `the_gate_refuses_an_ancestor_in_another_user_namespace`, `the_gate_refuses_an_ancestor_in_another_mount_namespace`, `the_gate_refuses_an_ancestor_in_another_pid_or_cgroup_namespace`, `the_gate_refuses_when_it_is_itself_in_another_mount_namespace`, `an_ancestor_with_a_nested_pid_or_mapped_uid_namespace_is_unattested`, `the_gate_reads_the_uid_from_the_live_ancestor`, `a_spool_uid_that_differs_from_the_live_one_is_refused`, `an_ancestor_whose_uid_cannot_be_read_is_refused_not_trusted_from_the_entry`, `a_setuid_sudo_ancestor_reads_as_its_real_uid`, `a_stored_unattested_entry_is_never_human_at_the_gate`, `a_live_unattested_read_downgrades_a_human_entry`, `a_pid_reused_between_the_reads_yields_nothing`, `a_pinned_non_root_process_that_execs_sudo_is_read_as_its_real_uid` (root lane).
- A harness registry whose reviewer is the account of any harness (its own or another's) now fails to load. Such a reviewer could approve what its own agent queued. Tests `a_reviewer_that_is_a_harness_account_fails_to_load`, `a_reviewer_overlapping_another_harness_fails_to_load`, `disjoint_reviewers_load_across_harnesses`. The error names the harness that owns the clashing account. The queue also compares uids at request time, so a reviewer who shares a uid with a harness account under another name is refused (`an_alias_reviewer_with_a_harness_accounts_uid_is_refused`, `a_reviewer_with_a_distinct_uid_is_still_allowed`).
- `xudo freeze` and `xudo thaw` now classify the caller against the real harness registry. They used an empty one, so an enrolled agent counted as unattested and could lift its owner's freeze. Tests `an_enrolled_agent_cannot_thaw_its_owners_freeze_through_the_broker`, `an_enrolled_agent_cannot_freeze_or_thaw_others`.
- A non-root `xudo thaw` is now refused for an unattested caller and for any caller whose uid is the account of any registered harness (`ChannelUntrusted`, "use `sudo xudo thaw`"). "Outside any agent scope" is not "a human": an agent can start a process outside its scope as its own uid, so only root, or `sudo xudo thaw` (uid 0, which the password already proved), lifts a harness uid's freeze. A user who is not a harness uid still thaws only their own marker. A password-proof thaw for ordinary users arrives with the passwordless-gate work. Tests `a_service_harness_account_cannot_thaw_even_outside_its_scope`, `a_harness_uid_alias_cannot_thaw`, `a_user_who_is_not_a_harness_uid_still_thaws_their_own_marker`, `root_can_thaw_any_marker`, `an_unattested_caller_cannot_thaw`. Freeze is unchanged (it only withholds). Freeze and thaw refuse when `/etc/passwd` is missing or empty, and the policy load fails closed the same way: only an EMPTY or unreadable `/etc/passwd` stops every xudo request (which only withholds, and root can still `touch /var/lib/xudo/frozen`). Stray non-UTF-8 bytes are read lossily, because any user can put one in their own GECOS with `chfn`; the name and uid fields are ASCII-validated and only root edits uids, so such a byte cannot change who resolves to which uid, and a bad line is never skipped (`an_empty_passwd_refuses_freeze_and_thaw`, `an_empty_passwd_still_fails_the_load_closed`, `a_non_utf8_gecos_does_not_stop_the_policy_load`, `a_harness_user_with_a_non_utf8_gecos_is_still_refused_a_thaw`, `a_non_utf8_byte_cannot_change_a_name_or_uid_field`). The refusal says `sudo xudo thaw` lifts ALL freezes. A broken registry also locks the human out of freeze; that is acceptable because nothing runs while the policy fails to load.
- The doas rule `xudo install` writes no longer says `persist`: an OpenDoas built with timestamp support could let a long-lived caller reuse one password. Test `doas_snippet_never_enables_credential_persistence`.
- `xudo doctor` flags a doas rule that comes after xudo's own and names the xudo group or the gate (doas uses the last matching rule), with its file and line, and says when it carries `persist` or `nopass` (`flags_a_doas_conf_dropin_that_sorts_after_xudos_and_restores_persist`, `flags_a_rule_appended_after_xudos_block_with_nopass`). Not done: naming the drop-in so it sorts last.
- The doas later-rule check in `xudo doctor` now reads rules the way OpenDoas does: `#` ends the line and a word, `{` and `}` are words of their own, identities resolve by name or number through `/etc/passwd` and `/etc/group` (supplementary and primary groups), `as <other user>` rules are not counted, and a name it cannot resolve leaves the check unverified. A later `deny` is a note. Only `*.conf` files of `/etc/doas.d` are read, as doas does. Tests `a_hash_ends_the_word_in_a_later_rule`, `a_cmd_inside_a_comment_does_not_limit_the_rule`, `a_setenv_brace_is_its_own_token`, `a_numeric_uid_identity_is_resolved`, `group_membership_by_supplementary_group_is_resolved`, `primary_gid_membership_is_resolved`, `a_later_rule_for_another_target_is_not_flagged`, `a_later_deny_is_a_note_not_a_weakening`, `doas_reads_only_conf_files_of_its_drop_in_directory`.
- `xudo install` on doas refuses (exit 19) when a rule after xudo's own carries `nopass` for the xudo group, and warns for `persist`. It only sees xudo's rule once installed, so the first install is checked by `xudo doctor` afterwards. Test `install_refuses_a_later_doas_rule_that_takes_the_password_from_the_gate`.
- A capability marked exempt without a recorded reason is still missing (`an_exemption_without_a_recorded_reason_is_still_missing`).
- doas no longer claims the pty control from a parse check. `xudo doctor` reports it as an explicit exemption ("doas never allocates a pty; accepted because the target is root") and the credential cache as unknown, not absent. The doctor JSON capability rows gain `exempt` and `unknown`.
- A queued claim records the reviewer uid and a claim token. Another reviewer cannot release, fail, or complete a fresh claim; after 15 minutes they may recover a stale claim, and only if the audit trail has no gate record for that nonce. A release or failure revokes the minted spool entry. The gate refuses a queued run whose queue record is not currently claimed for that nonce. Completion searches a bounded tail of the audit log under the log lock.
- Let the broker read `/proc/sys/kernel/random/boot_id` by removing
  `ProcSubset=pid` from its unit. Keep `ProtectKernelTunables=yes`; the unit
  remains at the configured 1.2 systemd exposure ceiling. Use the same strict
  lowercase boot-id validator in the syscall seam and broker paths.

- Reset every resource limit from PID 1 before the gate reads policy, consumes
  a request, writes an audit record, or runs a command. Cap the soft open-file
  limit at 1024 and disable core dumps. In a container or PID namespace, PID 1
  is that namespace's init, and using its limits is acceptable. The refusal
  record after a failed reset is still written under caller limits; CPU time or
  signals can tear that one record. Blocking signals around audit append and
  cut-back remains unavailable through a safe API.
- Bound the macOS `cross` and `gate` CI jobs to eight minutes; Ubuntu gate
  jobs retain their existing timeout and no retries were added.
- Ship active `00-protect.toml` rules that refuse removal of xudo, sudo,
  sudo-rs, AppArmor, audit, firewall, logging, time-sync, and SSH server
  packages through the shipped `apt-get remove` action. Its other clauses are
  tripwires for broader operator actions. The policy loader still rejects deny
  rules for programs with no loaded action, so apt and dpkg tripwires are tested
  with broad test-only operator actions until those executables have shipped actions.
- Protect `/usr/bin/xudo`, `/usr/bin/ido`, and `/usr/libexec/xudo/xudod` from
  xudo-mediated writes; bump the compiled deny-list version to 7.

- `path-under` is lexical only. Nothing in xudo enforces containment for
  argument paths. Never use it for a program that opens the path as root.
  A rule that allowlists `rm` of a home directory accepts a path the agent
  planted as a symlink and deletes whatever that symlink points at. The
  compiled-in deny-list now refuses that class of tool
  (`ChangesPathMetadataOrExistence`, deny-list version 7): `rm`, `rmdir`,
  `unlink`, `chmod`, `chown`, `chgrp`, `chattr`, `setfacl`, `setfattr`,
  `touch`, `mkdir`, `mkfifo`, `rename`, and `prename`, including a copy or
  hardlink that keeps the name and a `busybox` applet. `mknod` joins
  `DeviceOrFilesystem`. `setcap` was already `PrivilegeTool`. `mount` and
  `umount` are not named on the list. `xudo check` warns on every
  `path-under` matcher and exits 20. A rule that allowlists one of these
  tools is a lint error, as with any other deny-listed executable.

## 0.1.0-beta.2 - 2026-11-16

### Security

- v0.1.0-beta.1 accepted `systemctl` start, stop, and restart of power,
  reboot, rescue, kernel-module, filesystem-template, and broker-socket
  units for any caller who could pass the password gate. The filesystem
  templates on the deny-list are `systemd-fsck@`, `systemd-growfs@`,
  `systemd-makefs@`, and `mdadm*@`. A `.mount` unit is not on that list, and
  `unit-name` accepts it. The tripwire is a name list: an alias or a unit
  that is not enumerated gets past, and the enumeration is the boundary.
  The shipped rule set no longer contains a service lifecycle rule. Copy
  `/usr/share/xudo/examples/20-services-lifecycle.toml` to
  `/etc/xudo/rules.d/` and list the units that host should expose.
  `xudo check` and `xudo doctor` note the omission. The compiled-in deny-list
  still refuses those names, plus the systemd power and sleep services,
  `debug-shell`, runlevel aliases, firewall and time-sync units, and the
  journal units, on a verb that starts, stops, signals, or otherwise acts,
  including when an operator's rule names one of them. A read-only verb is
  not refused because of the unit name.
  If dpkg asked about `/etc/xudo/rules.d/20-services.toml` during the
  upgrade and you kept your version, you still have the beta.1 rule: run
  `xudo check`, and replace its `unit-name` with a `one-of` list of your
  units. `xudo check` exits 21 for that rule, and `xudo doctor` prints the
  same sentence. On an upgrade from a version below `0.1.0~beta.2` the
  package says to check that file with `xudo check`. It does not decide
  whether the host is exposed. `xudo check` and `xudo doctor` both report
  those rows as `open_unit_lints` (`check` nests the array under `lint`).
- `systemctl poweroff`, `reboot`, `halt`, `kexec`, `suspend`, `hibernate`,
  `hybrid-sleep`, `suspend-then-hibernate`, `soft-reboot`, `sleep`, `rescue`,
  `emergency`, `default`, and `exit` are refused with any arguments.
  `isolate` is refused for every target, including `start --job-mode=isolate`,
  the split form `--job-mode isolate`, and a getopt prefix such as
  `--j=isolate`. `systemd-exit.service` is refused
  with the other power services: its unit file sets `SuccessAction=exit-force`.
  An option value cannot hide the verb: `-p`, `-M`, `--when`, `--message`,
  and the other options that take the next argument are scanned like every
  other token. The read-only exemption is a whitelist of one shape: optional
  no-value flags (`--no-pager`, `--full`, `--no-ask-password`, `-l`,
  `--no-legend`, `--plain`, `--value`, `--all`), a read-only verb, then only
  unit names or joined `--property=` flags. Any other option, or any verb of
  the non-read-only set (including `reenable`, `reset-failed`), removes it
  and the full check applies to every token. `*`, `?` and `[` in a token
  outside that shape, and `-H`, `--host`, `-M`, `--machine` and their
  prefixes, are refused. `status rescue` is refused,
  because `rescue` is a power subcommand. `status rescue.service` still reads.
- The acting verbs also include `kill`, `clean`, `freeze`, `thaw`, and the
  compatibility names `condrestart`, `force-reload`, `reload-or-try-restart`,
  `condreload`, and `condstop`. Stock Debian 13 and Ubuntu images used for
  the check do not ship `systemctl`, so those names were not confirmed with
  `--help`. A verb systemd would reject is still refused.
- The tripwire is best effort for operator rules and covers the `systemctl`
  program only. A rule whose exe is not exactly `systemctl` gets no checks
  and no lint. `service`, `invoke-rc.d`, `busctl`, and a unit alias such as
  firewalld's `dbus-org.fedoraproject.FirewallD1.service` get around it. The
  enumeration is the boundary. `xudo check` also reports an enumerated unit
  list that names a refused unit or a glob. The set of non-read-only verbs
  is from the systemd 257 verb table and was not checked against a binary.
- `systemd-journald` followed by `-`, `.`, or `@` is the journal for any
  continuation. `systemd-journald-audit.socket` was not refused.
- Read-only `systemctl` verbs (`status`, `show`, `is-active`, `is-failed`,
  `is-enabled`, `cat`, and the `list-*` queries) are not refused just
  because the unit is on the tripwire. Nothing changed for diagnostics:
  `xudo.svc.status` and `xudo.svc.show` of `xudod`, the journal, chrony,
  nftables, apparmor, and auditd still run. A verb that starts, stops, or
  signals the unit is still refused, and a power subcommand is still refused.
- The unit name list also refuses `umount.target`, `final.target`,
  `rescue.service`, `emergency.service`, `syslog.socket`, the timesyncd
  alias `dbus-org.freedesktop.timesync1.service`, `systemd-repart.service`,
  and `systemd-sysctl.service`. Each of those exists on Debian 13, Ubuntu
  24.04, or Ubuntu 26.04 (`systemd-repart` only on Ubuntu 24.04).
  `systemd-sysctl` applies sysctl files at boot and uses the same class as
  a file-driven sysctl flag. `systemd-tmpfiles-*` and `logrotate.service`
  were left off: they run programs whose names are already refused.
  `syslog.service`, `ntp.service`, `ntpsec.service`, `iptables.service`,
  `systemd-mkswap@`, and `systemd-cryptsetup@` had no unit file on those
  three images.
- Package-manager config redirects are matched per tool. apt long options
  are case-insensitive and a short cluster is scanned for `c` or `o`.
  sysctl also refuses `-f` and a prefix of `--load` or `--system`. dnf
  and yum refuse `-c` (their short form of `--config`) and a prefix of
  `--config`, `--setopt`, `--installroot`, or `--repofrompath`. pacman
  refuses a prefix of `--config`, `--hookdir`, `--root`, `--dbpath`, or
  `--sysroot`, and the short options `-c`, `-r`, and `-b`. pacman's `-c`
  is `--clean` or `--cascade`, not a config file; refusing it is harmless.
  zypper refuses `--root` and `--plus-repo`. dpkg refuses a prefix of
  `--status-logger` (it runs a command) and `--log`. dnf, yum, pacman, and
  zypper were not installed on the images used for the check. This is
  defence in depth: the shipped rules still only name apt-get, and their
  positions are literals.
- The install rule accepted a package name ending in `-` (`apparmor-`),
  which `apt-get install` reads as a request to remove that package, skipping
  the confirmation the remove rule demands when `confirm_human_path` is on. `deb-name` and `apk-name` now
  reject a trailing `-`. The install rule also requires `--no-remove`, so an
  install that would remove a conflicting package is refused; the operator
  removes that package with the remove rule. A trailing `+` stays accepted
  by `deb-name`: `g++` and `libstdc++6` are real names, and `pkg+` on
  `apt-get install` is harmless.
- apt-get reads a package name containing `.` or `+` that is not an exact
  cache hit as an unanchored regular expression. On install that can select
  many packages and cannot remove one, because the install rule requires
  `--no-remove`, so `deb-name` is unchanged there.
  `APT::Cmd::Pattern-Only=true` would turn that regular expression off, but
  the deny-list refuses `-o` and apt ignores an unknown key, so it is only
  a possible later defence in depth. On remove one confirmed
  token such as `lib.` or `libstdc++` could remove hundreds of packages
  (`+` is a regular expression character too), and a trailing `+` on remove
  installs. The remove rule now uses `deb-name-literal` (`deb-name`, and
  no `.` and no `+` anywhere). A package whose name contains either
  (`python3.12`, `g++`, `libstdc++6`) can no longer be removed through xudo.
  Remove it with the host's own tools, or add an operator rule that lists
  that name with `one-of`. The ruleset generation changes, so an approval
  already minted is no longer valid.
- The audit appender wrote a record with `write_all`. A caller who set
  `RLIMIT_FSIZE` just past the log made the first `write` return a short
  count and the next one raise `SIGXFSZ`, which killed the gate before the
  torn tail could be cut back. The broker and every later gate then refused
  the damaged log. An append is now one `write`. On this `RLIMIT_FSIZE`
  route a short count is a failure and the existing cut-back runs, so the
  request is denied and the log stays intact. `EINTR` (which writes nothing)
  is tried once more; a second interrupt is a failure too. This holds for
  `RLIMIT_FSIZE` only. `SIGXFSZ` and `SIGXCPU` are core-dump signals and are
  not delivered between the pages of one `write`, so they do not tear a
  record. `SIGTERM`, `SIGHUP` and `SIGINT` still can, when the record crosses
  a page boundary; the caller can steer that length through argv, and sudo
  relaying a signal (or the pty hanging up) can deliver it. That route
  predates this fix. xudo stays down until an operator moves the log aside.
  Blocking signals around the write is a later change. When the gate's own
  append fails because the log is damaged or the cut-back did not land, it
  prints one fixed line on stderr telling the operator to move the log
  aside. The line has no path and no bytes from the log. The exit status
  is unchanged. The broker's refusal message still carries the error text.
- sudo-rs 0.2.5 and OpenDoas pass a caller umask of `000` through to the
  root command. Classic sudo applies `022`. Measured. A file an apt hook or
  a maintainer script creates would then be world-writable. The gate now
  always sets umask `022`, and the command starts in `/`. sudo's own rule
  is the caller's umask combined with `022`, so a caller's `077` is now
  loosened to `022`. `027` would make files root writes under `/etc` and
  `/usr` unreadable to non-root daemons, and keeping sudo's combined rule
  would let a tight caller umask under sudo-rs or doas do the same to other
  users' services. A fixed `022` is deterministic and matches what classic
  sudo gives.
- In the default configuration (`confirm_human_path` off),
  `xudo.pkg.remove`'s `confirm = "always"` is satisfied by the password
  alone. A member of the `xudo` group who passes the password can remove
  packages through it, including xudo, sudo, apparmor, auditd, nftables, ufw
  and rsyslog. This was already true in beta.1 and is not changed here; a
  package-name tripwire for those is a later change.
- The shipped `timedatectl set-ntp false` has the same effect as stopping
  the time-sync unit, which the tripwire refuses for operator rules.

### Added

- Executable `[[test]]` tables in rule files, run by `xudo check` and by the
  build. A test never changes a decision and is not part of the ruleset
  generation.
- `xudo check --fuzz [--fuzz-budget N] [--fuzz-seed S]`: a bounded,
  deterministic differential fuzz of the loaded ruleset that cross-checks the
  overlap report and the standing invariants; a finding is a lint error (21).
- `xudo config` (`get`, `list`, `schema`) shows the effective configuration
  and the file and line each value came from. `ido config list` shows ido's
  user layer.
- `xudo exec --queue`: a request refused only because it needs the human path
  goes into the caller's `ido` queue. It runs nothing and keeps the denial's
  exit status.
- `ido queue --root` marks an entry to run through `xudo exec`, with policy,
  audit and the password prompt, and so does every entry `xudo exec --queue`
  writes. `ido run --yes` refuses a root-marked entry. The queue format and
  the `AGENTS.md` / `xudo agentdoc` block are now version 2.
- Release engineering: the binaries embed their dependency list
  (cargo-auditable), each release ships a signed CycloneDX SBOM, CI rebuilds
  each package on a second runner and requires matching bytes before signing,
  and cargo-vet is part of the supply-chain checks.

### Changed

- **Breaking:** the shipped argv and rules changed. The service-lifecycle
  rule no longer ships: copy `/usr/share/xudo/examples/20-services-lifecycle.toml`
  to `/etc/xudo/rules.d/` and list your units. `xudo.pkg.install` now
  requires `--no-remove` before the verb, and the old argv is denied.
  `xudo.pkg.remove` refuses names containing `.` or `+`. `reset-failed` takes
  only a plain `.service` and is refused for the tripwire units (journald,
  apparmor, chrony and others). The gate now starts the root command with
  umask 022 and cwd `/`. Re-run `xudo agentdoc`, and drop queued `ido`
  entries that use the old argv.
- A kept or edited beta.1 `/etc/xudo/rules.d/30-packages.toml` still has the
  old rule text. The compiled-in refusal of a trailing `-` applies to it, but
  `--no-remove` and the literal-name rule do not, and no lint catches it.
  Compare it with the new file (`xudo doctor` shows it as changed locally).
- **Breaking:** `xudo check` exit codes. Overlapping actions now exit 20 (was
  0), the shell-allowlist lint exits 21 (was 17), and a failing rule test exits
  22. A failing test ranks above a lint error when one run finds both.
- The ruleset generation is hashed from a canonical encoding of each action
  (framing v2), and a rule file with no actions is no longer part of it. Every
  approval in flight when xudo is upgraded is invalidated once; retry the
  request.
- A rule file may carry at most 4096 `[[test]]` tables, and a ruleset at most
  16384 in all; more fails to load.
- The doas rule `xudo install` writes uses `permit persist`. On an OpenDoas
  built with timestamp support, one password then covers about five minutes
  of `xudo exec`, unlike the sudo rule, which sets `timestamp_timeout=0`. The
  package depends on sudo.

### Compatibility

- The shipped rules carry `[[test]]` tables, which a 0.1.0-beta.1 binary
  rejects as an unknown key. Downgrading xudo below this version while keeping
  the new rules denies everything until the rules are downgraded with it.

## 0.1.0-beta.1 - 2026-11-10

### Added

- M3 out-of-band confirmation through `xudo watch`, including pending
  requests, freeze and thaw controls, and per-user and global watch quotas.
- Strict wire-message parsing and a journald-only `audit_sink` setting.
- Linux command-line policy inspection, rule checking, configuration schema,
  host diagnostics, audit verification, and agent documentation generation.
- A root broker, a password-authenticated gate, a one-use request flow, and a
  tamper-evident authorization audit trail.
- A single Debian package for xudo and ido, with a systemd socket-activated
  broker and password-only sudo integration.
- Container coverage for package install, upgrade, removal, purge, and the
  installed password and gate path on Debian 13, Ubuntu 24.04, and Ubuntu 26.04.
- Pasban's daily root timer verifies the audit chain and compares the file with
  journald copies by hash. It detects removed tails, cut-and-continued files,
  and forged chains the journal did not observe. It does not prevent root from
  changing both sources or record command outcomes.

### Security

- Human confirmation is disabled by default (`confirm_human_path=false`); every
  request continues to use the host password path.
- `just telemetry` runs the strace no-telemetry check, also run by the CI job
  "no telemetry".
- Every request uses the human password path. Out-of-band confirmation through
  `xudo watch` is built and off by default. The passwordless agent path and
  Landlock confinement are not in this beta.
- No release has been published. The release workflow signs the package with
  cosign keyless signing when a version tag is pushed.
- Install probe reports `installed, but NOT VERIFIED` on doas and on a
  multicall-coreutils system with no regular probe program, such as Alpine.
- The install probe runs `/usr/bin/gnuid -u` when `/usr/bin/id` is not a
  regular file, so stock Ubuntu 26.04 verifies.
- The audit trail records authorization, not outcomes.
