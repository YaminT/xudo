#!/bin/sh
# One row of the .deb matrix, run as root in a fresh container with the old
# package at /debs/old.deb, a higher version at /debs/new.deb, and the real
# package the lane was given (the one that gets signed) at /debs/real.deb.
# APT_NO_RECOMMENDS, when set, is passed to every package install (Debian).
set -eu
export DEBIAN_FRONTEND=noninteractive
fail() { echo "FAIL: $*" >&2; exit 1; }
meta() { [ "$(stat -c '%a %U:%G' "$1")" = "$2" ] || fail "$1 is $(stat -c '%a %U:%G' "$1"), wanted $2"; }
gone() { [ ! -e "$1" ] && [ ! -L "$1" ] || fail "$1 exists, and must not"; }
# The gate reads its mode from the executed inode: two files of root's, one
# name each, the same bytes, and no sudoers text naming the passwordless one.
gate_files_ok() {
    local a=/usr/libexec/xudo/xudo-gate-auth n=/usr/libexec/xudo/xudo-gate-nopass
    meta $a "755 root:root"
    meta $n "755 root:root"
    [ "$(stat -c %h $a)" = 1 ] || fail "$a has more than one name"
    [ "$(stat -c %h $n)" = 1 ] || fail "$n has more than one name"
    [ "$(stat -c %i $a)" != "$(stat -c %i $n)" ] || fail "the two gate files are one inode"
    cmp -s $a $n || fail "the two gate files differ"
    ! grep -rqs xudo-gate-nopass /etc/sudoers /etc/sudoers.d || fail "sudoers names the passwordless gate"
}
rule=/etc/sudoers.d/xudo
socket=/etc/systemd/system/sockets.target.wants/xudod.socket
timer=/etc/systemd/system/timers.target.wants/xudo-pasban.timer
norec=${APT_NO_RECOMMENDS:-}
apt() { apt-get "$@" -y -qq >/tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get $*"; }; }
deb_install() {
    if [ -n "$norec" ]; then
        apt-get install -y -qq "$norec" "$@" >/tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get install $*"; }
    else
        apt-get install -y -qq "$@" >/tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get install $*"; }
    fi
}

apt-get update -qq >/dev/null
cp /debs/old.deb /debs/new.deb /debs/real.deb /tmp/ && cd /tmp
# remove_then_purge_leaves_no_xudo_path: the file list before any xudo, and the
# packages, so what a package the row installs ships is told apart at the end.
# Pruned: kernel and device trees, scratch, logs, apt and dpkg state, the
# lane's own mounts.
snapshot() {
    find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /var/tmp \
        -o -path /var/log -o -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/cache \
        -o -path /harness -o -path /debs \) -prune -o -print | LC_ALL=C sort
}
snapshot >/tmp/fs-before
dpkg-query -W -f='${Package}\n' | LC_ALL=C sort >/tmp/pkgs-before
# Each package's file list, so the files of one the row removes are told apart.
mkdir /tmp/dpkg-lists-before && cp /var/lib/dpkg/info/*.list /tmp/dpkg-lists-before/

# Install: pulls sudo, writes the rule, creates an empty group.
deb_install ./old.deb
# Plain Docker does not start the broker, so the probe is unverified here for
# that reason on every image. A symlink or a missing probe program is a
# different failure: the package must not have fallen through to it.
if grep -q 'no probe program is a regular file' /tmp/apt.log; then
    cat /tmp/apt.log >&2
    fail "install probe found no regular program"
fi
grep -Fq 'every privileged request asks for a password' /tmp/apt.log || fail "first install notice missing"
grep -Fq 'The agent path' /tmp/apt.log || fail "first install notice omitted agent-path status"
grep -Fq 'sudo xudo install --agent-path' /tmp/apt.log || fail "first install notice omitted the agent-path opt-in"
grep -Fq 'kernel.yama.ptrace_scope' /tmp/apt.log || fail "first install notice omitted the ptrace_scope requirement"
grep -Fq '/usr/share/doc/xudo/SECURITY.md' /tmp/apt.log || fail "first install notice omitted local SECURITY.md path"
grep -Fq 'https://github.com/YaminT/xudo/blob/main/SECURITY.md' /tmp/apt.log || fail "first install notice omitted SECURITY.md URL"
grep -Fq 'Agent detection is not a security boundary' /tmp/apt.log || fail "first install notice omitted detection boundary"
grep -Fq 'sudo usermod -aG xudo <you>' /tmp/apt.log || fail "first install notice omitted group instructions"
grep -Fq 'xudo doctor --fix' /tmp/apt.log || fail "first install notice omitted doctor instructions"
grep -Fq 'Without systemd' /tmp/apt.log || fail "first install notice omitted systemd/journald requirement"
dpkg -s xudo | grep -q '^Status: install ok installed' || fail "not installed"
# Parsing probes only: never change the container's installed package set.
# These preserve apt's long-option case folding, dpkg's short-option clusters,
# and its architecture-qualified trailing removal marker as tested spellings.
apt -s --auto-remove remove xudo >/tmp/apt-auto-remove.log || fail "apt --auto-remove remove spelling"
apt-get -s --AUTO-REMOVE remove xudo >/tmp/apt-option-case.log || fail "apt-get case-folded option spelling"
apt-get -s auto-remove xudo >/tmp/apt-get-auto-remove.log || fail "apt-get auto-remove verb alias"
if dpkg --no-act -rP xudo >/tmp/dpkg-rp.log 2>&1; then
    fail "dpkg accepted conflicting -rP actions"
fi
grep -Fq 'conflicting actions -P (--purge) and -r (--remove)' /tmp/dpkg-rp.log || fail "dpkg did not parse the -rP conflict"
dpkg --no-act -Gr xudo >/tmp/dpkg-gr.log 2>&1 || fail "dpkg -Gr cluster spelling"
arch=$(dpkg --print-architecture)
apt-get -s install "xudo:${arch}-" >/tmp/apt-arch-remove.log || fail "apt package:arch- removal spelling"
grep -Fq 'Remv xudo' /tmp/apt-arch-remove.log || fail "apt package:arch- did not select removal"
# apt-get reads a name that is no package as an unanchored regex, so su.o and
# sud+o select sudo here. The shipped protect rule refuses both even under an
# operator action that lets any deb-name through to apt-get remove.
probe=/etc/xudo-regex-probe
mkdir -m 755 "$probe"
cp /etc/xudo/rules.d/00-protect.toml "$probe/"
cat >"$probe/50-probe.toml" <<'EOF'
[[action]]
id = "probe.apt-get.remove"
tier = "pkg-remove"
exe = "/usr/bin/apt-get"
args = [
  { name = "simulate", matcher = { literal = "-s" } },
  { name = "verb", matcher = { literal = "remove" } },
  { name = "separator", matcher = { literal = "--" } },
  { name = "pkg", matcher = { name = "deb-name" } },
]
EOF
for name in su.o sud+o; do
    apt-get -s remove -- "$name" >/tmp/apt-regex.log 2>&1 || true
    # remove prints no "selecting" note: the regex shows as sudo in the plan.
    grep -q '^Remv sudo ' /tmp/apt-regex.log || { cat /tmp/apt-regex.log >&2; fail "apt-get did not read $name as a regex selecting sudo"; }
    set +e
    xudo --rules "$probe" --output json explain -- /usr/bin/apt-get -s remove -- "$name" >/tmp/regex-explain.json 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || fail "xudo allowed apt-get remove $name"
    grep -Fq '"denial": "deny_rule"' /tmp/regex-explain.json || { cat /tmp/regex-explain.json >&2; fail "apt-get remove $name was not refused by a deny rule"; }
    grep -Fq 'xudo.protect.pkg-remove' /tmp/regex-explain.json || fail "apt-get remove $name was not refused by xudo.protect.pkg-remove"
done
# The same action still admits a name whose regex reading selects nothing protected.
xudo --rules "$probe" --output json explain -- /usr/bin/apt-get -s remove -- python3.x >/tmp/regex-explain.json 2>&1 || true
grep -Fq '"action": "probe.apt-get.remove"' /tmp/regex-explain.json || { cat /tmp/regex-explain.json >&2; fail "the probe action did not decide python3.x"; }
! grep -Fq '"denial": "deny_rule"' /tmp/regex-explain.json || fail "the protect rule refused python3.x"
rm -r "$probe"
doctor_out=$(xudo doctor)
printf '%s\n' "$doctor_out" | grep -Fq 'sudoers xudo managed rule at /etc/sudoers.d/xudo' || fail "doctor did not report xudo's installed sudoers rule"
# /usr/share/xudo is not excluded by Ubuntu's path-exclude=/usr/share/doc/*.
# The example must be on every image.
example=/usr/share/xudo/examples/20-services-lifecycle.toml
[ -f "$example" ] || fail "lifecycle example not installed"
[ -f /etc/xudo/rules.d/00-protect.toml ] || fail "shipped protect rules not installed"
[ -n "$(dpkg-query -W -f='${Conffiles}' xudo | grep -F '/etc/xudo/rules.d/00-protect.toml' || true)" ] || fail "shipped protect rules are not a conffile"
[ ! -e /etc/xudo/rules.d/20-services-lifecycle.toml ] || fail "lifecycle example installed as a rule"
rules_count=$(find /etc/xudo/rules.d -maxdepth 1 -type f -name '*.toml' | wc -l)
matching_count=$(printf '%s\n' "$doctor_out" | grep -c 'rule package .*: matches shipped' || true)
[ "$matching_count" -eq "$rules_count" ] || fail "doctor did not report every shipped rule as matches shipped"
cp "$rule" /etc/sudoers.d/xudo.conf
doctor_out=$(xudo doctor)
printf '%s\n' "$doctor_out" | grep -Fq '/etc/sudoers.d/xudo.conf is not in effect:' || fail "doctor missed dotted xudo snippet"
rm /etc/sudoers.d/xudo.conf
if command -v debsums >/dev/null 2>&1; then debsums -s xudo || fail "debsums"; else dpkg --verify xudo || fail "dpkg --verify"; fi
meta $rule "440 root:root"
! grep -qs NOPASSWD "$rule" || fail "NOPASSWD found in generated sudoers rule"
# The -nopass gate ships as a file of its own, inert: no sudoers text names it,
# so sudo reaches it only with a password rule that does not exist.
! grep -qs xudo-gate-nopass "$rule" || fail "the sudoers rule names the passwordless gate"
getent group xudo >/dev/null || fail "no xudo group"
[ -z "$(getent group xudo | cut -d: -f4)" ] || fail "xudo group is not empty"
# The package made the group, and says so where purge reads it.
meta /var/lib/xudo/created-group-xudo "600 root:root"
meta /var/lib/xudo "700 root:root"
grep -Eq '^f[[:space:]]+/var/lib/xudo/audit.jsonl[[:space:]]+0600[[:space:]]+root[[:space:]]+root([[:space:]]|$)' /usr/lib/tmpfiles.d/xudo.conf || fail "tmpfiles audit-log rule missing"
grep -Eq '^d[[:space:]]+/run/xudo/confirm[[:space:]]+0700[[:space:]]+root[[:space:]]+root([[:space:]]|$)' /usr/lib/tmpfiles.d/xudo.conf || fail "tmpfiles confirm rule missing"
# postinst creates these. Creating them here would pass when postinst did not.
meta /var/lib/xudo/audit.jsonl "600 root:root"
[ ! -s /var/lib/xudo/audit.jsonl ] || fail "new audit log is not empty"
meta /run/xudo "755 root:root"
meta /run/xudo/req "700 root:root"
meta /run/xudo/confirm "700 root:root"
meta /run/xudo/sessions "700 root:root"
meta /run/xudo/rate "700 root:root"
meta /usr/libexec/xudo/xudod "755 root:root"
# The record helper is `xudod unit-record`; no second privileged binary ships.
gone /usr/libexec/xudo/xudo-session
for u in xudo.slice xudo-agent@.service; do
    [ -f "/usr/lib/systemd/system/$u" ] || fail "$u not in the package"
    meta "/usr/lib/systemd/system/$u" "644 root:root"
done
# An enrolled agent needs a human to enrol it: nothing is enabled or started.
gone /etc/systemd/system/multi-user.target.wants/xudo-agent@.service
# A template with no instance can never be enabled, so also look for an instance.
! ls /etc/systemd/system/*.wants/xudo-agent@* 2>/dev/null | grep -q . || fail "an xudo-agent instance is enabled"
# The record helper (`xudod unit-record`) runs as root with the unit's
# EnvironmentFile applied; being static (no ld.so) is what makes LD_PRELOAD and
# friends inert for it.
command -v readelf >/dev/null 2>&1 || deb_install binutils
readelf -lW /usr/libexec/xudo/xudod >/tmp/xudod.elf 2>&1 || fail "readelf xudod"
grep -q 'LOAD' /tmp/xudod.elf || fail "xudod is not an ELF executable"
! grep -q 'INTERP' /tmp/xudod.elf || fail "xudod is dynamically linked (has PT_INTERP)"
# Run by a user, the helper refuses and the record directory stays empty.
set +e
runuser -u nobody -- /usr/libexec/xudo/xudod unit-record record x >/tmp/unit-record.out 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || fail "xudod unit-record as nobody exited $rc, wanted 1: $(cat /tmp/unit-record.out)"
grep -Fq 'xudod unit-record: refused: not run as root' /tmp/unit-record.out || fail "xudod unit-record as nobody: $(cat /tmp/unit-record.out)"
# As root, but not started by pid 1 (the shell is the parent): refused too.
sh -c '/usr/libexec/xudo/xudod unit-record record x >/tmp/unit-record.out 2>&1; echo "$?" >/tmp/unit-record.rc'
[ "$(cat /tmp/unit-record.rc)" = 1 ] || fail "xudod unit-record from a shell exited $(cat /tmp/unit-record.rc), wanted 1"
grep -Fq 'xudod unit-record: refused: not started by pid 1' /tmp/unit-record.out || fail "xudod unit-record from a shell: $(cat /tmp/unit-record.out)"
[ -z "$(ls -A /run/xudo/sessions)" ] || fail "a refused unit-record left a record"
! grep -rqs NOPASSWD /etc/sudoers /etc/sudoers.d || fail "NOPASSWD found in sudoers after install"
[ -L "$socket" ] || fail "socket was not enabled"
[ -f /usr/lib/systemd/system/xudo-pasban.service ] || fail "pasban service not in the package"
[ -f /usr/lib/systemd/system/xudo-pasban.timer ] || fail "pasban timer not in the package"
[ -L "$timer" ] || fail "timer was not enabled"
gone /usr/libexec/xudo/xudo-gate
[ -x /usr/libexec/xudo/xudo-gate-auth ] || fail "auth gate missing"
gate_files_ok
[ "$(stat -c %i /usr/bin/ido)" = "$(stat -c %i /usr/bin/willyoumarryme)" ] || fail "ido names are not one inode"
files=$(dpkg -L xudo | while read -r f; do if [ -f "$f" ]; then echo "$f"; fi; done)
[ -n "$files" ] || fail "no files listed"
bad=$(for f in $files; do find "$f" \( -perm -4000 -o -perm -2000 \); done)
[ -z "$bad" ] || fail "setuid or setgid file in the package"
conf=$(dpkg-query -W -f='${Conffiles}' xudo)
for r in /etc/xudo/rules.d/*.toml; do echo "$conf" | grep -qF "$r" || fail "$r is not a conffile"; done
[ "$(echo "$conf" | grep -c rules.d)" -ge 5 ] || fail "conffiles missing"
xudo list >/dev/null || fail "xudo list does not run"
shipped=$(find /etc/sudoers.d -mindepth 1 -maxdepth 1 ! -name xudo | sort)
[ -n "$shipped" ] || fail "distro shipped nothing under /etc/sudoers.d"

# Upgrade keeps the rule, a group member, and an operator's edit to a shipped rule.
echo '# mine' >>/etc/xudo/rules.d/05-probe.toml
# old.deb itself ships the published beta.1 file as its conffile. The operator
# edits it, so both upstream and local differ from what dpkg last installed.
cmp /etc/xudo/rules.d/20-services.toml /harness/fixtures/20-services-beta.1.toml || fail "old.deb does not ship the beta.1 services file"
echo '# edited by the operator' >>/etc/xudo/rules.d/20-services.toml
doctor_out=$(xudo doctor)
printf '%s\n' "$doctor_out" | grep -Fq '/etc/xudo/rules.d/05-probe.toml: changed locally' || fail "doctor missed local rule edit"
useradd --no-create-home xudomember
usermod -aG xudo xudomember
# sudo_n_on_the_nopass_file_asks_a_password_until_e8: a group member reaches the
# passwordless gate through no rule, so `sudo -n` must not run it. Real sudo and
# sudo-rs word the refusal differently ("not allowed", "password is required"),
# so assert the invariant, not a phrase: non-zero exit and the gate never ran.
set +e
runuser -u xudomember -- sudo -n /usr/libexec/xudo/xudo-gate-nopass "" >/tmp/nopass-sudo.out 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "sudo -n ran the nopass gate without a password"
! grep -Eqi 'gate_failed|"code"' /tmp/nopass-sudo.out || fail "the nopass gate produced output under sudo -n: $(cat /tmp/nopass-sudo.out)"
! sudo -l -U xudomember 2>/dev/null | grep -F 'NOPASSWD' | grep -Fq 'xudo-gate' || fail "a rule grants NOPASSWD on a gate file"
printf '%s\n' '{"h":null,"b":[["fingerprint",3,123]],"o":[]}' >/run/xudo/confirm/legacy.json
printf '%s\n' 'keep target' >/run/xudo/confirm/target-data
ln -s target-data /run/xudo/confirm/link.json
printf '%s\n' 'keep non-json' >/run/xudo/confirm/preserve.txt
mkdir /run/xudo/confirm/nested
printf '%s\n' 'keep nested' >/run/xudo/confirm/nested/legacy.json
deb_install -o Dpkg::Options::=--force-confold ./new.deb
grep -q 'xudo.svc.lifecycle' /etc/xudo/rules.d/20-services.toml || fail "upgrade did not keep the beta.1 lifecycle rule"
grep -Fq 'if you kept /etc/xudo/rules.d/20-services.toml, check it with `xudo check`' /tmp/apt.log || fail "upgrade did not say to check a kept rules file"
grep -Fq 'if you kept /etc/xudo/rules.d/30-packages.toml, compare it with the new package file' /tmp/apt.log || fail "upgrade did not name the kept packages rule"
set +e
xudo check >/tmp/check.out 2>&1
rc=$?
set -e
[ "$rc" -eq 21 ] || fail "xudo check on the kept beta.1 rule exited $rc, wanted 21"
grep -Fq 'xudo.svc.lifecycle' /tmp/check.out || fail "xudo check did not name xudo.svc.lifecycle"
gone /run/xudo/confirm/legacy.json
[ -L /run/xudo/confirm/link.json ] || fail "confirm cleanup removed a symlink"
[ "$(cat /run/xudo/confirm/target-data)" = 'keep target' ] || fail "confirm cleanup changed a symlink target"
[ "$(cat /run/xudo/confirm/preserve.txt)" = 'keep non-json' ] || fail "confirm cleanup removed a non-json file"
[ -d /run/xudo/confirm/nested ] || fail "confirm cleanup removed a subdirectory"
[ "$(cat /run/xudo/confirm/nested/legacy.json)" = 'keep nested' ] || fail "confirm cleanup changed a nested file"
if grep -Fq 'every privileged request asks for a password' /tmp/apt.log; then
    fail "upgrade printed the first install notice"
fi
[ "$(dpkg-query -W -f='${Version}' xudo)" != "$(dpkg-deb -f /tmp/old.deb Version)" ] || fail "version did not change"
meta $rule "440 root:root"
grep -q '^# mine' /etc/xudo/rules.d/05-probe.toml || fail "upgrade lost the operator's edit"
members=$(getent group xudo | cut -d: -f4)
printf '%s\n' ",$members," | grep -q ',xudomember,' || fail "upgrade dropped the group member"
[ -L "$socket" ] || fail "upgrade dropped the socket enablement"
[ -L "$timer" ] || fail "upgrade dropped the timer enablement"
if grep -q 'no xudo rule installed' /tmp/apt.log; then
    fail "upgrade with a rule said there was none"
fi

# An enrolled harness, as `xudo agent enrol` leaves one: its marked drop-in
# (and an operator's beside it), its enablement, its registry entry and its
# credentials file. Remove disables it and names it; purge removes what xudo
# wrote and marked and keeps the rest.
dropin=/etc/systemd/system/xudo-agent@x.service.d
link=/etc/systemd/system/multi-user.target.wants/xudo-agent@x.service
mkdir -p "$dropin" /etc/systemd/system/multi-user.target.wants /etc/xudo/harnesses.d /etc/xudo/agents
# The account existed before enrol (enrol never creates one) and joined xudo.
useradd --no-create-home xagent
usermod -aG xudo xagent
printf '# Managed by xudo.\n[Service]\nUser=xagent\nExecStart="/usr/bin/true"\n' >"$dropin/10-xudo.conf"
mkdir -p /etc/systemd/system/xudo-agent@y.service.d
printf '# Managed by xudo.\n[Service]\nUser=yagent\nExecStart="/usr/bin/true" "-y"\n' >/etc/systemd/system/xudo-agent@y.service.d/10-xudo.conf
printf '[Service]\nNice=5\n' >/etc/systemd/system/xudo-agent@y.service.d/20-mine.conf
mkdir -p /etc/systemd/system/xudo-agent@z.service.d
printf '# An operator wrote this one.\n' >/etc/systemd/system/xudo-agent@z.service.d/10-xudo.conf
# Marked, but an operator added a line: an edit, so purge keeps it.
mkdir -p /etc/systemd/system/xudo-agent@w.service.d
printf '# Managed by xudo.\n[Service]\nUser=wagent\nExecStart="/usr/bin/true"\nNice=5\n' >/etc/systemd/system/xudo-agent@w.service.d/10-xudo.conf
ln -sf /usr/lib/systemd/system/xudo-agent@.service "$link"
# purge_follows_no_linked_drop_in_dir: the drop-in directory is a link to a
# tree outside xudo's that holds enrol's exact text. Purge keeps both, names the link.
mkdir -p /srv/xudo-victim
printf '# Managed by xudo.\n[Service]\nUser=xagent\nExecStart="/usr/bin/true"\n' >/srv/xudo-victim/10-xudo.conf
ln -s /srv/xudo-victim /etc/systemd/system/xudo-agent@zz.service.d
# purge_names_an_interrupted_enrols_candidate: named, never deleted.
mkdir -p /etc/systemd/system/xudo-agent@c.service.d
printf '# Managed by xudo.\n[Service]\nUser=cagent\nExecStart="/usr/bin/true"\n' >/etc/systemd/system/xudo-agent@c.service.d/10-xudo.conf.candidate
printf '# Managed by xudo.\n# xudo-joined-groups: xudo\nlabel = "x"\nway = "service"\naccount = "xagent"\nreviewers = ["xreviewer"]\nmax-sessions = 1\n' >/etc/xudo/harnesses.d/x.toml
printf '# Managed by xudo.\nTOKEN=secret\n' >/etc/xudo/agents/x.env
# enrol's untouched stub, and an operator's own settings file.
printf "# Managed by xudo.\n# Credentials for xudo-agent@y.service: KEY=value, one per line. Root's alone (0600).\n" >/etc/xudo/agents/y.env
printf '# mine\n' >/etc/xudo/config.toml
# The ptrace drop-in, as xudo writes it, which prerm's uninstall removes
# (the exact text comes from the package's own postrm, which
# crates/xudo-backend/tests/purge_script.rs pins to the binary's).
ptrace=/etc/sysctl.d/05-xudo-ptrace-scope.conf
ptrace_text() { sed -n "/<<'XUDO_PTRACE'\$/,/^XUDO_PTRACE\$/p" /var/lib/dpkg/info/xudo.postrm | sed '1d;$d'; }
ptrace_text >/tmp/ptrace.conf
grep -Fqx 'kernel.yama.ptrace_scope = 1' /tmp/ptrace.conf || fail "no ptrace drop-in text in postrm"
mkdir -p /etc/sysctl.d
cp /tmp/ptrace.conf "$ptrace"

# Remove leaves config-files. Purge from that state, and leave the distro's sudoers.d files.
apt remove xudo
gone "$ptrace"
grep -Fq "removed $ptrace" /tmp/apt.log || fail "remove did not run the uninstall that removes the ptrace drop-in"
[ ! -e "$link" ] && [ ! -L "$link" ] || fail "remove left xudo-agent@x enabled"
[ -f "$dropin/10-xudo.conf" ] && [ -f /etc/xudo/harnesses.d/x.toml ] || fail "remove deleted what purge owns"
grep -Fq 'xudo: enrolled harnesses kept: x.' /tmp/apt.log || fail "remove did not name the enrolled harness"
grep -Fq 'sudo xudo agent remove <label>' /tmp/apt.log || fail "remove did not say how to clear a harness"
gone $rule
gone /usr/bin/xudo
[ -d /etc/xudo/rules.d ] || fail "remove deleted the conffiles"
getent group xudo >/dev/null || fail "remove deleted the group"
dpkg -s xudo | grep -q '^Status: deinstall ok config-files' || fail "remove did not leave config-files"
[ ! -e "$socket" ] && [ ! -L "$socket" ] || fail "remove left the socket enabled"
[ ! -e "$timer" ] && [ ! -L "$timer" ] || fail "remove left the timer enabled"
# A drop-in an interrupted uninstall left behind, still exactly xudo's.
cp /tmp/ptrace.conf "$ptrace"
apt purge xudo
# purge_removes_the_ptrace_drop_in_it_wrote
gone "$ptrace"
gone $rule
gone "$dropin"
[ -f /etc/systemd/system/xudo-agent@y.service.d/20-mine.conf ] || fail "purge removed an operator's drop-in"
gone /etc/systemd/system/xudo-agent@y.service.d/10-xudo.conf
[ -f /etc/systemd/system/xudo-agent@z.service.d/10-xudo.conf ] || fail "purge removed an unmarked drop-in"
# purge_keeps_an_operator_edited_drop_in (the unit's)
grep -q '^Nice=5$' /etc/systemd/system/xudo-agent@w.service.d/10-xudo.conf || fail "purge removed an edited drop-in of xudo's"
grep -Fq 'were edited: /etc/systemd/system/xudo-agent@w.service.d/10-xudo.conf' /tmp/apt.log || fail "purge did not name the edited drop-in"
rm -rf /etc/systemd/system/xudo-agent@[wyz].service.d
grep -q 'TOKEN=secret' /etc/xudo/agents/x.env || fail "purge removed a credentials file"
grep -Fq 'kept the harness credentials files: /etc/xudo/agents/x.env' /tmp/apt.log || fail "purge did not name the kept credentials"
grep -Fq 'were edited: /etc/systemd/system/xudo-agent@w.service.d/10-xudo.conf /etc/systemd/system/xudo-agent@z.service.d/10-xudo.conf /etc/systemd/system/xudo-agent@zz.service.d /etc/xudo/config.toml' /tmp/apt.log || fail "purge did not name the operator's files"
[ -L /etc/systemd/system/xudo-agent@zz.service.d ] || fail "purge removed a linked drop-in directory"
[ -f /srv/xudo-victim/10-xudo.conf ] || fail "purge deleted a drop-in through a linked directory"
rm -f /etc/systemd/system/xudo-agent@zz.service.d
rm -r /srv/xudo-victim
[ -f /etc/systemd/system/xudo-agent@c.service.d/10-xudo.conf.candidate ] || fail "purge deleted an enrol candidate"
grep -Fq 'kept the .candidate files an interrupted enrol or rules add left: /etc/systemd/system/xudo-agent@c.service.d/10-xudo.conf.candidate.' /tmp/apt.log || fail "purge did not name the enrol candidate"
rm -r /etc/systemd/system/xudo-agent@c.service.d
[ "$(cat /etc/xudo/config.toml)" = '# mine' ] || fail "purge removed the operator's config.toml"
[ "$(ls -A /etc/xudo | tr '\n' ' ')" = 'agents config.toml ' ] || fail "purge left more than the credentials and the operator's file in /etc/xudo: $(ls -AR /etc/xudo)"
[ "$(ls -A /etc/xudo/agents)" = x.env ] || fail "purge kept enrol's untouched stub"
rm -rf /etc/xudo
gone /etc/xudo
gone /var/lib/xudo
# purge_deletes_the_group_it_created
! getent group xudo >/dev/null || fail "purge left the group the package created"
# purge_never_deletes_a_preexisting_account
getent passwd xagent >/dev/null || fail "purge deleted the agent's account"
userdel xagent
for f in $shipped; do [ -e "$f" ] || fail "purge removed $f"; done

# An operator who never edited the services file: dpkg replaces it with the
# new package's, which has no lifecycle rule, and xudo check is clean.
deb_install ./old.deb
cmp /etc/xudo/rules.d/20-services.toml /harness/fixtures/20-services-beta.1.toml || fail "old.deb does not ship the beta.1 services file"
deb_install ./new.deb
if grep -q 'xudo.svc.lifecycle' /etc/xudo/rules.d/20-services.toml; then fail "dpkg kept an unedited beta.1 services file"; fi
set +e
xudo check >/tmp/check.out 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { cat /tmp/check.out >&2; fail "xudo check after dpkg replaced the file exited $rc, wanted 0"; }
if grep -Eq 'dpkg: error|^E:' /tmp/apt.log; then cat /tmp/apt.log >&2; fail "replacing the unedited file failed"; fi
doctor_out=$(xudo doctor)
printf '%s\n' "$doctor_out" | grep -Fq 'no service lifecycle rule: copy /usr/share/xudo/examples/20-services-lifecycle.toml to /etc/xudo/rules.d/ and list your units' || fail "doctor omitted the lifecycle note"
# purge_keeps_an_operator_edited_drop_in (the sysctl one): uninstall leaves it
# with a warning, and purge keeps it and says so.
{ cat /tmp/ptrace.conf; echo '# mine'; } >"$ptrace"
apt purge xudo
grep -qx '# mine' "$ptrace" || fail "purge removed an edited ptrace drop-in"
grep -Fq "WARNING: $ptrace was left in place" /tmp/apt.log || fail "the uninstall did not name the edited ptrace drop-in"
grep -Fq "were edited: $ptrace" /tmp/apt.log || fail "purge did not name the edited ptrace drop-in"
rm -f "$ptrace"

# A rule the operator removed is not put back by an upgrade.
deb_install ./old.deb
meta $rule "440 root:root"
xudo install --uninstall
gone $rule
# An operator who disabled the timer keeps it disabled across an upgrade.
# Enablement is a first install only, same as the socket.
rm -f "$timer"
deb_install -o Dpkg::Options::=--force-confold ./new.deb
gone $rule
[ ! -e "$timer" ] && [ ! -L "$timer" ] || fail "upgrade re-enabled a timer the operator disabled"
grep -q 'no xudo rule installed' /tmp/apt.log || fail "upgrade did not report the missing rule"

# remove_runs_uninstall_and_never_fails_dpkg: the rule is no longer xudo's
# text, so the uninstall stops at it; remove and purge finish, keep it, name
# it, and keep the ptrace drop-in a rule may still depend on.
apt purge xudo
gone $rule
deb_install ./new.deb
meta $rule "440 root:root"
sed -i '1d' $rule
cp /tmp/ptrace.conf "$ptrace"
apt remove xudo
[ -f $rule ] || fail "remove deleted an edited sudoers file"
grep -Fq 'xudo: the uninstall failed (exit' /tmp/apt.log || fail "prerm did not say the uninstall failed: $(cat /tmp/apt.log)"
grep -Fq "WARNING: still in place (edited, or the uninstall did not run or failed): $rule." /tmp/apt.log || fail "postrm did not name the edited rule"
dpkg -s xudo | grep -q '^Status: deinstall ok config-files' || fail "remove with an edited rule did not finish"
gone /usr/bin/xudo
apt purge xudo
[ -f $rule ] || fail "purge deleted an edited sudoers file"
cmp -s /tmp/ptrace.conf "$ptrace" || fail "purge removed the ptrace drop-in while a rule of xudo's stays"
grep -Fq "kept $ptrace: a sudo or doas rule of xudo's is still in place" /tmp/apt.log || fail "purge did not say why it kept the ptrace drop-in"
! dpkg -s xudo >/dev/null 2>&1 || fail "purge with an edited rule did not finish"
rm -f $rule "$ptrace"

# remove_without_the_binary_says_the_uninstall_did_not_run: /usr/bin/xudo gone
# before remove. The rule stays, prerm says the uninstall did not run (not that
# the rule was edited), postrm names the rule, and dpkg still finishes.
deb_install ./new.deb
meta $rule "440 root:root"
rm -f /usr/bin/xudo
apt remove xudo
[ -f $rule ] || fail "remove without the binary deleted the rule"
grep -Fq 'xudo: /usr/bin/xudo is missing or not executable, so the uninstall did not run' /tmp/apt.log || fail "prerm did not say the uninstall did not run: $(cat /tmp/apt.log)"
grep -Fq "WARNING: still in place (edited, or the uninstall did not run or failed): $rule." /tmp/apt.log || fail "postrm did not name the rule the uninstall never reached"
! grep -Fq 'xudo: the uninstall failed' /tmp/apt.log || fail "prerm said a failed uninstall when none ran"
dpkg -s xudo | grep -q '^Status: deinstall ok config-files' || fail "remove without the binary did not finish"
apt purge xudo
! dpkg -s xudo >/dev/null 2>&1 || fail "purge after a remove without the binary did not finish"
rm -f $rule

# purge_keeps_a_group_it_did_not_create: a xudo group made before install is
# the operator's. postinst writes no marker for it, and purge keeps it and says so.
! getent group xudo >/dev/null || fail "a purge above left the group"
groupadd xudo
deb_install ./new.deb
gone /var/lib/xudo/created-group-xudo
apt purge xudo
getent group xudo >/dev/null || fail "purge deleted a xudo group the package did not create"
grep -Fq 'xudo: kept group xudo: the package did not create it' /tmp/apt.log || fail "purge did not say why it kept the group"
groupdel xudo
# purge_finishes_when_the_group_is_an_accounts_primary_group: groupdel refuses
# it, and purge says so and finishes instead of failing dpkg.
deb_install ./new.deb
meta /var/lib/xudo/created-group-xudo "600 root:root"
useradd --no-create-home -g xudo xudoprimary
apt purge xudo
! dpkg -s xudo >/dev/null 2>&1 || fail "purge with xudo as a primary group did not finish"
getent group xudo >/dev/null || fail "groupdel deleted a primary group"
grep -Fq 'xudo: kept group xudo: groupdel failed' /tmp/apt.log || fail "purge did not say groupdel failed: $(cat /tmp/apt.log)"
gone /var/lib/xudo
userdel xudoprimary
groupdel xudo
rm -f $rule

# The real package, the one that is signed: a fresh install on a clean state,
# with the same assertions as the first row.
deb_install ./real.deb
real_ver=$(dpkg-deb -f /tmp/real.deb Version)
[ "$(dpkg-query -W -f='${Version}' xudo)" = "$real_ver" ] || fail "real.deb installed a different version"
dpkg -s xudo | grep -q '^Status: install ok installed' || fail "real.deb not installed"
grep -Fq 'every privileged request asks for a password' /tmp/apt.log || fail "real.deb first install notice missing"
grep -Fq '/usr/share/doc/xudo/SECURITY.md' /tmp/apt.log || fail "real.deb notice omitted SECURITY.md path"
if command -v debsums >/dev/null 2>&1; then debsums -s xudo || fail "real.deb debsums"; else dpkg --verify xudo || fail "real.deb dpkg --verify"; fi
meta $rule "440 root:root"
! grep -qs NOPASSWD "$rule" || fail "NOPASSWD found in the real package's sudoers rule"
[ -x /usr/libexec/xudo/xudo-gate-auth ] || fail "real.deb auth gate missing"
gate_files_ok
[ -f /usr/share/xudo/examples/20-services-lifecycle.toml ] || fail "real.deb lifecycle example not installed"
[ -L "$socket" ] || fail "real.deb socket was not enabled"
[ -L "$timer" ] || fail "real.deb timer was not enabled"
xudo list >/dev/null || fail "real.deb xudo list does not run"
set +e
xudo check >/tmp/check.out 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { cat /tmp/check.out >&2; fail "xudo check on the real package exited $rc, wanted 0"; }
doctor_out=$(xudo doctor)
rules_count=$(find /etc/xudo/rules.d -maxdepth 1 -type f -name '*.toml' | wc -l)
matching_count=$(printf '%s\n' "$doctor_out" | grep -c 'rule package .*: matches shipped' || true)
[ "$matching_count" -eq "$rules_count" ] || fail "real.deb: doctor did not report every shipped rule as matches shipped"
apt purge xudo
gone /etc/xudo

# remove_then_purge_leaves_no_xudo_path: after the last purge, no path that is
# new since the row began names xudo or sits where xudo writes (sudoers.d,
# doas.d, doas.conf, sysctl.d), unless a package the row installed ships it.
# The audit log went with /var/lib/xudo; /var/log and apt and dpkg state are
# not compared. Other new paths (a package's postinst state, account-file
# backups) are counted, not failed: they are not xudo's.
snapshot >/tmp/fs-after
dpkg-query -W -f='${Package}\n' | LC_ALL=C sort >/tmp/pkgs-after
LC_ALL=C comm -13 /tmp/pkgs-before /tmp/pkgs-after | while read -r p; do dpkg-query -L "$p"; done | LC_ALL=C sort -u >/tmp/pkg-files
LC_ALL=C comm -13 /tmp/fs-before /tmp/fs-after | LC_ALL=C comm -23 - /tmp/pkg-files >/tmp/fs-new
grep -Ei 'xudo|^/etc/sudoers\.d/|^/etc/doas|^/etc/sysctl\.d/' /tmp/fs-new >/tmp/fs-xudo || true
[ ! -s /tmp/fs-xudo ] || { cat /tmp/fs-xudo >&2; fail "remove_then_purge_leaves_no_xudo_path: purge left the paths above"; }
echo "new paths that are not xudo's: $(wc -l </tmp/fs-new)"
# purge_deletes_nothing_that_was_there_before: every path from before the first
# install is still there, unless a package the row removed shipped it.
LC_ALL=C comm -23 /tmp/pkgs-before /tmp/pkgs-after | while read -r p; do
    cat /tmp/dpkg-lists-before/"$p".list /tmp/dpkg-lists-before/"$p":*.list 2>/dev/null || true
done | LC_ALL=C sort -u >/tmp/pkg-files-removed
LC_ALL=C comm -23 /tmp/fs-before /tmp/fs-after | LC_ALL=C comm -23 - /tmp/pkg-files-removed >/tmp/fs-gone
[ ! -s /tmp/fs-gone ] || { cat /tmp/fs-gone >&2; fail "purge_deletes_nothing_that_was_there_before: the paths above are gone"; }
echo "row ok"
