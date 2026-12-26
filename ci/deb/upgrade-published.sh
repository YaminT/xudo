#!/usr/bin/env bash
# The upgrade lane that tests what users actually do: install the PUBLISHED
# release (default v0.1.0-beta.2), then upgrade it to the .deb built from the
# tree under test, under real systemd in Debian 13, Ubuntu 24.04 and Ubuntu 26.04.
# ci/deb/run.sh builds its "old" package from current source, so it never sees
# the signed bytes a user has on disk. This lane does.
#
#   ci/deb/upgrade-published.sh --new-deb PATH [--distros "debian:13 ..."] [--tag TAG]
#                               [--expect-upgrade-msg ERE]
#   ci/deb/upgrade-published.sh --dry-run [--tag TAG]
#
# --dry-run downloads and verifies the release assets (checksum + cosign) and
# stops: no Docker, no candidate. Everything else needs Docker and the network,
# so this is not part of `just verify` (same as `just units`).
#
# Needs: docker (for rows), curl, sha256sum. cosign is fetched here, pinned to the
# release workflow's version and checked against a pinned sha256 (COSIGN=/path
# overrides, e.g. a runner's own cosign). No silent skips: an unreachable release
# or a failed verification exits 1 with the reason.
set -euo pipefail

tag=v0.1.0-beta.2
distros=(debian:13 ubuntu:24.04 ubuntu:26.04)
new_deb=
dry=0
expect_msg=
# cosign v2.4.1 is what .github/workflows/release.yml signs with. Hashes are the
# release's cosign_checksums.txt entries for the two binaries we may run.
cosign_ver=v2.4.1
cosign_sha_amd64=8b24b946dd5809c6bd93de08033bcf6bc0ed7d336b7785787c080f574b89249b
cosign_sha_arm64=3b2e2e3854d0356c45fe6607047526ccd04742d20bd44afb5be91fa2a6e7cb4a
repo=YaminT/xudo
issuer=https://token.actions.githubusercontent.com

die() { echo "FAIL: $*" >&2; exit 1; }
while [[ $# -gt 0 ]]; do
    case $1 in
    --new-deb) new_deb=${2:?--new-deb needs a path}; shift 2 ;;
    --distros) read -r -a distros <<<"${2:?}"; shift 2 ;;
    --tag) tag=${2:?}; shift 2 ;;
    --expect-upgrade-msg) expect_msg=${2:?}; shift 2 ;;
    --dry-run) dry=1; shift ;;
    *) echo "usage: $0 --new-deb PATH [--distros \"...\"] [--tag TAG] [--expect-upgrade-msg ERE] | --dry-run" >&2; exit 2 ;;
    esac
done
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

# The containers run on the Docker host's own architecture.
if ((dry)) && ! command -v docker >/dev/null; then
    hostm=$(uname -m)
else
    command -v docker >/dev/null || die "docker is required"
    hostm=$(docker info --format '{{.Architecture}}')
fi
case $hostm in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported architecture $hostm" ;;
esac
((dry)) || { [[ -n $new_deb && -f $new_deb ]] || die "--new-deb PATH must name an existing .deb"; }

# v0.1.0-beta.2: GitHub shows the Debian '~' as '.', and SHA256SUMS keeps the '~'.
ver=${tag#v}
asset_ver=${ver//-/.}
deb_name=xudo_${asset_ver}_${arch}.deb
# Under target/, never /tmp, like every other lane's scratch.
mkdir -p "$root/target"
work=$(mktemp -d "$root/target/upgrade-published.XXXXXX")
name=
cleanup() { [[ -z $name ]] || docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
assets=$work/assets
mkdir -p "$assets"

# --- 1. the published assets --------------------------------------------------
base=https://github.com/$repo/releases/download/$tag
echo "== download $tag ($arch) from github.com/$repo"
for f in "$deb_name" SHA256SUMS "$deb_name.cosign.bundle" SHA256SUMS.cosign.bundle; do
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$assets/$f" "$base/$f" ||
        die "cannot download $base/$f (no network, or $tag has no such asset); the lane does not skip"
    [[ -s $assets/$f ]] || die "$f downloaded empty"
done
echo "PASS: downloaded $deb_name, SHA256SUMS and both cosign bundles"

(cd "$assets" && sed 's/~/./' SHA256SUMS | sha256sum -c --ignore-missing 2>&1 | grep -F "$deb_name: OK" >/dev/null) ||
    die "SHA256SUMS does not match $deb_name"
echo "PASS: $deb_name matches SHA256SUMS"

cosign=${COSIGN:-}
if [[ -z $cosign ]]; then
    case $arch in amd64) want=$cosign_sha_amd64 ;; arm64) want=$cosign_sha_arm64 ;; esac
    # cosign runs on THIS machine, whatever the container arch is.
    case $(uname -m) in x86_64) carch=amd64; want=$cosign_sha_amd64 ;; aarch64) carch=arm64; want=$cosign_sha_arm64 ;; *) die "no pinned cosign for $(uname -m)" ;; esac
    cosign=$work/cosign
    curl -fsSL --retry 3 --connect-timeout 20 -o "$cosign" \
        "https://github.com/sigstore/cosign/releases/download/$cosign_ver/cosign-linux-$carch" ||
        die "cannot download cosign $cosign_ver"
    [[ $(sha256sum "$cosign" | cut -d' ' -f1) == "$want" ]] || die "cosign $cosign_ver sha256 mismatch"
    chmod 0755 "$cosign"
fi
identity=https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag
for pair in "$deb_name:$deb_name.cosign.bundle" "SHA256SUMS:SHA256SUMS.cosign.bundle"; do
    blob=${pair%%:*}
    bundle=${pair##*:}
    "$cosign" verify-blob --bundle "$assets/$bundle" \
        --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" \
        "$assets/$blob" >"$work/cosign.out" 2>&1 || { cat "$work/cosign.out" >&2; die "cosign verify-blob failed for $blob"; }
    echo "PASS: cosign verified $blob against $identity"
done

if ((dry)); then
    echo "dry-run: assets verified; plan: for each of ${distros[*]}: boot systemd container,"
    echo "  install published $tag, exec as a group member, upgrade to --new-deb, assert, remove, purge, fresh install"
    exit 0
fi

# --- candidate ---------------------------------------------------------------
command -v dpkg-deb >/dev/null && { [[ $(dpkg-deb -f "$new_deb" Architecture) == "$arch" ]] || die "$new_deb is not $arch"; }
cp "$new_deb" "$work/new.deb"
standin=0
[[ $(sha256sum <"$new_deb") == "$(sha256sum <"$assets/$deb_name")" ]] && standin=1
((standin == 0)) || echo "NOTE: --new-deb is the published package itself: a same-version stand-in. Harness check only."

# --- harness files -------------------------------------------------------------
h=$work/harness
mkdir -p "$h"
if [[ -f $root/ci/differential/exec.exp ]]; then cp "$root/ci/differential/exec.exp" "$h/exec.exp"; else
    cat >"$h/exec.exp" <<'EXP'
set timeout 30
spawn {*}[lindex $argv 0] -s /bin/sh -c [lindex $argv 2] xudotest
expect {
    -nocase "password" { send "[lindex $argv 1]\r"; exp_continue }
    timeout { exit 124 }
    eof
}
catch wait result
exit [lindex $result 3]
EXP
fi
cat >"$h/row.sh" <<'ROW'
#!/bin/sh
# Inside the container whose PID 1 is systemd. /pub holds the published package,
# /new.deb the candidate. Prints PASS/FAIL lines; exits 1 if any FAIL.
set -eu
export DEBIAN_FRONTEND=noninteractive
[ -f /xudo-upgrade-lane ] && systemd-detect-virt --container -q ||
    { echo "FAIL: not in the lane's throwaway container; refusing" >&2; exit 1; }
fail=0
bad() { echo "FAIL: $*"; fail=1; }
good() { echo "PASS: $*"; }
need() { echo "FAIL: $* (cannot continue)"; exit 1; }
state() { echo "STATE: $*"; }
. /etc/os-release
echo "-- $PRETTY_NAME / systemd $(systemctl is-system-running || true)"
rule=/etc/sudoers.d/xudo
log=/var/lib/xudo/audit.jsonl
deb=$(ls /pub/xudo_*.deb)

apt-get update -qq
apt-get install -y -qq expect >/dev/null
pty() { # pty <cmd...>: run as xudotest on a pty, type the sudo password; echo exit status
    set +e
    expect /opt/exec.exp "su --pty" pw "/usr/bin/xudo exec -- $*" >/var/tmp/case.raw 2>&1
    rc=$?
    set -e
    tr -d '\r' </var/tmp/case.raw | sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\x1b\][^\x1b]*\x1b\\//g' >/var/tmp/case.out
    echo "$rc"
}
unit_ok() { # socket and timer enabled and active
    for u in xudod.socket xudo-pasban.timer; do
        e=$(systemctl is-enabled "$u" 2>&1 || true)
        a=$(systemctl is-active "$u" 2>&1 || true)
        if [ "$e" = enabled ] && [ "$a" = active ]; then good "$1: $u enabled and active"; else bad "$1: $u is $e/$a"; fi
    done
}
exec_ok() {
    rc=$(pty /usr/bin/systemctl --no-pager --full status xudod.socket)
    if [ "$rc" -eq 0 ] && grep -qi password /var/tmp/case.out && grep -q 'xudod.socket' /var/tmp/case.out; then
        good "$1: xudo exec (systemctl status, sudo password on a pty) exits 0"
    else bad "$1: xudo exec exited $rc"; cat /var/tmp/case.out; fi
}

# --- 2. the published package ---------------------------------------------------
apt-get install -y "$deb" >/var/tmp/old.log 2>&1 || { cat /var/tmp/old.log; need "apt install of the published package"; }
old_ver=$(dpkg-query -W -f='${Version}' xudo)
good "installed published xudo $old_ver"
grep -Fq 'every privileged request asks for a password' /var/tmp/old.log && good "published first-install notice printed" || bad "published first-install notice missing"
id xudotest >/dev/null 2>&1 || useradd --create-home --user-group xudotest
echo 'xudotest:pw' | chpasswd
usermod -aG xudo xudotest
unit_ok published
exec_ok published
[ -s "$log" ] || bad "published: audit log empty after xudo exec"
old_n=$(wc -l <"$log")
old_bytes=$(wc -c <"$log")
cp "$log" /var/tmp/audit.before
state "audit before upgrade: $old_n records, $old_bytes bytes, sha256 $(sha256sum <"$log" | cut -c1-16)"
if xudo audit --log "$log" >/var/tmp/audit.old.out 2>&1; then good "published: audit verifies"; else bad "published: audit verify failed: $(cat /var/tmp/audit.old.out)"; fi
state "xudo audit says: $(tr '\n' ' ' </var/tmp/audit.old.out | cut -c1-160)"
cp "$rule" /var/tmp/sudoers.before
sleep 1

# --- 3. upgrade to the candidate ----------------------------------------------------
# No --force-conf*, stdin closed: a conffile prompt cannot be answered and fails.
set +e
timeout 300 apt-get install -y /new.deb </dev/null >/var/tmp/up.log 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] && good "upgrade: apt/dpkg exit 0" || { cat /var/tmp/up.log; need "upgrade exited $rc"; }
if grep -Eq 'Configuration file|\(Y/I/N/O/D/Z\)|dpkg: error|^E:' /var/tmp/up.log; then bad "upgrade: prompt or error text in the log"; else good "upgrade: no conffile prompt, no dpkg error"; fi
new_ver=$(dpkg-query -W -f='${Version}' xudo)
if [ "$new_ver" = "$old_ver" ]; then state "version unchanged ($new_ver): same-version stand-in"; else good "version $old_ver -> $new_ver"; fi
dpkg -s xudo | grep -q '^Status: install ok installed' && good "upgrade: status install ok installed" || bad "upgrade: bad dpkg status"
if grep -Fq 'every privileged request asks for a password' /var/tmp/up.log; then bad "upgrade printed the first-install notice"; else good "upgrade did not print the first-install notice"; fi
state "upgrade postinst said: $(grep -E '^xudo:|^no xudo rule' /var/tmp/up.log | tr '\n' '|')"
EXPECT_MSG=${EXPECT_MSG:-}
if [ -n "$EXPECT_MSG" ]; then
    grep -Eq -- "$EXPECT_MSG" /var/tmp/up.log && good "upgrade printed the expected message /$EXPECT_MSG/" || bad "upgrade message /$EXPECT_MSG/ missing"
fi

[ -f "$rule" ] && [ ! -L "$rule" ] || need "upgrade: $rule is gone"
[ "$(stat -c '%a %U:%G' "$rule")" = "440 root:root" ] && good "sudoers rule is 440 root:root" || bad "sudoers rule is $(stat -c '%a %U:%G' "$rule")"
if grep -q NOPASSWD "$rule" || grep -rqs xudo-gate-nopass /etc/sudoers /etc/sudoers.d; then bad "sudoers names NOPASSWD or the nopass gate"; else good "sudoers rule is the human-only text (no NOPASSWD, no nopass gate)"; fi
gates=$(grep -o '/usr/libexec/xudo/xudo-gate[A-Za-z-]*' "$rule" | sort -u)
[ -n "$gates" ] || bad "sudoers rule names no gate file"
for g in $gates; do [ -f "$g" ] && [ -x "$g" ] && good "gate file $g exists" || bad "sudoers names $g, which does not exist"; done
if command -v visudo >/dev/null; then visudo -cf "$rule" >/dev/null 2>&1 && good "visudo -cf accepts the rule" || bad "visudo -cf rejects the rule"; fi
cmp -s "$rule" /var/tmp/sudoers.before && state "sudoers rule bytes unchanged by the upgrade" || state "sudoers rule bytes CHANGED by the upgrade: $(diff /var/tmp/sudoers.before "$rule" | tr '\n' '|')"
[ "$(stat -c %a /var/lib/xudo)" = 700 ] && good "/var/lib/xudo is 0700" || bad "/var/lib/xudo is $(stat -c %a /var/lib/xudo)"
members=$(getent group xudo | cut -d: -f4)
printf ',%s,' "$members" | grep -q ',xudotest,' && good "group member kept" || bad "upgrade dropped the xudo group member"
unit_ok upgraded
exec_ok upgraded
set +e
xudo doctor >/var/tmp/doctor.out 2>&1
drc=$?
set -e
grep -Fq "sudoers xudo managed rule at $rule" /var/tmp/doctor.out && good "xudo doctor runs and reports the managed rule (exit $drc)" || { bad "xudo doctor output lacks the managed rule (exit $drc)"; cat /var/tmp/doctor.out; }
state "doctor exit $drc, lines: $(wc -l </var/tmp/doctor.out)"

# audit: every pre-upgrade byte still there, verify passes, new records after
new_n=$(wc -l <"$log")
head -c "$old_bytes" "$log" | cmp -s - /var/tmp/audit.before && good "audit: beta.2 records are a byte-for-byte prefix" || bad "audit: pre-upgrade records changed"
[ "$new_n" -gt "$old_n" ] && good "audit: $((new_n - old_n)) new record(s) after the upgrade ($old_n -> $new_n)" || bad "audit: no new records after upgrade ($old_n -> $new_n)"
if xudo audit --log "$log" >/var/tmp/audit.new.out 2>&1; then good "audit verifies across the upgrade"; else bad "audit verify failed across the upgrade: $(cat /var/tmp/audit.new.out)"; fi
state "xudo audit says: $(tr '\n' ' ' </var/tmp/audit.new.out | cut -c1-160)"

# --- remove, purge ---------------------------------------------------------------
leftovers() { # leftovers <label>
    state "$1: sudoers=$(ls $rule 2>/dev/null || echo none) group=$(getent group xudo || echo none) etc=$(ls /etc/xudo 2>/dev/null | tr '\n' ,)"
    state "$1: /var/lib/xudo=$(ls /var/lib/xudo 2>/dev/null | tr '\n' ,) /run/xudo=$(ls /run/xudo 2>/dev/null | tr '\n' ,) dpkg=$(dpkg -s xudo 2>/dev/null | sed -n 's/^Status: //p')"
    state "$1: units/links=$(find /etc/systemd/system -name '*xudo*' 2>/dev/null | tr '\n' ' ')"
    state "$1: xudotest groups=$(id -nG xudotest | tr ' ' ,)"
}
apt-get remove -y -qq xudo >/var/tmp/rm.log 2>&1 || { cat /var/tmp/rm.log; need "apt remove"; }
leftovers "after remove"
[ ! -e "$rule" ] && [ ! -L "$rule" ] && good "remove: sudoers rule gone" || bad "remove: $rule left behind"
[ -d /etc/xudo/rules.d ] && good "remove: /etc/xudo conffiles kept" || bad "remove: deleted /etc/xudo"
getent group xudo >/dev/null && good "remove: group kept" || bad "remove: group deleted"
dpkg -s xudo | grep -q '^Status: deinstall ok config-files' && good "remove: config-files state" || bad "remove: wrong dpkg state"
[ -z "$(find /etc/systemd/system -path '*wants/xudo*' 2>/dev/null)" ] && good "remove: no enable links left" || bad "remove: enable links left"
apt-get purge -y -qq xudo >/var/tmp/purge.log 2>&1 || { cat /var/tmp/purge.log; need "apt purge"; }
leftovers "after purge"
[ ! -e "$rule" ] && [ ! -e /etc/xudo ] && [ ! -e /var/lib/xudo ] && good "purge: sudoers rule, /etc/xudo, /var/lib/xudo (audit log) gone" || bad "purge left sudoers/etc/var state"
# The published beta.2 made the group with no marker, so purge cannot tell it
# from an operator's and keeps it, saying so.
getent group xudo >/dev/null && grep -Fq 'xudo: kept group xudo: the package did not create it' /var/tmp/purge.log && good "purge: group kept (beta.2 wrote no created-group marker), and said so" || bad "purge deleted the beta.2 group, or kept it without saying why"
[ -z "$(find /etc/systemd/system -name '*xudo*' 2>/dev/null)" ] && good "purge: no units or links left" || bad "purge: units or links left"
[ -e /etc/sudoers.d ] && [ -e /etc/sudoers ] && good "purge: distro sudoers intact" || bad "purge damaged sudoers"

# --- the candidate's own first install -----------------------------------------------
apt-get install -y /new.deb >/var/tmp/fresh.log 2>&1 || { cat /var/tmp/fresh.log; need "fresh install of the candidate"; }
grep -Fq 'every privileged request asks for a password' /var/tmp/fresh.log && good "fresh install of the candidate prints the first-install notice" || bad "candidate first-install notice missing"
[ -f "$rule" ] && good "fresh install wrote the sudoers rule" || bad "fresh install wrote no rule"
apt-get purge -y -qq xudo >/dev/null 2>&1 || bad "final purge"

[ "$fail" -eq 0 ] && echo "row ok" || echo "row FAILED"
exit "$fail"
ROW

# --- containers (boot machinery as ci/systemd/run.sh) --------------------------------
boot='
set -eu
export DEBIAN_FRONTEND=noninteractive
printf "Acquire::http::Timeout \"30\";\nAcquire::https::Timeout \"30\";\nAcquire::Retries \"2\";\n" >/etc/apt/apt.conf.d/99xudo-boot
apt-get update -qq
apt-get install -y -qq systemd systemd-sysv
rm -f /usr/sbin/policy-rc.d
mkdir -p /etc/systemd/system
for unit in systemd-networkd-wait-online.service apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service getty@.service; do
    ln -sfn /dev/null "/etc/systemd/system/$unit"
done
printf "%s\n" "xudo upgrade lane: a throwaway container made by ci/deb/upgrade-published.sh" >/xudo-upgrade-lane
exec /sbin/init
'
boot_once() {
    got=
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --privileged --cgroupns=private \
        --tmpfs /run:rw,nosuid,nodev --tmpfs /run/lock:rw,nosuid,nodev,noexec \
        -v "$assets:/pub:ro" -v "$work/new.deb:/new.deb:ro" \
        -v "$h/exec.exp:/opt/exec.exp:ro" -v "$h:/harness:ro" \
        -e "EXPECT_MSG=$expect_msg" "$image" sh -c "$boot" >/dev/null || return 1
    for _ in $(seq 120); do
        [[ $(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null) == running ]] || return 1
        got=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
        case $got in running | degraded) echo "   systemd is $got"; return 0 ;; esac
        sleep 2
    done
    echo "boot: $image systemd never became running (last: ${got:-none})" >&2
    return 1
}

fail=0
for image in "${distros[@]}"; do
    echo "== $image"
    name=xudo-upgrade-published-$(printf '%s' "$image" | tr ':/' '--')-$$
    if ! boot_once && { docker logs "$name" 2>&1 | tail -20 >&2; echo "retry: booting $image again" >&2; ! boot_once; }; then
        echo "FAIL: row $image (container did not boot)"; fail=1; docker rm -f "$name" >/dev/null 2>&1 || true; name=; continue
    fi
    # exec.exp must sit where row.sh expects it; row.sh is run line-buffered.
    if docker exec "$name" stdbuf -oL -eL sh /harness/row.sh; then
        echo "PASS: row $image"
    else
        echo "FAIL: row $image"; fail=1
    fi
    docker rm -f "$name" >/dev/null 2>&1 || true
    name=
done
((fail == 0)) || { echo "upgrade-published: FAILED" >&2; exit 1; }
echo "upgrade-published: ${#distros[@]} rows ok (${tag} -> candidate$( ((standin)) && echo ', STAND-IN same-version'))"
