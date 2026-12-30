# Sourced by e2e.sh before its helpers/accounts are removed. Every guide block
# is extracted, then executed as the operator (including the nested harness
# commands, by enrolling the exact script the guide writes). Nothing runs on
# the host. Signature/download fixtures stand in for unpublished release assets;
# apt, sudo, systemd, broker, gate, rules review and ido are the real candidate.
[ -f /xudo-systemd-lane ] && systemd-detect-virt --container -q || {
    bad 'quickstart: missing container sentinel'
    return 1
}
qs=$e2e/quickstart
mkdir -p "$qs"
python3 - "$qs" <<'PY'
import pathlib, sys
out = pathlib.Path(sys.argv[1])
for block in pathlib.Path('/guide.md').read_text().split('```sh\n')[1:]:
    body = block.split('```', 1)[0]
    label = body.splitlines()[0].removeprefix('# quickstart: ')
    assert label.replace('-', '').isalpha(), label
    (out / (label + '.sh')).write_text('set -euo pipefail\n' + body + '\n')
PY
# Fixture authority: root-written assets, actual built .deb, exact bundle
# digest/identity checks. This is deliberately not a public signature proof.
fixture=/usr/local/lib/xudo-quickstart-fixture
install -d -m 0755 "$fixture/bin" "$fixture/assets"
arch=$(dpkg --print-architecture)
cp /opt/xudo.deb "$fixture/assets/xudo_0.1.0.beta.4_${arch}.deb"
cp /candidate-installer "$fixture/assets/xudo-install.sh"
(cd "$fixture/assets" && sha256sum xudo_*.deb xudo-install.sh >SHA256SUMS)
for blob in "$fixture/assets/"*.deb "$fixture/assets/SHA256SUMS"; do
    sha256sum "$blob" | cut -d ' ' -f1 >"$blob.cosign.bundle"
done
cat >"$fixture/bin/curl" <<'CURL'
#!/bin/bash
set -eu
base=/usr/local/lib/xudo-quickstart-fixture/assets
output=
while (($#)); do
    case $1 in
    --output) output=$2; shift 2 ;;
    --retry|--connect-timeout) shift 2 ;;
    -*) shift ;;
    https://github.com/YaminT/xudo/releases/download/v0.1.0-beta.4/*)
        asset=${1##*/}
        cp "$base/$asset" "${output:-$asset}"
        shift ;;
    *) echo "unexpected fixture URL $1" >&2; exit 1 ;;
    esac
done
CURL
cat >"$fixture/bin/cosign" <<'COSIGN'
#!/bin/bash
set -eu
[ "$1" = verify-blob ]; shift
bundle= identity= issuer= blob=
while (($#)); do
    case $1 in
    --bundle) bundle=$2; shift 2 ;;
    --certificate-identity) identity=$2; shift 2 ;;
    --certificate-oidc-issuer) issuer=$2; shift 2 ;;
    *) blob=$1; shift ;;
    esac
done
[ "$identity" = https://github.com/YaminT/xudo/.github/workflows/release.yml@refs/tags/v0.1.0-beta.4 ]
[ "$issuer" = https://token.actions.githubusercontent.com ]
[ "$(sha256sum "$blob" | cut -d ' ' -f1)" = "$(cat "$bundle")" ]
echo 'fixture bundle checked (not a public signature)' >&2
COSIGN
chmod 0755 "$fixture/bin/"*
sed -i 's/<tag>/v0.1.0-beta.4/g' "$qs/install.sh"
qs_run() {
    # Each script is root-owned; the operator expands USER and HOME, as in the
    # guide. A fresh su session sees setup's new group memberships.
    as_admin "cd /home/$admin && env USER=$admin PATH=$fixture/bin:/usr/bin:/bin bash $qs/$1.sh"
    check "quickstart_$1" eval '[ "$hrc" = 0 ]'
    [ "$hrc" = 0 ] || return 1
}
# The preceding journey left no enrolled harness or live sudoers rule. Purge
# package state so even installation is exercised against a fresh host.
apt-get purge -y xudo >/var/tmp/quickstart-prep.log 2>&1
qs_run install
qs_run setup
qs_run account
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -e /run/xudo/sessions/svc-codex ] && break
    sleep 1
done
check quickstart_registered_scope eval '[ -e /run/xudo/sessions/svc-codex ]'
qs_run packs
qs_install_pack() {
    token=$(token_of "$hout" | sort -u)
    check "quickstart_${1}_review_token" eval '[ -n "$token" ]'
    sed -i "s/TOKEN/$token/g" "$qs/$1.sh"
    qs_run "$1"
}
qs_install_pack web
qs_run triage-preview
qs_install_pack triage
qs_run packages-preview
qs_install_pack packages
# Pack grants really take the harness route. The demo script exercises restart
# and ask-human; triage/packages are also installed by the real reviewed flow.
mark=$(trail_len)
qs_run enable
for _ in $(seq 1 60); do
    if grep -q 'pack.web.stop' "$audit"; then break; fi
    sleep 1
done
check quickstart_passwordless_named_service eval '
    [ "$(systemctl is-active example-web.service)" = active ] &&
    trail "$mark" | grep -q "^enrolled-agent allowed - pack.web.restart gate_mode=Nopass via=harness$"'
reviewer=$admin
qid=$(root_held | awk '$2 == "pending" && $3 == "codex" {print $1}')
check quickstart_stop_waits_for_reviewer eval '[ -n "$qid" ] && [ "$(systemctl is-active example-web.service)" = active ]'
# review.sh contains exactly ido. Drive it with the existing picker pty helper.
# That helper invokes /usr/bin/ido, so also assert the extracted command.
[ "$(tail -n 2 "$qs/review.sh" | head -n 1)" = ido ] || bad 'quickstart: review block changed'
set +e
expect "$e2e/ido.exp" "$admin" pw "$qid" </dev/null >/var/tmp/quickstart-ido.raw 2>&1
hrc=$?
set -e
hout=$(clean </var/tmp/quickstart-ido.raw)
check quickstart_review_password_and_execution eval '
    [ "$hrc" = 0 ] && asked_password &&
    [ "$(systemctl is-active example-web.service || true)" = inactive ]'
qs_run audit
qs_run freeze
check quickstart_harness_marker eval '[ -e /var/lib/xudo/frozen-h-codex ]'
qs_run thaw
check quickstart_root_clears_harness_marker eval '[ ! -e /var/lib/xudo/frozen-h-codex ]'
qs_run remove
check quickstart_no_backend_or_registry eval '[ ! -e /etc/sudoers.d/xudo ] && [ ! -e /etc/xudo/harnesses.d/codex.toml ]'
qs_run purge
check quickstart_purge_keeps_account_removes_audit eval 'id xudoagent >/dev/null && [ ! -e /var/lib/xudo ]'
# Restore variables e2e.sh's final account cleanup still uses.
reviewer=e2ereviewer
