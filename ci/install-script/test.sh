#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
script=$root/packaging/install/xudo-install.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arch=$(uname -m)
case $arch in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported test arch $arch" >&2; exit 1 ;; esac
deb=xudo_0.1.0.beta.2_${arch}.deb
setup() {
    rm -rf "$tmp/case"
    mkdir -p "$tmp/case/bin" "$tmp/case/assets" "$tmp/case/work"
    printf 'published beta.2 package\n' >"$tmp/case/assets/$deb"
    printf 'deb bundle\n' >"$tmp/case/assets/$deb.cosign.bundle"
    printf 'sums bundle\n' >"$tmp/case/assets/SHA256SUMS.cosign.bundle"
    (cd "$tmp/case/assets" && sha256sum "$deb" >SHA256SUMS)
    cat >"$tmp/case/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
while (($#)); do
    case $1 in
        --output) dest=$2; shift 2 ;;
        --retry|--connect-timeout) shift 2 ;;
        --*) shift ;;
        *) url=$1; shift ;;
    esac
done
if [[ ${BLOCK_CURL:-} == 1 ]]; then
    : >"$CURL_STARTED"
    while :; do sleep 1; done
fi
cp "$FIXTURE_DIR/$(basename "$url")" "$dest"
CURL
    cat >"$tmp/case/bin/cosign" <<'COSIGN'
#!/usr/bin/env bash
set -eu
echo "verify $*" >>"$VERIFY_LOG"
identity='https://github.com/YaminT/xudo/.github/workflows/release.yml@refs/tags/v0.1.0-beta.2'
issuer='https://token.actions.githubusercontent.com'
[[ $1 == verify-blob ]]
shift
while (($#)); do
    case $1 in
        --certificate-identity) [[ $2 == "$identity" ]] || exit 20; shift 2 ;;
        --certificate-oidc-issuer) [[ $2 == "$issuer" ]] || exit 21; shift 2 ;;
        --bundle) shift 2 ;;
        *) shift ;;
    esac
done
[[ ${COSIGN_FAIL:-} != 1 ]]
COSIGN
    cat >"$tmp/case/bin/sudo" <<'SUDO'
#!/usr/bin/env bash
set -eu
printf 'sudo %s\n' "$*" >>"$VERIFY_LOG"
case ${1:-} in
    mktemp)
        mkdir -p "$STAGE_PARENT"
        dir=$(mktemp -d "$STAGE_PARENT/stage.XXXXXX")
        echo "$dir"
        ;;
    install)
        shift
        if [[ $1 == -d ]]; then
            shift 7
            mkdir -p "$1"
            chmod 0700 "$1"
        else
            shift 6
            cp "$1" "$2"
            printf '%s\n' "$1" >"$SOURCE_PATH_LOG"
        fi
        ;;
    sha256sum) shift; sha256sum "$1" ;;
    rm) shift; rm -rf -- "$@" ;;
    apt)
        shift
        staged=${@: -1}
        if [[ ${SWAP_AFTER_VERIFY:-} == 1 ]]; then
            download_deb=$(cat "$SOURCE_PATH_LOG")
            printf 'attacker replacement\n' >"$download_deb"
        fi
        printf 'apt %s\n' "$*" >>"$VERIFY_LOG"
        sha256sum "$staged" | cut -d ' ' -f 1 >"$APT_DIGEST"
        ;;
    *) echo "unexpected sudo command: $*" >&2; exit 97 ;;
esac
SUDO
    chmod +x "$tmp/case/bin/"*
    export FIXTURE_DIR="$tmp/case/assets" VERIFY_LOG="$tmp/case/log"
    export STAGE_PARENT="$tmp/case" APT_DIGEST="$tmp/case/apt-digest"
    export SOURCE_PATH_LOG="$tmp/case/source-path"
    export TMPDIR="$tmp/case/work" CURL_STARTED="$tmp/case/curl-started"
    export PATH="$tmp/case/bin:/usr/bin:/bin"
    unset COSIGN_FAIL || true
}
run() { "$script" --tag v0.1.0-beta.2 >"$tmp/case/out" 2>&1; }
refuses_before_apt() {
    if run; then echo 'FAIL: expected refusal' >&2; return 1; fi
    [[ ! -e $VERIFY_LOG ]] || ! grep -q '^apt ' "$VERIFY_LOG"
}
pass() { printf 'PASS: %s\n' "$1"; }
setup
printf 'tampered package\n' >"$tmp/case/assets/$deb"
if refuses_before_apt; then pass a_tampered_deb_is_refused_before_apt_runs; else exit 1; fi
setup
export COSIGN_FAIL=1
if refuses_before_apt; then pass a_bundle_from_another_identity_is_refused; else exit 1; fi
setup
printf '%s  other-package.deb\n' "$(sha256sum "$tmp/case/assets/$deb" | cut -d ' ' -f1)" >"$tmp/case/assets/SHA256SUMS"
if refuses_before_apt; then pass a_sums_line_for_another_file_does_not_satisfy; else exit 1; fi
setup
rm "$tmp/case/bin/cosign"
if refuses_before_apt && grep -q 'verify cosign itself first' "$tmp/case/out"; then pass missing_cosign_refuses; else exit 1; fi
setup
if "$script" >"$tmp/case/out" 2>&1; then echo 'FAIL: no_tag_refuses' >&2; exit 1; fi
if grep -q 'no release was selected' "$tmp/case/out" && [[ ! -e $VERIFY_LOG ]]; then pass no_tag_refuses; else exit 1; fi
for bad_tag in 'v0.1.0-beta.4/../x' 'v0.1.0-.*' $'v0.1.0-beta.2\n'; do
    setup
    if "$script" --tag "$bad_tag" >"$tmp/case/out" 2>&1; then
        echo "FAIL: tricky tag was accepted: $bad_tag" >&2; exit 1
    fi
    if grep -q 'invalid release tag' "$tmp/case/out" && [[ ! -e $VERIFY_LOG ]]; then
        pass "refuses_tricky_tag_${bad_tag//$'\n'/newline}"
    else
        exit 1
    fi
done
setup
if run; then
    verifications=$(grep -c '^verify ' "$VERIFY_LOG")
    expected_identity='https://github.com/YaminT/xudo/.github/workflows/release.yml@refs/tags/v0.1.0-beta.2'
    if [[ $verifications -eq 2 ]] && [[ $(grep -c '^apt ' "$VERIFY_LOG") -eq 1 ]] \
        && [[ $(grep -c -- "--certificate-identity $expected_identity" "$VERIFY_LOG") -eq 2 ]] \
        && [[ $(grep -c -- '--certificate-oidc-issuer https://token.actions.githubusercontent.com' "$VERIFY_LOG") -eq 2 ]]; then
        pass the_script_runs_apt_only_after_both_verifications
    else
        echo 'FAIL: apt ordering or verification count' >&2; exit 1
    fi
else
    cat "$tmp/case/out" >&2
    exit 1
fi
setup
export SWAP_AFTER_VERIFY=1
original_digest=$(sha256sum "$tmp/case/assets/$deb" | cut -d ' ' -f 1)
if run && [[ $(cat "$APT_DIGEST") == "$original_digest" ]]; then
    pass a_deb_swapped_after_verification_is_not_installed
else
    cat "$tmp/case/out" >&2
    echo 'FAIL: apt did not receive the staged verified bytes' >&2
    exit 1
fi
setup
export BLOCK_CURL=1
setsid "$script" --tag v0.1.0-beta.2 >"$tmp/case/out" 2>&1 &
installer_pid=$!
for _ in {1..100}; do
    [[ -e $CURL_STARTED ]] && break
    sleep 0.05
done
if [[ ! -e $CURL_STARTED ]]; then
    echo 'FAIL: installer did not reach blocked download' >&2
    kill -TERM -- "-$installer_pid" 2>/dev/null || true
    wait "$installer_pid" 2>/dev/null || true
    exit 1
fi
kill -TERM -- "-$installer_pid"
set +e
wait "$installer_pid"
status=$?
set -e
if [[ $status -eq 130 ]] && [[ -z $(find "$TMPDIR" -mindepth 1 -maxdepth 1 -print -quit) ]] \
    && [[ -z $(find "$STAGE_PARENT" -maxdepth 1 -name 'stage.*' -print -quit) ]] \
    && ! grep -q '^sudo ' "$VERIFY_LOG"; then
    pass a_sigterm_during_download_exits_130_and_cleans_up
else
    echo "FAIL: signal cleanup status=$status" >&2
    find "$TMPDIR" "$STAGE_PARENT" -maxdepth 2 -print >&2
    exit 1
fi
