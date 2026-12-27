#!/usr/bin/env bash
# Download and install one explicitly selected, signed xudo release.
set -euo pipefail
umask 077

repo='YaminT/xudo'
issuer='https://token.actions.githubusercontent.com'
tag=''
while (($#)); do
    case $1 in
        --tag)
            (($# >= 2)) || { echo 'xudo-install: --tag needs a value' >&2; exit 2; }
            tag=$2
            shift 2
            ;;
        -h|--help)
            echo 'usage: xudo-install.sh --tag vX.Y.Z'
            exit 0
            ;;
        *) echo "xudo-install: unknown argument: $1" >&2; exit 2 ;;
    esac
done
[[ -n $tag ]] || { echo 'xudo-install: pass an explicit --tag vX.Y.Z; no release was selected' >&2; exit 2; }
[[ $tag != *$'\n'* && $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {
    echo "xudo-install: invalid release tag: $tag" >&2
    exit 2
}
command -v curl >/dev/null 2>&1 || { echo 'xudo-install: curl is required' >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo 'xudo-install: sha256sum is required' >&2; exit 1; }
if ! command -v cosign >/dev/null 2>&1; then
    echo 'xudo-install: cosign is required to verify this release.' >&2
    echo 'Ubuntu 24.04 does not package it; verify cosign itself first from https://github.com/sigstore/cosign/releases.' >&2
    exit 1
fi

case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "xudo-install: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
version=${tag#v}
asset_version=${version//-/.}
deb_name="xudo_${asset_version}_${arch}.deb"
base="https://github.com/$repo/releases/download/$tag"
work=$(mktemp -d)
chmod 0700 "$work"
stage=''
cleanup() {
    rm -rf -- "$work"
    if [[ -n $stage ]]; then sudo rm -rf -- "$stage"; fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

download() {
    local name=$1
    curl --fail --location --silent --show-error --retry 3 --connect-timeout 20 \
        --output "$work/$name" "$base/$name" || {
        echo "xudo-install: cannot download $base/$name" >&2
        exit 1
    }
    [[ -s $work/$name ]] || { echo "xudo-install: downloaded $name is empty" >&2; exit 1; }
}
download "$deb_name"
download SHA256SUMS
download "$deb_name.cosign.bundle"
download SHA256SUMS.cosign.bundle

# The release checksum spells Debian's '~' as '.', matching GitHub's asset URL.
expected=$(sha256sum "$work/$deb_name" | cut -d ' ' -f 1)
matched=0
while IFS=' ' read -r digest listed extra; do
    [[ -n ${digest:-} ]] || continue
    [[ $digest =~ ^[[:xdigit:]]{64}$ && -n ${listed:-} && -z ${extra:-} ]] || {
        echo 'xudo-install: malformed SHA256SUMS entry' >&2
        exit 1
    }
    listed=${listed#\*}
    listed=${listed//\~/\.}
    if [[ $listed == "$deb_name" ]]; then
        [[ $digest == "$expected" ]] || { echo "xudo-install: checksum mismatch for $deb_name" >&2; exit 1; }
        ((matched += 1))
    fi
done <"$work/SHA256SUMS"
[[ $matched -eq 1 ]] || { echo "xudo-install: SHA256SUMS must name $deb_name exactly once" >&2; exit 1; }

identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
cosign verify-blob --bundle "$work/SHA256SUMS.cosign.bundle" \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" \
    "$work/SHA256SUMS" || { echo 'xudo-install: cosign rejected SHA256SUMS' >&2; exit 1; }
cosign verify-blob --bundle "$work/$deb_name.cosign.bundle" \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" \
    "$work/$deb_name" || { echo "xudo-install: cosign rejected $deb_name" >&2; exit 1; }

echo "xudo-install: verified $deb_name and SHA256SUMS for $tag; installing"
stage=$(sudo mktemp -d)
sudo install -d -m 0700 -o root -g root "$stage"
staged_deb="$stage/$deb_name"
sudo install -m 0644 -o root -g root "$work/$deb_name" "$staged_deb"
staged_digest=$(sudo sha256sum "$staged_deb" | cut -d ' ' -f 1)
[[ $staged_digest == "$expected" ]] || {
    echo "xudo-install: staged checksum mismatch for $deb_name" >&2
    exit 1
}
sudo apt install -y "$staged_deb"
