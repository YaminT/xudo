#!/usr/bin/env bash
# Sign an existing repository with a publish-time key already in GnuPG's keyring.
set -euo pipefail
umask 077

usage() {
    echo "usage: $0 DIR --key-id ID" >&2
    exit 2
}

repo=
key_id=
[[ $# -ge 1 ]] || usage
repo=$1
shift
while (($#)); do
    case $1 in
        --key-id)
            (($# >= 2)) || usage
            key_id=$2
            shift 2
            ;;
        *) usage ;;
    esac
done
[[ -n $key_id ]] || { echo "FAIL: --key-id is required" >&2; exit 2; }
[[ -d $repo/dists/stable && -f $repo/dists/stable/Release ]] || {
    echo "FAIL: no stable Release file in $repo" >&2
    exit 1
}
command -v gpg >/dev/null || { echo "FAIL: gpg is required" >&2; exit 1; }
if ! gpg --batch --with-colons --list-secret-keys "$key_id" 2>/dev/null | awk -F: '$1 == "sec" { found = 1 } END { exit !found }'; then
    echo "FAIL: no secret signing key for $key_id in the active GnuPG keyring" >&2
    exit 1
fi

gpg --batch --yes --local-user "${key_id}!" --clearsign \
    --output "$repo/dists/stable/InRelease" "$repo/dists/stable/Release"
gpg --batch --yes --local-user "${key_id}!" --armor --detach-sign \
    --output "$repo/dists/stable/Release.gpg" "$repo/dists/stable/Release"
chmod 0644 "$repo/dists/stable/InRelease" "$repo/dists/stable/Release.gpg"
