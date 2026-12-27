#!/usr/bin/env bash
# Build and install from a signed apt repository in a disposable Debian 13 VM.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
command -v docker >/dev/null || { echo "FAIL: docker is required" >&2; exit 1; }
arch=$(dpkg --print-architecture)
deb=$(find "$root/target/deb" -maxdepth 1 -type f -name "xudo_*_${arch}.deb" -print -quit)
[[ -n $deb ]] || { echo "FAIL: no just deb package for $arch" >&2; exit 1; }
deb_name=$(basename "$deb")

docker run --rm -i -e DEBIAN_FRONTEND=noninteractive \
    -v "$root:/src:ro" -v "$root/target/deb:/debs:ro" \
    -e XUDO_DEB_NAME="$deb_name" debian:13 bash -s <<'INNER'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends apt-utils gnupg xz-utils >/dev/null

mkdir -m 0700 /tmp/xudo-lane-gnupg
export GNUPGHOME=/tmp/xudo-lane-gnupg
gpg --batch --passphrase '' --quick-generate-key 'xudo apt lane' ed25519 sign 1d >/dev/null 2>&1
key_id=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
[[ -n $key_id ]]

epoch=$(date -u +%s)
SOURCE_DATE_EPOCH="$epoch" /src/packaging/apt/build-repo.sh "/debs/$XUDO_DEB_NAME" --out /tmp/xudo-repo
SOURCE_DATE_EPOCH="$epoch" /src/packaging/apt/build-repo.sh "/debs/$XUDO_DEB_NAME" --out /tmp/xudo-repo-deterministic
diff -r /tmp/xudo-repo /tmp/xudo-repo-deterministic
echo 'PASS: repository indexes and Release are deterministic'
/src/packaging/apt/sign-repo.sh /tmp/xudo-repo --key-id "$key_id"
gpg --batch --export "$key_id" >/usr/share/keyrings/xudo-apt-lane.gpg
arch=$(dpkg --print-architecture)
printf 'deb [arch=%s signed-by=/usr/share/keyrings/xudo-apt-lane.gpg] file:/tmp/xudo-repo stable main\n' \
    "$arch" >/etc/apt/sources.list.d/xudo-lane.list

apt-get update -qq -o Acquire::Languages=none -o APT::Update::Error-Mode=any
apt-get install -y -qq --no-install-recommends xudo >/dev/null
dpkg-query -W -f='${Status}\n' xudo | grep -qx 'install ok installed'
echo 'PASS: signed file:// repository installs xudo'

reset_indexes() {
    find /var/lib/apt/lists -type f -delete
    apt-get clean
}
expect_update_failure() {
    if apt-get update -qq -o Acquire::Languages=none -o APT::Update::Error-Mode=any; then
        echo "FAIL: apt accepted $1" >&2
        exit 1
    fi
    echo "PASS: apt refused $1"
}

repo_index="/tmp/xudo-repo/dists/stable/main/binary-$arch"
for name in Packages Packages.gz Packages.xz; do
    printf '\nTampered: yes\n' >>"$repo_index/$name"
done
reset_indexes
expect_update_failure 'tampered Packages indexes'

SOURCE_DATE_EPOCH="$epoch" /src/packaging/apt/build-repo.sh "/debs/$XUDO_DEB_NAME" --out /tmp/xudo-repo-inrelease
/src/packaging/apt/sign-repo.sh /tmp/xudo-repo-inrelease --key-id "$key_id"
sed -i 's|file:/tmp/xudo-repo stable|file:/tmp/xudo-repo-inrelease stable|' /etc/apt/sources.list.d/xudo-lane.list
printf '\nTampered\n' >>/tmp/xudo-repo-inrelease/dists/stable/InRelease
rm /tmp/xudo-repo-inrelease/dists/stable/Release.gpg
reset_indexes
expect_update_failure 'tampered InRelease'

SOURCE_DATE_EPOCH="$epoch" /src/packaging/apt/build-repo.sh "/debs/$XUDO_DEB_NAME" --out /tmp/xudo-repo-deb
/src/packaging/apt/sign-repo.sh /tmp/xudo-repo-deb --key-id "$key_id"
sed -i 's|file:/tmp/xudo-repo-inrelease stable|file:/tmp/xudo-repo-deb stable|' /etc/apt/sources.list.d/xudo-lane.list
apt-get update -qq -o Acquire::Languages=none -o APT::Update::Error-Mode=any
repo_deb=$(find "/tmp/xudo-repo-deb/pool/main/x/xudo/$arch" -name '*.deb' -print -quit)
printf 'tamper' >>"$repo_deb"
if apt-get install -y -qq --no-install-recommends --reinstall xudo >/dev/null 2>&1; then
    echo 'FAIL: apt accepted a tampered .deb' >&2
    exit 1
fi
echo 'PASS: apt refused a tampered .deb'

if /src/packaging/apt/sign-repo.sh /tmp/xudo-repo-deb >/dev/null 2>&1; then
    echo 'FAIL: signer accepted a missing --key-id' >&2
    exit 1
fi
if /src/packaging/apt/sign-repo.sh /tmp/xudo-repo-deb --key-id DEADBEEF >/dev/null 2>&1; then
    echo 'FAIL: signer accepted a key without a secret in the active keyring' >&2
    exit 1
fi
echo 'PASS: signer refuses a missing or unavailable secret key'
INNER
