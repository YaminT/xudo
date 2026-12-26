#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
script=$root/packaging/install/xudo-install.sh
command -v docker >/dev/null 2>&1 || { echo 'install-script-test: docker is required' >&2; exit 1; }
# Reuse the published beta.2 lane's pinned cosign binary, identity and checksum
# verification before asking any container to install those same real assets.
"$root/ci/deb/upgrade-published.sh" --dry-run --tag v0.1.0-beta.2
for image in debian:13 ubuntu:26.04; do
    echo "== verified install script in $image"
    docker run --rm -v "$script:/opt/xudo-install.sh:ro" "$image" bash -eux -c '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq ca-certificates curl sudo cosign
        bash /opt/xudo-install.sh --tag v0.1.0-beta.2
        dpkg-query -s xudo | grep -Fx "Status: install ok installed"
        if grep -Eq "^[[:space:]]*[^#].*NOPASSWD" /etc/sudoers.d/xudo; then
            echo "active NOPASSWD rule found in the installed human rule" >&2
            exit 1
        fi
    '
done

echo '== missing-cosign refusal in ubuntu:24.04'
docker run --rm -v "$script:/opt/xudo-install.sh:ro" ubuntu:24.04 bash -eu -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl sudo
    if command -v cosign >/dev/null 2>&1; then echo "unexpected cosign in Ubuntu 24.04 image" >&2; exit 1; fi
    if bash /opt/xudo-install.sh --tag v0.1.0-beta.2 >/tmp/install.out 2>&1; then
        echo "installer succeeded without cosign" >&2; exit 1
    fi
    grep -q "verify cosign itself first" /tmp/install.out
    test ! -e /etc/sudoers.d/xudo
    cat /tmp/install.out
'
