#!/usr/bin/env bash
# Per-crate size report for the shipped binaries: `just size`.
#
#   ci/size/report.sh <musl triple>
#
# Builds the release binaries unstripped into target/size (the shipped build
# strips symbols, which leaves nothing to count) and prints, per binary, the
# bytes of code each crate contributes. A guide for where to cut, not a gate:
# the gate is ci/size/check.sh on the .deb.
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <musl triple>" >&2; exit 2; }
triple=$1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v nm >/dev/null || { echo "FAIL: nm (binutils) is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "FAIL: python3 is required" >&2; exit 1; }

export CARGO_TARGET_DIR="$root/target/size"
export CARGO_PROFILE_RELEASE_STRIP=none
cargo build --locked --release --target "$triple" \
    -p xudo-bin -p xudod-bin -p xudo-gate-bin -p xudo-session-bin -p ido-bin
for binary in xudo xudod xudo-gate xudo-session ido; do
    python3 -I "$here/bloat.py" "$CARGO_TARGET_DIR/$triple/release/$binary"
done
