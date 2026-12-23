#!/usr/bin/env bash
# Fails when a built .deb is larger than its size budget.
#
#   ci/size/check.sh [--final] <deb> <arch> [budget file]
#
# The budget file (packaging/deb/size-budget) has one line per architecture:
#
#   <arch> <ceiling> <ratchet>
#
# The ceiling is the end state the owner set; the ratchet is the size the last
# step reached, plus a margin. Day to day the limit is the ratchet, which only
# ever goes down: a step that shrinks the package lowers it in the data file,
# never in this script. With --final (the release gate) the limit is the LOWER
# of the two, so a release cannot ship over the ceiling, and a ratchet raised
# past the ceiling cannot loosen it.
set -euo pipefail

final=0
if [[ ${1:-} == --final ]]; then
    final=1
    shift
fi
if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "usage: $0 [--final] <deb> <arch> [budget file]" >&2
    exit 2
fi
deb=$1
arch=$2
here=$(cd "$(dirname "$0")" && pwd)
budget=${3:-$here/../../packaging/deb/size-budget}

[ -f "$deb" ] || { echo "FAIL: package_size ($deb is not a file)" >&2; exit 1; }
[ -f "$budget" ] || { echo "FAIL: package_size ($budget is not a file)" >&2; exit 1; }

limit=''
while read -r name ceiling ratchet extra; do
    case $name in '' | '#'*) continue ;; esac
    [ "$name" = "$arch" ] || continue
    case $ceiling$ratchet in
    '' | *[!0-9]*) echo "FAIL: package_size (bad budget line for $arch)" >&2; exit 1 ;;
    esac
    if [ -z "$ratchet" ] || [ -n "$extra" ]; then
        echo "FAIL: package_size (bad budget line for $arch)" >&2
        exit 1
    fi
    [ -z "$limit" ] || { echo "FAIL: package_size (two budget lines for $arch)" >&2; exit 1; }
    limit=$ratchet
    if [ "$final" -eq 1 ] && [ "$ceiling" -lt "$limit" ]; then limit=$ceiling; fi
    end_state=$ceiling
done <"$budget"
[ -n "$limit" ] || { echo "FAIL: package_size (no budget line for $arch in $budget)" >&2; exit 1; }

size=$(wc -c <"$deb" | tr -d ' ')
if [ "$size" -gt "$limit" ]; then
    echo "FAIL: package_size ($arch .deb is $size bytes, $((size - limit)) over the budget of $limit)" >&2
    exit 1
fi
echo "PASS: package_size ($arch .deb is $size bytes, budget $limit, end state $end_state)"
