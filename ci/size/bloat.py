#!/usr/bin/env python3
"""Sums the .text symbol sizes of an unstripped binary per crate.

    ci/size/bloat.py <binary> [rows]

Reads `nm --size-sort -S -C`; the crate is the first path segment of the
demangled symbol, with `[C/musl]` for symbols that have none. A report for a
human, never a gate: names are a heuristic.
"""
import collections
import re
import subprocess
import sys


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = argv[1]
    rows = int(argv[2]) if len(argv) > 2 else 18
    out = subprocess.run(
        ["nm", "--size-sort", "-S", "-C", path], capture_output=True, text=True, check=True
    ).stdout
    per_crate = collections.Counter()
    total = 0
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4 or parts[2] not in "tTWw":
            continue
        size = int(parts[1], 16)
        name = re.sub(r"^(<|&|\*const |\*mut |dyn |core::ptr::drop_in_place<)+", "", parts[3])
        match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)::", name)
        crate = match.group(1) if match else ("[C/musl]" if "::" not in name else "[other]")
        per_crate[crate] += size
        total += size
    print(f"{path.rsplit('/', 1)[-1]}: text symbols {total} bytes")
    for crate, size in per_crate.most_common(rows):
        print(f"  {crate:22} {size:9} {100 * size / max(total, 1):5.1f}%")
    return 0


sys.exit(main(sys.argv))
