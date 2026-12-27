#!/usr/bin/env bash
# Build a signed-ready, flat Debian repository from one or more xudo .debs.
# No key is read or created here. Signing happens separately at publish time.
set -euo pipefail
export LC_ALL=C
umask 022

usage() {
    echo "usage: $0 <deb>... --out DIR" >&2
    exit 2
}

deb_paths=()
out=
while (($#)); do
    if [[ $1 == --out ]]; then
        (($# >= 2)) || usage
        out=$2
        shift 2
        (($# == 0)) || usage
        break
    fi
    deb_paths+=("$1")
    shift
done
[[ ${#deb_paths[@]} -gt 0 && -n $out ]] || usage

for tool in apt-ftparchive dpkg-deb gzip sha256sum xz date; do
    command -v "$tool" >/dev/null || { echo "FAIL: $tool is required" >&2; exit 1; }
done
[[ ${SOURCE_DATE_EPOCH:-} =~ ^[0-9]+$ ]] || {
    echo "FAIL: SOURCE_DATE_EPOCH must be set to an unsigned integer" >&2
    exit 1
}
epoch=$SOURCE_DATE_EPOCH
date_text=$(date -u -d "@$epoch" '+%a, %d %b %Y %H:%M:%S +0000')
valid_until=$(date -u -d "@$((epoch + 1209600))" '+%a, %d %b %Y %H:%M:%S +0000')

parent=$(dirname "$out")
base=$(basename "$out")
[[ $base != . && $base != / ]] || { echo "FAIL: invalid output directory" >&2; exit 1; }
mkdir -p "$parent"
parent=$(cd "$parent" && pwd)
out="$parent/$base"
[[ ! -e $out ]] || { echo "FAIL: output path already exists: $out" >&2; exit 1; }
stage=$(mktemp -d "$parent/.${base}.tmp.XXXXXX")
cleanup() { [[ -z ${stage:-} ]] || rm -rf "$stage"; }
trap cleanup EXIT

declare -A seen_arch=()
for deb in "${deb_paths[@]}"; do
    [[ -f $deb ]] || { echo "FAIL: .deb not found: $deb" >&2; exit 1; }
    package=$(dpkg-deb -f "$deb" Package)
    arch=$(dpkg-deb -f "$deb" Architecture)
    [[ $package == xudo ]] || { echo "FAIL: expected xudo package, found $package: $deb" >&2; exit 1; }
    [[ $arch == amd64 || $arch == arm64 ]] || { echo "FAIL: unsupported package architecture: $arch" >&2; exit 1; }
    [[ -z ${seen_arch[$arch]:-} ]] || { echo "FAIL: duplicate xudo package for $arch" >&2; exit 1; }
    seen_arch[$arch]=1
    install -d "$stage/pool/main/x/xudo/$arch"
    install -m 0644 "$deb" "$stage/pool/main/x/xudo/$arch/$(basename "$deb")"
done

architectures=$(printf '%s\n' "${!seen_arch[@]}" | sort | tr '\n' ' ' | sed 's/ $//')
for arch in $architectures; do
    index_dir="$stage/dists/stable/main/binary-$arch"
    install -d "$index_dir"
    (cd "$stage" && apt-ftparchive packages "pool/main/x/xudo/$arch") >"$index_dir/Packages"
    gzip -n -9 <"$index_dir/Packages" >"$index_dir/Packages.gz"
    xz --threads=1 --check=crc64 -9e <"$index_dir/Packages" >"$index_dir/Packages.xz"
done

release="$stage/dists/stable/Release"
{
    printf 'Origin: xudo\nLabel: xudo\nSuite: stable\nCodename: stable\n'
    printf 'Date: %s\nValid-Until: %s\n' "$date_text" "$valid_until"
    printf 'Architectures: %s\nComponents: main\nSHA256:\n' "$architectures"
    for arch in $architectures; do
        for name in Packages Packages.gz Packages.xz; do
            file="main/binary-$arch/$name"
            path="$stage/dists/stable/$file"
            digest=$(sha256sum "$path" | cut -d' ' -f1)
            size=$(wc -c <"$path" | tr -d ' ')
            printf ' %s %s %s\n' "$digest" "$size" "$file"
        done
    done
} >"$release"

chmod 0755 "$stage"
mv "$stage" "$out"
stage=
trap - EXIT
echo "$out"
