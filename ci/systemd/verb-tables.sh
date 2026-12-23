#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --inside ]]; then
    image=${2:?image name required}
    tables=/tables.tsv

    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq systemd

    command -v setpriv >/dev/null
    command -v timeout >/dev/null
    command -v systemctl >/dev/null

    version_output=$(systemctl --version)
    version_line=${version_output%%$'\n'*}
    if [[ ! $version_line =~ ^systemd[[:space:]]+([0-9]+) ]]; then
        printf 'FAIL: could not read systemd version in %s: %s\n' "$image" "$version_line" >&2
        exit 1
    fi
    version=${BASH_REMATCH[1]}

    mapfile -t verbs < <(awk -F '\t' '$1 == "verb" { print $2 }' "$tables")
    mapfile -t flags < <(awk -F '\t' '$1 == "flag" { print $2 }' "$tables")
    if ((${#verbs[@]} == 0 || ${#flags[@]} == 0)); then
        printf 'FAIL: extracted verb or flag table is empty\n' >&2
        exit 1
    fi

    run_as_nobody() {
        local status=0 output
        output=$(timeout 5s setpriv --reuid=65534 --regid=65534 --clear-groups \
            env EDITOR=/bin/false SYSTEMD_EDITOR=/bin/false SYSTEMD_PAGER=cat \
            systemctl "$@" </dev/null 2>&1) || status=$?
        if ((status == 124 || status == 137)); then
            printf 'FAIL: systemctl timed out for %q in %s\n' "$*" "$image" >&2
            return 1
        fi
        printf '%s' "$output"
    }

    case $image in
        ubuntu:24.04)
            # sleep was added in systemd 256; Ubuntu 24.04 ships systemd 255.
            expected_unknown=(sleep)
            ;;
        debian:13|ubuntu:26.04)
            expected_unknown=()
            ;;
        *)
            printf 'FAIL: unexpected image %s\n' "$image" >&2
            exit 1
            ;;
    esac

    unknown_verbs=()
    for verb in "${verbs[@]}"; do
        output=$(run_as_nobody --no-pager "$verb")
        if [[ $output == *"Unknown command verb"* || $output == *"Unknown operation"* ]]; then
            unknown_verbs+=("$verb")
            if [[ ! " ${expected_unknown[*]} " == *" $verb "* ]]; then
                printf 'FAIL: %s systemd %s does not recognize table verb %s\n' \
                    "$image" "$version" "$verb" >&2
                exit 1
            fi
        fi
    done

    actual_unknown=$(printf '%s\n' "${unknown_verbs[@]}" | LC_ALL=C sort)
    expected_unknown_sorted=$(printf '%s\n' "${expected_unknown[@]}" | LC_ALL=C sort)
    if [[ $actual_unknown != "$expected_unknown_sorted" ]]; then
        printf 'FAIL: %s systemd %s unknown verbs differ from the documented allowance\n' \
            "$image" "$version" >&2
        printf '  expected: %s\n  actual: %s\n' \
            "${expected_unknown[*]:-(none)}" "${unknown_verbs[*]:-(none)}" >&2
        exit 1
    fi

    for flag in "${flags[@]}"; do
        output=$(run_as_nobody "$flag" --version)
        first_line=${output%%$'\n'*}
        if [[ ! $first_line =~ ^systemd[[:space:]]+$version([.]|[[:space:]]|$) ]]; then
            printf 'FAIL: %s systemd %s flag %s did not leave --version as the command\n' \
                "$image" "$version" "$flag" >&2
            printf '  output: %s\n' "$first_line" >&2
            exit 1
        fi
    done

    controls=(-p --property -n --lines -H -M --when)
    for flag in "${controls[@]}"; do
        output=$(run_as_nobody "$flag" --version)
        first_line=${output%%$'\n'*}
        if [[ $first_line =~ ^systemd[[:space:]]+$version([.]|[[:space:]]|$) ]]; then
            printf 'FAIL: control flag %s unexpectedly left --version as the command\n' "$flag" >&2
            exit 1
        fi
    done

    printf 'PASS: %s systemd %s; %d table verbs checked (%d documented unknown); %d no-value flags and %d value-taking controls checked\n' \
        "$image" "$version" "${#verbs[@]}" "${#unknown_verbs[@]}" \
        "${#flags[@]}" "${#controls[@]}"
    exit 0
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
script=$script_dir/$(basename -- "${BASH_SOURCE[0]}")
repo_root=$(cd -- "$script_dir/../.." && pwd)
deny_source=$repo_root/crates/xudo-policy/src/deny.rs
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

extract_table() {
    local name=$1
    awk -v table="$name" '
        index($0, "const " table ":") == 1 { inside = 1; next }
        inside && /^\];/ { exit }
        inside {
            while (match($0, /b"[^"]+"/)) {
                print substr($0, RSTART + 2, RLENGTH - 3)
                $0 = substr($0, RSTART + RLENGTH)
            }
        }
    ' "$deny_source"
}

mapfile -t verbs < <(extract_table NON_READ_ONLY_VERBS)
mapfile -t flags < <(extract_table NO_VALUE_FLAGS)
if ((${#verbs[@]} == 0 || ${#flags[@]} == 0)); then
    printf 'FAIL: could not extract NON_READ_ONLY_VERBS and NO_VALUE_FLAGS from %s\n' \
        "$deny_source" >&2
    exit 1
fi

tables=$scratch/tables.tsv
printf 'verb\t%s\n' "${verbs[@]}" >"$tables"
printf 'flag\t%s\n' "${flags[@]}" >>"$tables"

images=(debian:13 ubuntu:24.04 ubuntu:26.04)
for image in "${images[@]}"; do
    printf '== %s ==\n' "$image"
    docker run --rm \
        --cap-drop ALL \
        --cap-add SETUID \
        --cap-add SETGID \
        --cap-add CHOWN \
        --cap-add DAC_OVERRIDE \
        --cap-add FOWNER \
        -v "$script:/check.sh:ro" \
        -v "$tables:/tables.tsv:ro" \
        "$image" bash /check.sh --inside "$image"
done
