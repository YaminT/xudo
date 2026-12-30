# xudo development gate.
#
# `just verify` is the pre-commit gate and is byte-for-byte what CI runs. If it
# passes locally and fails in CI, that is a bug in this file, not in CI.

set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

# Coverage floor. 100 unless a written waiver exists on the item: a
# coverage(off) attribute plus a comment naming a concrete reason.
cov_lines := "100"
cov_regions := "100"
cov_functions := "100"

# The most `systemd-analyze security` may score any service under packaging/,
# where 0.0 is nothing left open and 10.0 is everything. The broker's service
# scores 1.1; the ceiling leaves 0.1 for systemd re-weighting a check, and sits
# below what dropping any one of its network, namespace, capability, or
# system-call restrictions costs. Like the coverage floor, it is changed only by
# a reviewed change that says why: fix the unit, or argue that the exposure is
# the price of what the service must do. The lane's self-test drops
# `PrivateNetwork=` from a control that scores 1.1 and requires the 1.5 that
# results to be refused, so a ceiling of 1.5 or more fails the self-test until
# the self-test is changed on purpose (ci/units/check.sh).
unit_exposure_max := "1.2"

default: verify

# The full gate. Run before every commit.
verify: fmt-check toml-check lint test doc-test coverage-clean coverage supply-chain gtfobins
    @echo "gate: all checks passed"

# --- formatting -------------------------------------------------------------

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

# TOML formatting. Scoped by .taplo.toml, which excludes target/ — generated
# test fixtures there include a deliberately non-UTF-8 file and a directory
# named `10-a.toml`, both of which exist to prove the rule loader refuses them.
toml-check:
    taplo fmt --check

# --- linting ----------------------------------------------------------------

# Zero warnings. The disallowed-methods list in clippy.toml is a list of
# documented root-exploit vectors, not a style opinion.
lint:
    cargo clippy --all-targets --all-features -- -D warnings

# Type-check the Linux targets from a macOS host, so a Linux-only mistake is
# caught before it reaches CI.
check-linux:
    cargo check --workspace --target x86_64-unknown-linux-gnu
    cargo check --workspace --target aarch64-unknown-linux-gnu

# --- tests ------------------------------------------------------------------

test:
    cargo test -p xudod -p xudo-gate
    cargo test --workspace --all-features
    just no-ignored-passes

doc-test:
    cargo test --doc --workspace

# An adversarial test that is #[ignore]d and passes means the attack it encodes
# now works. That must fail the build, not sit quietly in the output.
no-ignored-passes:
    #!/usr/bin/env bash
    set -euo pipefail
    out=$(cargo test --workspace -- --ignored 2>&1 || true)
    if grep -qE '^test .* \.\.\. ok$' <<<"$out"; then
        echo "FAIL: an #[ignore]d test passed — the attack it encodes may now work:" >&2
        grep -E '^test .* \.\.\. ok$' <<<"$out" >&2
        exit 1
    fi
    echo "no-ignored-passes: clean"

# --- coverage ---------------------------------------------------------------

# Four packages and one file are excluded, and every exclusion is load-bearing
# rather than convenient:
#
#   exec/host.rs is the only file that starts a child process. Its failure paths
#               need the kernel to fail a `fork` or a pipe read on a descriptor
#               we own, which a test cannot arrange. Every decision built on a
#               probe result sits behind the `Runner` trait and is fully covered
#               against a fake, so what is excluded is process plumbing only.
#   xudo-bin    is the five-line entry point. Its own `tests/binary.rs` asserts
#               its exit statuses through a real process — 0, 17, and 19 — which
#               is the only place that behaviour exists. It is a correctness gate
#               (`just test` runs it), not a coverage source. Excluding one tiny
#               package is honest; a line-level waiver inside a shared file is
#               not.
#   xudo-gate-bin is the same shape for the root executor: `main` collects argv,
#               hands `xudo_gate::run` the real host, writes the one line it
#               returns, and exits with its status. Its `tests/binary.rs` runs
#               the real binary under each name a hardlink could give it, with
#               closed and leaked descriptors and a hostile argv, and asserts
#               the status and the line. The whole sequence, every refusal in
#               it, and every fake it runs against are in the `xudo-gate` and
#               `xudo-sys` libraries, at 100% like everything else.
#   ido-bin     is the same shape for `ido`, plus the raw terminal: reading the
#               environment once, termios raw mode, and the alternate screen.
#               None of that can run without a real terminal, so its
#               `tests/willyoumarryme.rs` drives it through real processes and a
#               real pseudo-terminal instead. The picker's logic is not here; it
#               is in the `ido` library, at 100% like everything else.
#   xudod-bin   is the same shape for the root broker: it borrows descriptor 0
#               from standard input, where systemd puts the accepted connection,
#               hands it and standard error to `xudod::run`, and exits with what
#               that returns. With `unit-record record|void <label>` it is the
#               record helper an enrolled service's unit runs as root: it hands
#               `xudod::unit_record::run` the real host, writes the one line it
#               returns, and exits with its status. `xudod::command` reads argv.
#               Its `tests/broker.rs` runs the real binary with a real socket, a
#               file, and nothing at all on descriptor 0; `tests/unit_record.rs`
#               runs the helper and every other argv (a caller that is not root
#               and not pid 1's child, a hostile argv, a hostile environment, a
#               connection that must not be served). Every decision is in the
#               `xudod` library, at 100%.
#
# Everything else is 100% with no waivers. Do not add another exclusion without
# writing down why here.
coverage:
    cargo llvm-cov --workspace --exclude xudo-bin --exclude xudo-gate-bin --exclude ido-bin --exclude xudod-bin --all-features \
        --show-missing-lines \
        --ignore-filename-regex 'crates/xudo-sys/src/exec/host\.rs$' \
        --fail-under-lines {{cov_lines}} \
        --fail-under-regions {{cov_regions}} \
        --fail-under-functions {{cov_functions}}

# Human-readable report, for finding the gap rather than gating on it.
# Coverage data is cached per target dir and goes stale across a refactor,
# which reads as a sudden unexplained drop. Purge first, always.
coverage-clean:
    rm -rf target/llvm-cov target/llvm-cov-target

coverage-report: coverage-clean
    cargo llvm-cov --workspace --exclude xudo-bin --exclude xudo-gate-bin --exclude ido-bin --exclude xudod-bin --all-features --ignore-filename-regex 'crates/xudo-sys/src/exec/host\.rs$' --html
    @echo "open target/llvm-cov/html/index.html"

coverage-lcov: coverage-clean
    cargo llvm-cov --workspace --exclude xudo-bin --exclude xudo-gate-bin --exclude ido-bin --exclude xudod-bin --all-features --lcov --output-path lcov.info

# --- undefined behaviour ----------------------------------------------------

# Scoped to `--lib` deliberately. The pure engine is what miri is for, and its
# unit tests cover it completely; the proptest integration test cannot run under
# miri because the harness calls `getcwd` for failure persistence and miri's
# isolation blocks it. Disabling isolation to get it running would weaken the
# check rather than widen it.
miri:
    cargo +nightly miri test -p xudo-policy --lib

# --- fuzzing ----------------------------------------------------------------

# Smoke run for CI. Nightly runs these for hours instead of seconds.
fuzz-smoke: (fuzz "60")

# `--target` is the host triple, stated explicitly. cargo-fuzz otherwise
# defaults to the triple it was itself compiled for, and the prebuilt CI
# binary is static musl — a target AddressSanitizer refuses outright.
fuzz seconds:
    #!/usr/bin/env bash
    set -euo pipefail
    host=$(rustc +nightly -vV | sed -n 's/^host: //p')
    for target in $(cargo +nightly fuzz list); do
        echo "fuzzing $target"
        # Committed seeds (`fuzz/seeds/<target>`) ride along with the untracked
        # corpus, so a grammar the corpus has not met yet is still exercised.
        seeds=()
        if [ -d "fuzz/seeds/$target" ]; then
            mkdir -p "fuzz/corpus/$target"
            seeds=("fuzz/corpus/$target" "fuzz/seeds/$target")
        fi
        cargo +nightly fuzz run --target "$host" "$target" ${seeds[@]+"${seeds[@]}"} -- -max_total_time={{seconds}}
    done

# --- supply chain -----------------------------------------------------------

# `cargo audit` alone exits 0 on unmaintained crates; the informational
# categories do not fail a plain run, so warnings are denied explicitly.
supply-chain:
    cargo deny check
    cargo audit --deny warnings
    # Offline: --frozen reads the pinned imports.lock instead of fetching the
    # imported audit sets. Refresh with `cargo vet regenerate imports`.
    cargo vet --locked --frozen

# --- GTFOBins gate ----------------------------------------------------------

# Every executable an action allowlists is checked against the vendored
# GTFOBins list. A hit fails the build: the binary can be turned into a shell,
# so allowlisting it defeats the whole design.
gtfobins:
    #!/usr/bin/env bash
    set -euo pipefail
    list="ci/gtfobins.txt"
    waivers="ci/gtfobins-waivers.txt"
    for f in "$list" "$waivers"; do
        if [[ ! -f "$f" ]]; then
            echo "FAIL: $f is missing; the GTFOBins gate cannot run" >&2
            exit 1
        fi
    done

    # Every executable any shipped rule allowlists. A while-read loop rather
    # than `mapfile`, because macOS ships bash 3.2 and a developer gate that
    # only runs on the CI image is a gate nobody runs.
    exes=()
    while IFS= read -r found; do
        [[ -n "$found" ]] && exes+=("$found")
    done < <(grep -rhoE 'exe[[:space:]]*=[[:space:]]*"[^"]+"' rules/ \
        | sed -E 's/.*"([^"]+)".*/\1/' | sort -u)
    if (( ${#exes[@]} == 0 )); then
        echo "FAIL: no allowlisted executables found under rules/ — is the gate looking in the right place?" >&2
        exit 1
    fi

    fail=0
    for exe in "${exes[@]}"; do
        base="${exe##*/}"
        grep -qxF "$base" "$list" || continue

        # Listed by GTFOBins. A waiver must exist, name the technique, and
        # explain why the rule makes it unreachable.
        line=$(grep -F "${exe}|" "$waivers" || true)
        if [[ -z "$line" ]]; then
            echo "FAIL: rule allowlists '$exe', which GTFOBins lists as shell-capable, and no waiver explains why that is safe." >&2
            echo "      Add an entry to $waivers, or narrow the rule until the binary is not needed." >&2
            fail=1
            continue
        fi
        technique=$(cut -d'|' -f2 <<<"$line")
        rationale=$(cut -d'|' -f3- <<<"$line")
        if (( ${#technique} < 20 )) || (( ${#rationale} < 80 )); then
            echo "FAIL: the waiver for '$exe' does not actually argue the case (technique ${#technique} chars, rationale ${#rationale} chars)." >&2
            fail=1
        fi
    done

    # A waiver for a binary no rule allowlists is stale and must not accumulate.
    while IFS='|' read -r exe _rest; do
        [[ -z "$exe" || "$exe" == \#* ]] && continue
        if ! printf '%s\n' "${exes[@]}" | grep -qxF "$exe"; then
            echo "FAIL: stale waiver for '$exe' — no rule allowlists it any more. Remove it." >&2
            fail=1
        fi
    done < "$waivers"

    if (( fail )); then exit 1; fi
    echo "gtfobins: every allowlisted shell-capable binary has a reviewed waiver"

# --- linux -----------------------------------------------------------------

# The workspace's tests on a real Linux kernel, through Docker, as a non-root
# user, on a copy of the checkout rather than the bind mount. Run it before
# committing anything that touches a syscall: `cargo check --target` proves
# only that Linux code compiles. Arguments go to `cargo test`, e.g.
# `just linux-test -p xudo-sys`.
linux-test *args:
    ci/linux-test.sh {{args}}

# The mirror of `linux-test`: the tests that must run as uid 0 (every
# `tests/root_*.rs`, behind the `root-tests` feature), as real root in a
# throwaway container, on a copy of the checkout, and nothing else. The rest of
# the suite assumes an unprivileged user and is not run as root. Shares
# `linux-test`'s lock and cache volumes. Needs Docker. Arguments go to
# `cargo test`. Blocking in CI (the `root-tests` job) and part of `ci`.
root-test *args:
    ci/root-test.sh {{args}}

# --- systemd units ----------------------------------------------------------

# Every unit file under packaging/, by systemd's own tools in a Debian trixie
# container: `systemd-analyze verify` must say nothing, and `systemd-analyze
# security --offline` must score each service no worse than `unit_exposure_max`.
# The lane first shows it can fail, against a control unit it damages one way at
# a time. Skips, and says so, while packaging/ holds no unit. Needs Docker and
# the network. ci/units/check.sh says what each check is for.
units:
    ci/units/run.sh {{unit_exposure_max}}

# The two compiled-in systemctl tables, probed against systemd 255/257/259 as
# nobody in throwaway containers. Needs Docker and network; outside `verify`.
verb-tables:
    shellcheck ci/systemd/verb-tables.sh
    ci/systemd/verb-tables.sh

# --- differential compliance ------------------------------------------------

# Pinned in the workflows too; crates/xudo-tests/tests/sbom_lane.rs holds them equal.
auditable_version := "0.7.7"

# The static Linux binary the matrix drives: musl, for whichever architecture
# Docker on this host runs natively. Linked with rustc's bundled rust-lld (see
# .cargo/config.toml) so the same build works from a Mac and from the runner.
musl_triple := if arch() == "aarch64" { "aarch64-unknown-linux-musl" } else { "x86_64-unknown-linux-musl" }

# The shipped ruleset, driven inside real distributions against the real sudo,
# sudo-rs (the version Ubuntu 24.04 ships and the one 26.04 does), OpenDoas,
# and a container with no escalator at all. Every backend's detection and
# probed capabilities are pinned, its own parser is asked to accept the snippet
# xudo would write, every verdict must be identical in every row, and with the
# real broker and gate installed, `xudo exec` must do the same thing through
# each backend. Needs Docker. ci/differential/run.sh says what is compared.
differential:
    cargo build -p xudo-bin -p xudod-bin -p xudo-gate-bin --release --target {{musl_triple}}
    ci/differential/run.sh target/{{musl_triple}}/release/xudo

# --- install, for real, as root ----------------------------------------------

# `xudo install` and `xudo install --uninstall` run as real root inside
# containers this starts and discards, against real sudo, sudo-rs, and OpenDoas:
# the file lands 0440/0400 root:root, validated by the backend's own parser;
# an operator's file is never replaced or removed; a rejected candidate leaves
# the old state alone; uninstall removes exactly what install wrote. Not in
# `linux-test`, which is non-root on purpose. Needs Docker. It does not prove
# the rule is in effect through `xudo install` itself: that is the functional
# probe, which needs a request only the front-end's broker client can mint
# (plan item C1, `xudo exec`), so a finished install reports NOT VERIFIED. The
# uid-0 proof that the installed rule reaches the gate is in the root lane
# (`xudo-gate-bin/tests/root_probe.rs`). The gate is built too: `--agent-path`
# runs the real `-nopass` helper through sudo and writes nothing unless it refuses.
install-root:
    cargo build -p xudo-bin -p xudo-gate-bin --release --target {{musl_triple}}
    ci/install/run.sh target/{{musl_triple}}/release/xudo

# --- SBOM --------------------------------------------------------------------

# Writes the CycloneDX SBOM of the four shipped binaries: ci/sbom/generate.sh.
sbom out='target/sbom/xudo.cdx.json':
    ci/sbom/generate.sh {{quote(out)}}

# Builds the four binaries with `cargo auditable`, then checks that each embeds
# a non-empty dependency list and that the SBOM lists every crate in it and in
# `cargo tree`, per binary and in both directions, then proves the check fails
# on a binary with no audit data and on an SBOM missing a crate. Reads the
# binaries inside the .deb. Needs the crates already fetched.
sbom-check: deb
    ci/sbom/check.sh {{musl_triple}}

# --- the beta .deb -----------------------------------------------------------

# Builds target/deb/xudo_<version>_<arch>.deb from the static musl binaries,
# for the architecture Docker on this host runs. No cargo-deb: the layout and
# the maintainer scripts are in packaging/deb/.
#
# This one recipe builds the package the release signs and the one
# `just repro` compares, so the settings that make it byte-reproducible live
# here and nowhere else. RUSTFLAGS is set outright, never appended to the
# caller's, so CI's `-D warnings` and the release's empty value cannot change
# the shipped bytes (warnings stay denied in the lint lanes). `cargo auditable`
# embeds each binary's dependency list (from Cargo.lock, no timestamps, so
# the bytes stay reproducible); `just sbom-check` reads it back. A rebuilder needs
# the pinned toolchain and cargo-auditable {{auditable_version}} (the recipe fails without it, or on a `cargo install`ed other version);
# any path, locale, time zone and CARGO_HOME will do.
deb:
    #!/usr/bin/env bash
    set -euo pipefail
    # cargo-auditable has no --version flag. `cargo install --list` knows it when
    # it came from `cargo install`; a prebuilt binary (CI) is pinned by the workflows.
    command -v cargo-auditable >/dev/null \
        || { echo "need cargo-auditable {{auditable_version}}: cargo install --locked cargo-auditable@{{auditable_version}}" >&2; exit 1; }
    installed=$(cargo install --list | sed -n 's/^cargo-auditable v\([^ :]*\).*/\1/p')
    if [[ -n $installed && $installed != {{auditable_version}} ]]; then
        echo "need cargo-auditable {{auditable_version}}, found $installed" >&2; exit 1
    fi
    echo "cargo-auditable: ${installed:-version not recorded (prebuilt)}, pinned {{auditable_version}}"
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
    export LC_ALL=C TZ=UTC CARGO_INCREMENTAL=0
    export RUSTFLAGS="--remap-path-prefix={{justfile_directory()}}=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc"
    cargo auditable build -p xudo-bin -p xudod-bin -p xudo-gate-bin -p ido-bin --release --locked --target {{musl_triple}}
    packaging/deb/build.sh {{musl_triple}}

# Install, upgrade, remove, and purge the .deb in Ubuntu 24.04, Ubuntu 26.04
# and Debian 13 containers, and lint it. Needs Docker. ci/deb/run.sh has the rows.
deb-test: deb
    ci/deb/run.sh {{musl_triple}}

# Exercise signed apt repository construction and install only in Debian 13.
# The repository and its throwaway signing key exist only inside this lane.
apt-repo-test: deb
    ci/apt-repo/run.sh

# Per-crate code size of the shipped binaries (an unstripped build in target/size),
# to see where a size budget (packaging/deb/size-budget) is spent. A report, not a gate.
size:
    ci/size/report.sh {{musl_triple}}

# The upgrade users really do: the PUBLISHED v0.1.0-beta.2 .deb, its SHA256SUMS
# entry and its cosign bundle verified with the README's identity, installed in
# Debian 13, Ubuntu 24.04 and 26.04 under systemd, used by a group member, then
# upgraded to the .deb built here: the rule, the units, `xudo exec`, `xudo
# doctor` and the audit chain across both versions are asserted, then remove
# and purge. Needs Docker AND the network (GitHub releases), so it is not in
# `verify`; it fails, never skips, when the release cannot be fetched.
upgrade-from-published: deb
    ci/deb/upgrade-published.sh --new-deb "$(ls target/deb/xudo_*.deb)" --expect-upgrade-msg 'passwordless agent path is off'

# The locally changed installer verifies the real published beta.2 with cosign
# and installs it in Debian 13 and Ubuntu 26.04, then proves Ubuntu 24.04's
# missing-cosign refusal. Shell fixtures cover tampering and ordering first.
# Needs Docker and network; intentionally outside `verify`.
install-script-test:
    shellcheck packaging/install/xudo-install.sh ci/install-script/test.sh ci/install-script/published.sh
    ci/install-script/test.sh
    ci/install-script/published.sh

# The same package with systemd as PID 1: the socket really starts, the
# postinst probe runs, a group member types a password on a pty, the audit
# trail is checked, and remove stops the socket. Needs Docker.
# Includes QUICKSTART.md as an executable row (ci/systemd/quickstart.sh).
# ci/systemd/run.sh says how the container is booted and what is asserted.
systemd-test: deb
    CARGO_TARGET_DIR=target/systemd-short-ttl cargo build -p xudo-bin -p xudod-bin -p xudo-gate-bin -p ido-bin --release --locked --features xudod/lane-short-ttl --target {{musl_triple}}
    XUDO_BUILD_BIN_DIR=target/systemd-short-ttl/{{musl_triple}}/release packaging/deb/build.sh {{musl_triple}} target/systemd-short-ttl/deb
    ci/systemd/run.sh {{musl_triple}}

# Two builds of HEAD with `just deb`, from different paths and CARGO_HOMEs,
# byte-compared (.deb and the four binaries). ci/repro/run.sh has the details.
# An optional file receives the .deb sha256.
repro sha_out='':
    ci/repro/run.sh {{musl_triple}} {{quote(sha_out)}}

# Trace selected shipped release-musl binaries and check their normal dependency graph.
telemetry:
    ci/telemetry/run.sh {{musl_triple}}

# --- developer setup --------------------------------------------------------

# Point git at the tracked hooks directory, so the gate runs before every
# commit. Tracked in-repo rather than copied into .git/hooks, so an update to
# the hook reaches everyone.
install-hooks:
    git config core.hooksPath .githooks
    @echo "hooks: core.hooksPath -> .githooks"

# One-time setup for a new checkout.
setup: install-hooks
    rustup show active-toolchain || rustup toolchain install
    @echo "setup: run 'just verify' to confirm the gate is green"

# --- convenience ------------------------------------------------------------

# What CI runs on a pull request, including the slow lanes. `root-test` and
# `install-root` joined it when the install executor landed and the root lane
# stopped being non-blocking (2026-10-22). Every `just <lane>`
# a job in .github/workflows/ci.yml runs is here or in `verify`, except the two
# fuzz recipes, which need nightly; `crates/xudo-tests/tests/ci_lanes.rs` fails
# the build when one is missing.
ci: verify check-linux miri units verb-tables differential root-test install-root deb-test apt-repo-test sbom-check systemd-test upgrade-from-published install-script-test telemetry repro

clean:
    cargo clean
    rm -f lcov.info
