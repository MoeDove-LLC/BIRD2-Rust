#!/bin/sh
# Steps of continuous integration. Usage: tools/ci.sh [STEP...]
# Nothing is published. Tests with namespaces need `unshare -Urnm` for users.
set -eu
cd "$(dirname "$0")/.."

build() { cargo build --workspace --all-targets --locked; }
lint() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
tests() { cargo test --workspace --locked --no-fail-fast; }
# cargo test succeeds even when it runs nothing, so its output has to show passed tests.
passed() { printf '%s\n' "$1" | grep -Eq '^test result: ok\. [1-9][0-9]* passed;'; }
miri_tests() {
    status=0
    output=$(cargo "+$MIRI_TOOLCHAIN" miri test --locked "$@") || status=$?
    printf '%s\n' "$output"
    if [ "$status" -ne 0 ]; then return "$status"; fi
    if ! passed "$output"; then
        echo "No passing Miri tests for $*" >&2
        return 1
    fi
}
miri() {
    : "${MIRI_TOOLCHAIN:=nightly-2026-12-26}"
    cargo "+$MIRI_TOOLCHAIN" miri setup
    miri_tests -p bird-lib --lib -- list::
    miri_tests -p bird-lib --test list_capacity
}
# The original: correspondence, ledger, tests of the tools
upstream() {
    tools/upstream.py fetch
    tools/upstream.py check
    tools/upstream.py ledger --check
    python3 tools/test_upstream.py
}
# Changes of this branch against main, and neighbors for tests of its new protocols
bird5() {
    tools/bird5.py check
    python3 tools/test_bird5.py
    python3 tests/interop/test_speakers.py
}
# Forwarding of labelled packets. The kernel of this computer does not matter, but others are needed.
mpls() {
    if [ -z "$(tools/testkernel/run.sh)" ]; then
        echo "SKIPPED: there is no test kernel, tools/testkernel/build.sh builds them" >&2
        return
    fi
    cargo build -p bird --locked
    python3 tests/mpls/run.py --new "${CARGO_TARGET_DIR:-target}/debug/bird"
    # The same for tests in Rust. The user is root there, so they need no other user namespace.
    for k in $(tools/testkernel/run.sh); do
        runner="$PWD/tools/testkernel/run.sh $k env BIRD_TEST_UNSHARE=-nm"
        cargo test --config "target.'cfg(unix)'.runner = '$runner'" -p bird-proto-kernel --locked --test labels --test label_restarts
    done
}
# Comparison with a build of the base version; needs the tools to build it. The step
# `repaired` is for upgrades: some defects of the original do not show every time.
original() {
    tools/upstream.py fetch
    tools/original.py verify "$(sed -n 's/^base \([^ ]*\).*/\1/p' upstream/ledger.txt)" recorded interop
}
# The package for Nix, with the compiler of flake.lock. Its tests run in the sandbox of Nix.
flake() {
    set -- --extra-experimental-features 'nix-command flakes'
    nix "$@" build --print-build-logs --no-link
    log=$(nix "$@" log)
    # Tests without a namespace only say so, and succeed.
    if ! passed "$log" || printf '%s\n' "$log" | grep SKIPPED; then
        echo "Tests did not run in the sandbox of Nix" >&2
        return 1
    fi
}
# For a scheduled run: work list of new versions
news() { tools/upstream.py news; }

for step in ${*:-build lint tests upstream bird5 mpls}; do
    case $step in
    build | lint | tests | miri | upstream | bird5 | mpls | original | flake | news) ;;
    *) echo "unknown step $step" >&2; exit 2 ;;
    esac
    echo "== $step" >&2
    $step
done
