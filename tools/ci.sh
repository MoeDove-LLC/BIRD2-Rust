#!/bin/sh
# Steps of continuous integration. Usage: tools/ci.sh [STEP...]
# Nothing is published. Rust namespace tests need `timeout` and
# `unshare -Urnm -p --mount-proc --kill-child` for users.
set -eu
cd "$(dirname "$0")/.."
unset BIRD_BLESS BIRD_RECORD
explicit=$#

build() { cargo build --workspace --all-targets --locked; }
lint() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
tests() {
    python3 -m unittest discover -s tests/perf
    python3 tests/interop/test_run.py
    python3 tests/mpls/test_traffic.py
    cargo test --workspace --locked --no-fail-fast
}
# cargo test succeeds even when the filter matches nothing.
miri_tests() {
    status=0
    output=$(cargo "+$MIRI_TOOLCHAIN" miri test --locked "$@") || status=$?
    printf '%s\n' "$output"
    if [ "$status" -ne 0 ]; then return "$status"; fi
    if ! printf '%s\n' "$output" | grep -Eq '^test result: ok\. [1-9][0-9]* passed;'; then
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
    kernels=$(tools/testkernel/run.sh)
    if [ -z "$kernels" ]; then
        echo "SKIPPED: there is no test kernel, tools/testkernel/build.sh builds them" >&2
        [ "$explicit" -eq 0 ] || return 1
        return 0
    fi
    cargo build -p bird --locked
    python3 tests/mpls/run.py --new "${CARGO_TARGET_DIR:-target}/debug/bird"
    # The same for tests in Rust. The user is root there, so they need no other user namespace.
    for k in $kernels; do
        runner="$PWD/tools/testkernel/run.sh $k env BIRD_TEST_UNSHARE=-nm"
        cargo test --config "target.'cfg(unix)'.runner = '$runner'" -p bird-proto-kernel --locked --test labels --test label_restarts
    done
}
# Comparison with a build of the base version, including known differences.
original() {
    tools/upstream.py fetch
    tools/original.py verify "$(sed -n 's/^base \([^ ]*\).*/\1/p' upstream/ledger.txt)" recorded interop repaired
}
# For a scheduled run: work list of new versions
news() { tools/upstream.py news; }

for step in ${*:-build lint tests upstream bird5 mpls}; do
    case $step in
    build | lint | tests | miri | upstream | bird5 | mpls | original | news) ;;
    *) echo "unknown step $step" >&2; exit 2 ;;
    esac
    echo "== $step" >&2
    $step
done
