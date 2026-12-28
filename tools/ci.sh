#!/bin/sh
# Steps of continuous integration. Usage: tools/ci.sh [STEP...]
# Nothing is published. Tests with namespaces need `unshare -Urn` for users.
set -eu
cd "$(dirname "$0")/.."

build() { cargo build --workspace --all-targets --locked; }
lint() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
tests() { cargo test --workspace --locked --no-fail-fast; }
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
# Comparison with a build of the base version; needs the tools to build it. The step
# `repaired` is for upgrades: some defects of the original do not show every time.
original() {
    tools/upstream.py fetch
    tools/original.py verify "$(sed -n 's/^base \([^ ]*\).*/\1/p' upstream/ledger.txt)" recorded interop
}
# For a scheduled run: work list of new versions
news() { tools/upstream.py news; }

for step in ${*:-build lint tests upstream}; do
    case $step in
    build | lint | tests | miri | upstream | original | news) ;;
    *) echo "unknown step $step" >&2; exit 2 ;;
    esac
    echo "== $step" >&2
    $step
done
