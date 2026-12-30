#!/bin/sh
# Steps of continuous integration. Usage: tools/ci.sh [STEP...]
# Nothing is published. Tests with namespaces need `unshare -Urn` for users.
set -eu
cd "$(dirname "$0")/.."

build() { cargo build --workspace --all-targets --locked; }
lint() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
tests() { cargo test --workspace --locked --no-fail-fast; }
# The original: correspondence, ledger, tests of the tools
upstream() {
    tools/upstream.py fetch
    tools/upstream.py check
    tools/upstream.py ledger --check
    python3 tools/test_upstream.py
}
# Changes of this branch against main
bird5() {
    tools/bird5.py check
    python3 tools/test_bird5.py
}
# Comparison with a build of the base version; needs the tools to build it. The step
# `repaired` is for upgrades: some defects of the original do not show every time.
original() {
    tools/upstream.py fetch
    tools/original.py verify "$(sed -n 's/^base \([^ ]*\).*/\1/p' upstream/ledger.txt)" recorded interop
}
# For a scheduled run: work list of new versions
news() { tools/upstream.py news; }

for step in ${*:-build lint tests upstream bird5}; do
    case $step in
    build | lint | tests | upstream | bird5 | original | news) ;;
    *) echo "unknown step $step" >&2; exit 2 ;;
    esac
    echo "== $step" >&2
    $step
done
