#!/bin/sh
# Prints the version of this source: that of the original and our number from the last tag. The tag
# v2.20.1-3 makes 2.20.1-3, five commits later it is 2.20.1-3+5.g0123abc. Programs show it when
# they are built with it:
#   BIRD_VERSION=$(tools/version.sh) cargo build --release --locked
set -eu
cd "$(dirname "$0")/.."

base=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
commit=$(git rev-parse --short=7 HEAD)
if tag=$(git describe --tags --abbrev=0 --match "v$base-*" 2>/dev/null); then
    version=${tag#v} count=$(git rev-list --count "$tag..HEAD")
else
    version=$base-0 count=$(git rev-list --count HEAD)
fi
[ "$count" = 0 ] || version=$version+$count.g$commit
[ -z "$(git status --porcelain)" ] || version=$version+dirty
echo "$version"
