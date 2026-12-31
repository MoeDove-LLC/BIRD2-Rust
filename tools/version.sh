#!/bin/sh
# Prints the version of this source: that of Cargo.toml when there is a tag for it, such as v5.0.0, and five commits
# later 5.0.0+5.g0123abc. Before the tag it is 5.0.0~dev+1234.g0123abc, which packages take for older than
# 5.0.0. Programs show it when they are built with it:
#   BIRD_VERSION=$(tools/version.sh) cargo build --release --locked
set -eu
cd "$(dirname "$0")/.."

base=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
commit=$(git rev-parse --short=7 HEAD)
if tag=$(git describe --tags --abbrev=0 --match "v$base" --match "v$base-*" 2>/dev/null); then
    version=${tag#v} count=$(git rev-list --count "$tag..HEAD")
else
    version=$base~dev count=$(git rev-list --count HEAD)
fi
[ "$count" = 0 ] || version=$version+$count.g$commit
[ -z "$(git status --porcelain)" ] || version=$version+dirty
echo "$version"
