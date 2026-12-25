#!/bin/sh
# Builds a package for Debian and Ubuntu which takes the place of the programs of the package
# bird2, see docs/INSTALL.md:
#   tools/package.sh [DIRECTORY]
# There is another one with information for debuggers, and the file SHA256SUMS.
#
# The version is the one of the original and our number from the last tag: v2.20.1-3 makes
# 2.20.1-3, five commits later it is 2.20.1-3+5.g0123abc.
set -eu
cd "$(dirname "$0")/.."
out=$(mkdir -p "${1:-target/dist}" && cd "${1:-target/dist}" && pwd)
build=target/package

# Paths of the package bird2. They are compiled in, so this build has its own directory.
export BIRD_CONFIG_FILE=/etc/bird/bird.conf BIRD_CONTROL_SOCKET=/run/bird/bird.ctl
# Not the whole workspace, or the programs would have the movable clock of tests.
cargo build --release --locked -p bird -p bird-client --target-dir $build

base=$($build/release/bird --version 2>&1 | sed 's/.* //')
commit=$(git rev-parse --short=7 HEAD)
if tag=$(git describe --tags --abbrev=0 --match "v$base-*" 2>/dev/null); then
    version=${tag#v} count=$(git rev-list --count "$tag..HEAD")
else
    version=$base-0 count=$(git rev-list --count HEAD)
fi
[ "$count" = 0 ] || version=$version+$count.g$commit
[ -z "$(git status --porcelain)" ] || version=$version+dirty
arch=$(dpkg --print-architecture)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/bird2-rust debug=$work/bird2-rust-dbgsym
lib=$root/usr/lib/bird2-rust
install -d "$lib/new" "$lib/original" "$root/usr/sbin" "$debug/DEBIAN"
for p in bird birdc birdcl; do
    objcopy --strip-all $build/release/$p "$lib/new/$p"
    chmod 755 "$lib/new/$p"
    ln -s /usr/sbin/$p.distrib "$lib/original/$p"
    ln -s /usr/lib/bird2-rust/current/$p "$root/usr/sbin/$p"
    # Where debuggers look for it
    id=$(readelf -n $build/release/$p | sed -n 's/.*Build ID: //p')
    [ -n "$id" ]
    file=$debug/usr/lib/debug/.build-id/$(echo "$id" | cut -c1-2)/$(echo "$id" | cut -c3-).debug
    install -d "$(dirname "$file")"
    objcopy --only-keep-debug --compress-debug-sections $build/release/$p "$file"
    chmod 644 "$file"
done
install -Dm755 packaging/debian/bird2-rust "$root/usr/sbin/bird2-rust"
install -Dm644 packaging/debian/copyright "$root/usr/share/doc/bird2-rust/copyright"
install -Dm644 packaging/debian/copyright "$debug/usr/share/doc/bird2-rust-dbgsym/copyright"
install -Dm755 -t "$root/DEBIAN" packaging/debian/preinst packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm

libc=$(objdump -T "$lib"/new/* | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n 1 | cut -d_ -f2)
control() {
    cat <<EOF
Package: $1
Version: $version
Architecture: $arch
Maintainer: bird2-rust <bird2-rust@localhost>
Installed-Size: $(du -sk --exclude=DEBIAN "$work/$1" | cut -f1)
Depends: $2
Section: $3
Priority: optional
EOF
}
{
    control bird2-rust "bird2, libc6 (>= $libc)" net
    cat <<EOF
Description: Rust version of the BIRD Internet Routing Daemon
 It takes the place of the programs of the package bird2, whose service, user and
 configuration stay in use. The original is back when this package is removed, or after
 the command "bird2-rust off".
EOF
} >"$root/DEBIAN/control"
{
    control bird2-rust-dbgsym "bird2-rust (= $version)" debug
    echo "Description: debug symbols for bird2-rust"
} >"$debug/DEBIAN/control"

rm -f "$out"/bird2-rust*.deb "$out/SHA256SUMS"
for p in bird2-rust bird2-rust-dbgsym; do
    dpkg-deb --root-owner-group --build "$work/$p" "$out/${p}_${version}_$arch.deb"
done
cd "$out"
sha256sum bird2-rust*.deb >SHA256SUMS
cat SHA256SUMS
