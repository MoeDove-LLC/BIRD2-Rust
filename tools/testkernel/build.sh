#!/bin/sh
# Build kernels for tests of forwarding: Linux as a program (User Mode Linux) with MPLS, SRv6 and
# VRF. Neither building nor running it needs root.
#
#   build.sh [stock | enhanced | stock-6.12 | enhanced-6.12]...    stock and enhanced by default
#
# `stock` has the usual module mpls_router, `enhanced` that of mpls-router-enhanced. Results are
# programs linux-NAME in $TESTKERNEL_DIR, which is target/testkernel by default. Sources come from
# the network and are compared with the checksums below. Needs gcc, make, flex, bison, bc, xz,
# patch, curl and git, 2 GB for each version of Linux and some minutes. JOBS is the number of processes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/place.sh"

# Of https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
checksum() {
    case $1 in
    6.18.67) echo 5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c ;;
    6.12.124) echo 9340ed5ac6412fe91d735c62b09b202cd74bc6e430b5eabbfd3fd931fc707174 ;;
    esac
}
# The commit of version 0.2.0, whose name is a checksum of its content
enhanced_from=https://github.com/pppwaw/mpls-router-enhanced.git
enhanced_commit=892e7c14cc3e12f82105ac7d25c79bfcbd82bad6

options="NAMESPACES NET_NS USER_NS PID_NS UTS_NS IPC_NS NET INET PACKET UNIX TUN HOSTFS TMPFS PROC_FS SYSFS
    PROC_SYSCTL DEVTMPFS SHMEM FUTEX EPOLL TIMERFD SIGNALFD EVENTFD BINFMT_ELF BINFMT_SCRIPT BPF_SYSCALL
    POSIX_TIMERS HIGH_RES_TIMERS MAGIC_SYSRQ IKCONFIG IKCONFIG_PROC
    IP_ADVANCED_ROUTER IP_MULTIPLE_TABLES IP_ROUTE_MULTIPATH IP_MULTICAST IP_MROUTE
    IPV6 IPV6_MULTIPLE_TABLES IPV6_MROUTE TCP_MD5SIG TCP_AO INET_DIAG NETLINK_DIAG UNIX_DIAG
    MPLS NET_MPLS_GSO MPLS_ROUTING MPLS_IPTUNNEL LWTUNNEL IPV6_SEG6_LWTUNNEL IPV6_SEG6_HMAC
    CRYPTO_HMAC CRYPTO_MD5 CRYPTO_SHA1 CRYPTO_SHA256 CRYPTO_SHA512 CRYPTO_CMAC CRYPTO_AES
    VETH DUMMY NET_VRF NET_L3_MASTER_DEV BRIDGE VLAN_8021Q NET_IPIP IPV6_TUNNEL NET_IPGRE_DEMUX NET_IPGRE
    NET_SCHED NET_SCH_NETEM"

fail() { echo "build.sh: $*" >&2; exit 1; }

fetch_linux() {
    [ -d "src-$1" ] && return
    wanted=$(checksum "$1")
    echo "Fetching Linux $1" >&2
    curl -fsS --retry 3 -o "linux-$1.part" "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$1.tar.xz"
    echo "$wanted  linux-$1.part" | sha256sum --check --quiet || fail "wrong checksum of Linux $1"
    rm -rf unpacked && mkdir unpacked
    tar -xf "linux-$1.part" -C unpacked
    rm "linux-$1.part"
    cp -r "unpacked/linux-$1/net/mpls" "unpacked/linux-$1/mpls-stock"
    mv "unpacked/linux-$1" "src-$1"
    rmdir unpacked
}
fetch_enhanced() {
    [ -d mpls-router-enhanced ] || git init -q mpls-router-enhanced
    git="git -C mpls-router-enhanced"
    $git cat-file -e "$enhanced_commit^{commit}" 2>/dev/null || $git fetch -q --depth 1 "$enhanced_from" "$enhanced_commit"
    $git -c advice.detachedHead=false checkout -q --force "$enhanced_commit"
}

# Both modules are built in the same tree, one after the other, so nothing else is compiled twice.
use_module() {
    mpls=src-$1/net/mpls
    rm -rf "$mpls" && cp -r "src-$1/mpls-stock" "$mpls"
    [ "$2" = enhanced ] || return 0
    fetch_enhanced
    enhanced=$PWD/mpls-router-enhanced/src
    (cd "$mpls" && patch --batch --forward --fuzz=0 -p1 < "$enhanced/router.patch")
    cp "$enhanced/forward.h" "$enhanced"/mpls_*.c "$mpls/"
    sed -i 's/^mpls_router-y.*/mpls_router-y := af_mpls.o mpls_error.o mpls_policy.o mpls_stats.o/' "$mpls/Makefile"
    # What its own Kbuild finds out
    ! grep -qw nh_dev_tracker "$mpls/internal.h" || echo 'CFLAGS_af_mpls.o += -DMPLS_HAVE_NH_TRACKER=1' >> "$mpls/Makefile"
    echo 'CFLAGS_mpls_error.o += -DMPLS_HAVE_INETPEER=1' >> "$mpls/Makefile"
}

configure() {
    [ "out-$1/.configured" -nt "$here/build.sh" ] && return
    mkdir -p "out-$1"
    config="src-$1/scripts/config --file out-$1/.config"
    $make defconfig
    for o in $options; do $config -e "$o"; done
    $config -d MODULES -d WERROR -d BLK_DEV_UBD -d DEBUG_INFO_BTF -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_NONE
    $make olddefconfig
    for o in $options; do
        grep -qx "CONFIG_$o=y" "out-$1/.config" || fail "Linux $1 cannot be built with $o"
    done
    touch "out-$1/.configured"
}

build() {
    case $1 in
    stock | enhanced) version=6.18.67 ;;
    stock-6.12 | enhanced-6.12) version=6.12.124 ;;
    *) fail "unknown kernel $1" ;;
    esac
    [ "linux-$1" -nt "$here/build.sh" ] && { echo "linux-$1 is up to date" >&2; return; }
    fetch_linux "$version"
    make="make -C src-$version ARCH=um O=$PWD/out-$version"
    log=$PWD/build-$1.log
    echo "Building linux-$1, messages are in $log" >&2
    exec 3>&2 > "$log" 2>&1
    trap 'tail -n 20 "$log" >&3; echo "build.sh: linux was not built, see $log" >&3' EXIT
    use_module "$version" "${1%%-*}"
    configure "$version"
    $make -j"${JOBS:-$(nproc)}" linux
    cp "out-$version/linux" "linux-$1.new"
    mv "linux-$1.new" "linux-$1"
    trap - EXIT
    exec 2>&3 >&2 3>&-
}

mkdir -p "$dir"
cd "$dir"
for tool in gcc make flex bison bc xz patch curl git; do
    command -v $tool > /dev/null || fail "$tool is missing"
done
for name in ${*:-stock enhanced}; do build "$name"; done
