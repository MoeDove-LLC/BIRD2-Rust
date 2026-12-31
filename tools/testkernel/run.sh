#!/bin/sh
# Run a command as root in a test kernel, see build.sh.
#
#   run.sh KERNEL COMMAND...    KERNEL is a name such as linux-stock
#   run.sh                      names of kernels which have been built
#
# Files are those of this computer with the rights of the user who starts it; /tmp and /run are
# empty. There is no network but that which the command makes. The output is that of the command
# and of the kernel, the exit status that of the command, 124 when it runs longer than LIMIT
# seconds (60). MEM is the memory of the kernel (512M).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/place.sh"
if [ $# = 0 ]; then
    for k in "$dir"/linux-*; do
        case ${k##*/} in *.*.* | *.new | *.part) ;; *) [ ! -f "$k" ] || [ ! -x "$k" ] || echo "${k##*/}" ;; esac
    done
    exit
fi
kernel=$dir/$1
shift
[ -x "$kernel" ] || { echo "run.sh: there is no $kernel, build it by tools/testkernel/build.sh" >&2; exit 2; }

quote() { printf "'%s' " "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# Linux does not accept a long name of this directory.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
    echo '#!/bin/sh'
    # Opened before another /tmp hides it
    printf 'exec 9> '; quote "$work/status"; echo
    printf 'export HOME=/root PATH='; quote "$PATH:/usr/sbin:/sbin"; echo
    echo 'mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs tmp /tmp; mount -t tmpfs run /run'
    echo 'mkdir -p /run/netns; ip link set lo up'
    printf 'cd '; quote "$PWD"; echo
    for word; do quote "$word"; done
    printf '9>&-\necho $? >&9\n'
    echo 'echo o > /proc/sysrq-trigger; sleep 5'
} > "$work/init"
chmod +x "$work/init"
timeout -k 5 "${LIMIT:-60}" "$kernel" "mem=${MEM:-512M}" root=/dev/root rootfstype=hostfs rootflags=/ rw "init=$work/init" \
    quiet con=null con0=null,fd:1 "uml_dir=$work" umid=k < /dev/null 2> "$work/messages" || {
    # The program always ends with success, so this is the time limit or a failure at the start.
    status=$?
    cat "$work/messages" >&2
    exit $status
}
exit "$(cat "$work/status")"
