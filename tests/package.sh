#!/bin/bash
# Test of the package made by tools/package.sh. It installs and removes packages, so it is for
# computers which are thrown away afterwards. Run it as root with systemd:
#   tests/package.sh BIRD2-RUST.deb [BIRD2.deb]
# The package bird2 comes from the distribution unless it is given.
set -u
export DEBIAN_FRONTEND=noninteractive LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
ours=$(realpath "$1") original=${2:+$(realpath "$2")}
[ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] || { echo "needs root and systemd"; exit 2; }
[ ! -e /etc/bird ] || { echo "bird2 is in use on this computer"; exit 2; }
preflight=$(realpath "$(dirname "$0")/package-preflight.sh")
W=$(mktemp -d); chmod 755 "$W"; cd "$W" || exit 2
LIB=/usr/lib/bird2-rust
failures=0

check() {
    local what=$1; shift
    if "$@" >"$W/check" 2>&1; then
        echo "ok    $what"
    else
        echo "FAIL  $what"; head -n 5 "$W/check"; tail -n 25 "$W/out"; failures=$((failures + 1))
        return 1
    fi
}
# Run a command, keep what it says, and check its result
does() { local want=$1; shift; "$@" >"$W/out" 2>&1; local r=$?; [ $r != 0 ] && r=1; check "exit $want: ${*//$W\//}" [ $r = "$want" ]; }
says() { check "says: $1" grep -qF -- "$1" "$W/out"; }
no() { ! "$@"; }
pid() { systemctl show -p MainPID --value bird; }
chosen() { [ "$(readlink $LIB/current)" = "$1" ]; }
matches() { chosen "$1" && [[ $2 =~ ^[1-9][0-9]*$ && /proc/$2/exe -ef $LIB/$1/bird ]]; }
runs_new() { matches new "$(pid)" && systemctl -q is-active bird; }
runs_previous() { matches previous "$(pid)" && systemctl -q is-active bird; }
runs_original() {
    if [[ -L $LIB/current ]]; then
        matches original "$(pid)" || return 1
    else
        [[ /proc/$(pid)/exe -ef /usr/sbin/bird ]] || return 1
    fi
    systemctl -q is-active bird
}
signal_new() { [[ $1 == "$(pid)" ]] && matches new "$1" && kill -"$2" "$1"; }
soon() { for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return; sleep 1; done; "$@"; }
answers() { local want=$1 reply; shift; reply=$(timeout -s KILL 5 "$@") && [[ $reply == *"$want"* ]]; }
session() { answers Established birdc ${ctl:+-s $ctl} show protocols peer1; }
kernel() { [ "$(ip route show proto bird | grep -c '^198.51.100')" = 5 ]; }
diverted() { dpkg-divert --list | grep -q bird2-rust; }
same_etc() { (cd /etc/bird && stat -c '%n %U %G %a' . * && md5sum ./*) | diff - "$W/etc"; }
apt() { apt-get -yqq "$@"; }
install() { if [ -n "$original" ]; then dpkg -i "$original"; else apt install --reinstall bird2; fi; }

config() {
    cat <<EOF
log syslog all;
router id 192.0.2.1;
protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp peer1 {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 { import all; $1 export where source = RTS_STATIC; };
}
EOF
}

# Only 9.3 refuses preflight. The other versions must run the packaged
# checker and start the very same executable as the service's main process.
variant() {
    rm -rf v; dpkg-deb -R "$ours" v
    sed -i "s/^Version: .*/Version: $1/" v/DEBIAN/control
    case $1 in
    9.3) printf '#!/bin/sh\nexit 1\n' >v$LIB/new/bird ;;
    9.5)
        # Interrupt just this dpkg after the first diversion. Leave preinst
        # immediately so it cannot divert the clients during the retry.
        sed -i '/^[[:space:]]*dpkg-divert /r /dev/stdin' v/DEBIAN/preinst <<'EOF'
    if [ "$p" = bird ]; then
        [ "$PPID" = "$TEST_DPKG_PID" ] && [ "/proc/$PPID/exe" -ef /usr/bin/dpkg ] || exit 1
        kill -KILL "$PPID"
        exit 0
    fi
EOF
        ;;
    esac
    dpkg-deb --root-owner-group --build v "$1.deb" >/dev/null
}
for v in 9.1 9.2 9.3 9.4 9.5 9.9; do variant "$v" || exit 2; done

inject_fault() {
    local old=$2 p signal
    while [[ -e $W/hold ]]; do
        sleep 0.1
        [[ -e $LIB/pending ]] && grep -qF 'restarting the service with the Rust version' "$W/out" || continue
        p=$(pid)
        [[ $p != "$old" ]] && matches new "$p" || continue
        [[ $1 == 9.4 || $(systemctl show -p SubState --value bird) == start-post ]] || continue
        # Freeze 9.2 after our probe but before the switcher's first query.
        # For 9.4 wait for the switcher's own readiness checks and the session.
        case $1 in
        9.1) signal=KILL ;; # Exit before systemctl restart returns.
        9.2) answers 'up and running' birdcl show status || continue; signal=STOP ;;
        9.4) grep -qF 'waiting for BGP sessions' "$W/out" && session || continue; signal=KILL ;;
        *) return 1 ;;
        esac
        [[ -e $W/hold && -e $LIB/pending ]] || return 1
        signal_new "$p" "$signal" && rm -f "$W/hold"
        return
    done
    return 1
}

broken_start() {
    local version=$1 old helper dropin=/etc/systemd/system/bird.service.d/fault.conf
    shift
    mkdir -p "${dropin%/*}"
    # Make the forced exits leave an inactive unit, without an automatic
    # restart. Hold the early starts until the fault, but let rollback run.
    {
        printf '[Service]\nRestart=no\nSuccessExitStatus=SIGKILL\n'
        if [[ $version != 9.4 ]]; then
            echo "ExecStartPost=/bin/sh -c 'while [ -e $W/hold ] && [ -e $LIB/pending ] && [ /usr/sbin/bird -ef $LIB/new/bird ]; do sleep 0.1; done'"
        fi
    } >"$dropin" || exit 2
    systemctl daemon-reload || exit 2
    old=$(pid) || exit 2
    : >"$W/out"; : >"$W/hold"
    inject_fault "$version" "$old" &
    helper=$!
    does "$@"
    rm -f "$W/hold" "$dropin"
    check "injected $version into the new daemon" wait "$helper"
    systemctl daemon-reload || exit 2
    says "startup checks failed for the Rust version"
}

. /etc/os-release
echo "== $PRETTY_NAME"
apt-get -qq update
apt install jq || exit 2
"$preflight" || exit 1
if [ -n "$original" ]; then apt install "$original"; else apt install bird2; fi >"$W/out" 2>&1
echo "original: $(dpkg-query -W bird2)"

# A neighbor in another network namespace, with a copy of the original
cp /usr/sbin/bird peer-bird
ip netns add peer
ip link add v0 type veth peer name v1 netns peer
ip addr add 192.0.2.1/24 dev v0; ip link set v0 up
ip -n peer addr add 192.0.2.2/24 dev v1; ip -n peer link set v1 up
cat >peer.conf <<EOF
router id 192.0.2.2;
protocol device { }
protocol static { ipv4; $(for i in 0 8 16 24 32; do echo "route 198.51.100.$i/29 blackhole;"; done) }
protocol bgp { local as 65002; neighbor 192.0.2.1 as 65001; connect delay time 1; error wait time 1, 2; ipv4 { import all; export all; }; }
EOF
ip netns exec peer ./peer-bird -c peer.conf -s "$W/peer.ctl"

config "" >/etc/bird/bird.conf
systemctl restart bird
check "original runs" soon runs_original; check "session" soon session; check "kernel" soon kernel
(cd /etc/bird && stat -c '%n %U %G %a' . * && md5sum ./*) >"$W/etc"

echo "== a configuration with an error: nothing changes"
echo "nonsense;" >>/etc/bird/bird.conf; before=$(pid)
does 0 dpkg -i "$ours"; says "does not accept /etc/bird/bird.conf"; says "nonsense"; says "nothing has been changed"; says "NOT IN USE"
check "same process" [ "$before" = "$(pid)" ]; check "original is chosen" chosen original; check "original works" session
config "" >/etc/bird/bird.conf
does 0 dpkg -r bird2-rust; check "same process" [ "$before" = "$(pid)" ]; check "no diversion" no diverted
check "original is back" [ -f /usr/sbin/bird -a ! -L /usr/sbin/bird ]

echo "== an interrupted installation"
(export TEST_DPKG_PID=$BASHPID; exec dpkg -i 9.5.deb) >out 2>&1
check "dpkg was killed" [ "$?" = 137 ] || exit 1
check "preinst released the switch lock" flock -w 5 9 9<"$LIB" || exit 1
check "only bird was diverted" [ ! -e /usr/sbin/bird -a -f /usr/sbin/bird.distrib -a -f /usr/sbin/birdc -a -f /usr/sbin/birdcl ] || exit 1
check "original goes on" session
does 0 dpkg -i "$ours"; check "new version runs" runs_new
does 0 dpkg -P bird2-rust; check "original runs" runs_original; check "no diversion" no diverted; check "session" soon session

echo "== installation"
does 0 apt install "$ours"; grep bird2-rust: out
check "new version runs" runs_new; check "session is up at once" session; check "kernel" soon kernel
check "user" [ "$(stat -c %U "/proc/$(pid)")" = bird ]; check "/etc/bird is the same" same_etc
does 0 systemctl reload bird; does 0 birdcl show status; says "up and running"; says "BIRD $(dpkg-deb -f "$ours" Version)"
check "enabled" systemctl -q is-enabled bird
check "no errors in the log" no sh -c 'journalctl -u bird --no-pager | grep -E "not permitted|Permission|<BUG>"'
does 0 bird2-rust status; says "running: the Rust version"

echo "== the package bird2 is updated"
does 0 install; check "new version runs" runs_new; check "session" soon session; does 0 /usr/sbin/bird.distrib --version

echo "== options which the original does not know"
config "import damping;" >/etc/bird/bird.conf
does 0 systemctl reload bird; does 0 birdc show damping; says Penalty
does 1 bird2-rust off; says "nothing has been changed"; check "new version runs" runs_new
does 1 dpkg -r bird2-rust; check "still installed" sh -c 'dpkg-query -W -f "\${Status}" bird2-rust | grep -q " ok installed"'
check "new version runs" runs_new; check "session" session

echo "== upgrades to broken versions: the version before stays, with these options"
for v in 9.1 9.2 9.3 9.4; do
    if [[ $v == 9.3 ]]; then
        before=$(pid)
        does 0 dpkg -i "$v.deb"; says "the Rust version does not accept /etc/bird/bird.conf"
        check "same process" [ "$before" = "$(pid)" ]
    else
        broken_start "$v" 0 dpkg -i "$v.deb"; says "the previous Rust version runs again"
    fi
    says "NOT IN USE"; check "no pending switch" [ ! -e $LIB/pending ]
    check "previous version runs" runs_previous; check "session" soon session; does 0 birdc show damping
done
does 0 systemctl restart bird; check "previous version runs" soon runs_previous
does 0 dpkg -i 9.9.deb; check "new version runs" runs_new; check "session" session; check "no old version is left" [ ! -e $LIB/previous ]
broken_start 9.1 0 dpkg -i ${original:+"$original"} 9.1.deb
says "the previous Rust version runs again"; check "no pending switch" [ ! -e $LIB/pending ]
check "previous version runs" soon runs_previous; check "session" soon session
does 0 dpkg -i --force-downgrade "$ours"; check "new version runs" runs_new

echo "== off and on"
config "" >/etc/bird/bird.conf; systemctl reload bird
does 0 bird2-rust off; check "original runs" runs_original; check "session" session
does 0 dpkg -i 9.9.deb; check "an upgrade leaves it off" runs_original
config "import damping;" >/etc/bird/bird.conf
does 1 bird2-rust on; says "no way back"; check "original runs" runs_original
does 0 bird2-rust on --force; check "new version runs" runs_new
config "" >/etc/bird/bird.conf; systemctl reload bird
does 0 bird2-rust off

echo "== broken versions after the original, which nobody has enabled"
systemctl -q disable bird
for v in 9.1 9.2 9.4; do
    broken_start "$v" 1 bird2-rust on; says "the original runs again"; says "systemd[1]: " # from the journal
    check "no pending switch" [ ! -e $LIB/pending ]
    check "original runs" runs_original; check "session" soon session
done
systemctl -q enable bird

echo "== a daemon which nobody may restart, and one which did not run before"
before=$(pid); systemctl -q mask bird 2>/dev/null; systemctl daemon-reload
does 1 bird2-rust on; says "masked"; says "nothing has been changed"; check "same process" [ "$before" = "$(pid)" ]; check "original is chosen" chosen original
rm -f /etc/systemd/system/bird.service; systemctl daemon-reload
systemctl kill -s KILL bird; sleep 1; systemctl stop bird; mv /usr/lib/bird/prepare-environment prepare; systemctl start bird 2>/dev/null
check "service has failed" systemctl -q is-failed bird; mv prepare /usr/lib/bird/prepare-environment
broken_start 9.1 1 bird2-rust on; check "original is chosen" chosen original
systemctl reset-failed bird; systemctl start bird; check "session" soon session

echo "== a reload while it is watched, a slow answer, a lost terminal"
mkdir -p /etc/systemd/system/bird.service.d; printf '[Service]\nExecReload=/bin/sleep 3\n' >/etc/systemd/system/bird.service.d/test.conf; systemctl daemon-reload
(
    soon runs_new || exit 1
    # Leave time in the observation period for the pause itself.
    for _ in 1 2; do systemctl reload bird || exit 1; done
    p=$(pid)
    [[ -s $LIB/pending ]] && signal_new "$p" STOP || exit 1
    trap 'signal_new "$p" CONT || exit 1' EXIT
    [[ -s $LIB/pending ]] || exit 1
    sleep 7
) >/dev/null 2>&1 &
helper=$!
does 0 bird2-rust on; check "new version runs" runs_new; check "service paused during switch" wait "$helper"
rm -r /etc/systemd/system/bird.service.d; systemctl daemon-reload
does 0 bird2-rust off; check "session" soon session
(soon runs_new; ip -n peer link set v1 down) >/dev/null 2>&1 &
{ bird2-rust on; echo $? >result; } 2>&1 | head -n 1 >out
check "exit 0 without a terminal and a session" [ "$(cat result)" = 0 ]; check "new version runs" runs_new
ip -n peer link set v1 up; check "session" soon session
does 0 bird2-rust off; check "session" soon session

echo "== another configuration and socket, another daemon"
config "" >/etc/bird/edge.conf; chown bird: /etc/bird/edge.conf; mkdir -p /etc/systemd/system/bird.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/bird -f -u bird -g bird -c /etc/bird/edge.conf -s /run/bird/edge.ctl\n' >/etc/systemd/system/bird.service.d/test.conf
ctl=/run/bird/edge.ctl; systemctl daemon-reload; systemctl restart bird; check "session" soon session
echo "nonsense;" >>/etc/bird/edge.conf
does 1 bird2-rust on; says "does not accept /etc/bird/edge.conf"; check "session" session
systemctl stop bird
does 1 bird2-rust on; says "does not accept /etc/bird/edge.conf"
config "" >/etc/bird/edge.conf; systemctl start bird; check "session" soon session
# Not a service, with a relative path
echo "router id 192.0.2.9; protocol device { }" >other.conf; /usr/sbin/bird -c other.conf -s "$W/other.ctl" -P "$W/other.pid"
cp other.conf good.conf; echo "nonsense;" >>other.conf
does 1 env -C / bird2-rust on; says "does not accept $W/other.conf"; check "session" session
cp good.conf other.conf
does 0 env -C / bird2-rust on; check "new version runs" runs_new; check "session" session; says "process $(cat other.pid) uses these programs too"
kill "$(cat other.pid)"; rm -r /etc/systemd/system/bird.service.d /etc/bird/edge.conf; ctl=; systemctl daemon-reload; systemctl restart bird; check "session" soon session

echo "== a stopped service"
does 0 bird2-rust off; systemctl stop bird
does 0 bird2-rust on; check "it stays stopped" no systemctl -q is-active bird; check "new version is chosen" chosen new
systemctl start bird; check "new version runs" soon runs_new

echo "== removal"
does 0 apt remove bird2-rust; check "original runs" runs_original; check "session" session; check "kernel" soon kernel
check "nothing is left" no ls -d /usr/sbin/bird*.distrib $LIB /usr/sbin/bird2-rust; check "no diversion" no diverted
check "files of bird2" sh -c '! dpkg --verify bird2 | grep -v " c "'; check "/etc/bird is the same" same_etc
does 0 apt install "$ours"; check "new version runs" runs_new
does 0 apt remove bird2; check "both are gone" no ls -d /usr/sbin/bird* $LIB; check "service is stopped" no systemctl -q is-active bird

ip netns pids peer | xargs -r kill
echo "== $failures failures"
[ $failures = 0 ]
