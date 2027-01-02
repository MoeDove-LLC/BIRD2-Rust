#!/bin/sh
# Test of the scripts of the package bird2-rust: switches which meet each other, and dpkg which is
# interrupted. They work in a directory of their own with programs which do nothing, so this needs no
# root and changes nothing. tests/package.sh tries the whole package.
set -u
src=$(realpath "$(dirname "$0")/../packaging/debian")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
failures=0
mkdir -p $T/bin $T/sbin $T/etc
for f in preinst postinst postrm prerm bird2-rust; do
    sed -e "s|/usr/lib/bird2-rust|$T/lib|g; s|/usr/sbin|$T/sbin|g; s|/etc/bird|$T/etc|g" \
        -e "s|/run/systemd/system|$T/no-systemd|g" "$src/$f" >$T/bin/$f
done
# The scripts want to be root.
printf '#!/bin/sh\necho 0\n' >$T/bin/id
# Moves programs away and back as the real one
cat >$T/bin/dpkg-divert <<X
#!/bin/sh
for a; do last=\$a; done
case "\$*" in
*--add*) [ ! -f \$last ] || [ -L \$last ] || mv \$last \$last.distrib ;;
*--remove*) [ ! -e \$last.distrib ] || { rm -f \$last; mv \$last.distrib \$last; } ;;
esac
X
chmod +x $T/bin/*
export PATH=$T/bin:$PATH
# A program of the given version, which needs $SLOW seconds to check a configuration
program() {
    cat >"$2" <<X
#!/bin/sh
# version $1
case " \$* " in
*" --help "*) echo "$T/etc/bird.conf" ;;
*" -p "*) sleep \${SLOW:-0} ;;
esac
X
    chmod +x "$2"
}
for p in bird birdc birdcl; do program original $T/sbin/$p; done
touch $T/etc/bird.conf
# What dpkg does between preinst and postinst
unpack() {
    mkdir -p $T/lib/new $T/lib/original
    for p in bird birdc birdcl; do
        rm -f $T/lib/new/$p
        program "$1" $T/lib/new/$p
        ln -sfn $T/sbin/$p.distrib $T/lib/original/$p
        ln -sfn $T/lib/current/$p $T/sbin/$p
    done
}
is() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: '$2' instead of '$3'"; failures=$((failures + 1)); fi; }
chosen() { readlink $T/lib/current; }
there() { [ -e $T/lib/$1 ] && echo yes || echo no; }

preinst install; is "preinst" "$? $(there installing) $(there unpacking) $(chosen)" "0 yes yes original"
unpack 1; bird2-rust on >$T/out 2>&1; is "on before postinst is refused" "$? $(grep -c 'dpkg has not finished' $T/out) $(chosen)" "1 1 original"
postinst configure >/dev/null; is "postinst" "$? $(there installing) $(there unpacking) $(chosen)" "0 no no new"

# Two switches
(SLOW=2 bird2-rust off >$T/off 2>&1; echo $? >>$T/off) & sleep 0.5
bird2-rust on >$T/on 2>&1
is "the second switch waits" "$? $(tail -n 1 $T/off) $(grep -c 'waiting for the end' $T/on) $(chosen)" "0 0 1 new"
wait

# An upgrade during a switch
(SLOW=2 bird2-rust off >$T/off 2>&1) & sleep 0.5
preinst upgrade 1 2>$T/pre; is "preinst waits for a switch" "$? $(grep -c waiting $T/pre) $(chosen) $(there unpacking)" "0 1 original yes"; wait
unpack 2; postinst configure >/dev/null; is "an upgrade leaves it off" "$(chosen) $(there unpacking)" "original no"
bird2-rust on >/dev/null; preinst upgrade 2; is "the version before stays in use" "$(chosen) $(there unpacking) $(grep -c '^# version 2' $T/lib/current/bird)" "previous yes 1"
# dpkg is killed in the middle and programs are of two versions
program 3 $T/lib/new/bird; bird2-rust on >$T/out 2>&1; is "no mixed programs" "$? $(chosen)" "1 previous"
bird2-rust off >/dev/null; is "off works" "$? $(chosen)" "0 original"
bird2-rust on >$T/out 2>&1; is "still no mixed programs" "$? $(chosen)" "1 original"
preinst upgrade 2; unpack 3; postinst configure 2 >/dev/null; is "the next attempt" "$? $(chosen) $(there unpacking)" "0 original no"
bird2-rust on >/dev/null; is "on" "$? $(chosen)" "0 new"
preinst upgrade 3; postrm abort-upgrade 3; is "an upgrade which dpkg has taken back" "$? $(there unpacking)" "0 no"
bird2-rust on >/dev/null; is "on again" "$? $(chosen)" "0 new"

# Removal
prerm remove >/dev/null; is "prerm" "$? $(chosen) $(there unpacking)" "0 original yes"
bird2-rust on >$T/out 2>&1; is "on during the removal is refused" "$? $(chosen)" "1 original"
postinst abort-remove; is "a removal which was given up" "$? $(chosen) $(there unpacking)" "0 original no"
prerm remove >/dev/null; rm -rf $T/lib/new $T/lib/original $T/sbin/bird $T/sbin/birdc $T/sbin/birdcl; postrm remove
is "nothing is left" "$? $(ls $T/lib 2>/dev/null) $(grep -c '^# version original' $T/sbin/bird) $(ls $T/sbin | tr '\n' ' ')" "0  1 bird birdc birdcl "
echo "== $failures failures"
[ $failures = 0 ]
