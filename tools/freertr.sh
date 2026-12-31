#!/bin/sh
# Make a directory with freeRtr and Java for tests/interop/scenarios/freertr.py and tests/mpls/cases/rsvp.py:
#
#     tools/freertr.sh target/others-java && export OTHERS_JAVA=$PWD/target/others-java
#
# Nothing is installed in the system, and no rights are needed. Java comes from the packages of this Debian or Ubuntu,
# whose signatures `apt-get` checks with lists of its own. The sources of freeRtr come from GitHub, one fixed commit of
# 2026-12-31: its tags have dates as names, and one was moved while this was written. They are compiled here, and nothing
# of them runs before the tests, which run them in namespaces without a network.
set -eu

COMMIT=1e4aeac5ed3c767f07b9ab760a290b0472ba93b7
SUM=d80242592848d431fc7901812865e40a5823d291e37832e49538eaa42c46fc6a
JAVA=21
URL=https://github.com/mc36/freeRtr/archive/$COMMIT.tar.gz

[ $# = 1 ] || { sed -n '2,5s/^# \{0,1\}//p' "$0"; exit 2; }
mkdir -p "$1"
dir=$(cd "$1" && pwd)
cd "$dir"

# Lists of the system may be too old for the packages which are there now.
mkdir -p apt/lists/partial apt/cache/archives/partial packages freertr
apt="-o Dir::State::Lists=$dir/apt/lists -o Dir::Cache=$dir/apt/cache -o Debug::NoLocking=1"
# shellcheck disable=SC2086
(cd packages && apt-get -qq $apt update && apt-get -qq $apt download "openjdk-$JAVA-jre-headless" "openjdk-$JAVA-jdk-headless")
for p in packages/*.deb; do
    dpkg -x "$p" .
done
# Its files refer to /etc, where nothing is installed.
home=$(echo "$dir"/usr/lib/jvm/java-$JAVA-openjdk-*)
find "$home" -type l -lname '/etc/*' | while read -r l; do
    ln -sfn "$dir$(readlink "$l")" "$l"
done

curl -fsSL -o freertr.tar.gz "$URL"
echo "$SUM  freertr.tar.gz" | sha256sum -c --quiet
rm -rf freertr/src freertr/classes
mkdir -p freertr/src freertr/classes
tar xzf freertr.tar.gz -C freertr/src --strip-components=2 "freeRtr-$COMMIT/src"
# Without annotation processing, the compiler runs nothing of the sources.
"$home/bin/javac" -proc:none -nowarn -encoding UTF-8 -d freertr/classes -sourcepath freertr/src freertr/src/org/freertr/router.java
rm -rf apt packages freertr.tar.gz
echo "Ready: export OTHERS_JAVA=$dir"
