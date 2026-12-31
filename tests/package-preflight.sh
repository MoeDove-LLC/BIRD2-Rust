#!/bin/bash
# Contract of a normal switch. No privileges, installation or real services.
set -eu
scripts=$(dirname "$0")/../packaging/debian
source "$scripts/bird2-rust"
source "$scripts/preflight"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
LIB=$work PROC=$work/proc CLIENT=$work/birdcl SBIN=$work/sbin DPKG_LOCK=$work/dpkg.lock
edge="$work/regional edge"
mkdir -p "$edge" "$LIB/new" "$LIB/original" "$PROC/42" "$SBIN"
has_systemd() { return 0; }
state() { echo inactive; }
main_pid() { echo 0; }
systemctl() { exit 1; }
owns_socket() { [[ $socket == "$edge/control 2" ]]; }
unit_pre='[]'
busctl() {
    [[ " $* " == *" ExecStartPreEx "* ]] || return 1
    jq -cn --arg dir "$edge" --arg file "$work/env" --arg bird "$SBIN/bird" --argjson args "$unit_args" --argjson pre "$unit_pre" '
        [[[$bird,$args,[]]],$pre,$dir,[],[[$file,false]],[],[],"","","","",[],false][] |
        walk(if . == "/usr/sbin/bird" then $bird else . end) | {data:.}'
}

# The inactive unit and an independent instance read the same path with
# different privileges. Neither -D nor the parser should touch a file.
ln -s original "$LIB/current"
ln -s "$LIB/original/bird" "$PROC/42/exe"
ln -s "$edge" "$PROC/42/cwd"
ln -s / "$PROC/42/root"
ln -s 42 "$PROC/self"
printf 'Uid: 123 123 123 123\nGid: 456 456 456 456\nGroups:\n' >"$PROC/42/status"
printf '%s\0' bird -f -u 123 -g 456 -c 'edge *.conf' -s 'control 2' -D $'a \xff' >"$PROC/42/cmdline"
cat >"$work/env" <<'ENV'
BIRD_RUN_USER=bird
BIRD_RUN_GROUP=bird
PRE_ARGS="-c 'check *.conf' -D log"
BIRD_ARGS="-c 'edge *.conf' -s 'control 1' -D debug"
ENV
unit_args='["/usr/sbin/bird","-f","-u","$BIRD_RUN_USER","-g","$BIRD_RUN_GROUP","$BIRD_ARGS"]'
touch "$edge/edge *.conf" "$edge/edge 2.conf"
cat >"$LIB/new/bird" <<'DAEMON'
#!/bin/bash
set -eu
if [[ $1 == --help ]]; then
    [[ $0 == */previous/bird ]]
    echo "  -p Test configuration"
    if [[ $fault == capable || $fault == upgrade ]]; then echo "  --check-start Check startup"; fi
    exit 0
fi
[[ $1 == -p ]]; shift
if [[ ${1-} == -c ]]; then
    [[ $0 == */original/bird && $PWD == / && -f $2 ]]
    if [[ $2 == */custom.conf ]]; then
        [[ $# == 6 && $3 == -u && $4 == bird && $5 == -g && $6 == bird ]]
    fi
    exit 0
fi
if [[ ${2-} == --check-unit=* ]]; then
    [[ $0 == */new/bird ]]
    count=${2#*=}
    [[ $(wc -l) == "${count#retained:}" ]]
    if [[ $count == retained:* ]]; then
        [[ $fault != retained ]]
    elif [[ $fault != missing_list ]]; then echo '@1 f:1:2'; fi
    mode=$1
    shift 2
    set -- "$mode" "$@"
fi
if [[ ${1-} == --check-start && ( ${2-} == -p || $# == 2 ) ]]; then
    if [[ $2 == -p ]]; then [[ $0 == */previous/bird && ! -e strict-fails ]]; fi
    printf '%q\n' *.inc
    exit 0
fi
if [[ $# == 1 && $1 == -f ]]; then exit 0; fi
if [[ ${1-} == --check-inputs || $# == 0 || $1 == -u ]]; then
    if [[ ${1-} == --check-inputs ]]; then
        [[ $0 == */new/bird && $2 == -p ]]
        shift 2
        printf '%q\n' *.inc
    else
        [[ $0 != */new/bird ]]
        if [[ $fault == pre_include ]]; then touch added.inc; fi
    fi
    if (( $# )); then
        [[ $1 == -u && $2 == bird && $3 == -g && $4 == bird && $5 == -c && $6 == 'check *.conf' && -f $6 ]]
        if [[ $0 == */new/bird ]]; then [[ $7 == -D && $8 == log ]]; else [[ $7 == -d && $# == 7 ]]; fi
        [[ $fault != pre_explicit ]]
    else
        [[ $0 != */"$fault"/bird ]]
    fi
    exit 0
fi
if [[ $1 == --check-start ]]; then
    case $fault in
    capable) [[ $0 == */previous/bird ]] ;;
    upgrade) ;;
    *) [[ $0 == */new/bird ]] ;;
    esac
    [[ $fault != inspector ]]
    shift
    [[ ${10} == -D ]]
    if [[ $3 == 123 ]]; then [[ ${11} == $'a \xff' ]]; fi
    printf '%q\n' *.part
else
    [[ $# == 10 && ${10} == -d ]]
    if [[ $3 == 123 && $fault == rollback && $0 == */original/bird ]]; then exit 1; fi
    if [[ $fault == previous && $0 == */previous/bird ]]; then exit 1; fi
    if [[ $fault == include ]]; then touch added.part; fi
fi
[[ $1 == -f && $2 == -u && $4 == -g && $6 == -c && $7 == 'edge *.conf' && -f $7 && $8 == -s ]]
case "$3 $5 $9" in
"123 456 control 2" | "bird bird control 1" | "0 bird control 1") ;;
*) exit 1 ;;
esac
DAEMON
cat >"$CLIENT" <<'CLIENT'
#!/bin/bash
set -eu
[[ $# == 4 && $1 == -v && $2 == -r && $3 == -s && $4 == "control 2" ]] ||
    { echo "argv: $*" >>"$0.sent"; exit 1; }
[[ $PWD == "${0%/*}/regional edge" ]]
[[ $fault != disconnected ]] || exit 0
echo "$banner"
case $fault in
greeting) exit 0 ;;
denied) echo '8007 Access denied' ;;
continued) echo '0016-Access restricted' ;;
wrong) echo '0016 Other reply' ;;
missing) ;; # birdcl hides 0000
second)
    if [[ -s $0.sent ]]; then echo '9001 Syntax error'; else echo '0016 Access restricted'; fi
    ;;
*) echo '0016 Access restricted' ;;
esac
case $fault in
prompt) printf 'oops> ' ;;
short_prompt) printf 'bird>'; exit 0 ;;
*) printf 'bird> ' ;;
esac
# A hidden reply leaves only an unterminated prompt.
[[ $fault != missing ]] || exit 0
IFS= read -r cmd || { echo; exit 0; }
echo "$cmd" >>"$0.sent"
if [[ $fault == echo ]]; then echo 'show route'; else echo "$cmd"; fi
case "$cmd" in
"show status")
    echo '1000-BIRD 2.20.1'
    echo '1011-Router ID is 192.0.2.1'
    echo '     Last reconfiguration on 2026-12-31 23:37:05'
    case $fault in
    truncated) ;;
    closing) echo '0013 Shutdown in progress' ;;
    *) echo '0013 Daemon is up and running' ;;
    esac
    ;;
"configure status")
    case $fault in
    queued) echo '0005-Reconfiguration in progress, next one enqueued' ;;
    undo) echo '8002 Configuration undo failed' ;;
    shadow) echo '8007 Access denied' ;;
    *) echo '0003-Daemon is up and running' ;;
    esac
    [[ $fault != incomplete ]] || exit 0
    if [[ $fault == pending ]]; then echo '0022-Configuration unconfirmed, undo in 4 s'; fi
    ;;
"show protocols")
    echo '2002-Name Proto Table State Since Info'
    echo '1002-peer1 BGP --- up 00:00:01 Established'
    ;;
*) exit 1 ;;
esac
printf 'bird> '
if IFS= read -r extra; then echo "$extra" >>"$0.sent"; exit 1; fi
echo
[[ $fault != client ]]
CLIENT
chmod +x "$LIB/new/bird" "$CLIENT"
for p in bird birdc birdcl; do
    if [[ $p != bird ]]; then cp "$LIB/new/bird" "$LIB/new/$p"; fi
    cp "$LIB/new/$p" "$SBIN/$p.distrib"
    ln -s "$SBIN/$p.distrib" "$LIB/original/$p"
done
public_links() {
    local p
    for p in bird birdc birdcl; do ln -sfn "$LIB/current/$p" "$SBIN/$p"; done
}
public_links

export fault banner='0001 BIRD 2.20.1 ready.'
refused() {
    local reason=$1
    shift
    if ("$@") >"$work/out" 2>&1 || ! grep -qF -- "$reason" "$work/out"; then
        echo "expected '$*' to fail with '$reason'" >&2
        cat "$work/out" >&2
        exit 1
    fi
}
reject() {
    local selected
    selected=$(current)
    refused "$1" switch "${2:-new}" "${3-}"
    [[ $(current) == "$selected" ]]
}
changed_include() {
    fault=include reject 'startup inputs changed' "$@"
    rm "$edge/added.part"
}
# Even a client ready for input after a failed restrict must get no command.
no_query() {
    : >"$CLIENT.sent"
    if query status >/dev/null; then exit 1; fi
    [[ ! -s $CLIENT.sent ]]
}
paths 42
(
    fault=
    for banner in "$banner" '0001 BIRD Rust 2.20.1-2 ready.' '0001 BIRD 2.20.1 ready, Rust 2.20.1-3.' \
        '0001 BIRD 5.0.0 ready, Rust 5.0.0~dev+1234.g0123abc_local.'; do
        query status >/dev/null || { echo "rejected greeting: $banner" >&2; exit 1; }
    done
    for fault in disconnected greeting denied continued wrong missing prompt short_prompt; do no_query; done
    fault=
    for banner in '8000 Not ready' '0001 BIRD Rust ready.' '0001 BIRD bad ready.' \
        '0001 BIRD  ready, Rust 5.0.0.' '0001 BIRD 5.0.0 ready, Rust .' \
        '0001 BIRD 5.0.0 ready, Rust 5.0.0. extra'; do no_query; done
)
: >"$CLIENT.sent"
fault=second reject 'cannot verify process 42'
[[ $(cat "$CLIENT.sent") == 'show status' ]]
for fault in pending queued undo incomplete shadow; do
    : >"$CLIENT.sent"
    reject 'cannot verify process 42'
    [[ $(cat "$CLIENT.sent") == $'show status\nconfigure status' ]]
done
for fault in truncated closing echo client; do reject 'cannot verify process 42'; done
fault=rollback reject 'the original does not accept'
changed_include
fault=
[[ $(query status) == '     Last reconfiguration on 2026-12-31 23:37:05' ]]
[[ $(query protocols) == peer1 ]]
unit_args='["/usr/sbin/bird","-c","${UNKNOWN}"]' reject 'cannot resolve BIRD arguments'

# Debian checks the default file before starting with $BIRD_ARGS. Other
# units can have several checks or none. Never run arbitrary unit commands.
debian_pre='[["/usr/lib/bird/prepare-environment",["/usr/lib/bird/prepare-environment"],[]],
             ["/usr/sbin/bird",["/usr/sbin/bird","-p"],[]]]'
(
    initial=inactive old= before=original target=new inspector=new
    fault=new
    preflight
    unit_pre=$debian_pre
    for fault in new original; do reject "does not accept $CONFIG"; done
    fault=pre_include reject 'startup inputs changed'
    rm "$edge/added.inc"
    fault=missing_list reject 'no unit output list'
    unit_pre=$(jq -c '. + [["/usr/sbin/bird",["/usr/sbin/bird","-p","-u","$BIRD_RUN_USER",
        "-g","$BIRD_RUN_GROUP","$PRE_ARGS"],[]]]' <<<"$debian_pre")
    touch "$edge/check *.conf"
    fault=pre_explicit reject "does not accept $edge/check *.conf"
    fault=
    preflight
    [[ ! -e $edge/log ]]
    unit_pre='[["/usr/sbin/bird",["/usr/sbin/bird","-c","-p"],[]]]'
    reject 'unsupported bird.service ExecStartPre arguments'
    unit_pre='[["/usr/sbin/bird",["/usr/sbin/bird","-p"],["privileged"]]]'
    reject 'cannot resolve BIRD arguments'
    unit_pre='[["/bin/sh",["/bin/sh","-c","bird -p"],[]]]'
    reject 'cannot resolve BIRD arguments'
)

# The service can reuse its own entry. Process 42 keeps its entry even
# when the service is inactive or the directory is spelled differently.
(
    initial=inactive old= before=original target=new inspector=new
    state() { echo "$initial"; }
    main_pid() { echo "${old:-0}"; }
    check_start() {
        if [[ ${3-} == --check-unit=[0-9]* ]]; then echo '@1 f:1:2'; fi
        echo inputs
    }
    query() { :; }
    busy() { refused 'process 42 will keep the control socket' preflight; }
    unit_args='["/usr/sbin/bird","-s","control 2"]'
    busy
    mkdir "$edge/other"
    unit_args='["/usr/sbin/bird","-s","other/control 2"]'
    preflight
    ln -s . "$edge/alias"
    unit_args='["/usr/sbin/bird","-s","alias/other/../control 2"]'
    busy
    initial=active old=10
    mkdir "$PROC/10"
    ln -s "$edge" "$PROC/10/cwd"
    cp "$PROC/42/status" "$PROC/10/status"
    printf '%s\0' bird -u 123 -g 456 -s 'control 1' >"$PROC/10/cmdline"
    daemons() { echo 10; echo 42; }
    owns_socket() { [[ $1 == 10 && $socket_name == 'control 1' || $1 == 42 && $socket_name == 'control 2' ]]; }
    busy
    unit_args='["/usr/sbin/bird","-s","alias/control 1"]'
    preflight
    printf '%s\0' bird -u 0 -g 0 -s 'control 1' >"$PROC/10/cmdline"
    paths 10
    [[ ${launch[*]} == 'setpriv --reuid=123 --regid=456 --clear-groups' ]]
    if paths 10 0 0; then exit 1; fi
    printf '%s\0' bird -u 123 -g 0 >"$PROC/10/cmdline"
    paths 10
    [[ ${launch[*]} == 'setpriv --reuid=0 --regid=456 --clear-groups' ]]
)

switch new >/dev/null
[[ $(current) == new && ! -e $edge/debug && -s $LIB/pending ]]
rm "$LIB/pending"

# A failed upgrade can leave a previous version without --check-start.
# For off, both real parsers and the separate startup check must succeed.
mkdir "$LIB/previous"
cp "$LIB/original/"* "$LIB/previous/"
ln -sfn previous "$LIB/current"
fault=rollback reject 'the original does not accept' original
fault=previous reject 'the previous Rust version does not accept' original
changed_include original
fault=inspector reject 'no --check-start' original
switch original >/dev/null
[[ $(current) == original && ! -e $edge/debug && -d $LIB/previous ]]
rm "$LIB/pending"

# Keep using a capable previous version even when the new one is broken.
ln -sfn previous "$LIB/current"
fault=capable
(
    # The older, stricter checker can verify the stock unit on its own.
    initial=active old=42 before=previous target=new inspector=new unit_pre=$debian_pre fault=upgrade
    main_pid() { echo 42; }
    state() { echo active; }
    query() { :; }
    (unit_pre='[]'; preflight; [[ ! $rollback_inspector && ! $rollback_unit ]])
    unit_args='["/usr/sbin/bird","-f"]'
    preflight
    [[ $rollback_inspector == previous && $rollback_unit == *ExecStartPre* ]]
    mv "$LIB/new/bird" "$LIB/new/offline"
    [[ $(inspector=previous profile "" previous) == "$rollback_unit" ]]
    target=original inspector=previous
    preflight
    [[ $inspector == previous ]]
    mv "$LIB/new/offline" "$LIB/new/bird"
)
(
    # Different inputs or an extra writer require a cross-command check.
    initial=inactive old= before=previous target=original inspector=previous unit_pre=$debian_pre fault=upgrade
    daemons() { :; }
    # Even the main command alone can reopen a new debug file after -u.
    (unit_pre='[]'; preflight; [[ $inspector == new ]])
    mv "$LIB/new/bird" "$LIB/new/offline"
    unit_pre='[]' reject 'no check for -D across a UID change' original
    unit_args='["/usr/sbin/bird","-f","-u","0","-g","bird","$BIRD_ARGS"]'
    (unit_pre='[]'; preflight; [[ $inspector == previous ]])
    reject 'no --check-unit' original
    unit_args='["/usr/sbin/bird","-f"]'
    unit_pre='[["/usr/sbin/bird",["/usr/sbin/bird","-p","-D","new.log"],[]]]'
    reject 'no --check-unit' original
    mv "$LIB/new/offline" "$LIB/new/bird"
    unit_pre=$debian_pre
    touch "$edge/strict-fails"
    preflight
    [[ $inspector == new ]]
)
(daemons() { :; }; unit_args='["/usr/sbin/bird","-f"]'; switch original >/dev/null)
[[ $(current) == original ]]

# A retry after a refused transaction probe must use a fresh restricted
# client, both on startup and after falling back to the previous version.
rm "$LIB/pending"
state() { echo active; }
main_pid() { cat "$work/pid"; }
owns_socket() { [[ $(cat "$work/owner") == "$1" ]]; }
now() { echo "$clock"; }
sleep() {
    clock=$((clock + $1))
    if [[ $fault == early ]]; then echo 43 >"$work/pid"; fi
    fault=
}
unit_definition() {
    local user=123
    if [[ $fault == transient && ! -e $work/changed ]]; then
        user=789
        touch "$work/changed"
    fi
    printf '%s\n' "cwd=$edge" "user=$user" group=456
    printf 'arg=%s\n' "${options[@]}"
}
check_start() {
    [[ -x $LIB/$1/bird ]] || return 1
    [[ $2 == --check-start ]] || return 0
    echo "inputs of $1"
    if [[ $fault == late ]]; then echo 43 >"$work/pid"; fi
    if [[ $scenario == changed && -s $work/started || -e $work/replaced ]]; then echo added; fi
    if [[ $scenario == drift && -e $work/drift ]]; then echo added; fi
}
unit_command() {
    options=(-f -s 'control 2' "$@")
    printf '%s\0' bird "${options[@]}" >"$PROC/42/cmdline"
    unit=$(profile "" "$inspector")
}
unhealthy() {
    if is_healthy "$1" >"$work/out" 2>&1; then echo "accepted $fault on $1"; exit 1; fi
}
echo 42 >"$work/pid"
echo 42 >"$work/owner"
force=false inspector=new before=previous target=new START=2 SESSIONS=0 STAY=0 sessions=peer1 scenario=
unit_command
for version in new previous; do
    ln -sfn "$version" "$LIB/current"
    ln -sfn "$LIB/$version/bird" "$PROC/42/exe"
    : >"$CLIENT.sent"
    clock=0 fault=second
    is_healthy "$version" >/dev/null
    # Only status reached the first attempt. Both readiness checks need a transaction reply.
    [[ $(<"$CLIENT.sent") == $'show status\nshow status\nconfigure status\n'*'show protocols' ]]
    [[ $(grep -cx 'configure status' "$CLIENT.sent") -ge 2 ]]
done

# A replacement running the same binary is still a different service start.
mkdir "$PROC/43"
cp -a "$PROC/42/"{cmdline,cwd,exe,status} "$PROC/43/"
query() {
    case "$fault $1" in
    "early status") echo 43 >"$work/owner"; return 1 ;;
    "overdue status") clock=$((clock + START + 1)) ;;
    "deadline transaction") clock=$((clock + START)) ;;
    "lost protocols") echo 0 >"$work/owner" ;;
    "split protocols") if [[ ${expected-} == new ]]; then ln -sfn "$LIB/previous/birdc" "$SBIN/birdc"; fi ;;
    esac
    if [[ $1 == protocols ]]; then echo peer1; fi
}
for fault in early overdue deadline late lost; do
    unhealthy previous
    echo 42 >"$work/pid"
    echo 42 >"$work/owner"
done
fault=
unhealthy new

# With no drop options both IDs come from the unit. With only -u the
# original keeps the launch group and Rust uses the account's primary group.
id() { [[ $1 == -g && $3 == 789 ]] && echo 987; }
identity() { printf 'Uid: 123 %s 123 123\nGid: 456 %s 456 456\nGroups:\n' "$1" "$2" >"$PROC/42/status"; }
identity 789 456
unhealthy previous
fault=transient
unhealthy previous
fault=
unit_command -u 789
unhealthy previous
ln -sfn original "$LIB/current"
ln -sfn "$LIB/original/bird" "$PROC/42/exe"
is_healthy original >/dev/null
ln -sfn previous "$LIB/current"
ln -sfn "$LIB/previous/bird" "$PROC/42/exe"
identity 789 987
is_healthy previous >/dev/null
# Two names can share the same UID and have different primary groups.
(
    id() {
        case "$1 $3" in
        "-u edge") echo 789 ;;
        "-g edge") echo 654 ;;
        "-g 789") echo 987 ;;
        *) return 1 ;;
        esac
    }
    unit_command -u edge
    identity 789 654
    is_healthy previous >/dev/null
    identity 789 987
    unhealthy previous
)
unit_command -u 789 -g 0
identity 789 456
is_healthy previous >/dev/null
unit_command -u 789 -g 654
identity 789 654
is_healthy previous >/dev/null
identity 123 456
unit_command

# Fail after stopping the old service. The previous version can verify
# its own inputs even if the new binary disappeared during restart.
activate() {
    rm -f "$PROC/42/exe" "$PROC/43/exe"
    if [[ $1 != 0 ]]; then
        ln -s "$LIB/$2/bird" "$PROC/$1/exe"
        echo "$1" >>"$work/invocations"
    fi
    echo "$1" >"$work/pid"
    echo "$1" >"$work/owner"
}
state() {
    if [[ $(main_pid) != 0 ]]; then echo active
    elif [[ $scenario == timeout ]]; then echo failed
    else echo inactive; fi
}
restart_is_allowed() { return 0; }
systemctl() {
    case $1 in
    show)
        case $3 in
        LoadState) echo loaded ;;
        InvocationID) printf '%032x\n' "$(wc -l <"$work/invocations")" ;;
        *) return 1 ;;
        esac
        ;;
    kill) activate 0 ;; # A forced exit leaves the extra control socket behind.
    stop)
        case $scenario in
        refused) return 1 ;;
        busy) return 0 ;;
        timeout) activate 0; return 0 ;;
        esac
        if [[ $(main_pid) == 43 ]]; then rm -f "$work/extra"; fi
        activate 0
        ;;
    *) return 1 ;;
    esac
}
journalctl() { :; }
run_service() {
    if [[ $1 == restart ]]; then
        [[ $scenario != unchanged ]] || return 1
        activate 0
        case $scenario in
        removed) mv "$LIB/new/bird" "$LIB/new/offline" ;;
        drift) touch "$work/drift" ;;
        relink) mkdir "$LIB/current.tmp" ;;
        unready | refused | busy | timeout | foreign)
            if [[ $scenario == foreign ]]; then activate 43 original; else activate 43 new; fi
            touch "$work/extra"
            echo 0 >"$work/owner"
            return 0
            ;;
        esac
        return 1
    fi
    [[ ! -e $work/extra ]] || return 1
    current >"$work/started"
    activate 43 "$(current)"
}
fault=capable
for scenario in unchanged unready refused busy timeout foreign removed drift changed relink; do
    : >"$work/started"
    activate 42 previous
    if (switch new) >"$work/out" 2>&1; then exit 1; fi
    case $scenario in
    unchanged)
        [[ $(current) == previous && $(main_pid) == 42 && ! -s $work/started ]]
        grep -q 'process 42 is still running' "$work/out"
        ;;
    unready | removed)
        [[ $(cat "$work/started") == previous && ! -e $LIB/pending ]]
        grep -q 'previous Rust version runs again' "$work/out"
        if [[ $scenario == removed ]]; then mv "$LIB/new/offline" "$LIB/new/bird"; fi
        ;;
    refused | busy | timeout | foreign)
        [[ ! -s $work/started && $(current) == new && -s $LIB/pending && -e $work/extra ]]
        if [[ $scenario == timeout ]]; then [[ $(main_pid) == 0 ]]; else [[ $(main_pid) == 43 ]]; fi
        rm "$work/extra" "$LIB/pending"
        ln -sfn previous "$LIB/current"
        ;;
    drift | changed)
        if [[ $scenario == drift ]]; then [[ ! -s $work/started ]]; else [[ $(cat "$work/started") == previous ]]; fi
        grep -q 'cannot verify the startup inputs' "$work/out"
        if grep -q 'runs again' "$work/out"; then exit 1; fi
        ;;
    relink)
        [[ ! -s $work/started && $(current) == new ]]
        grep -q 'cannot switch back' "$work/out"
        ;;
    esac
done

# All files and the fake proc tree are private. Omit diversions.
sed '/^LIB=/d; /dpkg-divert/d; s|/proc/|$PROC/|g; s|/usr/sbin/|$SBIN/|g' "$scripts/preinst" >"$work/stage"
stage() { LIB="$LIB" PROC="$PROC" SBIN="$SBIN" sh -e "$work/stage" "${1:-upgrade}"; }
maintain() (
    DPKG_MAINTSCRIPT_PACKAGE=bird2-rust DPKG_MAINTSCRIPT_NAME=$1
    bird2-rust() {
        case $1 in
        on) lock_switch && switch new ;;
        off) lock_switch && switch_off "${2-}" ;;
        status) status ;;
        esac
    }
    source <(sed '/^LIB=/d' "$scripts/$1") "$2"
)
keep_a() {
    for p in bird birdc birdcl; do [[ $LIB/previous/$p -ef $work/A/$p ]]; done
}
restart_is_allowed() { [[ $scenario != denied ]]; }
run_service() {
    [[ $scenario != before_restart ]] || exit 72
    if [[ $scenario == stopped ]]; then activate 0; exit 72; fi
    current >>"$work/started"
    if [[ $old == 42 ]]; then activate 43 "$(current)"; else activate 42 "$(current)"; fi
    [[ $scenario != before_checks ]] || exit 72
}
expect_interruption() {
    if ("$@") >"$work/out" 2>&1 || [[ $? != 72 ]]; then
        echo "expected an interruption during '$*'" >&2
        cat "$work/out" >&2
        exit 1
    fi
}
interrupt() {
    scenario=$1
    expect_interruption switch "$2"
    [[ $(current) == "$2" && -s $LIB/pending ]]
}
legacy_pending() {
    head -z -n 2 "$LIB/pending" >"$LIB/pending.tmp"
    mv "$LIB/pending.tmp" "$LIB/pending"
}

# Unpack over A while stopped. An incomplete set must never be promoted.
mkdir "$work/package"
cp -a "$LIB/original" "$work/package/"
cp -a "$LIB/previous" "$work/A"
cp -a "$LIB/new" "$work/B"
LIB=$work/package
cp -al "$work/A" "$LIB/new"
scenario=
public_links
activate 0
stage install
[[ $(current) == original ]]
reject 'incomplete unpack'
maintain postinst configure >/dev/null
[[ $(current) == new ]]
activate 42 new
switch new >/dev/null
activate 0

# A manual switch excludes both maintainer scripts. In the opposite
# order the database lock also covers the gap after each script exits.
unset DPKG_MAINTSCRIPT_PACKAGE DPKG_MAINTSCRIPT_NAME
(
    lock_switch
    refused 'another switch' stage
    refused 'another switch' maintain prerm remove
)
touch "$DPKG_LOCK"
read -r major minor inode < <(stat -Lc '%Hd %Ld %i' "$DPKG_LOCK")
database_lock() {
    printf '1: POSIX ADVISORY %s 123 %02x:%02x:%s 0 EOF\n' "$1" "$major" "$2" "$inode" >"$PROC/locks"
}
database_lock READ "$minor"
(lock_switch)
database_lock WRITE "$((minor+1))"
(lock_switch)
database_lock WRITE "$minor"
refused dpkg lock_switch
(DPKG_MAINTSCRIPT_PACKAGE=bird2-rust DPKG_MAINTSCRIPT_NAME=postinst lock_switch)
: >"$PROC/locks"
(lock_switch)

mv "$LIB/new/birdcl" "$work/held"
if stage 2>/dev/null; then exit 1; fi
[[ $(current) == new && ! -e $LIB/previous ]]
mv "$work/held" "$LIB/new/birdcl"
stage
keep_a
[[ $(current) == previous ]]
mv "$LIB/new" "$work/old"
mv "$work/B" "$LIB/new"
# A killed unpack can leave the old client next to a replaced daemon.
mv "$LIB/new/birdc" "$work/held"
ln "$LIB/previous/birdc" "$LIB/new/birdc"
reject 'incomplete unpack'
mv "$work/held" "$LIB/new/birdc"
maintain postinst configure >/dev/null
[[ $(current) == new && $(main_pid) == 0 ]]

# A direct link to the selected file works now, but would bypass the switch.
unknown_choice() {
    status >"$work/out" 2>&1
    grep -q 'chosen: unknown' "$work/out"
    grep -q 'running: the Rust version' "$work/out"
}
activate 42 new
for p in bird birdc birdcl; do
    ln -sfn "$LIB/new/$p" "$SBIN/$p"
    reject 'does not follow'
    unknown_choice
    public_links
done
rm "$LIB/current"
unknown_choice
ln -s missing "$LIB/current"
unknown_choice
ln -sfn new "$LIB/current"
activate 0
keep_a
stage
[[ $(current) == previous ]]
keep_a

# Only the daemon from C arrived. A has no links left in new, so it
# cannot tell us that both clients still belong to B.
cp "$LIB/new/bird" "$work/C"
echo '# C' >>"$work/C"
mv "$work/C" "$LIB/new/bird"
reject 'incomplete unpack' new --force
# An older checker needs new even for off. A capable previous does not.
fault= reject 'incomplete unpack' original
switch original >/dev/null
stage
for p in birdc birdcl; do cp --remove-destination "$LIB/new/bird" "$LIB/new/$p"; done
maintain postinst configure >/dev/null
[[ $(current) == original ]]
switch new >/dev/null
keep_a

# A still has its old /proc name after a second unpack. With or
# without a pending record, the link alone cannot identify a retry.
ln -s / "$PROC/43/root"
ln "$work/A/bird" "$LIB/new/bird (deleted)"
activate 42 new
ln -sfn "$LIB/new/bird (deleted)" "$PROC/42/exe"
[[ $(generation 42) == previous ]]
: >"$work/started"
interrupt stopped new
cp "$LIB/pending" "$work/saved"
scenario=
for target in new original; do reject 'stopped during a switch' "$target"; done
(has_systemd() { return 1; }; refused 'stopped during a switch' maintain prerm remove)
cmp "$work/saved" "$LIB/pending"
[[ $(main_pid) == 0 && ! -s $work/started ]]
activate 42 previous
interrupt before_restart new
stage
keep_a
expect_interruption maintain postinst configure
[[ $(current) == new && -s $LIB/pending ]]
rm "$LIB/pending"
scenario=denied
reject policy-rc.d
[[ ! -s $work/started ]]
interrupt before_checks new
[[ $(generation 43) == new ]]
refused 'finish bird2-rust' stage
keep_a

# Recheck the running candidate in place, including the original report.
fault=split reject 'birdc does not follow'
keep_a
public_links
touch "$work/replaced"
reject 'inputs changed since'
switch new --force >/dev/null
keep_a
scenario=denied
reject 'inputs changed since'
rm "$work/replaced"
mv "$LIB/previous/birdcl" "$work/held"
reject "missing or invalid program $LIB/previous/birdcl"
mv "$work/held" "$LIB/previous/birdcl"
keep_a

# Interrupt cleanup after removing one client. The retired set must
# never be mistaken for a damaged rollback set on the next switch.
mkdir "$LIB/previous.tmp"
touch "$LIB/previous.tmp/stale"
(
    query() { :; }
    rm() {
        if [[ $1 == -rf && $2/birdcl -ef $work/A/birdcl ]]; then
            command rm "$2/birdcl" && exit 72
        fi
        command rm "$@"
    }
    expect_interruption switch new
)
grep -q 'not up yet: peer1' "$work/out"
switch new >/dev/null
[[ $(cat "$work/started") == new && ! -e $LIB/previous && ! -e $LIB/pending ]]
[[ ! -e $LIB/previous.tmp ]]

# Only the new record identifies the original instance, allowing its
# selection even when a restart is forbidden.
interrupt before_restart original
scenario=denied
cp "$LIB/pending" "$work/saved"
legacy_pending
reject 'finish the pending switch to the original'
reject policy-rc.d original
mv "$work/saved" "$LIB/pending"
switch new >/dev/null
[[ $(current) == new && $(generation 43) == new && ! -e $LIB/pending ]]

# A replacement may even reuse the PID of the verified service.
interrupt before_restart original
activate 43 new
reject 'finish the pending switch to the original'
scenario=
switch original >/dev/null
switch new >/dev/null

# Returning to that same version after two restarts still needs the
# session list saved before the first one.
interrupt before_checks original
(
    query() { :; }
    interrupt before_checks new
    scenario=denied
    switch new >"$work/out" 2>&1
)
grep -q 'not up yet: peer1' "$work/out"

# Use one inspector in both directions. Its new report on disk cannot
# certify an earlier start, even when the program matches the rollback set.
reverse_candidate() (
    local pid
    pid=$(main_pid)
    [[ $(generation "$pid") == new && $(head -n 1 "$LIB/pending") == "$1 new running" ]]
    : >"$work/started"
    query() { :; }
    touch "$work/replaced"
    reject 'inputs changed since'
    cp "$LIB/pending" "$work/saved"
    switch new --force >"$work/out" 2>&1
    cmp "$work/saved" "$LIB/pending"
    reject 'inputs changed since'
    fault=
    interrupt before_restart original
    cp "$LIB/pending" "$work/saved"
    scenario=denied
    reject 'finish the pending switch to the original'
    reject policy-rc.d original
    scenario=
    reject 'finish the pending switch to the original'
    reject 'finish the pending switch to the original' new --force
    cmp "$work/saved" "$LIB/pending"
    [[ $(generation "$pid") == new && ! -s $work/started ]]
    [[ $1 != previous || -d $LIB/previous ]]
    switch original >"$work/out" 2>&1
    grep -q 'not up yet: peer1' "$work/out"
    [[ $(generation "$(main_pid)") == original && $(cat "$work/started") == original && ! -e $LIB/previous ]]
    rm "$work/replaced"
)

# The candidate has returned to the same executable and PID after two starts.
interrupt before_checks original
(query() { :; }; interrupt before_checks new)
reverse_candidate new
scenario=
switch new >/dev/null

# A stopped unit had no sessions to record. Use the list from the first
# running instance when switching back.
activate 0
switch original >/dev/null
activate 42 original
interrupt before_checks new
scenario=denied
(query() { :; }; switch new) >"$work/out" 2>&1
grep -q 'not up yet: peer1' "$work/out"

# An interrupted off has selected C, but Rust still runs. A denied
# restart cannot allow removal, nor can a missing C client.
interrupt before_restart original
scenario=denied
refused policy-rc.d maintain prerm remove
[[ $(generation 43) == new ]]
tail -n +2 "$LIB/pending" >"$work/saved"
stage
[[ $(head -n 1 "$LIB/pending") == 'previous original running' ]]
tail -n +2 "$LIB/pending" | cmp "$work/saved" -
[[ $(current) == original && $(generation 43) == previous ]]
maintain postinst configure >"$work/out" 2>&1
grep -q 'could not verify the original' "$work/out"
scenario=
mv "$SBIN/birdcl.distrib" "$work/hidden"
reject 'birdcl does not follow' original
ln "$LIB/new/birdcl" "$SBIN/birdcl.distrib"
reject 'missing or invalid program' original
mv "$work/hidden" "$SBIN/birdcl.distrib"
ln "$LIB/new/bird" "$work/alias"
ln -s "$work/alias" "$PROC/42/exe"
refused 'stop process 42' maintain prerm remove
rm "$PROC/42/exe"
database_lock WRITE "$minor"
maintain prerm remove >/dev/null
[[ $(generation 42) == original && ! -e $LIB/previous ]]
refused dpkg lock_switch
: >"$PROC/locks"

# When Rust was off, there is no previous set to compare with.
stage
reject 'incomplete unpack'
switch original >/dev/null
maintain postinst configure >/dev/null
[[ $(current) == original ]]

# After a confirmed stop but before restoring the links, off can restore
# the original selection without starting either program.
(
    run_service() { activate 0; return 1; }
    (restore() { exit 72; }; expect_interruption switch new)
    [[ $(current) == new && $(main_pid) == 0 ]]
    scenario=denied
    switch original >/dev/null
    [[ $(current) == original && $(main_pid) == 0 && -s $LIB/pending ]]
    legacy_pending
    activate 42 original
    query() { :; }
    switch original >"$work/out" 2>&1
    grep -q 'not up yet: peer1' "$work/out"
)

# The Rust restart fails and the original starts again. If interrupted
# before verification, removal can finish the checks without another restart.
(
    run_service() {
        if [[ $1 == restart ]]; then activate 0; return 1; fi
        activate 43 "$(current)"
        exit 72
    }
    expect_interruption switch new
    [[ $(current) == original && $(generation 43) == original ]]
    scenario=denied
    query() { :; }
    touch "$work/replaced"
    reject 'inputs changed since' original
    rm "$work/replaced"
    maintain prerm remove >"$work/out" 2>&1
    grep -q 'not up yet: peer1' "$work/out"
    [[ ! -e $LIB/pending && $(main_pid) == 43 ]]
)

# Initially failed, the service stays down after rollback. An administrator
# can start the original and verify it without running Rust again.
(
    activate 0
    scenario=timeout
    run_service() { [[ $1 == restart ]] || exit 73; scenario=; return 1; }
    refused 'switching back to the original' switch new
    [[ $(current) == original && $(main_pid) == 0 && -s $LIB/pending ]]
    activate 42 original
    scenario=denied
    switch original --force >/dev/null
    [[ -s $LIB/pending ]]
    switch original >/dev/null
    [[ ! -e $LIB/pending && $(main_pid) == 42 ]]
)

# Without an older Rust set to protect, a forced activation from C
# must still permit the next package to preserve this running version.
switch new --force >/dev/null
[[ ! -e $LIB/pending && $(generation 43) == new ]]
switch original >/dev/null
(
    activate 0
    check_start() {
        [[ $1 != original ]] || return 1
        echo "inputs of $1"
    }
    switch new --force >/dev/null
    [[ -s $LIB/pending && $(main_pid) == 0 ]]
    activate 43 new
    reject 'the original does not accept' new
    reject 'the original does not accept' original
    switch new --force >/dev/null
    [[ ! -e $LIB/pending && $(generation 43) == new ]]
)
stage
[[ $(generation 43) == previous && $(current) == previous ]]

# The same reversal during an upgrade must also preserve the rollback set.
activate 43 previous
for p in bird birdc birdcl; do cp --remove-destination "$work/A/$p" "$LIB/new/$p"; done
scenario=before_checks
expect_interruption maintain postinst configure
reverse_candidate previous

# Removal must work without systemd after an upgrade or a forced switch
# while stopped. Use the actual parser invocation with the fake programs.
source "$scripts/preflight"
has_systemd() { return 1; }
ENVVARS=$work/envvars CONFIG=$work/bird.conf INIT_SCRIPT=$work/init.d-bird
activate 0
maintain prerm remove >/dev/null
ln -sfn new "$LIB/current"
reject 'without systemd' original
PROC=$work/absent refused 'cannot check for running BIRD' maintain prerm remove
refused "does not accept $CONFIG" maintain prerm remove
touch "$CONFIG"
(check_start() { activate 42 new; }; refused 'stop BIRD first' maintain prerm remove)
refused 'stop BIRD first' maintain prerm remove
activate 0
[[ $(current) == new && ! -e $LIB/pending ]]
(check_start() { ln -sfn original "$LIB/current"; }; refused 'state changed' maintain prerm remove)
ln -sfn new "$LIB/current"
maintain prerm remove >/dev/null
[[ $(current) == original ]]

switch new --force >/dev/null
stage
maintain postinst configure >"$work/out" 2>&1
[[ $(current) == previous ]]
printf 'BIRD_ARGS="-c $(touch %s)"\n' "$work/unexpected" >"$ENVVARS"
refused 'cannot resolve' maintain prerm remove
[[ ! -e $work/unexpected ]]
printf 'BIRD_ARGS=%s\n' "-u bird -g bird -c '$edge/custom.conf' -D debug" >"$ENVVARS"
refused "does not accept $edge/custom.conf" maintain prerm remove
[[ $(current) == previous ]]
touch "$edge/custom.conf"
maintain prerm remove >/dev/null
[[ $(current) == original ]]
switch new --force >/dev/null
switch original --force >/dev/null
[[ $(current) == original && -s $LIB/pending ]]
maintain prerm remove >/dev/null

# Debian's init script adds the service identity before BIRD_ARGS. Its
# unquoted expansion does not interpret quotes a second time.
touch "$INIT_SCRIPT"
CONFIG=$work/custom.conf
touch "$CONFIG"
printf 'BIRD_RUN_USER=bird\nBIRD_RUN_GROUP=bird\n' >"$ENVVARS"
maintain prerm remove >/dev/null
switch new --force >/dev/null
printf 'BIRD_ARGS="%s"\n' "-c '$edge/custom.conf'" >>"$ENVVARS"
refused 'cannot resolve' maintain prerm remove
rm "$ENVVARS"
refused 'cannot read' maintain prerm remove
for group in '' 'BIRD_RUN_GROUP=' 'BIRD_RUN_GROUP="bird other"'; do
    printf 'BIRD_RUN_USER=bird\n%s\n' "$group" >"$ENVVARS"
    refused 'cannot resolve' maintain prerm remove
done
[[ $(current) == new ]]
printf 'BIRD_RUN_USER=other\nBIRD_RUN_GROUP=other\nBIRD_ARGS="-u bird -g bird"\n' >"$ENVVARS"
maintain prerm remove >/dev/null
[[ $(current) == original ]]
