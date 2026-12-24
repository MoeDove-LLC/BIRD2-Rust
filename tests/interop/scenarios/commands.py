"""Commands of the CLI which are not about routes: both implementations get the
same configuration and commands and have to give the same replies."""

import re

from netlab import check

CONFIG = """
router id 1.2.3.4;
hostname "router";
define foo = 5;
ipv4 table t4;
mpls domain md { label range x { start 2000; length 100; }; };
mpls domain me;
protocol device { }
protocol direct st1 { ipv4; description "text"; router id 5.6.7.8; }
template direct bt { ipv4; }
filter ff { accept; }
function fx(int a) -> int { return a; }
"""

COMMANDS = """
show status
show symbols
show symbols foo
show symbols fx
show symbols md
show symbols x
show symbols table
show symbols filter
show symbols function
show symbols protocol
show symbols template
show symbols unknown
show protocols
show protocols all
show protocols st1
show protocols foo
show protocols unknown
show protocols "x*"
show protocols all "s*"
show interfaces
show interfaces summary
show mpls ranges
show mpls ranges md
show mpls ranges md x
show mpls ranges me x
show mpls ranges static
show mpls ranges me dynamic
show mpls ranges md me
show mpls ranges static dynamic
show mpls ranges foo
disable st1 "message"
show protocols all st1
disable st1
reload st1
enable st1
reload out all
restart st1
disable "nothing*"
disable all
enable "*"
debug st1 all
debug st1.ipv4 { states, routes }
debug st1.ipv6 all
debug foo.ipv4 all
debug all off
debug "st*" { states }
debug st1 foo
mrtdump st1 all
mrtdump all { states, messages }
mrtdump foo all
eval 1+2
eval foo * 2
eval 10.0.0.0/8
eval fx(7)
eval "text"
eval [1, 5..7]
eval unknown
eval 1/0
eval 1+
timeformat iso long
timeformat iso long ms
timeformat iso short us
timeformat iso
timeformat foo
timeformat "%F"
timeformat "%F" 5 "%T"
timeformat "%F" 5
timeformat "0123456789012345678901234567890123456789"
echo all
echo off
echo all 5
echo all 70000
echo { debug, info } 5000
echo { foo }
echo
configure
configure check
configure undo
configure undo
configure confirm
configure status
configure timeout 50
configure status
configure confirm
configure timeout
configure undo
configure soft
configure soft timeout 20
configure confirm
configure "/nonexistent/x"
configure check "/nonexistent/x"
configure soft "/nonexistent/x" timeout
configure foo
configure status foo
dump interfaces "/nonexistent/x"
dump foo "/nonexistent/x"
dump filter all
graceful
graceful restart now
foo

show
show foo
protocol
5
show status;
""".strip().splitlines()

RESTRICTED = """
restrict
show status
show route
eval 5
disable st1
enable st1
restart st1
reload st1
debug st1 all
debug st1.ipv4 all
mrtdump st1 all
configure
configure soft
configure check
configure undo
configure confirm
configure status
configure timeout 5
dump interfaces "/nonexistent/x"
echo all
down
graceful restart
""".strip().splitlines()

# Errors found by the parser name tokens in another way.
SYNTAX_ERROR = r"^(syntax error), .*"


def normalize(node, command, reply):
    out = []
    for code, text in reply:
        for patt, new in (
            (r"\d\d:\d\d:\d\d(\.\d+)?", "TIME"),
            (r"\d{4}-\d\d-\d\d", "DATE"),
            (r"^BIRD .*", "BIRD"),
            (r"undo in [\d.]+ s", "undo in N s"),
            (SYNTAX_ERROR, r"\1"),
            # How long it takes to remove the routes of a disabled protocol is a matter of luck.
            (r"^(st1 .*) flush ", r"\1 down  "),
        ):
            text = re.sub(patt, new, text)
        out.append(f"{code} {text.replace(node.dir, '')}")
    # The order of symbols depends on the hash function.
    return sorted(out) if command.startswith("show symbols") else out


def test_commands(lab, a, b):
    nodes = lab.node("n1"), lab.node("n2")
    for n, impl in zip(nodes, (a, b)):
        n.ip("link", "add", "eth1", "type", "veth", "peer", "name", "peer1")
        n.ip("link", "set", "eth1", "address", "02:00:00:00:00:01")
        n.ip("link", "set", "peer1", "address", "02:00:00:00:00:02")
        n.ip("addr", "add", "10.0.0.1/24", "dev", "eth1")
        n.ip("link", "set", "peer1", "up")
        n.ip("link", "set", "eth1", "up")
        n.start(impl, CONFIG)
        lab.wait(lambda: n.proto_state("st1")[0] == "up", 10, "protocol st1")
        lab.wait(lambda: "10.0.0.0/24" in n.routes(), 10, "direct route")
    failed = []
    for commands in (COMMANDS, RESTRICTED):
        replies = [[normalize(n, c, r) for c, r in zip(commands, n.session(commands))] for n in nodes]
        for c, x, y in zip(commands, *replies):
            if x != y:
                failed.append(f"{c}\n  {a}: {x}\n  {b}: {y}")
    total = len(COMMANDS) + len(RESTRICTED)
    check(not failed, f"{len(failed)} of {total} replies differ:\n" + "\n".join(failed))
    return f"{total} commands"


def test_down(lab, a, b):
    """The daemon ends after the command and accepts no more changes."""
    n = lab.node("n1")
    n.start(a, CONFIG)
    check(n.cli("down") == [(7, "Shutdown requested")], "unexpected reply")
    lab.wait(lambda: n.proc.poll() is not None, 10, "the end of the daemon")
    check(n.proc.returncode == 0, f"exit code {n.proc.returncode}")
    log = n.log()
    check("Shutting down" in log and "Shutdown completed" in log, log)
    n.proc = None


def test_undo_timeout(lab, a, b):
    """An unconfirmed configuration is reverted and the session is told."""
    import socket

    n = lab.node("n1")
    n.start(a, CONFIG)
    n.write("bird.conf", f'log "{n.path("bird.log")}" all;\n' + CONFIG + "protocol direct st2 { ipv4; }\n")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(n.path("ctl"))
        f = s.makefile("rw", newline="\n")
        n._reply(f)
        f.write("configure timeout 1\n")
        f.flush()
        r = n._reply(f)
        check((22, "Undo scheduled in 1 s") in r and r[-1] == (3, "Reconfigured"), f"unexpected reply {r}")
        check(n.proto_state("st2")[0] is not None, "the protocol was not created")
        line = f.readline()
        check(line == "+Config timeout expired, starting undo\n", f"unexpected message {line!r}")
    lab.wait(lambda: n.proto_state("st2")[0] is None, 5, "undo")
    log = n.log()
    check("Config timeout expired, starting undo" in log, log)
