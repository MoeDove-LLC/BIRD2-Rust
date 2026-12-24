"""Sessions of BGP: their start and end, options which change that, and output."""

import os
import re
import signal

from netlab import check
from scenarios import bgp

UP = "Established"


def up(lab, *nodes, proto="b1"):
    for n in nodes:
        lab.wait_up(n, proto, UP)


def is_down(n, proto="b1"):
    return n.proto_state(proto)[1] != UP


def wait_log(lab, n, text, timeout=10):
    lab.wait(lambda: re.search(text, n.log()), timeout, f"{text!r} in the log of {n.name}")


def edited(conf, *changes):
    for old, new in changes:
        check(old in conf, f"{old!r} is not in the configuration")
        conf = conf.replace(old, new)
    return conf


def start(lab, a, b, opts1="", opts2="", asb=65002):
    """Two nodes whose configurations differ in options."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, asb=asb, start=False)
    c1, c2 = (edited(c, ("hold time 9;", f"hold time 9; {o}")) for c, o in ((c1, opts1), (c2, opts2)))
    n1.start(a, c1)
    n2.start(b, c2)
    return n1, n2, c1, c2


def restart(n, impl, conf, *opts):
    """Kill a daemon and start it again."""
    n.stop(signal.SIGKILL)
    os.unlink(n.path("ctl"))
    n.start(impl, conf, *opts)


def test_shutdown_message(lab, a, b):
    n1, n2, *_ = start(lab, a, b)
    up(lab, n1, n2)
    n1.cli('disable b1 "replacement of the router"')
    lab.wait(lambda: is_down(n2), 10, "end of the session")
    wait_log(lab, n2, 'b1: Received: Administrative shutdown: "replacement of the router"')
    s = n2.show("show protocols all b1")
    check("Message:        replacement of the router" in s, s)
    check("Last error:       Received: Administrative shutdown" in s, s)
    s = n1.show("show protocols all b1")
    check(n1.proto_state("b1")[0] == "down", s)
    n1.cli("enable b1")
    up(lab, n1, n2)


def test_disable_after_cease(lab, a, b):
    n1, n2, *_ = start(lab, a, b, opts1="disable after cease { administrative shutdown, connection collision };")
    up(lab, n1, n2)
    # Another subcode
    n2.cli("restart b1")
    wait_log(lab, n1, "Received: Administrative reset")
    up(lab, n1, n2)
    n2.cli("disable b1")
    lab.wait(lambda: n1.proto_state("b1")[0] == "down", 10, "disabled protocol")
    wait_log(lab, n1, "b1: Disabled after Cease notification")


def test_hold_timer(lab, a, b):
    """The neighbor stops responding."""
    n1, n2, *_ = start(lab, a, b, opts1="hold time 3;", opts2="hold time 3;")
    up(lab, n1, n2)
    n2.proc.send_signal(signal.SIGSTOP)
    try:
        wait_log(lab, n1, "b1: Error: Hold timer expired", 15)
        lab.wait(lambda: is_down(n1) and not n1.routes("protocol b1"), 5, "end of the session")
        s = n1.show("show protocols all b1")
        check("BGP Error: Hold timer expired" in s, s)
    finally:
        n2.proc.send_signal(signal.SIGCONT)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)


def test_link(lab, a, b):
    """The link goes down and up."""
    n1, n2, *_ = start(lab, a, b, opts1="hold time 90;", opts2="hold time 90;")
    up(lab, n1, n2)
    n2.ip("link", "set", "to-n1", "down")
    lab.wait(lambda: is_down(n1) and is_down(n2), 10, "end of the session")
    lab.wait(lambda: "Link down" in n1.show("show protocols all b1"), 5, "reason")
    lab.wait(lambda: "Neighbor lost" in n2.show("show protocols all b1"), 5, "reason")
    n2.ip("link", "set", "to-n1", "up")
    up(lab, n1, n2)


def test_ttl_security(lab, a, b):
    n1, n2, *_ = start(lab, a, b, opts1="ttl security on;", opts2="ttl security on;")
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)


def test_multihop(lab, a, b):
    """Addresses of loopback interfaces, one side only listens."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    for n, own, other, gw in ((n1, "10.99.0.1", "10.99.0.2", "192.0.2.2"), (n2, "10.99.0.2", "10.99.0.1", "192.0.2.1")):
        n.ip("addr", "add", own + "/32", "dev", "lo")
        n.ip("route", "add", other + "/32", "via", gw)
    addr = lambda c: c.replace("local 192.0.2.", "local 10.99.0.").replace("neighbor 192.0.2.", "neighbor 10.99.0.")
    static = "protocol static ll { ipv4; route %s/32 via %s; }\n"
    n1.start(a, addr(c1).replace("hold time 9;", "hold time 9; multihop 2; passive;") + static % ("10.99.0.2", "192.0.2.2"))
    n2.start(b, addr(c2).replace("hold time 9;", "hold time 9; multihop; source address 10.99.0.2;") + static % ("10.99.0.1", "192.0.2.1"))
    up(lab, n1, n2)
    s = n1.show("show protocols all b1")
    check("multihop" in s and "Source address:   10.99.0.1" in s, s)
    lab.wait(lambda: "via 192.0.2.2" in "\n".join(n1.routes("protocol b1").get("10.2.0.0/16", [])), 10, "resolved next hop")


def test_same_router_id(lab, a, b):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, c1)
    n2.start(b, c2.replace("router id 2.2.2.2", "router id 1.1.1.1"))
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)


def test_old_as_numbers(lab, a, b):
    """A side with a long AS number and the other one without support of them."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, c1.replace("(65000,65001)", "(65000,1)").replace("65001", "4200000001"))
    n2.start(b, c2.replace("as 65001", "external").replace("hold time 9;", "hold time 9; enable as4 off;"))
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    check("AS4" not in n1.show("show protocols all b1").split("Session:")[1].split("\n")[0], "AS4 session")
    r = "\n".join(n2.routes("protocol b1 all")["10.1.0.0/16"])
    check("BGP.as_path: 4200000001" in r, r)
    check("Neighbor AS:      4200000001" in n2.show("show protocols all b1"), "neighbor AS")


def test_no_capabilities(lab, a, b):
    n1, n2, *_ = start(lab, a, b, opts2="capabilities off;")
    up(lab, n1, n2)
    lab.wait(lambda: "10.2.0.0/16" in n1.routes("protocol b1") and "10.1.0.0/16" in n2.routes("protocol b1"), 10, "routes")
    check("2001:db8:2::/48" not in n1.routes("protocol b1"), "IPv6 was not negotiated")
    # No capability means no route refresh.
    r = n1.cli("reload in b1")
    check(r[0][0] == 8006, r)


def test_required_capabilities(lab, a, b):
    n1, n2, c1, c2 = start(lab, a, b, opts1="require extended messages;", opts2="disable after error;")
    lab.wait(lambda: n2.proto_state("b1")[0] == "down", 15, "disabled protocol")
    wait_log(lab, n2, "b1: Received: Required capability missing")
    check("Required capability missing" in n1.show("show protocols all b1"), "last error")
    n2.reconfigure(c2.replace("disable after error;", "enable extended messages;"))
    n2.cli("enable b1")
    up(lab, n1, n2)


def test_route_limit(lab, a, b):
    """The session is closed when there are too many routes."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, c1.replace("import all; export filter", "import all; receive limit 1 action disable; export filter"))
    n2.start(b, c2)
    lab.wait(lambda: n1.proto_state("b1")[0] == "down", 20, "disabled protocol")
    wait_log(lab, n2, "b1: Received: Maximum number of prefixes reached")
    s = n1.show("show protocols all b1")
    check("Automatic shutdown: Route limit exceeded" in s, s)


def test_reconfigure_options(lab, a, b):
    """Some options are changed without an end of the session, others are not."""
    n1, n2, c1, _ = start(lab, a, b)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    established = lambda: n2.log().count("b1: BGP session established")
    base = "debug protocols { events };\n"
    n2.reconfigure(base + open(n2.path("bird.conf")).read().split("\n", 1)[1])
    n1.reconfigure(c1.replace("hold time 9;", "hold time 9; check link off; require as4; require route refresh;"))
    wait_log(lab, n1, "Reconfigured")
    check(not is_down(n1), "restarted because of requirements")
    n1.reconfigure(c1.replace("next hop self;", "next hop keep; next hop self ebgp;"))
    lab.wait(lambda: n1.log().count("Reconfigured") == 2, 10, "reconfiguration")
    check(not is_down(n1), "restarted because of the next hop")
    check(established() == 0, "restarted")
    n1.reconfigure(c1.replace("hold time 9;", "hold time 9; allow local as 3; local role peer;"))
    wait_log(lab, n2, "b1: Received: Other configuration change")
    lab.wait(lambda: established() == 1, 20, "new session")
    up(lab, n1, n2)


def test_no_unneeded_reload(lab, a, b):
    """Reconfiguration of filters uses the import table instead of a refresh."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, copts="import table; export table;")
    bgp.exchange(lab, n1, n2)
    debug = "debug protocols { packets, events };\n"
    n2.reconfigure(debug + c2)
    n1.reconfigure(c1.replace("ipv4 { import all;", "ipv4 { import filter { bgp_med = 77; accept; };"))
    lab.wait(lambda: "BGP.med: 77" in "\n".join(n1.routes("protocol b1 all").get("10.2.0.0/16", [])), 10, "effect of the filter")
    check("Got ROUTE-REFRESH" not in n2.log(), "route refresh was sent")
    n1.cli("reload in b1")
    lab.wait(lambda: "10.2.0.0/16" in n1.routes("protocol b1"), 10, "routes")
    s = n1.show("show route import table b1.ipv4")
    check("10.2.0.0/16" in s and "10.12.0.0/16" in s, s)
    s = n1.show("show route export table b1.ipv4")
    check("10.1.0.0/16" in s and "10.11.0.0/16" in s, s)


def test_refresh(lab, a, b):
    """Without import tables, routes are asked from the neighbor."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    debug = "debug protocols { packets, events };\n"
    n1.start(a, debug + c1)
    n2.start(b, debug + c2)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n1.cli("reload in b1")
    for text in ("Got BEGIN-OF-RR", "Got END-OF-RR"):
        wait_log(lab, n1, f"b1: {text}")
    wait_log(lab, n2, "b1: Got ROUTE-REFRESH")
    wait_log(lab, n2, "b1: Sending END-OF-RR")
    n1.reconfigure(debug + c1.replace("ipv4 { import all;", "ipv4 { import where net != 10.2.0.0/16;"))
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes("protocol b1"), 10, "effect of the filter")
    check(set(n1.routes("protocol b1")) == {"10.12.0.0/16", "2001:db8:2::/48"}, n1.routes("protocol b1"))


def test_interface_range(lab, a, b):
    """Dynamic sessions over link-local addresses of selected interfaces."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    n1.start(a, LINK_LOCAL.format(range="to-*", opts=""))
    n2.start(b, LINK_LOCAL_PEER.format(opts=""))
    up(lab, n2)
    lab.wait(lambda: "2001:db8:2::/48" in n1.routes("protocol peer1"), 10, "route")
    s = n1.show("show protocols all peer1")
    check(re.search(r"Neighbor address: fe80::\S+%to-n2\n", s), s)
    # Another node on a new interface
    n3 = lab.node("n3")
    lab.link(n1, n3, ("fe80::1/64", "fe80::2/64"))
    n3.start(b, LINK_LOCAL_PEER.format(opts=""))
    up(lab, n3)
    lab.wait(lambda: n1.proto_state("peer2")[1] == UP, 10, "the second session")


LINK_LOCAL = """
router id 1.1.1.1;
protocol device {{ scan time 1; }}
protocol bgp dyn {{
  local as 65001; neighbor range fe80::/10 external;
  interface range "{range}"; strict bind; {opts}
  dynamic name "peer";
  ipv6 {{ import all; export none; }};
}}
"""
LINK_LOCAL_PEER = """
router id 2.2.2.2;
protocol device {{ scan time 1; }}
protocol static s6 {{ ipv6; route 2001:db8:2::/48 blackhole; }}
protocol bgp b1 {{
  local as 65002; neighbor fe80::1%'to-n1' as 65001;
  connect delay time 1; connect retry time 2; error wait time 1, 2; {opts}
  ipv6 {{ import all; export all; }};
}}
"""


def test_change_of_interface_range(lab, a, b):
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    n1.start(a, LINK_LOCAL.format(range="nothing", opts=""))
    n2.start(b, LINK_LOCAL_PEER.format(opts=""))
    lab.wait(lambda: "Connection refused" in n2.show("show protocols b1"), 10, "refused connection")
    n1.reconfigure(LINK_LOCAL.format(range="to-*", opts=""))
    up(lab, n2)
    n1.reconfigure(LINK_LOCAL.format(range="nothing", opts=""))
    n2.cli("restart b1")
    lab.wait(lambda: "Connection refused" in n2.show("show protocols b1"), 10, "refused connection")


def test_password_of_interface_range(lab, a, b):
    """The original accepts anybody there."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    n1.start(a, LINK_LOCAL.format(range="to-*", opts='password "secret";'))
    n2.start(b, LINK_LOCAL_PEER.format(opts='password "wrong";'))
    lab.wait(lambda: "Connection timed out" in n2.show("show protocols b1") or "Connect " in n2.show("show protocols b1"), 10, "attempt")
    check(n1.proto_state("peer1")[0] is None, "connected with a wrong password")
    n2.reconfigure(LINK_LOCAL_PEER.format(opts=""))
    lab.wait(lambda: n2.log().count("Reconfigured") == 1, 10, "reconfiguration")
    check(n1.proto_state("peer1")[0] is None, "connected without a password")
    n2.reconfigure(LINK_LOCAL_PEER.format(opts='password "secret";'))
    up(lab, n2)
    n1.reconfigure(LINK_LOCAL.format(range="to-*", opts='password "new";'))
    n2.reconfigure(LINK_LOCAL_PEER.format(opts='password "new";'))
    up(lab, n2)


def test_password_of_range(lab, a, b):
    n1, n2, _, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, bgp.DYNAMIC.format(opts='password "secret";'))
    n2.start(b, c2.replace("hold time 9;", 'hold time 9; password "secret";'))
    up(lab, n2)
    up(lab, n1, proto="peer1")


def test_dynamic_reconfigure(lab, a, b):
    """Spawned protocols follow their parent."""
    n1, n2, _, c2 = bgp.pair(lab, a, b, start=False)
    c1 = bgp.DYNAMIC.format(opts="")
    n1.start(a, c1)
    n2.start(b, c2)
    up(lab, n2)
    lab.wait(lambda: "10.2.0.0/16" in n1.routes("protocol peer1"), 10, "routes")
    n1.reconfigure(c1.replace("import all", "import where net != 10.2.0.0/16"))
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes(), 10, "effect of the filter")
    up(lab, n1, proto="peer1")
    n1.reconfigure(c1.replace("65001", "65009"))
    lab.wait(lambda: n1.proto_state("peer1")[0] is None, 10, "removal")
    n2.reconfigure(c2.replace("65001", "65009"))
    up(lab, n2)


def test_removal_of_dynamic(lab, a, b):
    """The original keeps them for ever."""
    n1, n2, _, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, bgp.DYNAMIC.format(opts="dynamic idle time 1; dynamic limit 3;"))
    n2.start(b, c2)
    for _ in range(4):
        up(lab, n2)
        up(lab, n1, proto="peer1")
        n2.cli("disable b1")
        lab.wait(lambda: n1.proto_state("peer1")[0] is None, 10, "removal")
        n2.cli("enable b1")
    up(lab, n2)


def test_recovery(lab, a, b):
    """A restarted daemon waits for routes of its neighbors before it announces
    its own ones, and before it cleans the kernel."""
    opts = "graceful restart on; graceful restart time 60;"
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts, opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    restart(n2, b, "debug protocols { states, events };\n" + c2, "-R")
    up(lab, n1, n2)
    wait_log(lab, n2, "Graceful restart started")
    wait_log(lab, n2, "Graceful restart done")
    bgp.exchange(lab, n1, n2)
    s = n1.show("show protocols all b1")
    check("Graceful restart" in s, s)
    # It did not take the whole recovery time.
    check("Neighbor graceful restart active" not in s, s)


def test_long_lived_return(lab, a, b):
    """The neighbor returns after its routes have become long-lived stale."""
    opts = "graceful restart on; graceful restart time 1; long lived graceful restart on; long lived stale time 60;"
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts, opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n2.stop(signal.SIGKILL)
    route = lambda: "\n".join(n1.routes("protocol b1 all").get("10.2.0.0/16", []))
    lab.wait(lambda: "(65535,6)" in route(), 20, "long-lived stale route")
    s = n1.show("show protocols all b1")
    check("LL stale timer:" in s and "Neighbor GR:    Long-lived" in s, s)
    os.unlink(n2.path("ctl"))
    n2.start(b, c2, "-R")
    up(lab, n1, n2)
    lab.wait(lambda: "10.2.0.0/16" in route() and "(65535,6)" not in route(), 15, "fresh route")


def test_secondary(lab, a, b):
    """The second best route is sent when the best one is rejected."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    other = "protocol static s5 { ipv4 { preference 250; }; route 10.1.0.0/16 unreachable; }\n"
    export = "import all; export filter { if source != RTS_STATIC then reject; bgp_med = 50; accept; };"
    c1 = c1.replace("protocol static s4 { ipv4;", "ipv4 table master4 sorted;\nprotocol static s4 { ipv4;")
    c1 = edited(c1, (export, 'import all; secondary; export where proto = "s4";')) + other
    n1.start(a, c1)
    n2.start(b, c2)
    up(lab, n1, n2)
    lab.wait(lambda: "10.1.0.0/16" in n2.routes("protocol b1"), 10, "the second route")
    n1.cli("disable s4")
    lab.wait(lambda: "10.1.0.0/16" not in n2.routes("protocol b1"), 10, "withdraw")
    n1.cli("enable s4")
    lab.wait(lambda: "10.1.0.0/16" in n2.routes("protocol b1"), 10, "the second route")


def test_bfd(lab, a, b):
    """BFD finds a dead neighbor sooner than the hold timer."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    bfd = 'protocol bfd { interface "*" { interval 100 ms; multiplier 3; }; }\n'
    slow = lambda c: bfd + c.replace("hold time 9;", "hold time 240; bfd on;")
    n1.start(a, slow(c1))
    n2.start(b, slow(c2))
    up(lab, n1, n2)
    lab.wait(lambda: re.search(r"192\.0\.2\.2 +\S+ +Up", n1.show("show bfd sessions")), 10, "BFD session")
    n2.proc.send_signal(signal.SIGSTOP)
    try:
        lab.wait(lambda: is_down(n1), 10, "end of the session")
        s = n1.show("show protocols all b1")
        check("Error: BFD session down" in s, s)
    finally:
        n2.proc.send_signal(signal.SIGCONT)
    up(lab, n1, n2)


def test_free_bind(lab, a, b):
    """The local address appears later."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.ip("addr", "del", "192.0.2.1/24", "dev", "to-n2")
    n1.start(a, c1.replace("hold time 9;", "hold time 9; multihop; strict bind; free bind; passive;"))
    n2.start(b, c2.replace("hold time 9;", "hold time 9; multihop;"))
    lab.wait(lambda: "Passive" in n1.show("show protocols b1"), 10, "listening")
    n1.ip("addr", "add", "192.0.2.1/24", "dev", "to-n2")
    up(lab, n1, n2)


def test_two_instances(lab, a, b):
    """Sessions with the same neighbor are not allowed at once."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    second = c1[c1.index("protocol bgp b1"):].replace("bgp b1", "bgp b2")
    n1.start(a, c1 + second)
    n2.start(b, c2)
    up(lab, n1, n2)
    check(n1.proto_state("b2")[0] == "start", n1.show("show protocols"))
    n1.cli("disable b1")
    lab.wait_up(n1, "b2", UP)
    up(lab, n2)


for t in (test_password_of_interface_range, test_removal_of_dynamic, test_change_of_interface_range):
    t.new_only = True


def general(text):
    """Replace times and addresses which are different in each run."""
    text = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", text)
    text = re.sub(r"fe80::[0-9a-f:]+", "LINK", text)
    text = re.sub(r"\d+\.\d{3}/(\d+|-)", r"N/\1", text)
    # Attempts to connect to a neighbor which does not run
    text = re.sub(r"(start  TIME) .*", r"\1", text)
    text = re.sub(r"\n    (Connect delay|Last error): .*", "", text)
    return "\n".join(line.rstrip() for line in text.splitlines())


def test_output(lab, a, b):
    """Everything about a session in all its states."""
    opts = (
        "graceful restart on; long lived graceful restart on; enable extended messages; advertise hostname; "
        "local role peer; require roles yes; hold time 30; description \"a session\"; start delay time 1; "
    )
    copts = "add paths tx; extended next hop; import table; receive limit 100 action warn; import limit 50 action block; export limit 70;"
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c1, c2 = (edited(c, ("hold time 9;", opts), ("next hop self;", copts)) for c in (c1, c2.replace("local role peer", "local role peer")))
    c1, c2 = f'hostname "one.example";\n{c1}', f'hostname "two";\n{c2}'.replace("add paths tx;", "add paths;")
    n1.start(a, c1)
    n2.start(b, c2)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    lab.wait(lambda: "2 imported, 2 exported" in n1.show("show protocols all b1"), 10, "all routes")
    lab.wait(lambda: "1 imported, 1 exported" in n1.show("show protocols all b1"), 10, "all routes")
    outputs = [n1.show("show protocols all b1")]
    n2.stop(signal.SIGKILL)
    lab.wait(lambda: "Neighbor GR" in n1.show("show protocols all b1") and is_down(n1), 10, "restart")
    outputs.append(re.sub(r"(?m)^( +BGP state: +)\w+$", r"\1STATE", n1.show("show protocols all b1")))
    n1.cli("disable b1")
    lab.wait(lambda: n1.proto_state("b1")[0] == "down", 10, "end")
    # The original still shows the restart, although it is over.
    outputs.append(re.sub(r"\n +Neighbor (graceful restart active|GR: .*)", "", n1.show("show protocols all b1")))
    for i, (found, wanted) in enumerate(zip(outputs, OUTPUTS)):
        found = general(found)
        diff = [f"-{w}\n+{f}" for f, w in zip(found.splitlines(), wanted.strip("\n").splitlines()) if f != w]
        check(found == wanted.strip("\n"), f"output {i}:\n" + "\n".join(diff) + "\n" + found)


OUTPUTS = (
    """
Name       Proto      Table      State  Since         Info
b1         BGP        ---        up     TIME  Established
  Description:    a session
  BGP state:          Established
    Neighbor address: 192.0.2.2
    Neighbor AS:      65002
    Local AS:         65001
    Neighbor ID:      2.2.2.2
    Local capabilities
      Multiprotocol
        AF announced: ipv4 ipv6
      Route refresh
      Extended message
      Graceful restart
        Restart time: 120
        AF supported: ipv4 ipv6
        AF preserved:
      4-octet AS numbers
      ADD-PATH
        RX:
        TX: ipv6
      Enhanced refresh
      Long-lived graceful restart
        LL stale time: 3600
        AF supported: ipv4 ipv6
        AF preserved:
      Hostname: one.example
      Role: peer
    Neighbor capabilities
      Multiprotocol
        AF announced: ipv4 ipv6
      Route refresh
      Extended message
      Graceful restart
        Restart time: 120
        AF supported: ipv4 ipv6
        AF preserved:
      4-octet AS numbers
      ADD-PATH
        RX: ipv6
        TX: ipv6
      Enhanced refresh
      Long-lived graceful restart
        LL stale time: 3600
        AF supported: ipv4 ipv6
        AF preserved:
      Hostname: two
      Role: peer
    Session:          external AS4
    Source address:   192.0.2.1
    Hold timer:       N/30
    Keepalive timer:  N/10
    Send hold timer:  N/60
  Channel ipv4
    State:          UP
    Table:          master4
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
    Routes:         2 imported, 2 exported, 2 preferred
    Route change stats:     received   rejected   filtered    ignored   accepted
      Import updates:              2          0          0          0          2
      Import withdraws:            0          0        ---          0          0
      Export updates:              4          2          0        ---          2
      Export withdraws:            0        ---        ---        ---          0
    BGP Next hop:   192.0.2.1
  Channel ipv6
    State:          UP
    Table:          master6
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
    Receive limit:  100
      Action:       warn
    Import limit:   50
      Action:       block
    Export limit:   70
      Action:       disable
    Routes:         1 imported, 1 exported, 1 preferred
    Route change stats:     received   rejected   filtered    ignored   accepted
      Import updates:              1          0          0          0          1
      Import withdraws:            0          0        ---          0          0
      Export updates:              2          1          0        ---          1
      Export withdraws:            0        ---        ---        ---          0
    BGP Next hop:   192.0.2.1
""",
    """
Name       Proto      Table      State  Since         Info
b1         BGP        ---        start  TIME
  Description:    a session
  BGP state:          STATE
    Neighbor address: 192.0.2.2
    Neighbor AS:      65002
    Local AS:         65001
    Neighbor graceful restart active
    Restart timer:    N/-
  Channel ipv4
    State:          START
    Table:          master4
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
    Routes:         2 imported, 0 exported, 2 preferred
    Route change stats:     received   rejected   filtered    ignored   accepted
      Import updates:              2          0          0          0          2
      Import withdraws:            0          0        ---          0          0
      Export updates:              4          2          0        ---          2
      Export withdraws:            0        ---        ---        ---          0
    Neighbor GR:    Regular
  Channel ipv6
    State:          START
    Table:          master6
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
    Receive limit:  100
      Action:       warn
    Import limit:   50
      Action:       block
    Export limit:   70
      Action:       disable
    Routes:         1 imported, 0 exported, 1 preferred
    Route change stats:     received   rejected   filtered    ignored   accepted
      Import updates:              1          0          0          0          1
      Import withdraws:            0          0        ---          0          0
      Export updates:              2          1          0        ---          1
      Export withdraws:            0        ---        ---        ---          0
    Neighbor GR:    Regular
""",
    """
Name       Proto      Table      State  Since         Info
b1         BGP        ---        down   TIME
  Description:    a session
  BGP state:          Down
    Neighbor address: 192.0.2.2
    Neighbor AS:      65002
    Local AS:         65001
  Channel ipv4
    State:          DOWN
    Table:          master4
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
  Channel ipv6
    State:          DOWN
    Table:          master6
    Preference:     100
    Input filter:   ACCEPT
    Output filter:  (unnamed)
    Receive limit:  100
      Action:       warn
    Import limit:   50
      Action:       block
    Export limit:   70
      Action:       disable
""",
)
