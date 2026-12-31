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


def test_local_address_of_interface_range(lab, a, b):
    """The address is bound on each interface, even before it is there. The
    original aborts."""
    n1, n2, _, c2 = bgp.pair(lab, a, b, start=False)
    n1.ip("addr", "del", "192.0.2.1/24", "dev", "to-n2")
    n1.start(a, bgp.DYNAMIC.format(opts='interface range "to-*"; strict bind; free bind;'))
    n2.start(b, c2)
    n1.ip("addr", "add", "192.0.2.1/24", "dev", "to-n2")
    up(lab, n2)
    up(lab, n1, proto="peer1")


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


UNNUMBERED = """
router id {n}.{n}.{n}.{n};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{n}.0.0/16 blackhole; }}
protocol static s6 {{ ipv6; route 2001:db8:{n}::/48 blackhole; }}
neighbor table peers;
protocol radv ra1 {{
  neighbors {{ table peers; }};
  interface "to-*" {{ router discovery yes; max ra interval 4; min delay 1; }};
}}
protocol bgp root {{
  local as 6500{n}; neighbor range fe80::/64 external;
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  dynamic name "auto_"; dynamic name digits 2;
  ipv4 {{ export where source = RTS_STATIC; import all; extended next hop; }};
  ipv6 {{ export where source = RTS_STATIC; import all; }};
  neighbors {{ table peers; export all; }};
}}
"""


def test_unnumbered(lab, a, b):
    """Sessions with routers found by router advertisements, the example in the
    documentation."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    n1.start(a, UNNUMBERED.format(n=1))
    n2.start(b, UNNUMBERED.format(n=2))
    lab.wait(lambda: n1.proto_state("auto_01")[1] == UP and n2.proto_state("auto_01")[1] == UP, 20, "sessions")
    for n, i in ((n1, 2), (n2, 1)):
        has = lambda: {f"10.{i}.0.0/16", f"2001:db8:{i}::/48"} <= set(n.routes("protocol auto_01"))
        lab.wait(has, 10, "routes")
        s = n.show("show route protocol auto_01")
        check(len(re.findall(r"via fe80::\S+ on to-n", s)) == 2, s)
    if a != "new":
        return
    # The session continues without the advertisements, but it is the last one.
    n2.cli("disable ra1")
    lab.wait(lambda: "fe80::" not in n1.show("show route table peers"), 10, "loss of the neighbor")
    up(lab, n1, proto="auto_01")
    n2.cli("disable auto_01")
    lab.wait(lambda: n1.proto_state("auto_01")[0] is None, 10, "removal")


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
    s = lambda: n1.show("show protocols all b1")
    check("Graceful restart" in s(), s())
    # It does not take the whole recovery time.
    lab.wait(lambda: "Neighbor graceful restart active" not in s(), 10, "End-of-RIB")


def test_planned_restart(lab, a, b):
    """The command `graceful restart` closes the session without a notification, so
    the neighbor keeps routes."""
    opts = "graceful restart on; graceful restart time 60;"
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts, opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n2.cli("graceful restart")
    n2.proc.wait(10)
    n2.proc = None
    lab.wait(lambda: is_down(n1), 10, "end of the session")
    s = n1.show("show protocols all b1")
    check("Neighbor graceful restart active" in s and "Restart timer:" in s, s)
    check("10.2.0.0/16" in n1.routes("protocol b1"), "routes were not kept")
    check("Received:" not in n1.log(), n1.log())
    n2.start(b, c2, "-R")
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    lab.wait(lambda: "Neighbor graceful restart active" not in n1.show("show protocols all b1"), 10, "End-of-RIB")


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


def test_repeated_restart(lab, a, b):
    """The neighbor restarts once more before it has announced its routes, and then both
    routers restart at once."""
    opts = "graceful restart on; graceful restart time 60;"
    # Only the restarted router connects. A second connection, opened at the same moment by the
    # other side, may come just after the session is established: that is one more restart.
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts + " passive;", opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    nets = set(n1.routes("protocol b1"))
    is_active = lambda: "Neighbor graceful restart active" in n1.show("show protocols all b1")
    # Another protocol keeps End-of-RIB away for the whole recovery time.
    wait = "graceful restart wait 60;\nprotocol bgp b9 { local 192.0.2.2 as 65002; neighbor 192.0.2.9 as 65009; graceful restart on; ipv4 { import all; export none; }; }\n"
    # The original advertises preserved forwarding with -R. Without
    # that claim the old routes expire at the first reconnection.
    for kept in (nets if b == "ref" else set(), set()):
        restart(n2, b, wait + c2, "-R")
        up(lab, n1, n2)
        check(is_active() == (b == "ref"), n1.show("show protocols all b1"))
        check(set(n1.routes("protocol b1")) == kept, f"{n1.routes('protocol b1')} instead of {kept}")
    # The restart without recovery ends it.
    restart(n2, b, c2)
    up(lab, n1, n2)
    lab.wait(lambda: not is_active(), 10, "end of the restart")
    bgp.exchange(lab, n1, n2)
    for n in (n1, n2):
        n.stop(signal.SIGKILL)
    for n, impl, c in ((n1, a, c1), (n2, b, c2)):
        os.unlink(n.path("ctl"))
        n.start(impl, c, "-R")
    # They do not wait for each other.
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    lab.wait(lambda: not is_active(), 10, "end of the restart")


def test_new_interface(lab, a, b):
    """The interface is removed, and another one gets its name."""
    n1, n2, *_ = start(lab, a, b, opts1="interface \"to-n2\"; strict bind;", opts2="hold time 90;")
    for _ in range(2):
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
        n1.ip("link", "del", "to-n2")
        lab.wait(lambda: is_down(n1) and is_down(n2), 10, "end of the session")
        lab.wait(lambda: "Neighbor lost" in n1.show("show protocols all b1"), 5, "reason")
        lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)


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


def test_send_hold_timer(lab, a, b):
    """The neighbor sends messages, but it does not read ours."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    # Small buffers are full soon.
    n1.run("sh", "-c", "echo 4096 4096 4096 > /proc/sys/net/ipv4/tcp_wmem")
    n2.run("sh", "-c", "echo 4096 4096 4096 > /proc/sys/net/ipv4/tcp_rmem")
    routes = "".join(f"route 100.64.{i // 64}.{i % 64 * 4}/30 blackhole {{ bgp_community.add((1, {i})); }};\n" for i in range(4000))
    n1.start(a, c1.replace("hold time 9;", "hold time 6; send hold time 6;") + "protocol static big { ipv4;\n" + routes + "}\n")
    n2.start(b, c2.replace("hold time 9;", "hold time 6; disable rx;"))
    wait_log(lab, n1, "b1: Error: Send hold timer expired", 30)
    lab.wait(lambda: "Error: Send hold timer expired" in n1.show("show protocols all b1"), 5, "last error")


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


def test_graceful_bfd(lab, a, b):
    """The end of a BFD session starts a graceful restart, also when the old connection
    of the neighbor still exists."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    bfd = 'protocol bfd { interface "*" { interval 100 ms; multiplier 3; }; }\n'
    slow = lambda c: bfd + c.replace("hold time 9;", "hold time 240; bfd graceful; graceful restart on;")
    n1.start(a, slow(c1))
    n2.start(b, slow(c2))
    for _ in range(2):
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
        lab.wait(lambda: all(" Up " in n.show("show bfd sessions") for n in (n1, n2)), 10, "BFD sessions")
        n2.proc.send_signal(signal.SIGSTOP)
        try:
            lab.wait(lambda: is_down(n1), 10, "end of the session")
            s = n1.show("show protocols all b1")
            check("Neighbor graceful restart active" in s, s)
            check("10.2.0.0/16" in n1.routes("protocol b1"), "routes were not kept")
        finally:
            n2.proc.send_signal(signal.SIGCONT)
        up(lab, n1, n2)
        lab.wait(lambda: "Neighbor graceful restart active" not in n1.show("show protocols all b1"), 10, "end of the restart")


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




def general(text):
    """Replace times and addresses which are different in each run."""
    text = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", text)
    text = re.sub(r"fe80::[0-9a-f:]+", "LINK", text)
    text = re.sub(r"\d+\.\d{3}/(\d+|-)", r"N/\1", text)
    # Attempts to connect to a neighbor which does not run
    text = re.sub(r"(start  TIME) .*", r"\1", text)
    text = re.sub(r"\n    (Connect delay|Last error): .*", "", text)
    # A route which comes from the neighbor during the feed is announced, and maybe fed too.
    text = re.sub(r"(Export updates: ) +\d+ +\d+", r"\1 N N", text)
    return "\n".join(line.rstrip() for line in text.splitlines())


def test_output(lab, a, b):
    """Everything about a session in all its states."""
    opts = (
        "/* as original */ graceful restart on; long lived graceful restart on; enable extended messages; advertise hostname; "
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
      Export updates:  N N          0        ---          2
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
      Export updates:  N N          0        ---          1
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
      Export updates:  N N          0        ---          2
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
      Export updates:  N N          0        ---          1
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


def test_keys(lab, a, b):
    """TCP-AO, or a message about its absence in the kernel."""
    keys = "authentication ao; keys { key { id 1; secret \"one\"; algorithm hmac sha256; }; key { id 2; secret \"two\"; preferred; }; };"
    n1, n2, c1, c2 = start(lab, a, b, opts1=keys, opts2=keys)
    lab.wait(lambda: not is_down(n1) or n1.proto_state("b1")[0] == "down", 10, "end of the start")
    if is_down(n1):
        for x in ("Kernel does not support TCP-AO signatures", "Cannot add TCP-AO key 2/2 to BGP listening socket", "No usable TCP-AO key"):
            check(x in n1.log(), n1.log())
        s = n1.show("show protocols all b1")
        check("Error: Authentication failed" in s, s)
        return
    bgp.exchange(lab, n1, n2)
    s = n1.show("show protocols all b1")
    check(re.search(r"TCP-AO:\n +Current key: +2\n +RNext key: +2\n", s), s)


def test_vrf(lab, a, b):
    """A session within a VRF does not use other interfaces."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.ip("link", "add", "red", "type", "vrf", "table", "100")
    n1.ip("link", "set", "red", "up")
    n1.ip("link", "set", "to-n2", "master", "red")
    n1.ip("addr", "replace", "2001:db8::1/64", "dev", "to-n2")
    n1.start(a, c1.replace("protocol bgp b1 {", 'protocol bgp b1 { vrf "red";'))
    n2.start(b, c2)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n1.reconfigure(c1)
    lab.wait(lambda: is_down(n2), 10, "end of the session")
    n1.reconfigure(c1.replace("protocol bgp b1 {", 'protocol bgp b1 { vrf "red";'))
    up(lab, n1, n2)


DAMPING = "import damping { half life 60; reuse 750; suppress 1500; max suppress time 240; withdraw penalty 1000; change penalty 500; };"


def test_damping_and_refresh(lab, a, b):
    """Repeated announcements are not flaps, with an import table and without it."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c1 = edited(c1, ("ipv4 { import all;", "ipv4 { import all; " + DAMPING))
    n1.start(a, "debug protocols { packets };\n" + c1)
    n2.start(b, c2)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)

    def flap():
        n2.cli("disable s4")
        lab.wait(lambda: not {"10.2.0.0/16", "10.12.0.0/16"} & set(n1.routes()), 10, "withdraw")
        n2.cli("enable s4")

    def penalty():
        found = re.search(r"10\.2\.0\.0/16.*?\b(\d{3,})\b", n1.show("show damping b1"), re.S)
        return int(found[1]) if found else 0

    flap()
    lab.wait(lambda: "10.2.0.0/16" in n1.routes(), 10, "return of the route")
    check(0 < penalty() <= 1000, n1.show("show damping b1"))
    refreshes = lambda: n1.log().count("b1: Got END-OF-RR")
    for i in range(3):
        n1.cli("reload in b1")
        lab.wait(lambda: refreshes() == 2 * (i + 1), 10, "route refresh of both channels")
    check(0 < penalty() <= 1000, n1.show("show damping b1"))
    check("10.2.0.0/16" in n1.routes(), "suppressed by route refreshes")
    # The import table contains suppressed routes too.
    n1.reconfigure(c1.replace("ipv4 { import all;", "ipv4 { import table; import all;"))
    lab.wait(lambda: is_down(n1), 10, "restart of the session")
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    # The restart has cleaned the history.
    flap()
    lab.wait(lambda: "10.2.0.0/16" in n1.routes(), 10, "return of the route")
    flap()
    lab.wait(lambda: "10.2.0.0/16" in n1.routes("damped"), 10, "suppressed route")
    before = penalty()
    for _ in range(3):
        n1.cli("reload in b1")
    lab.wait(lambda: "10.2.0.0/16" in n1.show("show route import table b1.ipv4"), 10, "route in the import table")
    check("10.2.0.0/16" in n1.routes("damped") and penalty() <= before, "a reload has changed the penalty")
    n1.cli("clear damping b1")
    lab.wait(lambda: "10.2.0.0/16" in n1.routes(), 10, "reuse of the route")


def test_rpki_reload(lab, a, b):
    """Changes of ROA tables are applied by a route refresh when it is allowed."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    roa = "roa4 table r { min settle time 10 ms; max settle time 20 ms; };\n"
    static = "protocol static roas { roa4 { table r; }; route 10.2.0.0/16 max 24 as 64999; }\n"
    c1 = edited(c1, ("ipv4 { import all;", "ipv4 { import where roa_check(r, net, bgp_path.last) != ROA_INVALID; rpki reload interval 1;"))
    n1.start(a, c1.replace("protocol device", roa + static + "protocol device", 1))
    n2.start(b, c2)
    up(lab, n1, n2)
    has = lambda: "10.2.0.0/16" in n1.routes("protocol b1")
    lab.wait(lambda: "10.12.0.0/16" in n1.routes("protocol b1"), 10, "routes")
    check(not has(), "an invalid route")
    for _ in range(2):
        n1.cli("disable roas")
        lab.wait(has, 10, "unknown route")
        n1.cli("enable roas")
        lab.wait(lambda: not has(), 10, "removal of the invalid route")
    check("reload not active" not in n1.log(), "warning")


FLOW = """flow4 table f4;
protocol static flows { flow4; route flow4 { dst 10.2.1.0/24; proto 6; }; route flow4 { dst 10.3.1.0/24; proto 6; }; }
"""


def test_flowspec_validation(lab, a, b):
    """Flow specifications are usable only together with a route to the
    destination from the same neighbor."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    trie = "ipv4 table master4 { trie; };\nflow4 table f4;\n"
    n1.start(a, trie + edited(c1, ("  ipv6 { import all;", "  flow4 { import all; export none; validate; };\n  ipv6 { import all;")))
    c2 = edited(c2, ("  ipv6 { import all;", "  flow4 { import none; export all; };\n  ipv6 { import all;"))
    n2.start(b, FLOW + c2)
    up(lab, n1, n2)
    flows = lambda: {net.split("; ")[0].split()[-1]: "unreachable" not in "".join(lines) for net, lines in n1.routes("table f4").items()}
    lab.wait(lambda: flows() == {"10.2.1.0/24": True, "10.3.1.0/24": False}, 10, "flow specifications")
    n2.reconfigure(FLOW + edited(c2, ("route 10.2.0.0/16 blackhole;", "route 10.3.0.0/16 blackhole;")))
    lab.wait(lambda: flows() == {"10.2.1.0/24": False, "10.3.1.0/24": True}, 10, "repeated validation")


def test_graceful_notification(lab, a):
    """Both sides retain routes during the interruption under RFC 8538."""
    opts = "hold time 3; graceful restart on; graceful restart notification; graceful restart time 60;"
    n1, n2, c1, _ = start(lab, a, a, opts1=opts, opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n2.proc.send_signal(signal.SIGSTOP)
    try:
        wait_log(lab, n1, "b1: Error: Hold timer expired", 15)
        lab.wait(lambda: is_down(n1), 5, "end of the session")
        check("10.2.0.0/16" in n1.routes("protocol b1"), "routes were not kept")
    finally:
        n2.proc.send_signal(signal.SIGCONT)
    wait_log(lab, n2, "b1: Received: Hold timer expired")
    check("10.1.0.0/16" in n2.routes("protocol b1"), "routes were not kept")
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    # The new instance must not infer F from the previous session.
    n1.reconfigure(edited(c1, ("hold time 3;", "hold time 4;")))
    wait_log(lab, n2, "Received: Other configuration change")
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    caps = n2.show("show protocols all b1").split("Neighbor capabilities")[1]
    check("Restart recovery" not in caps and re.search(r"(?m)^ +AF preserved: *$", caps), caps)
    # Shutdown is final.
    n2.cli("disable b1")
    wait_log(lab, n1, r"b1: Received: Hard reset \(Administrative shutdown\)")
    lab.wait(lambda: not n1.routes("protocol b1"), 10, "removal of routes")


NEW = (
    test_change_of_interface_range,
    test_damping_and_refresh,
    test_graceful_notification,
    test_local_address_of_interface_range,
    test_password_of_interface_range,
    test_removal_of_dynamic,
    test_rpki_reload,
)
for t in NEW:
    t.new_only = True
