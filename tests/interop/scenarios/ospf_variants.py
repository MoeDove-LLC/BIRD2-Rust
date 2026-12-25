"""OSPF: address families, templates and announcements of restarts over a bad link."""

import os
import re
import sys
import time

from netlab import check
from scenarios.ospf_state import BOTH, FAST, V2, V3, acknowledged, area, conf, full, gr_conf, has_routes, leave, two

FAMILIES = (("ipv6", 0), ("ipv6 multicast", 32), ("ipv4", 64), ("ipv4 multicast", 96))


def test_address_families(lab, a, b):
    """Instances of OSPFv3 for unicast and multicast routes of both families."""
    n1, n2 = two(lab)

    def config(i):
        s = ""
        for ch, inst in FAMILIES:
            af = ch.split()[0]
            net = f"10.{i}.{inst}.0/24" if af == "ipv4" else f"2001:db8:{i}:{inst + 1:x}::/64"
            s += f"{af} table t{inst}; protocol static s{inst} {{ {af} {{ table t{inst}; }}; route {net} blackhole; }}\n"
            s += f"protocol ospf v3 a{inst} {{ {ch} {{ table t{inst}; import all; export where source = RTS_STATIC; }}; instance id {inst + 1}; "
            s += area(opts="type ptp;") + " }\n"
        return conf(i, "", v2=False, v3=False) + s

    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, config(i))
    for n, o in ((n1, 2), (n2, 1)):
        full(lab, n, 1, [f"a{inst}" for _, inst in FAMILIES])
        for ch, inst in FAMILIES:
            net = f"10.{o}.{inst}.0/24" if ch.startswith("ipv4") else f"2001:db8:{o}:{inst + 1:x}::/64"
            lab.wait(lambda: net in n.show(f"show route table t{inst} where source != RTS_STATIC"), 20, f"{net} on {n.name}")
        if n.impl == "new":
            for inst, name in ((0, "ipv6"), (32, "ipv6-mc"), (64, "ipv4"), (96, "ipv4-mc")):
                s = n.show(f"show protocols all a{inst}")
                check(re.search(rf"^\s+Channel {name}$", s, re.M), s)


def test_template(lab, a, b):
    """Areas, interfaces and channels come from a template."""
    n1, n2 = two(lab)
    template = "template ospf v2 t2 { ipv4 { import all; export where source = RTS_STATIC; }; " + area(opts="type ptp; cost 44;") + " }\n"
    own = 'protocol ospf v2 o2 from t2 { tick 1; area 0 { interface "eth0" { cost 55; hello 1; dead count 4; type ptp; }; }; }\n'
    n1.start(a, conf(1, "", v2=False, v3=False) + template + "protocol ospf v2 o2 from t2 { }\n")
    n2.start(b, conf(2, area(opts="type ptp;"), v3=False))
    for n, o in ((n1, 2), (n2, 1)):
        full(lab, n, 1, ("o2",))
        has_routes(lab, n, (o,), ("o2",))
    check("Cost: 44" in n1.show("show ospf interface o2"), n1.show("show ospf interface o2"))
    n1.reconfigure(conf(1, "", v2=False, v3=False) + template + own)
    lab.wait(lambda: "Cost: 55" in n1.show("show ospf interface o2"), 5, "own options before those of the template")
    check("changed state from Full" not in n1.log(), "adjacency was lost")


test_template.new_only = True


def test_restart_with_loss(lab, a, b):
    """The first announcement of a restart is lost."""
    n1, n2, sw = lab.node("n1"), lab.node("n2"), lab.node("sw")
    for i, n in enumerate((n1, n2), 1):
        lab.link(n, sw, names=("eth0", f"p{i}"))
        n.ip("addr", "add", f"192.0.2.{i}/24", "dev", "eth0")
        sw.ip("link", "set", f"p{i}", "promisc", "on")
    tool = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "lossy.py")
    wire = sw.popen(sys.executable, tool, "p1", "p2", ".")
    ar = area(opts="type ptp;").replace("dead count 4", "dead count 10")
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, gr_conf(i, ar))
    has_routes(lab, n1, (2,))
    has_routes(lab, n2, (1,))
    acknowledged(lab, n2, BOTH, "1.1.1.1")
    acknowledged(lab, n1, BOTH, "2.2.2.2")
    # Each packet of a type is lost for the first time
    wire.terminate()
    wire.wait()
    sw.popen(sys.executable, tool, "p1", "p2", "x...")
    leave(n1)
    for p in BOTH:
        lab.wait(lambda: re.search(rf"{p}: Neighbor \S+ on \S+ started graceful restart", n2.log()), 5, f"{p}: help")


test_restart_with_loss.new_only = True


def in_vrf(text):
    """The same configuration for a VRF with its own tables."""
    head, more = text.split("protocol ospf", 1)
    head = head.replace("ipv4 {", "ipv4 { table red4;").replace("ipv6 {", "ipv6 { table red6;").replace("ipv4;", "ipv4 { table red4; };").replace("ipv6;", "ipv6 { table red6; };")
    head = head.replace("protocol kernel {", 'protocol kernel { vrf "red"; kernel table 100;')
    more = ("protocol ospf" + more).replace("ipv4 {", "ipv4 { table red4;").replace("ipv6 {", "ipv6 { table red6;")
    more = re.sub(r"(protocol ospf v\d o\d \{)", r'\1 vrf "red";', more)
    return "ipv4 table red4; ipv6 table red6;\n" + head + more


def test_vrf(lab, a, b):
    """Neighbors in a VRF, over a point-to-point link and a broadcast one with a designated
    router, while the default VRF has the same addresses."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    for net in (1, 2, 3):
        lab.link(n1, n2, (f"192.0.{net}.1/24", f"192.0.{net}.2/24"), names=(f"eth{net}", f"eth{net}"))
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.ip("link", "add", "red", "type", "vrf", "table", "100")
        n.ip("link", "set", "red", "up")
        for net in (1, 2):
            n.ip("link", "set", f"eth{net}", "master", "red")
            n.ip("addr", "add", f"2001:db8:f{net}::{i}/64", "dev", f"eth{net}")
        ifaces = f'area 0 {{ interface "eth1" {{ {FAST} type ptp; }}; interface "eth2" {{ {FAST} type broadcast; }}; interface "eth3" {{ {FAST} }}; }};'
        n.start(impl, in_vrf(conf(i, ifaces)))
    for n, o in ((n1, 2), (n2, 1)):
        full(lab, n, 2)
        for net, six in ((f"10.{o}.0.0/16", "-4"), (f"2001:db8:{o}::/48", "-6")):
            lab.wait(lambda: net in n.ip(six, "route", "show", "table", "100"), 20, f"{net} in the kernel table of the VRF")
        s = n.show("show ospf neighbors o2") + n.show("show ospf neighbors o3")
        check("eth3" not in s and s.count("eth1") == 2 and s.count("eth2") == 2, s)
    # An interface leaves the VRF and returns
    n2.ip("link", "set", "eth1", "nomaster")
    for n in (n1, n2):
        full(lab, n, 1)
    n2.ip("link", "set", "eth1", "master", "red")
    n2.ip("addr", "add", "2001:db8:f1::2/64", "dev", "eth1", check=False)
    for n in (n1, n2):
        full(lab, n, 2)


def test_password_windows(lab, a, b):
    """One password replaces another in time without a loss of adjacency."""
    n1, n2 = two(lab)
    now = time.time()
    at = lambda t: time.strftime('"%Y-%m-%d %H:%M:%S"', time.localtime(now + t))
    old = f'password "first" {{ id 1; algorithm %s; generate to {at(14)}; accept to {at(18)}; }};'
    new = f'password "second" {{ id 2; algorithm %s; generate from {at(14)}; accept from {at(10)}; }};'
    # A few packets with the first one may come later, so it is accepted for longer
    auth = lambda alg: "type ptp; authentication cryptographic; " + (old + new) % (alg, alg)
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        c = conf(i, "", v2=False, v3=False) + V3.format(opts="", areas=area(opts=auth("hmac sha256"))) + V2.format(opts="", areas=area(opts=auth("keyed md5")))
        n.start(impl, c)
    for n in (n1, n2):
        full(lab, n, 1, timeout=12)
    time.sleep(max(0, now + 24 - time.time()))
    for n in (n1, n2):
        full(lab, n, 1, timeout=1)
        bad = [t for t in n.log().splitlines() if "changed state from Full" in t or "Authentication failed" in t or "No suitable" in t]
        check(not bad, "\n".join(bad))
