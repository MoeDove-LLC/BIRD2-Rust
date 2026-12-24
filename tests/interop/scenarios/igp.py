"""Interior routing protocols between three nodes in a row."""

from netlab import check

BASE = """
router id {rid};
protocol device {{ scan time 1; }}
protocol direct {{ ipv4; ipv6; interface "lo"; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; }}
protocol kernel k6 {{ ipv6 {{ export where source != RTS_DEVICE; }}; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; }}
protocol static s6 {{ ipv6; route 2001:db8:{i}::/48 blackhole; }}
"""
OSPF = """
protocol ospf v2 o2 {
  ipv4 { import all; export where source = RTS_STATIC; };
  area 0 { interface "to-*" { hello 1; dead count 4; %s }; interface "lo" { stub; }; };
}
protocol ospf v3 o3 {
  # OSPFv3 runs only on interfaces with a link-local address, "lo" has none.
  ipv6 { import all; export where source = RTS_STATIC || (source = RTS_DEVICE && net.len = 128); };
  area 0 { interface "to-*" { hello 1; dead count 4; %s }; interface "lo" { stub; }; };
}
"""
RIP = """
protocol rip r4 { ipv4 { import all; export where source ~ [RTS_STATIC, RTS_RIP, RTS_DEVICE]; }; interface "to-*" { update time 2; %s }; }
protocol rip ng r6 { ipv6 { import all; export where source ~ [RTS_STATIC, RTS_RIP, RTS_DEVICE]; }; interface "to-*" { update time 2; }; }
"""
BABEL = """
protocol babel bb {
  ipv4 { import all; export where source ~ [RTS_STATIC, RTS_BABEL, RTS_DEVICE]; };
  ipv6 { import all; export where source ~ [RTS_STATIC, RTS_BABEL, RTS_DEVICE]; };
  interface "to-*" { type wired; hello interval 1 s; update interval 2 s; %s };
}
"""


def row(lab, impls, conf):
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    for i, n in enumerate(nodes, 1):
        n.ip("addr", "add", f"172.16.0.{i}/32", "dev", "lo")
        n.ip("addr", "add", f"2001:db8:ffff::{i}/128", "dev", "lo")
    lab.link(nodes[0], nodes[1], ("192.0.2.1/30", "192.0.2.2/30"), ("2001:db8:12::1/64", "2001:db8:12::2/64"))
    lab.link(nodes[1], nodes[2], ("192.0.2.5/30", "192.0.2.6/30"), ("2001:db8:23::1/64", "2001:db8:23::2/64"))
    for i, (n, impl) in enumerate(zip(nodes, impls), 1):
        n.start(impl, BASE.format(rid=f"{i}.{i}.{i}.{i}", i=i) + conf)
    return nodes


def converge(lab, nodes, timeout=40, six=True):
    n1, _, n3 = nodes
    want1 = ["10.2.0.0/16", "10.3.0.0/16"] + (["2001:db8:2::/48", "2001:db8:3::/48"] if six else [])
    want3 = ["10.1.0.0/16", "10.2.0.0/16"] + (["2001:db8:1::/48", "2001:db8:2::/48"] if six else [])
    for n, want in ((n1, want1), (n3, want3)):
        lab.wait(lambda: all(w in n.kernel_routes() + n.ip("-6", "route", "show", "proto", "bird") for w in want), timeout, f"convergence of {n.name}")
    # The middle node may get its routes a little later than the ends.
    pings = [("172.16.0.1", "172.16.0.3")] + ([("2001:db8:ffff::1", "2001:db8:ffff::3")] if six else [])
    for src, dst in pings:
        lab.wait(lambda: " 0% packet loss" in n1.run("ping", "-c1", "-W1", "-I", src, dst, check=False), 15, f"ping {dst}")


def failure(lab, nodes):
    nodes[2].ip("link", "set", "to-n2", "down")
    lab.wait(lambda: "10.3.0.0/16" not in nodes[0].kernel_routes(), 60, "removal of routes behind a dead link")
    nodes[2].ip("link", "set", "to-n2", "up")
    nodes[2].ip("addr", "add", "2001:db8:23::2/64", "dev", "to-n2", check=False)
    converge(lab, nodes, 60)


def test_ospf_broadcast(lab, a, b):
    nodes = row(lab, (a, b, a), OSPF % ("wait 3;", "wait 3;"))
    converge(lab, nodes)
    for p in ("o2", "o3"):
        s = nodes[1].show(f"show ospf neighbors {p}")
        check(s.count("Full/") == 2, s)
    failure(lab, nodes)


def test_ospf_ptp_auth(lab, a, b):
    auth = 'type ptp; authentication cryptographic; password "abc" { id 5; algorithm %s; };'
    nodes = row(lab, (a, b, a), OSPF % (auth % "hmac sha256", auth % "hmac sha512"))
    converge(lab, nodes)


def test_ospf_same_view(lab, a, b):
    """The link state database looks the same on all nodes."""
    nodes = row(lab, (a, b, a), OSPF % ("type ptp;", "type ptp;"))
    converge(lab, nodes)
    import re

    def view(n):
        s = "".join(n.show(f"show ospf topology all {p}") for p in ("o2", "o3"))
        return re.sub(r"distance \d+", "distance", s)

    lab.wait(lambda: view(nodes[0]) == view(nodes[1]) == view(nodes[2]), 15, "equal topology")


def test_rip(lab, a, b):
    nodes = row(lab, (a, b, a), RIP % 'authentication cryptographic; password "abc" { algorithm hmac sha256; };')
    converge(lab, nodes)


def test_babel(lab, a, b):
    nodes = row(lab, (a, b, a), BABEL % "")
    converge(lab, nodes)
    failure(lab, nodes)


def test_babel_auth(lab, a, b):
    nodes = row(lab, (a, b, a), BABEL % 'authentication mac; password "0123456789abcdef" { algorithm blake2s256; };')
    converge(lab, nodes)


for t in (test_ospf_broadcast, test_rip, test_babel):
    t.weight = 3
