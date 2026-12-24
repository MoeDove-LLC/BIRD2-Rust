"""VPN services: L3VPN, EVPN with bridges, flow specification, aggregator."""

import re

from netlab import check
from scenarios.basic import normalise

L3VPN = """
router id {i}.{i}.{i}.{i};
mpls domain mdom;
mpls table mtab;
vpn4 table vpntab4;
vpn6 table vpntab6;
ipv4 table vrf4;
ipv6 table vrf6;
protocol device {{ scan time 1; }}
protocol static {{ ipv4 {{ table vrf4; }}; route 10.{i}.0.0/16 blackhole; }}
protocol static {{ ipv6 {{ table vrf6; }}; route 2001:db8:{i}::/48 blackhole; }}
protocol l3vpn vpn1 {{
  ipv4 {{ table vrf4; }}; ipv6 {{ table vrf6; }};
  vpn4 {{ table vpntab4; }}; vpn6 {{ table vpntab6; }};
  mpls {{ label policy prefix; }};
  rd 65000:{i}; import target [(rt, 65000, 1)]; export target [(rt, 65000, 1), (rt, 65000, {i}0)];
}}
protocol bgp b1 {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; direct;
  connect delay time 1; connect retry time 2;
  vpn4 mpls {{ table vpntab4; import all; export all; next hop self; extended next hop on; }};
  vpn6 mpls {{ table vpntab6; import all; export all; next hop self; extended next hop on; }};
  mpls {{ label policy aggregate; }};
}}
"""


def test_l3vpn(lab, a, b):
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    n1.start(a, L3VPN.format(i=1, j=2))
    n2.start(b, L3VPN.format(i=2, j=1))
    for n, j in ((n1, 2), (n2, 1)):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: f"10.{j}.0.0/16" in n.routes("table vrf4") and f"2001:db8:{j}::/48" in n.routes("table vrf6"), 15, "routes of the other site")
        r = "\n".join(n.routes("table vrf4 all")[f"10.{j}.0.0/16"])
        check("mpls " in r and f"(rt, 65000, {j}0)" in r, r)
        # The route of the other site is not exported back.
        v = n.routes("table vpntab4")
        check(sorted(v) == ["65000:1 10.1.0.0/16", "65000:2 10.2.0.0/16"], str(v))
    n2.cli("disable static1")
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes("table vrf4"), 10, "withdraw")


EVPN = """
router id {i}.{i}.{i}.{i};
evpn table evpntab;
eth table etab;
protocol device {{ scan time 1; }}
protocol bridge br1 {{ eth {{ table etab; import all; export all; }}; bridge device "br0"; }}
protocol evpn e1 {{
  eth {{ table etab; }}; evpn {{ table evpntab; }};
  rd 65000:{i}; route target (rt, 65000, 10);
  encapsulation vxlan {{ tunnel device "vx0"; router address 192.0.2.{i}; }};
  vni 100;
}}
protocol bgp b1 {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; direct;
  connect delay time 1; connect retry time 2;
  evpn {{ table evpntab; import all; export all; }};
}}
"""


def test_evpn_vxlan(lab, a, b):
    """Two bridges connected by VXLAN with addresses distributed by BGP."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"))
    hosts = []
    for i, n in enumerate((n1, n2), 1):
        h = lab.node(f"h{i}")
        lab.link(n, h, names=("port1", "eth0"))
        h.ip("addr", "add", f"10.0.0.{i}/24", "dev", "eth0")
        h.ip("link", "set", "eth0", "address", f"02:00:00:00:00:0{i}")
        n.ip("link", "add", "br0", "type", "bridge")
        n.ip("link", "add", "vx0", "type", "vxlan", "id", "100", "local", f"192.0.2.{i}", "dstport", "4789", "nolearning")
        for x in ("port1", "vx0"):
            n.ip("link", "set", x, "master", "br0")
        for x in ("br0", "vx0"):
            n.ip("link", "set", x, "up")
        hosts.append(h)
    n1.start(a, EVPN.format(i=1, j=2))
    n2.start(b, EVPN.format(i=2, j=1))
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: "imet" in n.show("show route table evpntab"), 10, "multicast route")
    lab.wait(lambda: " 0% packet loss" in hosts[0].run("ping", "-c1", "-W1", "10.0.0.2", check=False), 20, "traffic between the sites")
    for n, j in ((n1, 2), (n2, 1)):
        lab.wait(lambda: re.search(rf"02:00:00:00:00:0{j} dev vx0.*dst 192.0.2.{j}", n.run("/sbin/bridge", "fdb", "show")), 15, "forwarding entry of the other host")


FLOW = """
router id {i}.{i}.{i}.{i};
flow4 table f4;
flow6 table f6;
protocol device {{}}
protocol static {{ flow4;
  route flow4 {{ dst 10.{i}.0.0/16; proto = 6; dport 80, 443, 1000..2000; tcp flags 0x02/0x12; }} {{ bgp_ext_community.add((generic, 0x80060000, 0x0)); }};
  route flow4 {{ src 10.0.0.0/8; length > 1400 && < 1500; dscp 46; fragment is_fragment || !first_fragment; }};
}}
protocol static {{ flow6; route flow6 {{ dst 2001:db8:{i}::/48; next header 17; label 0x5; }}; }}
protocol bgp b1 {{
  local 192.0.2.{i} as 6500{i}; neighbor 192.0.2.{j} as 6500{j};
  connect delay time 1; connect retry time 2;
  flow4 {{ import all; export all; }};
  flow6 {{ import all; export all; }};
}}
"""


def test_flowspec(lab, a, b):
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"))
    n1.start(a, FLOW.format(i=1, j=2))
    n2.start(b, FLOW.format(i=2, j=1))
    views = []
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: len(n.routes("protocol b1")) == 3, 10, "flow rules")
        views.append(sorted(n.routes("table f4")) + sorted(n.routes("table f6")))
    check(views[0] == views[1], f"different rules: {views}")


AGGREGATOR = """
router id 1.1.1.1;
ipv6 table agg;
protocol device {}
protocol static { ipv6; route 2001:db8:0::/48 unreachable { bgp_path.prepend(65432); }; route 2001:db8:1::/48 unreachable; route 2001:db8:2::/48 unreachable; }
protocol static { ipv6 { import filter { bgp_med = 1; bgp_community = -empty-.add((65533,1)); accept; }; }; route 2001:db8:1::/48 unreachable; route 2001:db8:2::/48 unreachable; }
protocol static { ipv6 { import filter { bgp_med = 1; bgp_community = -empty-.add((65533,2)); accept; }; }; route 2001:db8:2::/48 unreachable; }
protocol aggregator {
  table master6; peer table agg;
  export all;
  aggregate on net, (defined(bgp_med));
  merge by { print "merging ", routes; accept; };
}
"""


def test_aggregator(lab, a, b):
    out = []
    for i, impl in enumerate((a, b)):
        n = lab.node(f"n{i}")
        n.start(impl, AGGREGATOR)
        lab.wait(lambda: len(n.routes("table agg")) == 3, 10, "aggregated routes")
        n.cli("disable static3")
        lab.wait(lambda: len(n.routes("table agg")) == 3, 10, "aggregated routes")
        out.append(normalise(n.show("show route table agg all")))
    check(out[0] == out[1], f"different output:\n{out[0]}\n---\n{out[1]}")
