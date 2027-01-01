"""VPN services: L3VPN, EVPN with bridges, flow specification, aggregator."""

import os
import re
import time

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


REFLECTOR = """
router id 3.3.3.3;
vpn4 table vpntab4;
vpn6 table vpntab6;
protocol device {{ scan time 1; }}
{sessions}
"""
REFLECTED = """
protocol bgp b{i} {{
  local 192.0.2.3 as 65000; neighbor 192.0.2.{i} as 65000; direct; rr client;
  connect delay time 1; connect retry time 2;
  vpn4 mpls {{ table vpntab4; import all; export all; }};
  vpn6 mpls {{ table vpntab6; import all; export all; extended next hop on; }};
}}
"""


def test_l3vpn_next_hop(lab, a, b):
    """A router announces its sites with its own address and label without `next hop self`, also when
    they are behind a customer router, and the reflector keeps them (RFC 4364 4.3.2)."""
    n1, n2, rr = nodes = [lab.node(n) for n in ("n1", "n2", "rr")]
    hub = lab.node("hub")
    hub.ip("link", "add", "br0", "type", "bridge")
    hub.ip("link", "set", "br0", "up")
    for i, n in enumerate(nodes, 1):
        lab.link(hub, n, names=(f"p{i}", "eth0"))
        hub.ip("link", "set", f"p{i}", "master", "br0")
        n.ip("addr", "add", f"192.0.2.{i}/24", "dev", "eth0")
    for i, n in enumerate((n1, n2), 1):
        n.ip("link", "add", "ce", "type", "dummy")
        n.ip("addr", "add", f"10.100.{i}.1/24", "dev", "ce")
        n.ip("addr", "add", f"2001:db8:100:{i}::1/64", "dev", "ce", "nodad")
        n.ip("link", "set", "ce", "up")
        conf = L3VPN.format(i=i, j=3).replace("next hop self; ", "")
        # The site is connected by the table of the VRF, so its gateway is known everywhere.
        conf = conf.replace(f"10.{i}.0.0/16 blackhole", f"10.{i}.0.0/16 via 10.100.{i}.2")
        conf = conf.replace(f"2001:db8:{i}::/48 blackhole", f"2001:db8:{i}::/48 via 2001:db8:100:{i}::2")
        n.start(a, conf)
    rr.start(b, REFLECTOR.format(sessions="".join(REFLECTED.format(i=i) for i in (1, 2))))
    for n, name in ((n1, "b1"), (n2, "b1"), (rr, "b1"), (rr, "b2")):
        lab.wait_up(n, name, "Established")
    for n, other, i in ((n1, n2, 2), (n2, n1, 1)):
        for v, net in (("4", f"10.{i}.0.0/16"), ("6", f"2001:db8:{i}::/48")):
            lab.wait(lambda: net in n.routes(f"table vrf{v}"), 15, "routes of the other site")
            text = "\n".join(other.routes(f"table vpntab{v} all")[f"65000:{i} {net}"])
            label = re.search(r"mpls_label: (\d+)", text)[1]
            r = "\n".join(n.routes(f"table vpntab{v} all")[f"65000:{i} {net}"])
            check(f"BGP.next_hop: 192.0.2.{i}\n" in r and f"BGP.mpls_label_stack: {label}\n" in r + "\n", f"label {label}: {r}")


test_l3vpn_next_hop.new_only = True


def test_ipv6_vpn_over_ipv4(lab, a, b):
    """The network between the routers has IPv4 only, so next hops of IPv6 routes are IPv4 addresses
    (RFC 4659 3.2.1.2). The original needs `extended next hop` for that."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"))
    # Next hops are found directly and in the table of the network.
    for options in ("direct;", "multihop;"):
        confs = ["protocol direct { ipv4; }" + L3VPN.format(i=i, j=3 - i) for i in (1, 2)]
        c1 = confs[0].replace("next hop self; extended next hop on; ", "").replace("direct;", options)
        n1.start(a, c1)
        n2.start(b, confs[1].replace("direct;", "multihop;"))
        for n, i in ((n1, 2), (n2, 1)):
            lab.wait_up(n, "b1", "Established")
            lab.wait(lambda: f"2001:db8:{i}::/48" in n.routes("table vrf6"), 15, "routes of the other site")
            r = "\n".join(n.routes("table vrf6 all")[f"2001:db8:{i}::/48"])
            check(f"via 192.0.2.{i} on" in r and "mpls " in r and "unreachable" not in r, r)
        n1.stop()
        n2.stop()


test_ipv6_vpn_over_ipv4.new_only = True


def test_ipv6_vpn_between_loopbacks(lab, a, b):
    """The same with sessions between addresses of loopbacks, as in docs/MPLS.md: `lo` has the address ::1, which is no next hop
    for anybody else."""
    n1, n2 = nodes = [lab.node("n1"), lab.node("n2")]
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    for i, n in enumerate(nodes, 1):
        n.ip("addr", "add", f"192.0.2.{i}/32", "dev", "lo")
        n.ip("route", "add", f"192.0.2.{3 - i}/32", "via", f"10.0.0.{3 - i}", "src", f"192.0.2.{i}")
        impl = (a, b)[i - 1]
        # The original announces ::1 without the option.
        options = "extended next hop on; " if impl == "ref" else ""
        conf = L3VPN.format(i=i, j=3 - i).replace("next hop self; extended next hop on; ", options).replace("direct;", "multihop;")
        n.start(impl, conf + f"protocol static {{ ipv4; route 192.0.2.{3 - i}/32 via 10.0.0.{3 - i}; }}")
    for n, i in ((n1, 2), (n2, 1)):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: f"10.{i}.0.0/16" in n.routes("table vrf4"), 15, "IPv4 routes of the other site")
        check("invalid address ::1" not in n.log(), n.log()[-500:])
        lab.wait(lambda: f"2001:db8:{i}::/48" in n.routes("table vrf6"), 5, "IPv6 routes of the other site")


test_ipv6_vpn_between_loopbacks.new_only = True


BRIDGE_CMD = "/sbin/bridge"

EVPN = """
router id {i}.{i}.{i}.{i};
evpn table evpntab;
eth table etab;
protocol device {{ scan time 1; }}
protocol bridge br1 {{ eth {{ table etab; import all; export all; }}; bridge device "br0"; {bridge} }}
protocol evpn e1 {{
  eth {{ table etab; }}; evpn {{ table evpntab; }};
  rd 65000:{i}; route target (rt, 65000, 10);
  encapsulation vxlan {{ tunnel device "vx0"; router address {net}{i}; }};
  {options}
}}
protocol bgp b1 {{
  local {net}{i} as 65000; neighbor {net}{j} as 65000; direct;
  connect delay time 1; connect retry time 2;
  evpn {{ table evpntab; import all; export all; }};
}}
"""


class Sites:
    """Two routers connected by VXLAN, each of them with a bridge."""

    def __init__(self, lab, a, b, net="192.0.2.", options="vni 100;", vlans=False, learning=False):
        self.lab, self.impls, self.net, self.vlans = lab, (a, b), net, vlans
        self.routers = [lab.node("n1"), lab.node("n2")]
        length = 64 if ":" in net else 24
        lab.link(*self.routers, (f"{net}1/{length}", f"{net}2/{length}"))
        self.bridge = "vlan filtering;" if vlans else ""
        for i, n in enumerate(self.routers, 1):
            n.ip("link", "add", "br0", "type", "bridge", *(("vlan_filtering", "1") if vlans else ()))
            tunnel = ("external",) if vlans else ("id", "100", "local", f"{net}{i}")
            n.ip("link", "add", "vx0", "type", "vxlan", *tunnel, "dstport", "4789", "nolearning")
            n.ip("link", "set", "vx0", "master", "br0")
            flags = ["learning", "on" if learning else "off"] + (["vlan_tunnel", "on"] if vlans else [])
            n.run(BRIDGE_CMD, "link", "set", "dev", "vx0", *flags)
            for x in ("br0", "vx0"):
                n.ip("link", "set", x, "up")
        self.options = options

    def config(self, i):
        return EVPN.format(i=i, j=3 - i, net=self.net, options=self.options, bridge=self.bridge)

    def host(self, name, site, address, vlan=None, mac=None):
        """Another host connected to the bridge of a site."""
        h, n = self.lab.node(name), self.routers[site - 1]
        port = f"p-{name}"
        self.lab.link(n, h, names=(port, "eth0"))
        h.ip("addr", "add", f"{address}/24", "dev", "eth0")
        h.ip("link", "set", "eth0", "address", mac or f"02:00:00:00:00:{int(address.split('.')[-1]):02x}")
        n.ip("link", "set", port, "master", "br0")
        if vlan:
            n.run(BRIDGE_CMD, "vlan", "del", "dev", port, "vid", "1")
            n.run(BRIDGE_CMD, "vlan", "add", "dev", port, "vid", vlan, "pvid", "untagged")
        return h

    def start(self, networks=1):
        for i, (n, impl) in enumerate(zip(self.routers, self.impls), 1):
            n.start(impl, self.config(i))
        for n in self.routers:
            self.lab.wait_up(n, "b1", "Established")
            self.lab.wait(lambda: len(self.imets(n)) == networks, 15, "multicast routes")

    def imets(self, n):
        """Multicast routes of the other router. With VLANs, the original announces also
        one for untagged traffic, which does not work."""
        found = [x for x in n.routes("table evpntab protocol b1") if " imet " in x]
        return [x for x in found if not self.vlans or x.split()[3] != "0"]

    def ping(self, h, address, what="traffic between the sites"):
        self.lab.wait(lambda: reaches(h, address), 25, what)


def reaches(h, address):
    return " 0% packet loss" in h.run("ping", "-c1", "-W1", address, check=False)


def fdb(n):
    return n.run(BRIDGE_CMD, "fdb", "show")


def unicast_entries(n):
    """Entries of the bridge and the tunnel, without those for multicast on interfaces."""
    return sorted(x for x in fdb(n).splitlines() if x.startswith(("02:", "00:")))


def test_evpn_vxlan(lab, a, b):
    """Two bridges connected by VXLAN with addresses distributed by BGP. The original
    needs a tunnel without learning, as its manual says."""
    s = Sites(lab, a, b, learning=a == b == "new")
    h1, _ = s.host("h1", 1, "10.0.0.1"), s.host("h2", 2, "10.0.0.2")
    s.start()
    s.ping(h1, "10.0.0.2")
    for n, j in zip(s.routers, (2, 1)):
        lab.wait(lambda: re.search(rf"02:00:00:00:00:0{j} dev vx0.*dst 192.0.2.{j}", fdb(n)), 15, "forwarding entry of the other host")


def test_evpn_ipv6(lab, a, b):
    """The same over an IPv6 network."""
    s = Sites(lab, a, b, net="2001:db8::")
    h1, _ = s.host("h1", 1, "10.0.0.1"), s.host("h2", 2, "10.0.0.2")
    s.start()
    s.ping(h1, "10.0.0.2")
    for n, j in zip(s.routers, (2, 1)):
        lab.wait(lambda: re.search(rf"02:00:00:00:00:0{j} dev vx0.*dst 2001:db8::{j}", fdb(n)), 15, "forwarding entry of the other host")


def test_evpn_vlans(lab, a, b):
    """Several VLANs with equal addresses, one of them with other numbers in the ethernet
    and in the tunnel. The last one is added by reconfiguration."""
    s = Sites(lab, a, b, options="vlan 10; vlan 20 { vid 21; vni 2020; };", vlans=True)
    hosts = {}
    for vid in (10, 21, 30):
        for site in (1, 2):
            hosts[vid, site] = s.host(f"h{vid}-{site}", site, f"10.0.0.{site}", vlan=vid)
    # Only in one of the networks
    lonely = s.host("lonely", 2, "10.0.0.3", vlan=21)
    s.start(networks=2)
    for vid in (10, 21):
        s.ping(hosts[vid, 1], "10.0.0.2", f"traffic in VLAN {vid}")
    s.ping(hosts[21, 1], "10.0.0.3")
    s.ping(lonely, "10.0.0.1")
    check(not reaches(hosts[10, 1], "10.0.0.3"), "traffic between VLANs")
    check(not reaches(hosts[30, 1], "10.0.0.2"), "traffic in an unknown VLAN")

    s.options += "vlan 30 { vni 3030; };"
    for i, n in enumerate(s.routers, 1):
        n.reconfigure(s.config(i))
    s.ping(hosts[30, 1], "10.0.0.2", "traffic in the new VLAN")
    s.ping(hosts[10, 1], "10.0.0.2", "traffic in an old VLAN")
    for n, j in zip(s.routers, (2, 1)):
        lab.wait(lambda: sorted(s.imets(n)) == [f"evpn imet 65000:{j} {tag} 192.0.2.{j}" for tag in (10, 20, 30)], 10, "all multicast routes")


def test_evpn_mobility(lab, a, b):
    """A host appears in the other site, and the bridge where it was does not know that.
    The original does not announce it again after its return, and it announces what the
    bridge has learned from the tunnel."""
    s = Sites(lab, a, b, learning=b == "new")
    mac = "02:00:00:00:00:09"
    observers = [s.host(f"h{i}", i, f"10.0.0.{i}") for i in (1, 2)]
    places = [s.host("m1", 1, "10.0.0.8", mac="02:00:00:00:00:08"), s.host("m2", 2, "10.0.0.9", mac=mac)]

    def move(site):
        old, new = places[2 - site], places[site - 1]
        old.ip("link", "set", "eth0", "arp", "off")
        old.ip("link", "set", "eth0", "address", "02:00:00:00:00:08")
        old.ip("addr", "flush", "dev", "eth0")
        new.ip("link", "set", "eth0", "address", mac)
        new.ip("link", "set", "eth0", "arp", "on")
        new.ip("addr", "add", "10.0.0.9/24", "dev", "eth0")

    def check_site(site):
        # Everybody hears about the host by its first frame.
        lab.wait(lambda: all(reaches(places[site - 1], f"10.0.0.{i}") for i in (1, 2)), 25, f"traffic of the host in the site {site}")
        for i, h in enumerate(observers, 1):
            s.ping(h, "10.0.0.9", f"traffic from the site {i} to the host in the site {site}")
        n = s.routers[2 - site]
        lab.wait(lambda: re.search(rf"{mac} dev vx0.*dst 192.0.2.{site}", fdb(n)), 10, "forwarding entry of the host in the other site")
        check(not re.search(rf"{mac} dev p-", fdb(n)), "old entry of the host:\n" + fdb(n))

    s.start()
    check_site(2)
    for site in (1, 2, 1) if b == "new" else (1,):
        move(site)
        check_site(site)


test_evpn_mobility.new_only = True


TYPES = """
router id 192.0.2.{i};
evpn table evpntab;
protocol device {{ scan time 1; }}
{rest}
"""
# Routes of all types. Extended communities are an ESI label and an ES import target.
TYPES_STATIC = """
protocol static { evpn { table evpntab; };
  route evpn ead 65000:1 4294967295 hex:00:11:22:33:44:55:66:77:88:99 blackhole { bgp_ext_community.add((generic, 0x06010000, 0x64)); };
  route evpn ead 65000:1 7 hex:00:11:22:33:44:55:66:77:88:99 blackhole { gw_mpls = 100; };
  route evpn mac 65000:1 7 02:00:00:00:00:01 * blackhole { gw_mpls = 100; bgp_ext_community.add((generic, 0x06000100, 0x5)); };
  route evpn mac 65000:1 7 02:00:00:00:00:01 10.0.0.1 blackhole { gw_mpls = 100; };
  route evpn mac 65000:1 7 02:00:00:00:00:01 2001:db8::1 blackhole { gw_mpls = 100; };
  route evpn imet 65000:1 7 192.0.2.1 blackhole;
  route evpn es 192.0.2.1:0 hex:00:11:22:33:44:55:66:77:88:99 192.0.2.1 blackhole { bgp_ext_community.add((generic, 0x06021122, 0x33445566)); };
}
"""
TYPES_BGP = """
protocol bgp b{j} {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; multihop; {options}
  connect delay time 1; connect retry time 2;
  evpn {{ /*new allow unresolved next hop;*/ table evpntab; import all; export all; }};
}}
"""


def test_evpn_types(lab, a, b):
    """Routes of all types go through a reflector, also those which nobody uses there."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    n1, n2, n3 = nodes
    lab.link(n1, n2, ("192.0.2.1/32", "192.0.2.2/32"))
    lab.link(n2, n3, ("192.0.2.2/32", "192.0.2.3/32"))
    for n, peers in ((n1, (2,)), (n2, (1, 3)), (n3, (2,))):
        for j in peers:
            n.ip("route", "add", f"192.0.2.{j}", "dev", f"to-n{j}")
    bgp = lambda i, j, options="": TYPES_BGP.format(i=i, j=j, options=options)
    n1.start(a, TYPES.format(i=1, rest=TYPES_STATIC + bgp(1, 2)))
    n2.start(b, TYPES.format(i=2, rest=bgp(2, 1, "rr client;") + bgp(2, 3, "rr client;")))
    n3.start(a, TYPES.format(i=3, rest=bgp(3, 2)))
    for n, names in ((n1, ["b2"]), (n2, ["b1", "b3"]), (n3, ["b2"])):
        for p in names:
            lab.wait_up(n, p, "Established")
    first = n1.routes("table evpntab")
    check(len(first) == 7, str(first))
    for n in (n2, n3):
        lab.wait(lambda: sorted(n.routes("table evpntab")) == sorted(first), 10, f"routes in {n.name}")
    # What the reflector adds is not of interest, and the original does not look for
    # next hops of routes without labels.
    lines = {n: [x for t in n.routes("table evpntab all").values() for x in t if x.startswith("\tBGP.")] for n in (n2, n3)}
    added = ("BGP.cluster_list", "BGP.originator_id")
    lines[n3] = [x for x in lines[n3] if not x.strip().startswith(added)]
    check(len(lines[n2]) > 30 and lines[n2] == lines[n3], "\n".join(lines[n2] + ["---"] + lines[n3]))
    n1.cli("disable static1")
    lab.wait(lambda: not n3.routes("table evpntab"), 10, "withdrawals")


BRIDGE = """
router id 1.1.1.1;
eth table etab;
protocol device { scan time 1; }
protocol bridge br1 { eth { table etab; preference 100; export all; }; bridge device "br0"; scan time 2 s; }
protocol static { eth { table etab; };
  route eth 02:00:00:00:00:11 via "p0";
  route eth 02:00:00:00:00:12 via 192.0.2.7 dev "vx0" mpls 200;
  route eth 02:00:00:00:00:13 via 192.0.2.7 dev "vx0" mpls 100;
  route eth 00:00:00:00:00:00 via 192.0.2.8 dev "vx0" mpls 100;
}
"""


def test_bridge(lab, a, b):
    """The same entries get to the kernel and back."""
    out = []
    for i, impl in enumerate((a, b), 1):
        n = lab.node(f"n{i}")
        n.ip("link", "add", "br0", "address", "02:00:00:00:00:ff", "type", "bridge")
        n.ip("link", "add", "vx0", "address", "02:00:00:00:00:ee", "type", "vxlan", "id", "100", "local", "192.0.2.1", "dstport", "4789", "nolearning")
        n.ip("link", "add", "p0", "address", "02:00:00:00:00:dd", "type", "dummy")
        for x in ("p0", "vx0"):
            n.ip("link", "set", x, "master", "br0")
        for x in ("p0", "vx0", "br0"):
            n.ip("link", "set", x, "up")
        n.run(BRIDGE_CMD, "fdb", "add", "02:00:00:00:00:21", "dev", "p0", "master", "static")
        n.start(impl, BRIDGE)
        lab.wait(lambda: "02:00:00:00:00:12" in fdb(n), 10, "entries")
        n.run(BRIDGE_CMD, "fdb", "add", "02:00:00:00:00:22", "dev", "p0", "master", "static")
        lab.wait(lambda: any("00:22" in x for x in n.routes("table etab")), 5, "routes for new entries")
        first = unicast_entries(n), normalise(n.show("show route table etab all"))
        n.run(BRIDGE_CMD, "fdb", "del", "02:00:00:00:00:21", "dev", "p0", "master")
        lab.wait(lambda: not any("00:21" in x for x in n.routes("table etab")), 5, "removal of a route")
        # Somebody else deletes our entry.
        n.run(BRIDGE_CMD, "fdb", "del", "02:00:00:00:00:12", "dev", "vx0")
        lab.wait(lambda: "02:00:00:00:00:12 dev vx0 dst 192.0.2.7" in fdb(n), 10, "the next scan")
        n.cli("disable static1")
        lab.wait(lambda: "02:00:00:00:00:1" not in fdb(n), 10, "removal of entries")
        out.append((*first, unicast_entries(n)))
    for x, y in zip(*out):
        check(x == y, f"different output:\n{x}\n---\n{y}")


def bridge_with_vlans(vl, extra=""):
    v = " vlan 10" if vl else ""
    return f'''router id 1.1.1.1;
eth table etab;
protocol device {{ scan time 1; }}
protocol bridge br1 {{ eth {{ table etab; preference 50; export all; }}; bridge device "br0"; {"vlan filtering;" if vl else ""} scan time 1 s; }}
protocol static {{ eth {{ table etab; }};
  route eth 02:00:00:00:00:11{v} via "p0";
  route eth 02:00:00:00:00:12{v} via 192.0.2.7 dev "vx0" mpls 200;
  route eth 02:00:00:00:00:13{v} via 192.0.2.7 dev "vx0" {{ gw_mpls = 100; mpls_label = 100; }};
  route eth 00:00:00:00:00:00{v} via 192.0.2.8 dev "vx0" mpls 100;
  route eth 02:00:00:00:00:14{v} via 2001:db8::7 dev "vx0" mpls 100;
  {extra}
}}
'''


def test_bridge_vlans(lab, a, b):
    """Static routes instead of EVPN, on bridges with VLANs and without them: the same
    entries after changes of routes, by others and at the end."""
    for vl in (False, True):
        out = []
        for i, impl in enumerate((a, b)):
            n = lab.node(f"n{i}{int(vl)}")
            n.ip("link", "add", "br0", "address", "02:00:00:00:00:ff", "type", "bridge", *(("vlan_filtering", "1") if vl else ()))
            tunnel = ("external",) if vl else ("id", "100", "local", "192.0.2.1")
            n.ip("link", "add", "vx0", "address", "02:00:00:00:00:ee", "type", "vxlan", *tunnel, "dstport", "4789", "nolearning")
            for i in (0, 1):
                n.ip("link", "add", f"p{i}", "address", f"02:00:00:00:00:d{i}", "type", "dummy")
            for x in ("p0", "p1", "vx0"):
                n.ip("link", "set", x, "master", "br0")
            if vl:
                n.run(BRIDGE_CMD, "link", "set", "dev", "vx0", "vlan_tunnel", "on", "learning", "off")
                for x in ("p0", "p1", "vx0"):
                    n.run(BRIDGE_CMD, "vlan", "add", "dev", x, "vid", "10")
                n.run(BRIDGE_CMD, "vlan", "add", "dev", "vx0", "vid", "10", "tunnel_info", "id", "100")
            for x in ("p0", "p1", "vx0", "br0"):
                n.ip("link", "set", x, "up")
            vlan = ("vlan", "10") if vl else ()
            fdb = lambda what, mac, dev, *kind: n.run(BRIDGE_CMD, "fdb", what, f"02:00:00:00:00:{mac}", "dev", dev, "master", *kind, *vlan)
            fdb("add", "21", "p0", "static")
            fdb("add", "22", "p1", "dynamic")
            # An entry left by another daemon
            fdb("add", "31", "p1", "extern_learn")
            steps = []

            def snapshot(delay):
                time.sleep(delay)
                steps.append(unicast_entries(n) + normalise(n.show("show route table etab all")).split("\n"))

            n.start(impl, bridge_with_vlans(vl))
            snapshot(2.5)
            n.reconfigure(bridge_with_vlans(vl, f'route eth 02:00:00:00:00:21{" vlan 10" if vl else ""} via "p1" {{ preference = 70; }};'))
            fdb("replace", "22", "p0", "static")
            fdb("del", "11", "p0")
            snapshot(3)
            n.cli("disable static1")
            snapshot(2)
            n.cli("enable static1")
            snapshot(1.5)
            n.stop()
            steps.append(unicast_entries(n))
            out.append(steps)
        for i, (x, y) in enumerate(zip(*out)):
            text = "\n".join([*(f"first  {l}" for l in x if l not in y), *(f"second {l}" for l in y if l not in x)])
            check(x == y, f"{'VLANs' if vl else 'no VLANs'}, step {i}:\n{text}")


test_bridge_vlans.weight = 3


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
  flow4 {{ import all; export all; validate off; }};
  flow6 {{ import all; export all; validate off; }};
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


def test_aggregator_sources(lab, a, b):
    """The source of a merged route is that of its newest member. Nothing stays behind a pipe or
    at a neighbor with ADD-PATH when it changes. The original leaves all old ones there."""
    n, m = lab.node("n"), lab.node("m")
    lab.link(n, m, ("192.0.2.1/24", "192.0.2.2/24"))
    sources = "".join(
        f"protocol static s{i} {{ ipv4 {{ table t1; preference {i}; }}; route 203.0.113.0/24 blackhole; }}\n"
        for i in (1, 2, 3)
    )
    n.start(a, f"""router id 192.0.2.1;
protocol device {{}}
ipv4 table t1; ipv4 table t2; ipv4 table t3;
{sources}
protocol aggregator {{ table t1; peer table t2; export all; aggregate on net; merge by {{ accept; }}; }}
protocol pipe {{ table t2; peer table t3; export all; import none; }}
protocol bgp b1 {{ local as 65001; neighbor 192.0.2.2 as 65002; ipv4 {{ table t2; import none; export all; add paths tx; }}; }}
""")
    m.start(b, """router id 192.0.2.2;
protocol device {}
protocol bgp b1 { local as 65002; neighbor 192.0.2.1 as 65001; ipv4 { import all; export none; add paths rx; }; }
""")
    lab.wait_up(n, "b1", "Established")

    def counts():
        shown = n.show("show route table t2"), n.show("show route table t3"), m.show("show route protocol b1")
        return [len(re.findall(r" \[(?:s\d|b1) ", t)) for t in shown]

    changes = [("disable s3", 1), ("enable s3", 1), ("disable s1", 1), ("disable s3", 1), ("disable s2", 0), ("enable s1", 1)]
    for command, count in [("show status", 1), *changes]:
        n.cli(command)
        lab.wait(lambda: counts() == 3 * [count], 10, f"{count} routes everywhere after {command}")


test_aggregator_sources.new_only = True


def test_takeover(lab, a, b):
    """After a crash of any of the programs, the state of the bridge which it has left is
    corrected according to the present configuration."""
    s = Sites(lab, b, "new", options="vlan 10 { vni 100; }; vlan 20 { vni 200; };", vlans=True)
    n = s.routers[0]
    hosts = [s.host(f"h{i}", site, f"10.0.0.{i}", vlan) for i, site, vlan in ((1, 1, 10), (2, 2, 10), (3, 1, 20), (4, 2, 20))]
    s.start(networks=2)
    s.ping(hosts[0], "10.0.0.2")
    s.ping(hosts[2], "10.0.0.4")

    def state():
        ours = sorted(x for x in n.run(BRIDGE_CMD, "fdb", "show").splitlines() if "extern_learn" in x)
        return ours, n.run(BRIDGE_CMD, "vlan", "show") + n.run(BRIDGE_CMD, "vlan", "tunnelshow")

    # The first packets are flooded, so traffic may come before the entries.
    for i in (2, 4):
        entries = f"02:00:00:00:00:0{i} dev vx0 "
        lab.wait(lambda: sum(x.startswith(entries) for x in state()[0]) == 2, 15, "forwarding entries of the other hosts")
    before = state()
    n.proc.kill()
    n.proc.wait()
    n.proc = None
    os.unlink(n.path("ctl"))
    n.start(a, s.config(1).replace("vlan 20 { vni 200; };", ""))
    s.ping(hosts[0], "10.0.0.2")
    lab.wait(lambda: not any(" vni 200 " in x or " vlan 20 " in x for x in state()[0]), 10, "removal of entries of the other VLAN")
    n.reconfigure(s.config(1))
    s.ping(hosts[2], "10.0.0.4")
    lab.wait(lambda: state() == before, 10, "the same state as before the crash")
    n.stop()
    check(state()[0] == [], f"entries stay after the end: {state()[0]}")


test_takeover.new_only = True
