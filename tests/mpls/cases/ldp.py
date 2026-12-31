"""Label switched paths made by LDP, with OSPF below and VPNs above them."""

import os
import re
import time

from netlab import check
from traffic import Capture, label_routes, link, refused, router, send

COMMON = """
router id 192.0.2.{i};
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; merge paths on; }}
protocol kernel {{ mpls {{ table mtab; export all; }}; }}
protocol ospf v2 {{
  ipv4 {{ import all; }}; ecmp on;
  area 0 {{ interface "lo" {{ stub; }}; interface "to-*" {{ type ptp; hello 1; dead 3; }}; }};
}}
protocol ldp l {{
  ipv4 {{ table {table}; }};
  mpls {{ table mtab; }};
  interface "to-*" {{ hello 1; hold 3; }};
  {options}
}}
"""
# The customers are addresses of a dummy interface in the VRF.
VPN = """
ipv4 table red4;
vpn4 table vpntab;
protocol direct {{ vrf "red"; ipv4 {{ table red4; }}; interface "site"; }}
protocol kernel {{ vrf "red"; ipv4 {{ table red4; export where source != RTS_DEVICE; }}; kernel table 100; }}
protocol l3vpn red {{
  vrf "red"; ipv4 {{ table red4; }}; vpn4 {{ table vpntab; }}; mpls {{ table mtab; label policy vrf; }};
  rd 65000:{i}; route target (rt, 65000, 1);
}}
protocol bgp far {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; connect delay time 1; connect retry time 2;
  vpn4 mpls {{ table vpntab; igp table lsp4; import all; export all; }};
  mpls {{ table mtab; }};
}}
"""
COUNT = 200
LOOPBACK = "192.0.2.{}"


def config(i, options="", table="lsp4", more=""):
    return COMMON.format(i=i, options=options, table=table) + more


class Network:
    """Routers with the numbers 1 to n, connected as `links` say. Between two there may be more links."""

    def __init__(self, lab, count, links):
        self.lab, self.routers = lab, {i: router(lab, f"r{i}", f"{LOOPBACK.format(i)}/32") for i in range(1, count + 1)}
        self.names = {}
        for k, (a, b) in enumerate(links):
            name = (f"to-r{b}-{k}", f"to-r{a}-{k}")
            x, y = self.routers[a], self.routers[b]
            lab.link(x, y, (f"10.0.{k}.{a}/24", f"10.0.{k}.{b}/24"), names=name)
            for i, n, iface in ((a, x, name[0]), (b, y, name[1])):
                n.run("sh", "-c", f"echo 1 > /proc/sys/net/mpls/conf/{iface}/input")
                self.names[k, i] = iface

    def start(self, configs):
        for i, text in configs.items():
            self.routers[i].start("new", text)

    def label(self, i, to):
        """The label by which a router wants packets for another one, None before it knows the way, and 3 on the
        last one."""
        words = self.routers[i].show(f"show ldp bindings {LOOPBACK.format(to)}").splitlines()[1].split(": ")[1]
        return {"implicit null": 3, "explicit null": 0}.get(words) if "null" in words else int(words.split()[1]) if words.startswith("label") else None

    def has_paths(self):
        """Everybody has a path to everybody."""
        want = {f"{LOOPBACK.format(i)}/32" for i in self.routers}
        return all(want - {f"{LOOPBACK.format(i)}/32"} <= set(n.routes("table lsp4")) for i, n in self.routers.items())

    def stop(self):
        for n in self.routers.values():
            n.stop()
            check(label_routes(n) == {}, f"{n.name} left {label_routes(n)}")
            check(not refused(n), f"{n.name}: {refused(n)}")


def add_site(n, i):
    n.ip("link", "add", "red", "type", "vrf", "table", "100")
    n.ip("link", "set", "red", "up")
    n.ip("link", "add", "site", "type", "dummy")
    n.ip("link", "set", "site", "master", "red", "up")
    n.ip("addr", "add", f"10.{i}.0.1/24", "dev", "site")


def test_vpn(lab):
    """Site 1 - r1 - r2 - r3 - r4 - site 4: packets have the label of LDP above that of the VPN, and the last but one
    router takes the outer one off."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r4 = net.routers[1], net.routers[4]
    for i, n in ((1, r1), (4, r4)):
        add_site(n, i)
    ends = {i: config(i, more=VPN.format(i=i, j=5 - i)) for i in (1, 4)}
    middle = {i: config(i) for i in (2, 3)}
    net.start({**ends, **middle})
    lab.wait(net.has_paths, 30, "paths")
    routed = lambda n, to: "encap mpls" in n.ip("route", "show", "table", "100", to)
    lab.wait(lambda: routed(r1, "10.4.0.0/24") and routed(r4, "10.1.0.0/24"), 30, "routes of the VPN")

    places = [(net.routers[i], net.names[k, i]) for k, i in net.names]
    counts = Capture(*places)
    service = {i: next(int(line.split()[0]) for line in net.routers[i].show("show mpls labels").splitlines() if " red " in line) for i in (1, 4)}

    def exchange(count=COUNT, patience=2):
        """Numbers of packets which came, in both directions."""
        counts.read()
        came = []
        for x, y, i, j in ((r1, r4, 1, 4), (r4, r1, 4, 1)):
            try:
                came.append(len(send(x, y, f"10.{i}.0.1", f"10.{j}.0.1", count, patience, vrf="red")))
            except OSError:
                # The route of the VPN is unreachable.
                came.append(0)
        return came

    came = exchange()
    check(came == [COUNT, COUNT], f"{came} packets of {COUNT} came")
    expected = {}
    for way, last in (((1, 2, 3, 4), 4), ((4, 3, 2, 1), 1)):
        for a, b in zip(way, way[1:]):
            k = min(a, b) - 1
            outer = net.label(b, last)
            stack = (service[last],) if outer == 3 else (outer, service[last])
            expected[f"r{b}", net.names[k, b], stack] = COUNT
    found = counts.read()
    check(found == expected, f"packets on links are {found} instead of {expected}")

    # A router in the middle starts again: its neighbors take the path back, and nothing goes to a wrong place.
    net.routers[2].stop()
    lab.wait(lambda: r1.routes("table lsp4") == {}, 10, "the end of paths")
    check(exchange(20, 0.3) == [0, 0], "packets came without a path")
    net.start({2: middle[2]})
    lab.wait(net.has_paths, 30, "paths after a restart")
    lab.wait(lambda: exchange(5, 0.3) == [5, 5], 20, "packets of the VPN")
    net.stop()
    return f"{2 * COUNT} packets of a VPN over three links"


def test_documented_vpn(lab):
    """The example of docs/MPLS.md with its settings of the kernel, as somebody would do it who reads it."""
    with open(os.path.join(os.path.dirname(__file__), "../../../docs/MPLS.md")) as f:
        text = f.read()
    configs = [part.split("```")[0] for part in text.split("```bird complete\n")[1:]]
    # What is for `explicit null` only is left out.
    settings = re.findall(r"sysctl -w (\S+)=(\d+)(?!.*explicit null)", text)
    check((len(configs), len(settings)) == (4, 3), f"{len(configs)} configurations and the settings {settings}")
    reflector = configs.pop()
    pe1, p, pe2 = nodes = [lab.node(n) for n in ("pe1", "p", "pe2")]
    addresses = dict(zip(nodes, ("192.0.2.1", "192.0.2.9", "192.0.2.2")))
    lab.link(pe1, p, ("10.0.1.1/24", "10.0.1.9/24"), names=("eth0", "eth0"))
    lab.link(p, pe2, ("10.0.2.9/24", "10.0.2.2/24"), names=("eth1", "eth0"))
    customers = [lab.node(n) for n in ("c1", "c2")]
    for i, (c, pe) in enumerate(zip(customers, (pe1, pe2)), 1):
        pe.ip("link", "add", "red", "type", "vrf", "table", "100")
        pe.ip("link", "set", "red", "up")
        lab.link(c, pe, (f"10.{i}.0.2/24", f"10.{i}.0.1/24"), names=("eth0", "eth1"))
        pe.ip("link", "set", "eth1", "master", "red")
        c.ip("route", "add", "default", "via", f"10.{i}.0.1")
    for n, config in zip(nodes, configs):
        check(f"router id {addresses[n]};" in config, f"the configuration of {n.name} is that of another router")
        n.ip("addr", "add", f"{addresses[n]}/32", "dev", "lo")
        for iface in ("eth0", "eth1") if n is p else ("eth0",):
            for name, value in settings:
                n.run("sh", "-c", f"echo {value} > /proc/sys/{name.replace('eth0', iface).replace('.', '/')}")
        n.start("new", config)
    c1, c2 = customers
    lab.wait(lambda: "encap mpls" in pe1.ip("route", "show", "table", "100", "10.2.0.0/24"), 45, "the route of the VPN")
    lab.wait(lambda: "encap mpls" in pe2.ip("route", "show", "table", "100", "10.1.0.0/24"), 45, "the route back")
    exchange = lambda count, patience: (
        len(send(c1, c2, "10.1.0.2", "10.2.0.2", count, patience)), len(send(c2, c1, "10.2.0.2", "10.1.0.2", count, patience)))
    came = exchange(COUNT, 2)
    check(came == (COUNT, COUNT), f"{came} packets of {COUNT} came")

    # With the route reflector instead of the session between them
    rr = lab.node("rr")
    lab.link(p, rr, ("10.0.3.9/24", "10.0.3.99/24"), names=("eth2", "eth0"))
    rr.ip("addr", "add", "192.0.2.99/32", "dev", "lo")
    rr.start("new", reflector)
    for n, config, other in ((pe1, configs[0], pe2), (pe2, configs[2], pe1)):
        session = f"neighbor {addresses[other]} as"
        check(session in config, f"{n.name} has no session with {other.name}")
        n.reconfigure(config.replace(session, "neighbor 192.0.2.99 as"))
    for protocol in ("pe1", "pe2"):
        lab.wait_up(rr, protocol, timeout=45)
    lab.wait(lambda: exchange(5, 0.3) == (5, 5), 20, "packets with the route reflector")
    counts = Capture((rr, "eth0"))
    came = exchange(COUNT, 2)
    check(came == (COUNT, COUNT) and not counts.read(), f"{came} packets of {COUNT} came with the route reflector")
    for n in [*nodes, rr]:
        n.stop()
        check(label_routes(n) == {} and not refused(n), f"{n.name}: {label_routes(n)} {refused(n)}")
    return f"{4 * COUNT} packets between customers"


def test_equal_paths(lab):
    """Two links between two of the routers: packets of many flows use both, also behind the first router. Paths
    are in the main table, so packets for the last router have labels. The label is explicit null at the end."""
    net = Network(lab, 4, [(1, 2), (2, 3), (2, 3), (3, 4)])
    options = "explicit null;"
    net.start({i: config(i, options, "master4") for i in net.routers})
    r1, r4 = net.routers[1], net.routers[4]
    target = LOOPBACK.format(4)
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", target), 30, "a path")
    lab.wait(lambda: len(label_routes(net.routers[2]).get(net.label(2, 4), "").split("nexthop")) == 3, 10, "both next hops")
    counts = Capture(*((net.routers[i], net.names[k, i]) for k, i in net.names))
    counts.read()
    # The kernel looks at addresses to choose a link.
    flows = 64
    r1.ip("link", "add", "sources", "type", "dummy")
    r1.ip("link", "set", "sources", "up")
    for i in range(flows):
        r1.ip("addr", "add", f"198.51.100.{i + 1}/32", "dev", "sources")
    came = sum(len(send(r1, r4, f"198.51.100.{i + 1}", target, 2)) for i in range(flows))
    check(came == 2 * flows, f"{came} packets of {2 * flows} came")
    found = counts.read()
    ways = [found.pop(("r3", net.names[k, 3], (net.label(3, 4),)), 0) for k in (1, 2)]
    check(sum(ways) == 2 * flows and min(ways) > flows / 4, f"packets on both links: {ways}, others: {found}")
    check(found == {("r2", net.names[0, 2], (net.label(2, 4),)): 2 * flows, ("r4", net.names[3, 4], (0,)): 2 * flows}, f"packets on other links: {found}")

    # One of them fails.
    net.routers[2].ip("link", "set", net.names[1, 2], "down")
    lab.wait(lambda: len(label_routes(net.routers[2]).get(net.label(2, 4), "").split("nexthop")) < 3, 10, "one next hop")
    counts.read()
    check(len(send(r1, r4, LOOPBACK.format(1), target, COUNT)) == COUNT, "packets were lost after a failure")
    check(counts.read()["r3", net.names[2, 3], (net.label(3, 4),)] == COUNT, "packets did not use the other link")
    net.stop()
    return f"{ways[0]} and {ways[1]} packets on two links"


def test_frr(lab):
    """BIRD - ldpd - BIRD - ldpd: each takes off or changes labels for the other one."""
    from scenarios import others

    if not os.path.exists(others.FRR + "ldpd"):
        return "skipped, FRR is not there"
    c = others.LdpChain(lab, "new", ["bird", "frr", "bird", "frr"])
    for i, n in enumerate(c.nodes):
        accept = "; ".join(f"echo 1 > /proc/sys/net/mpls/conf/{x}/input" for x in ("lo", *(f"to-r{j}" for j in (i, i + 2) if 1 <= j <= 4)))
        n.run("sh", "-c", f"echo 1048575 > /proc/sys/net/mpls/platform_labels; {accept}")
        text = 'protocol kernel { mpls { table mtab; export all; }; } protocol kernel lsps { ipv4 { table lsp4; export all; }; kernel table 10; }'
        c.start(i, more=text if c.kinds[i] == "bird" else "")
    c.wait("labels")
    places = [(c.nodes[i], f"to-r{j + 1}") for i in range(4) for j in (i - 1, i + 1) if 0 <= j < 4]
    counts = Capture(*places)
    # BIRD sends packets by its table of paths, ldpd uses the main table.
    c.nodes[0].ip("rule", "add", "to", "4.4.4.4", "lookup", "10", "pref", "100")
    label = lambda i, to: c.labels(i)[0][f"{to}/32"]
    lab.wait(lambda: "encap mpls" in c.nodes[0].ip("route", "show", "table", "10", "4.4.4.4"), 10, "the path of BIRD")
    lab.wait(lambda: "encap mpls" in c.nodes[3].ip("route", "show", "1.1.1.1"), 10, "the path of ldpd")
    counts.read()
    there, back = send(c.nodes[0], c.nodes[3], "1.1.1.1", "4.4.4.4", COUNT), send(c.nodes[3], c.nodes[0], "4.4.4.4", "1.1.1.1", COUNT)
    check(len(there) == len(back) == COUNT, f"{len(there)} and {len(back)} packets of {COUNT} came")
    want = {("r2", "to-r1", (label(1, "4.4.4.4"),)): COUNT, ("r3", "to-r2", (label(2, "4.4.4.4"),)): COUNT, ("r4", "to-r3", ()): COUNT}
    want |= {("r3", "to-r4", (label(2, "1.1.1.1"),)): COUNT, ("r2", "to-r3", (label(1, "1.1.1.1"),)): COUNT, ("r1", "to-r2", ()): COUNT}
    found = counts.read()
    check(found == want, f"packets on links are {found} instead of {want}")
    for i in (0, 2):
        c.nodes[i].stop()
        check(not refused(c.nodes[i]), f"{refused(c.nodes[i])}")
    return f"{2 * COUNT} packets through ldpd"


def keys(i, *ids):
    """Option of router i for the other one, with keys of TCP-AO and what is said about them."""
    text = " ".join(f'key {{ id {k}; secret "s{k}"; algorithm hmac sha1; {more} }};' for k, more in ids)
    return f"neighbor {LOOPBACK.format(3 - i)} {{ authentication ao; keys {{ {text} }}; }};"


def has_hmac(lab, net):
    """The kernel may not have the algorithm of the keys."""
    lab.wait(lambda: "l: Session" in net.routers[2].log(), 40, "an attempt")
    return "TCP_AO_ADD_KEY: No such file" not in net.routers[2].log()


NO_HMAC = "skipped, this kernel has no hmac(sha1)"


def test_authentication(lab):
    """Keys of TCP-AO, which the kernel of this computer may not have. They change while the session is up."""
    net = Network(lab, 2, [(1, 2)])
    use = lambda *ids: {i: config(i, keys(i, *ids)) for i in net.routers}
    net.start(use((1, "")))
    if not has_hmac(lab, net):
        return NO_HMAC
    lab.wait(net.has_paths, 30, "paths")
    since = lambda: [n.show("show protocols l").split()[-4:] for n in net.routers.values()]
    before = [n.log().count("is up") for n in net.routers.values()]
    for step in (use((1, ""), (2, "")), use((1, "deprecated;"), (2, "preferred;")), use((2, ""))):
        for i, n in net.routers.items():
            n.reconfigure(step[i])
        time.sleep(2)
        check(net.has_paths(), f"paths are gone: {since()}")
    check([n.log().count("is up") for n in net.routers.values()] == before, "the session was restarted")
    # A wrong key
    net.routers[1].reconfigure(config(1, keys(1, (3, ""))))
    lab.wait(lambda: not net.has_paths(), 10, "the end of the session")
    time.sleep(3)
    check("Up" not in net.routers[1].show("show ldp neighbors"), "a session with a wrong key")
    net.routers[2].reconfigure(config(2, keys(2, (3, ""))))
    lab.wait(net.has_paths, 30, "paths with a new key")
    net.stop()


def test_common_key(lab):
    """The router which connects has a better key, which the other one does not know yet. It tries its other one, too."""
    net = Network(lab, 2, [(1, 2)])
    net.start({1: config(1, keys(1, (3, ""))), 2: config(2, keys(2, (3, ""), (4, "preferred;")))})
    if not has_hmac(lab, net):
        return NO_HMAC
    lab.wait(net.has_paths, 45, "paths with the common key")
    net.stop()
