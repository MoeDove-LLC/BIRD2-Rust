"""Label switched paths made by LDP, with OSPF below and VPNs above them."""

import os
import re
import signal
import time

from cases.kernel import enter, fake, setting
from netlab import check
from traffic import Capture, Changes, Stream, label_routes, refused, send

COMMON = """
router id 192.0.2.{i};
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; merge paths on; }}
protocol kernel klabels {{ mpls {{ table mtab; export all; }}; scan time 1; {kernel} }}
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


def config(i, options="", table="lsp4", more="", kernel="mpls setup;"):
    return COMMON.format(i=i, options=options, table=table, kernel=kernel) + more


def accepting(node):
    """The limit of labels in the kernel of a router, and the interfaces from which it accepts them."""
    text = node.run("sh", "-c", "cd /proc/sys/net/mpls; cat platform_labels; cd conf; grep -lv 0 */input || true").split()
    return int(text[0]), {name.split("/")[0] for name in text[1:]}


class Network:
    """Routers with the numbers 1 to n, connected as `links` say. Between two there may be more links. The kernel accepts
    no labels before a daemon changes its settings."""

    def __init__(self, lab, count, links):
        self.lab, self.routers = lab, {i: lab.node(f"r{i}") for i in range(1, count + 1)}
        for i, n in self.routers.items():
            n.ip("addr", "add", f"{LOOPBACK.format(i)}/32", "dev", "lo")
            check(accepting(n) == (0, set()), f"this kernel begins with {accepting(n)}")
        self.names = {}
        for k, (a, b) in enumerate(links):
            self.names[k, a], self.names[k, b] = f"to-r{b}-{k}", f"to-r{a}-{k}"
            names = self.names[k, a], self.names[k, b]
            lab.link(self.routers[a], self.routers[b], (f"10.0.{k}.{a}/24", f"10.0.{k}.{b}/24"), names=names)
        self.places = [(self.routers[i], name) for (_, i), name in self.names.items()]

    def links_of(self, i):
        return {name for (_, j), name in self.names.items() if i == j}

    def start(self, configs):
        for i, text in configs.items():
            self.routers[i].start("new", text)

    def wait_for_settings(self, names):
        """All kernels accept labels from links between routers, and from these interfaces."""
        for i, n in self.routers.items():
            want = (10000, self.links_of(i) | names)
            self.lab.wait(lambda: accepting(n) == want, 10, f"settings {want} of {n.name}, they are {accepting(n)}")

    def label(self, i, to):
        """The label by which a router wants packets for another one, None before it knows the way, and 3 on the
        last one."""
        words = self.routers[i].show(f"show ldp bindings {LOOPBACK.format(to)}").splitlines()[1].split(": ")[1]
        return {"implicit null": 3, "explicit null": 0}.get(words) if "null" in words else int(words.split()[1]) if words.startswith("label") else None

    def has_paths(self):
        """Everybody has a path to everybody."""
        want = {f"{LOOPBACK.format(i)}/32" for i in self.routers}
        return all(want - {f"{LOOPBACK.format(i)}/32"} <= set(n.routes("table lsp4")) for i, n in self.routers.items())

    def wait_for_entries(self, *numbers):
        """These routers can forward packets to all others by their labels. They announce labels before that, as they do not
        wait for those of the next router."""
        for i in numbers:
            can_forward = lambda: {self.label(i, to) for to in self.routers if to != i} <= label_routes(self.routers[i]).keys()
            self.lab.wait(can_forward, 30, f"label routes of r{i}, they are {label_routes(self.routers[i])}")

    def stop(self, others=()):
        """End all daemons. Nothing is left of them, but `others` have not made their settings, or do not know that."""
        for n in self.routers.values():
            before = accepting(n)
            n.stop()
            check(label_routes(n) == {}, f"{n.name} left {label_routes(n)}")
            check(accepting(n) == (before if n in others else (0, set())), f"{n.name} left the settings {accepting(n)}")
            check(not refused(n), f"{n.name}: {refused(n)}")


def add_site(n, i, vrf="red", name="site", table=100):
    n.ip("link", "add", vrf, "type", "vrf", "table", str(table))
    n.ip("link", "set", vrf, "up")
    n.ip("link", "add", name, "type", "dummy")
    n.ip("link", "set", name, "master", vrf, "up")
    n.ip("addr", "add", f"10.{i}.0.1/24", "dev", name)
    # Packets without a path must not go elsewhere.
    n.ip("route", "add", "unreachable", "default", "metric", "9999", "vrf", vrf)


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
    net.wait_for_settings({"lo"})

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

    # Protocol kernel alone starts again, with all routes and settings. LDP goes on.
    r3 = net.routers[3]
    r3.cli("restart klabels")
    lab.wait(lambda: exchange(5, 0.3) == [5, 5], 10, "packets after a restart of protocol kernel")
    net.wait_for_settings({"lo"})
    log = r3.log()
    check("klabels: sysctl -w net.mpls.platform_labels=0" in log and "is down" not in log and "l: Kernel" not in log and "l: Packets" not in log, log)

    # A router in the middle starts again: its neighbors take the path back, and nothing goes to a wrong place.
    net.routers[2].stop()
    lab.wait(lambda: r1.routes("table lsp4") == {}, 10, "the end of paths")
    check(exchange(20, 0.3) == [0, 0], "packets came without a path")
    net.start({2: middle[2]})
    lab.wait(net.has_paths, 30, "paths after a restart")
    lab.wait(lambda: exchange(5, 0.3) == [5, 5], 20, "packets of the VPN")
    net.stop()
    return f"{2 * COUNT} packets of a VPN over three links"


DOCUMENT = os.path.join(os.path.dirname(__file__), "../../../docs/MPLS.md")


def parts(text):
    """Parts of a configuration which begin in the first column"""
    return re.findall(r"^\S.*\n(?:[ }].*\n)*", text, re.M)


def changed(base, change, replaced=None):
    """A configuration with the parts of another one, which are added or take the place of those which begin in the same way, or
    of the protocol `replaced`, see `crates/bird/tests/docs.rs`."""

    def head(part):
        name, _, rest = part.partition("{")
        kinds = [c for c in ("ipv4 ", "ipv6 ", "mpls ") if name.startswith("protocol kernel") and c in rest]
        return name + "".join(kinds[:1])

    found = parts(base)
    for new in parts(change):
        old = [k for k, x in enumerate(found) if head(x) == (f"protocol {replaced} " if replaced else head(new))]
        if old:
            found[old[0]] = new
        else:
            found.insert(len(found) if new.startswith("protocol") else 0, new)
    return "".join(found)


def documented(protocol="ldp"):
    """Configurations of the document for pe1, p and pe2. Those with another protocol are in its chapter."""
    with open(DOCUMENT) as f:
        text = f.read()
    examples = {}
    for mark, config in re.findall(r"^```bird ((?:complete|instead|with) \w+)\n(.*?)^```$", text, re.M | re.S):
        examples.setdefault(mark, []).append(config)
    configs = {name: examples[f"complete {name}"][0] for name in ("pe1", "p", "pe2", "reflector")}
    check(all(len(x) == 1 for m, x in examples.items() if m.startswith("complete")), "an example is there twice")
    if protocol == "ipv6":
        [change] = examples["with pe1"]
        configs["pe1"] = changed(configs["pe1"], change)
        for a, b in (("bgp pe2", "bgp pe1"), ("local 192.0.2.1", "local 192.0.2.2"), ("neighbor 192.0.2.2", "neighbor 192.0.2.1"), ("rd 65000:1", "rd 65000:2")):
            check(change.count(a) == 1, f"{a} in {change}")
            change = change.replace(a, b)
        configs["pe2"] = changed(configs["pe2"], change)
    elif protocol != "ldp":
        for name in ("pe1", "p", "pe2"):
            [change] = [x for x in examples[f"instead {name}"] if x.startswith(f"protocol {protocol} ")]
            configs[name] = changed(configs[name], change, "ldp")
    return configs


def test_documented_vpn(lab):
    """The example of docs/MPLS.md, as somebody would do it who reads it."""
    configs = documented()
    nodes, exchange = documented_vpn(lab, configs)
    pe1, p, pe2 = nodes
    addresses = {pe1: "192.0.2.1", pe2: "192.0.2.2"}

    # With the route reflector instead of the session between them
    rr = lab.node("rr")
    lab.link(p, rr, ("10.0.3.9/24", "10.0.3.99/24"), names=("eth2", "eth0"))
    rr.ip("addr", "add", "192.0.2.99/32", "dev", "lo")
    rr.start("new", configs["reflector"])
    for n, config, other in ((pe1, configs["pe1"], pe2), (pe2, configs["pe2"], pe1)):
        session = f"neighbor {addresses[other]} as"
        check(session in config, f"{n.name} has no session with {other.name}")
        n.reconfigure(config.replace(session, "neighbor 192.0.2.99 as"))
    for protocol in ("pe1", "pe2"):
        lab.wait_up(rr, protocol, timeout=45)
    lab.wait(lambda: exchange(5, 0.3) == (5, 5), 20, "packets with the route reflector")
    counts = Capture((rr, "eth0"))
    came = exchange(COUNT, 2)
    check(came == (COUNT, COUNT) and not counts.read(), f"{came} packets of {COUNT} came with the route reflector")
    text = pe1.show("show mpls path 192.0.2.2")
    check(text.startswith("192.0.2.2 for routes in vpntab, labels_table: path in table lsp4\n"), text)
    check(accepting(p)[1] == {"lo", "eth0", "eth1", "eth2"} and accepting(pe1)[1] == {"lo", "eth0"}, f"{accepting(p)} {accepting(pe1)}")
    end_of_documented([*nodes, rr])
    return f"{4 * COUNT} packets between customers"


def test_documented_ipv6(lab):
    """The same with IPv6 in the VPN"""
    nodes, _ = documented_vpn(lab, documented("ipv6"))
    c1, c2 = (lab.nodes[n] for n in ("c1", "c2"))
    lab.wait(lambda: len(send(c1, c2, "2001:db8:1::2", "2001:db8:2::2", 5, 0.3)) == 5, 20, "packets of IPv6")
    came = [len(send(a, b, x, y, COUNT, 2)) for a, b, x, y in ((c1, c2, "2001:db8:1::2", "2001:db8:2::2"), (c2, c1, "2001:db8:2::2", "2001:db8:1::2"))]
    check(came == [COUNT, COUNT], f"{came} packets of {COUNT} came")
    end_of_documented(nodes)
    return f"{4 * COUNT} packets between customers"


def documented_vpn(lab, configs):
    """Three routers with configurations of the document, and with the commands which the reader has to enter in any case"""
    with open(DOCUMENT) as f:
        settings = re.findall(r"^    sysctl -w (\S+)=(\d+)$", f.read(), re.M)
    check(sorted(settings) == [("net.ipv4.ip_forward", "1"), ("net.ipv6.conf.all.forwarding", "1")], f"other settings: {settings}")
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
        # Addresses of IPv6 would be gone with the change of the VRF.
        for n, last, name in ((c, 2, "eth0"), (pe, 1, "eth1")):
            n.ip("-6", "addr", "add", f"2001:db8:{i}::{last}/64", "dev", name, "nodad")
        c.ip("-6", "route", "add", "default", "via", f"2001:db8:{i}::1")
    for n in nodes:
        config = configs[n.name]
        check(f"router id {addresses[n]};" in config, f"the configuration of {n.name} is that of another router")
        n.ip("addr", "add", f"{addresses[n]}/32", "dev", "lo")
        for name, value in settings:
            n.run("sh", "-c", f"echo {value} > /proc/sys/{name.replace('.', '/')}")
        n.start("new", config)
    c1, c2 = customers
    lab.wait(lambda: "encap mpls" in pe1.ip("route", "show", "table", "100", "10.2.0.0/24"), 45, "the route of the VPN")
    lab.wait(lambda: "encap mpls" in pe2.ip("route", "show", "table", "100", "10.1.0.0/24"), 45, "the route back")
    exchange = lambda count, patience: (
        len(send(c1, c2, "10.1.0.2", "10.2.0.2", count, patience)), len(send(c2, c1, "10.2.0.2", "10.1.0.2", count, patience)))
    came = exchange(COUNT, 2)
    check(came == (COUNT, COUNT), f"{came} packets of {COUNT} came")
    return nodes, exchange


def end_of_documented(nodes):
    """Nothing is left of the daemons."""
    for n in nodes:
        n.stop()
        check(label_routes(n) == {} and not refused(n), f"{n.name}: {label_routes(n)} {refused(n)}")
        check(accepting(n) == (0, set()), f"{n.name} left the settings {accepting(n)}")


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
    net.wait_for_entries(3)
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


def commands(node):
    """What the daemon tells the administrator to do"""
    return re.findall(r"<WARN> klabels: .* run: (.*)", node.log())


def status(node):
    return node.show("show protocols l").splitlines()[-1].split(maxsplit=5)[3:]


def test_settings_by_hand(lab):
    """Without the option `mpls setup`, protocol ldp waits until the administrator has entered the commands in the log. It
    waits again when the kernel accepts no labels any more."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    net.start({i: config(i, "explicit null;", "master4", kernel="") for i in net.routers})
    for i, n in net.routers.items():
        want = {f"sysctl -w net.mpls.conf.{x}.input=1" for x in net.links_of(i) | {"lo"}} | {"sysctl -w net.mpls.platform_labels=10000"}
        # All of them at once
        lab.wait(lambda: set(commands(n)) == want, 10, f"commands {want}, there are {commands(n)}")
        check(status(n)[0] == "start" and status(n)[-1] == "Kernel has no MPLS", f"{status(n)}")
        check(accepting(n) == (0, set()), f"{n.name} has changed {accepting(n)}")
    for n in (r2, r1):
        for c in commands(n):
            enter(n, c)
    lab.wait(lambda: " Up " in r1.show("show ldp neighbors"), 30, "a session")
    check("192.0.2.3" not in r2.show("show ldp neighbors"), "a neighbor whose kernel accepts no labels")
    for c in commands(r3):
        enter(r3, c)

    counts = Capture((r2, net.names[0, 2]), (r3, net.names[1, 3]))
    to_r3 = lambda: r1.ip("route", "show", LOOPBACK.format(3))
    has_path = lambda: "encap mpls" in to_r3() and "explicit null of 192.0.2.3" in r2.show("show ldp bindings 192.0.2.3")

    def exchange(what):
        lab.wait(has_path, 30, f"paths {what}")
        counts.read()
        came = len(send(r1, r3, LOOPBACK.format(1), LOOPBACK.format(3), COUNT))
        found = counts.read()
        want = {("r2", net.names[0, 2], (net.label(2, 3),)): COUNT, ("r3", net.names[1, 3], (0,)): COUNT}
        check((came, found) == (COUNT, want), f"{what}: {came} packets came, on links {found} instead of {want}")

    exchange("at first")
    setting(r2, "platform_labels", 0)
    lab.wait(lambda: to_r3() and "encap" not in to_r3(), 10, "the end of the path")
    check(status(r2)[-1] == "Kernel has no MPLS", f"{status(r2)}")
    check(len(send(r1, r3, LOOPBACK.format(1), LOOPBACK.format(3), COUNT)) == COUNT, "plain packets were lost")
    setting(r2, "platform_labels", 10000)
    exchange("after another change")
    for i, n in net.routers.items():
        n.stop()
        check(accepting(n) == (10000, net.links_of(i) | {"lo"}), f"{n.name} has changed settings of the administrator: {accepting(n)}")
        check(label_routes(n) == {} and not refused(n), f"{n.name}: {label_routes(n)} {refused(n)}")
    return f"{2 * COUNT} packets with labels"


def test_low_limit(lab):
    """The kernel in the middle accepts one label of the range only. No neighbor gets one which it would drop, and the log
    says what is missing."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    setting(r2, "platform_labels", 1001)
    net.start({i: config(i, table="master4", kernel="" if i == 2 else "mpls setup;") for i in net.routers})
    limit = "sysctl -w net.mpls.platform_labels=10000"
    want = {f"sysctl -w net.mpls.conf.{x}.input=1" for x in net.links_of(2)} | {limit}
    lab.wait(lambda: set(commands(r2)) == want, 10, f"commands {want}, there are {commands(r2)}")
    for c in want - {limit}:
        enter(r2, c)
    problem = "l: Kernel accepts only labels below 1001, some networks have none"
    lab.wait(lambda: problem in r2.log(), 30, problem)
    ends = LOOPBACK.format(1), LOOPBACK.format(3)
    paths = lambda: ["encap mpls" in n.ip("route", "show", to) for n, to in ((r1, ends[1]), (r3, ends[0]))]
    exchange = lambda: [len(send(a, b, x, y, COUNT)) for a, b, x, y in ((r1, r3, *ends), (r3, r1, *ends[::-1]))]
    lab.wait(lambda: sum(paths()) == 1, 30, "a path in one direction")
    time.sleep(6)
    check((sum(paths()), exchange(), r2.log().count(problem)) == (1, [COUNT, COUNT], 1), f"{paths()} {exchange()} {r2.log()}")
    enter(r2, limit)
    lab.wait(lambda: all(paths()), 15, "both paths")
    check(exchange() == [COUNT, COUNT] and "is down" not in r2.log(), f"{exchange()} {r2.log()}")
    net.stop(others=(r2,))


def test_late_module(lab):
    """The router in the middle has no module for MPLS at first, so nobody gets a label from it."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    net.start({i: config(i, table="master4") for i in (1, 3)})
    fake(lab, r2, "mount -t tmpfs tmp /proc/sys/net/mpls")
    net.start({2: config(2, table="master4")})
    lab.wait(lambda: r1.ip("route", "show", LOOPBACK.format(3)), 30, "the route of OSPF")
    time.sleep(3)
    check(commands(r2) == ["modprobe mpls_router"] and status(r2)[-1] == "Kernel has no MPLS", f"{commands(r2)} {status(r2)}")
    text = r1.show(f"show mpls path {LOOPBACK.format(3)}")
    check("no Hellos from this router" in text and "encap" not in r1.kernel_routes(), text)
    text = r2.show(f"show mpls path {LOOPBACK.format(3)}")
    check("l: Kernel has no MPLS" in text, text)
    r2.run("nsenter", "-t", r2.proc.pid, "-m", "umount", "/proc/sys/net/mpls")
    began = time.monotonic()
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", LOOPBACK.format(3)), 15, "a path")
    after = time.monotonic() - began
    net.wait_for_entries(2)
    check(len(send(r1, r3, LOOPBACK.format(1), LOOPBACK.format(3), COUNT)) == COUNT, "packets were lost")
    net.stop()
    return f"a path {after:.1f} s after the module"


def test_read_only_settings(lab):
    """With `mpls setup`, but settings which the daemon may not change, as in a container: nobody gets a label, and the
    commands in the log are enough."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    net.start({i: config(i, "debug { packets };", table="master4") for i in (1, 3)})
    fake(lab, r2, "mount --bind /proc/sys /proc/sys", "mount -o remount,ro,bind /proc/sys")
    net.start({2: config(2, table="master4")})
    lab.wait(lambda: "Kernel does not accept our labels" in r2.log(), 5, "the end of protocol ldp")
    lab.wait(lambda: r1.ip("route", "show", LOOPBACK.format(3)), 30, "the route of OSPF")
    # Some scans
    time.sleep(3)
    want = {f"sysctl -w net.mpls.conf.{x}.input=1" for x in net.links_of(2) | {"lo"}} | {"sysctl -w net.mpls.platform_labels=10000"}
    check(sorted(commands(r2)) == sorted(want), f"commands are {commands(r2)}")
    check(status(r2)[-1] == "Kernel has no MPLS" and "encap" not in r1.kernel_routes(), f"{status(r2)} {r1.kernel_routes()}")
    heard = lambda: "Received from 192.0.2.2: Label Mapping 192.0.2.3/32 label" in r1.log()
    check(not heard(), "a neighbor has got a label")
    for c in commands(r2):
        enter(r2, c)
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", LOOPBACK.format(3)), 15, "a path")
    time.sleep(3)
    check(len(send(r1, r3, LOOPBACK.format(1), LOOPBACK.format(3), COUNT)) == COUNT, "packets were lost")
    check(heard() and r2.log().count("does not accept our labels") == 1, r2.log())
    net.stop(others=(r2,))


def test_foreign_labels(lab):
    """Labels are accepted from links of LDP only. A customer who knows a label does not get anywhere with it."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    customer = lab.node("c")
    lab.link(customer, r2, ("10.9.0.9/24", "10.9.0.2/24"), names=("uplink", "customer"))
    configs = {i: config(i, table="master4") for i in net.routers}
    net.start(configs)
    lab.wait(lambda: net.label(2, 3) in label_routes(r2), 30, "the label")
    net.wait_for_settings({"lo"})
    customer.ip("route", "add", LOOPBACK.format(3), "encap", "mpls", str(net.label(2, 3)), "via", "10.9.0.2")
    counts = Capture((r2, "customer"), (r3, net.names[1, 3]))
    stack = ("r2", "customer", (net.label(2, 3),))
    try_it = lambda: len(send(customer, r3, "10.9.0.9", LOOPBACK.format(3), COUNT, 1))
    came = try_it()
    check(came == 0 and counts.read() == {stack: COUNT}, f"{came} packets of the customer came")
    # It is the setting that stops them.
    setting(r2, "conf/customer/input", 1)
    came = try_it()
    check(came == COUNT and counts.read() == {stack: COUNT, ("r3", net.names[1, 3], ()): COUNT}, f"{came} packets came")
    rows = [line.split() for line in r2.show("show mpls kernel").splitlines()[-4:]]
    want = [["lo", "accepted", "---"], [net.names[0, 2], "accepted", "l"], [net.names[1, 2], "accepted", "l"], ["customer", "accepted", "---"]]
    check(sorted(rows) == sorted(want), f"interfaces are {rows}")
    setting(r2, "conf/customer/input", 0)
    # An interface which is taken out of the protocol
    r2.reconfigure(configs[2].replace('interface "to-*" { hello', f'interface "{net.names[0, 2]}" {{ hello'))
    lab.wait(lambda: accepting(r2)[1] == {"lo", net.names[0, 2]}, 5, f"settings, they are {accepting(r2)}")
    net.stop()


def test_reconfiguration(lab):
    """The protocol kernel for labels gets another name or other options under traffic. LDP hears nothing of that, and no packet
    is lost."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    configs = {i: config(i, table="master4") for i in net.routers}
    net.start(configs)
    ends = LOOPBACK.format(1), LOOPBACK.format(3)
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", ends[1]) and "encap mpls" in r3.ip("route", "show", ends[0]), 30, "paths")
    net.wait_for_settings({"lo"})
    net.wait_for_entries(2)
    before = accepting(r2)
    stream = Stream((r1, r3, *ends, None), (r3, r1, *ends[::-1], None))
    text = configs[2]
    for step in (
        text.replace("protocol kernel klabels", "protocol kernel"),
        # It is `kernel3` then, and `kernel2` is another one.
        text.replace("protocol kernel klabels", 'ipv4 table red4; protocol kernel { ipv4 { table red4; }; kernel table 100; } protocol kernel'),
        text.replace("mpls setup;", ""),
        text.replace("mpls setup;", "mpls setup; persist;"),
        text,
    ):
        r2.reconfigure(step)
        time.sleep(1.5)
        check(accepting(r2) == before, f"settings are {accepting(r2)}")
    count = stream.stop()
    log = r2.log()
    check("is down" not in log and " l: Kernel" not in log and " l: Packets" not in log, log)
    # The settings were given to the administrator in between.
    net.stop(others=(r2,))
    return f"{count} packets"


def test_restart(lab):
    """Two VPNs with the same addresses between r1 and r3. The daemon of r2 is told to restart, and that of r3 is killed. LDP
    cannot keep paths over a restart, but nobody gets an old label before its route is removed, no packet comes to the other
    VPN, and none is lost once there are new paths."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    keep = "graceful restart; "

    def restartable(i):
        text = config(i, more="" if i == 2 else VPN.format(i=i, j=4 - i))
        blue = text[text.index("ipv4 table red4;") : text.index("protocol bgp far")] if i != 2 else ""
        blue = blue.replace("vpn4 table vpntab;", "").replace("red", "blue").replace("site", "other").replace("table 100", "table 200")
        text += blue.replace(f"rd 65000:{i};", f"rd 65000:{i}2;").replace("(rt, 65000, 1)", "(rt, 65000, 2)")
        text = text.replace("ecmp on;", "ecmp on; graceful restart on;").replace("protocol bgp far {", "protocol bgp far { " + keep)
        return re.sub(r"protocol kernel (\w* ?){", lambda m: m[0] + " " + keep, text)

    for i, n in ((1, r1), (3, r3)):
        add_site(n, i)
        add_site(n, i, "blue", "other", 200)
    configs = {i: restartable(i) for i in net.routers}
    net.start(configs)
    lab.wait(net.has_paths, 30, "paths")
    routed = lambda n, to: all("encap mpls" in n.ip("route", "show", "vrf", v, to) for v in ("red", "blue"))
    lab.wait(lambda: routed(r1, "10.3.0.0/24") and routed(r3, "10.1.0.0/24"), 30, "routes of the VPNs")
    stream = Stream(*((a, b, f"10.{i}.0.1", f"10.{4 - i}.0.1", v) for a, b, i in ((r1, r3, 1), (r3, r1, 3)) for v in ("red", "blue")))

    start = time.monotonic()

    def restart(n, i, how):
        """Returns the old labels, their changes, when it was, and the first and last number of packets which may be lost."""
        time.sleep(1)
        old, before, changes = label_routes(n), accepting(n), Changes(n)
        first, began = stream.sent, time.monotonic()
        how(n)
        n.proc.wait(10)
        n.stop()
        check(label_routes(n) == old and accepting(n) == before, f"{n.name}: {old} {before} became {label_routes(n)} {accepting(n)}")
        n.start("new", configs[i], "-R")
        came = lambda: min(max(c, default=0) for c in stream.came)
        lab.wait(lambda: net.has_paths() and came() > first + 200, 20, "packets")
        lab.wait(lambda: "Graceful restart done" in n.log().rsplit("Graceful restart started", 1)[-1], 20, "the recovery")
        time.sleep(2)
        both = label_routes(n)
        check(len(both) >= 2 * len(old) and both | old == both, f"{n.name}: {old} became {both}")
        return n, old, changes, began, first, stream.sent

    done = [restart(r2, 2, lambda n: n.cli("graceful restart")), restart(r3, 3, lambda n: n.proc.send_signal(signal.SIGKILL))]
    kept = []
    for n, old, changes, began, *_ in done:
        lab.wait(lambda: label_routes(n).keys().isdisjoint(old), 90, f"old labels of {n.name} to be removed")
        kept.append(time.monotonic() - began)
        others = [line for line in changes.read() if line.split()[0].isdigit() and int(line.split()[0]) in old]
        check(not others, f"{n.name}: old labels got other routes: {others}")
    time.sleep(1)
    duration = time.monotonic() - start
    lost, sent = stream.finish(), stream.sent
    check(stream.astray == 0, f"{stream.astray} packets came to the other VPN")
    allowed = {i for *_, first, last in done for i in range(first - 1, last)}
    others = [sorted(set(x) - allowed) for x in lost]
    check(not any(others), f"packets were lost at other times: {others}")
    check(min(kept) > 60, f"old labels were there for {kept} s")
    pause = lambda first, last: max(sum(first - 1 <= i < last for i in x) for x in lost) * duration / sent
    texts = [f"{pause(first, last):.1f} s while {n.name} restarts" for n, *_, first, last in done]
    net.stop(others=(r2, r3))
    return f"no paths for {' and '.join(texts)}, old labels gone after {min(kept):.0f} s"


def test_fallback(lab):
    """A network of BGP which has the tables of paths and of the IGP in this order: packets have labels, and are plain ones
    while there is no path."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    session = """protocol bgp far {{ local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; connect delay time 1; connect retry time 2;
        ipv4 {{ igp table lsp4, master4; import all; export where source = RTS_STATIC; }}; }}"""
    network = 'protocol static { ipv4; route 198.51.100.0/24 via "lo"; }'
    # Without a label, the router in the middle has to know the network.
    configs = {1: config(1, more=session.format(i=1, j=3)), 2: config(2, more="protocol static { ipv4; route 198.51.100.0/24 via 10.0.1.3; }")}
    configs[3] = config(3, more=session.format(i=3, j=1) + network)
    # OSPF does not announce it.
    r3.ip("link", "add", "service", "type", "dummy")
    r3.ip("link", "set", "service", "up")
    r3.ip("addr", "add", "198.51.100.1/32", "dev", "service")
    net.start(configs)
    counts = Capture((r2, net.names[0, 2]))
    route = lambda: r1.ip("route", "show", "198.51.100.0/24")
    for is_up in (True, False, True):
        r2.cli("enable l" if is_up else "disable l")
        lab.wait(lambda: route() and ("encap mpls" in route()) == is_up, 40, f"the route {'with' if is_up else 'without'} a path")
        net.wait_for_entries(*[2] * is_up)
        text = r1.show(f"show mpls path {LOOPBACK.format(3)}")
        result = "path in table lsp4" if is_up else "path without labels in table master4"
        check(f"192.0.2.3 for routes in master4: {result}\n" in text, text)
        counts.read()
        came, found = len(send(r1, r3, "192.0.2.1", "198.51.100.1", COUNT)), counts.read()
        want = {("r2", net.names[0, 2], (net.label(2, 3),) if is_up else ()): COUNT}
        check((came, found) == (COUNT, want), f"{came} packets came, {found} instead of {want}")
    net.stop()
    return f"{3 * COUNT} packets"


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
