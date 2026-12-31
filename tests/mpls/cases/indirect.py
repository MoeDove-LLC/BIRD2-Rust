"""One label for each egress router (`gateway indirect`): packets go through `lo` to its label route, which
is the only one to change when the path moves."""

import re
import select
import signal
import socket
import struct
import threading
import time
from collections import Counter

from cases.kernel import enter, fake
from cases.ldp import Network, add_site, commands
from cases.ldp import config as ldp_config
from cases.rsvp import config as rsvp_config
from cases.rsvp import customers, is_routed, tunnel
from netlab import check
from scenarios._raw import inside
from traffic import PORT, Capture, Changes, Stream, label_routes, link, refused, router, send_flows

# Python has no names for these.
IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_RECVTTL = 10, 2, 12

# a sends packets of customers to b through p or q, as plain IP and with labels.
COMMON = """
router id 192.0.2.1;
debug protocols {{ states }};
mpls domain labels; mpls table mtab;
ipv4 table lsp4; ipv4 table red4; vpn4 table vpntab;
protocol device {{ scan time 1; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; scan time 1; debug {{ events, packets }}; }}
protocol kernel k6 {{ ipv6 {{ export where source != RTS_DEVICE; }}; scan time 1; debug {{ events, packets }}; }}
protocol kernel kred {{ vrf "red"; kernel table 100; ipv4 {{ table red4; export all; }}; scan time 1; debug {{ events, packets }}; }}
protocol kernel klabels {{ mpls {{ table mtab; export all; }}; mpls setup; scan time 1; debug {{ events, packets }}; }}
protocol static {{ ipv4; route 192.0.2.4/32 via 10.0.{way}.2 {{ igp_metric = {metric}; }}; }}
protocol static {{ ipv6; route 2001:db8::4/128 via 2001:db8:{way}::2; }}
protocol static {{ ipv4 {{ table lsp4; }}; route 192.0.2.4/32 via 10.0.{way}.2 mpls {way}04; }}
protocol l3vpn {{ vrf "red"; ipv4 {{ table red4; }}; vpn4 {{ table vpntab; }}; mpls {{ table mtab; label policy vrf; }}; rd 65000:1; route target (rt, 65000, 1); }}
"""
SERVICES = """
protocol static s4 {{ ipv4; {gateway} {plain} }}
protocol static s6 {{ ipv6; {gateway} {plain6} }}
protocol static svpn {{ vpn4 {{ table vpntab; }}; igp table lsp4; {gateway} {vpn} }}
"""
INDIRECT = "protocol indirect i { mpls { table mtab; }; }\n"
# Others may send packets with a label of ours, which gets below that of the egress router.
TRANSIT = """
ipv4 table transit;
protocol static { ipv4 { table transit; }; mpls { table mtab; label policy prefix; }; igp table lsp4; gateway indirect;
  route 203.0.114.1/32 recursive 192.0.2.4 mpls 300; }
"""
COUNT = 20


def services(gateway="gateway indirect;", count=COUNT):
    # Networks of customers, which are addresses of b
    each = lambda text: " ".join(text.format(i) for i in range(1, count + 1))
    return SERVICES.format(
        gateway=gateway,
        plain=each("route 198.51.100.{}/32 recursive 192.0.2.4;"),
        plain6=each("route 2001:db8:100::{}/128 recursive 2001:db8::4;"),
        vpn=each("route 65000:4 203.0.113.{}/32 recursive 192.0.2.4 mpls 300 {{ bgp_ext_community.add((rt, 65000, 1)); }};"),
    )


def config(way, body=None, metric=10):
    """`way` is 2 for p and 3 for q."""
    return COMMON.format(way=way, metric=metric) + (INDIRECT + services() if body is None else body)


class Diamond:
    """The customers c and v, of whom the second one has a VPN, are connected to a. Packets get to b through
    p and q all the time."""

    def __init__(self, lab):
        self.lab = lab
        self.a, self.p, self.q, self.b = (router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate("apqb", 1))
        self.c, self.v = lab.node("c"), lab.node("v")
        a, b = self.a, self.b
        # Protocol `kernel` does it again.
        a.run("sh", "-c", "cd /proc/sys/net/mpls; echo 0 > platform_labels; echo 0 > conf/lo/input")
        for n in (a, self.p, self.q, b):
            n.run("sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
        for n in (a, b):
            n.ip("link", "add", "red", "type", "vrf", "table", "100")
            n.ip("link", "set", "red", "up")
        for k, (x, y) in {2: (a, self.p), 3: (a, self.q), 4: (self.p, b), 5: (self.q, b), 8: (self.c, a), 9: (self.v, a)}.items():
            link(lab, x, y, (f"10.0.{k}.1/24", f"10.0.{k}.2/24"), (f"2001:db8:{k}::1/64", f"2001:db8:{k}::2/64"))
        a.ip("link", "set", "to-v", "master", "red")
        for n, k in ((self.c, 8), (self.v, 9)):
            n.ip("route", "add", "default", "via", f"10.0.{k}.2")
            n.ip("-6", "route", "add", "default", "via", f"2001:db8:{k}::2")
        for n, k in ((self.p, 4), (self.q, 5)):
            n.ip("route", "add", "198.51.100.0/24", "via", f"10.0.{k}.2")
            n.ip("-6", "route", "add", "2001:db8:100::/48", "via", f"2001:db8:{k}::2")
            n.ip("-f", "mpls", "route", "add", f"{k - 2}04", "via", "inet", f"10.0.{k}.2")
        b.ip("-f", "mpls", "route", "add", "300", "dev", "red")
        b.ip("link", "add", "site", "type", "dummy")
        b.ip("link", "set", "site", "master", "red", "up")
        for i in range(1, COUNT + 1):
            b.ip("addr", "add", f"198.51.100.{i}/32", "dev", "lo")
            b.ip("-6", "addr", "add", f"2001:db8:100::{i}/128", "dev", "lo", "nodad")
            b.ip("addr", "add", f"203.0.113.{i}/32", "dev", "site")
        lab.wait(lambda: "tentative" not in a.ip("-6", "addr") + b.ip("-6", "addr"), 10, "addresses")
        self.flows = [(self.c, b, "10.0.8.1", f"198.51.100.{i}", None) for i in (1, 2)]
        self.flows += [(self.c, b, "2001:db8:8::1", f"2001:db8:100::{i}", None) for i in (1, 2)]
        self.flows += [(self.v, b, "10.0.9.1", f"203.0.113.{i}", (None, "red")) for i in (1, 2)]
        self.counts = Capture(*((n, "to-a") for n in (self.p, self.q)), *((b, i) for i in ("to-p", "to-q")))

    def routes(self):
        """Routes of services in the kernel by their networks: for IPv4, IPv6, and the VPN"""
        lines = (*(("-4", x, "table", "main") for x in ("198.51.100.0/24",)), ("-6", "2001:db8:100::/48"), ("-4", "203.0.113.0/24", "table", "100"))
        found = {}
        for family, net, *table in lines:
            text = self.a.ip("-N", family, "route", "show", "root", net, *table)
            for line in text.replace("\n\t", " ").splitlines():
                net, _, rest = line.partition(" ")
                found[net] = rest.strip()
        return found

    def wait_for(self, is_right, what):
        """All routes are there, and each of them is as it should be."""
        done = lambda: len(self.routes()) == 3 * COUNT and all(is_right(r) for r in self.routes().values())
        try:
            self.lab.wait(done, 20, what)
        finally:
            if not done():
                print(what, self.routes(), label_routes(self.a), self.a.show("show indirect"), self.a.show("show protocols"))

    def wait_for_objects(self, what):
        self.wait_for_objects_of(self.objects, what)

    def wait_for_objects_of(self, find, what):
        """Each route has the object of its family or VPN. Others are removed soon after that."""
        self.wait_for(lambda r: r.startswith("nhid ") and " mtu 1500" in r and "nexthop" not in r, what)
        self.lab.wait(lambda: len(find()) == 3, 20, f"three objects, {what}")

    def objects(self):
        return self.a.ip("-N", "nexthop", "show").splitlines()

    def links(self):
        """On which links and with which labels packets were seen since the last call"""
        return set(self.counts.read())


def check_scans(lab, node, kernels, what):
    """Three scans of each table find what is there and change nothing."""
    count = lambda k: node.log().count(f"{k}: Scanning routing table")
    changed = lambda: len(re.findall(": (updating|installing|deleting)", node.log()))
    before, updates = {k: count(k) for k in kernels}, changed()
    lab.wait(lambda: all(count(k) >= n + 3 for k, n in before.items()), 15, "three scans")
    check(changed() == updates, f"{what}: scans change routes: {node.log()[-1500:]}")
    check(not refused(node), f"{what}: {refused(node)}")


KERNELS = ("k4", "k6", "kred", "klabels")
OVER_P = {("p", "to-a", ()), ("b", "to-p", ()), ("p", "to-a", (204, 300)), ("b", "to-p", (300,))}
OVER_Q = {("q", "to-a", ()), ("b", "to-q", ()), ("q", "to-a", (304, 300)), ("b", "to-q", (300,))}


def test_moving_paths(lab):
    """No packet is lost and no route of a service changes while the paths move."""
    d = Diamond(lab)
    a = d.a
    a.start("new", config(2) + TRANSIT)
    d.wait_for_objects("routes")
    labels = label_routes(a)
    (transit,) = (label for label, r in labels.items() if "dev lo" in r)
    check(len(labels) == 4, f"labels are {labels}")
    d.c.ip("route", "add", "203.0.114.1/32", "encap", "mpls", transit, "via", "10.0.8.2")
    d.b.ip("addr", "add", "203.0.114.1/32", "dev", "site")
    stream = Stream(*d.flows, (d.c, d.b, "10.0.8.1", "203.0.114.1", (None, "red")))
    time.sleep(0.5)
    check(d.links() == OVER_P, "packets do not go over p")
    changes = {f: Changes(a, f) for f in ("inet", "inet6", "mpls")}
    MOVES = 6
    for i in range(MOVES):
        way = 3 - i % 2
        a.reconfigure(config(way, metric=10 + i) + TRANSIT)
        expected = OVER_Q if way == 3 else OVER_P
        # The first packets may still be on their way.
        time.sleep(0.3)
        d.links()
        time.sleep(0.3)
        found = d.links()
        check(found == expected, f"packets are on {found} after change {i}")
    check(label_routes(a).keys() == labels.keys(), f"labels {labels} became {label_routes(a)}")
    seen = {f: c.read() for f, c in changes.items()}
    services = [line for f in ("inet", "inet6") for line in seen[f] if re.search(r"198\.51\.100|203\.0\.113|db8:100::", line)]
    check(not services, f"routes of services have changed: {services}")
    check(len(seen["mpls"]) == 3 * MOVES, f"{len(seen['mpls'])} changes of label routes in {MOVES} moves")
    count = stream.stop()
    # Both ways how the kernel shows routes
    for mode in (0, 1):
        a.run("sh", "-c", f"echo {mode} > /proc/sys/net/ipv4/nexthop_compat_mode")
        check_scans(lab, a, KERNELS, f"nexthop_compat_mode {mode}")
    a.stop()
    check(not d.objects() and not label_routes(a) and not d.routes(), f"left: {d.objects()} {label_routes(a)} {d.routes()}")
    return f"{count} packets, none lost in {MOVES} moves, {len(seen['mpls'])} label routes changed and no other one"


# The VPN of the customer v for IPv6, over the same paths of IPv4
VPN6 = """
ipv6 table red6; vpn6 table vpntab6;
protocol kernel kred6 { vrf "red"; kernel table 100; ipv6 { table red6; export all; }; scan time 1; debug { events, packets }; }
protocol l3vpn { vrf "red"; ipv6 { table red6; }; vpn6 { table vpntab6; }; mpls { table mtab; label policy vrf; }; rd 65000:6; route target (rt, 65000, 6); }
protocol static { vpn6 { table vpntab6; }; igp table lsp4; gateway indirect;
  route 65000:4 2001:db8:113::1/128 recursive 192.0.2.4 mpls 300 { bgp_ext_community.add((rt, 65000, 6)); }; }
"""


def test_vpn_for_ipv6(lab):
    """IPv6 of a VPN over paths of IPv4: the route in the VRF stays while the path moves."""
    d = Diamond(lab)
    a = d.a
    # It was lost when the interface got into the VRF.
    a.ip("-6", "addr", "replace", "2001:db8:9::2/64", "dev", "to-v", "nodad")
    d.b.ip("-6", "addr", "add", "2001:db8:113::1/128", "dev", "site", "nodad")
    a.start("new", config(2) + VPN6)
    route = lambda: a.ip("-6", "route", "show", "2001:db8:113::1", "table", "100")
    lab.wait(lambda: route().startswith("2001:db8:113::1 nhid ") and " mtu 1500" in route(), 20, "the route of the VPN")
    d.wait_for(lambda r: "nhid" in r, "other routes")
    before = route()
    stream = Stream((d.v, d.b, "2001:db8:9::1", "2001:db8:113::1", (None, "red")))
    time.sleep(0.3)
    for way, expected in ((3, OVER_Q), (2, OVER_P)):
        a.reconfigure(config(way) + VPN6)
        time.sleep(0.3)
        d.links()
        time.sleep(0.3)
        found = d.links()
        check(found and found <= expected, f"packets are on {found}")
    count = stream.stop()
    check(route() == before, f"{before} became {route()}")
    # At the start, labels wait for protocol `kernel`, and Linux has no usual next hop for such a route.
    check(all("RTA_VIA" in line for line in refused(a)), refused(a))
    a.stop()
    check(not d.objects() and not route(), f"left: {d.objects()} {route()}")
    return f"{count} packets, none lost"


def test_reconfiguration(lab):
    """The option and the protocol come and go while packets are sent. None of them is lost."""
    d = Diamond(lab)
    a = d.a
    usual = lambda r: "nhid" not in r and "dev lo" not in r
    plain = services("")
    a.start("new", config(2, plain))
    d.wait_for(usual, "usual next hops at first")
    changes = [Changes(a, f) for f in ("inet", "inet6")]
    of_services = lambda: [line for c in changes for line in c.read() if re.search(r"198\.51\.100|203\.0\.113|db8:100::", line)]
    stream = Stream(*d.flows)
    for i, what in enumerate(("the option", "the option once more")):
        a.reconfigure(config(2 + i))
        d.wait_for_objects(what)
        check(a.proto_state("i")[0] == "up", a.show("show protocols"))
        a.reconfigure(config(2 + i, INDIRECT + plain))
        d.wait_for(usual, "no option")
        lab.wait(lambda: not d.objects() and not label_routes(a), 20, "the end of objects and labels")
    a.reconfigure(config(2, services()))
    lab.wait(lambda: "i" not in a.show("show protocols").split(), 10, "the end of the protocol")
    d.wait_for(usual, "no protocol")
    a.reconfigure(config(3))
    d.wait_for_objects("the protocol")
    a.cli("disable i")
    d.wait_for(usual, "the disabled protocol")
    check(not label_routes(a), f"label routes are {label_routes(a)}")
    a.cli("enable i")
    d.wait_for_objects("the enabled protocol")
    first = set(label_routes(a))
    a.cli("restart i")
    lab.wait(lambda: first.isdisjoint(label_routes(a)) and label_routes(a), 10, "other labels after a restart")
    d.wait_for_objects("the restarted protocol")
    count = stream.stop()
    seen = of_services()
    deleted = [line for line in seen if "Deleted" in line]
    check(seen and not deleted, f"routes were deleted instead of replaced: {deleted[:3]}")

    # The kernel removes objects with all of their routes when `lo` goes down.
    a.ip("link", "set", "lo", "down")
    d.wait_for(usual, "lo is down")
    check("Interface lo is down" in a.show("show protocols"), a.show("show protocols"))
    a.ip("link", "set", "lo", "up")
    d.wait_for_objects("lo is up again")
    # Somebody removes them.
    a.ip("nexthop", "flush")
    d.wait_for_objects("objects were removed")
    # For a moment, there are no label routes. To change all routes of services twice would take longer.
    of_services()
    a.cli("restart klabels")
    lab.wait(lambda: len(label_routes(a)) == 3, 10, "label routes after a restart of protocol kernel")
    d.wait_for_objects("the protocol kernel was restarted")
    changed = of_services()
    check(not changed, f"{len(changed)} changes of services, such as {changed[:3]}")
    # Without it, usual next hops are right.
    a.cli("disable klabels")
    d.wait_for(usual, "no protocol kernel for labels")
    check("No protocol kernel has the channel mpls" in a.log(), a.log())
    a.cli("enable klabels")
    d.wait_for_objects("the protocol kernel is back")
    a.cli("disable k4")
    lab.wait(lambda: len(d.objects()) == 2, 20, "the end of the object which no other table needs")
    a.cli("enable k4")
    d.wait_for_objects("the protocol kernel for IPv4 is back")
    check_scans(lab, a, KERNELS, "at the end")
    a.stop()
    check(not d.objects() and not label_routes(a) and not d.routes(), f"left: {d.objects()} {label_routes(a)} {d.routes()}")
    return f"{count} packets, none lost"


def test_missing_label_route(lab):
    """The kernel accepts too few labels, it refuses one which another program has, or a filter keeps a label
    route from protocol `kernel`. Routes of this router have usual next hops until it is there. Others keep their
    labels."""
    d = Diamond(lab)
    a = d.a
    of = lambda label: {net for net, r in d.routes().items() if f" {label} " in r.replace("/", " ")}
    a.run("sh", "-c", "cd /proc/sys/net/mpls; echo 1001 > platform_labels; echo 1 > conf/lo/input")
    a.start("new", config(2).replace(" mpls setup;", ""))
    lab.wait(lambda: len(d.routes()) == 3 * COUNT and len(of(1000)) == COUNT, 10, "routes with the only label")
    check(not of(1001) and len(d.objects()) == 1, f"routes are {d.routes()}")
    check(a.log().count("i: Kernel accepts only labels below 1001, so there is none for") == 1 and not refused(a), a.log())
    a.run("sh", "-c", "echo 100000 > /proc/sys/net/mpls/platform_labels")
    d.wait_for_objects("more labels")
    a.stop()

    a.ip("-f", "mpls", "route", "add", "1001", "dev", "lo")
    a.start("new", config(2))
    lab.wait(lambda: len(d.routes()) == 3 * COUNT and len(of(1000)) == len(of(1002)) == COUNT, 10, "routes")
    lab.wait(lambda: not of(1001), 40, "usual next hops for the second router")
    check(len(of(1000)) == len(of(1002)) == COUNT, f"other routes have changed: {d.routes()}")
    text = a.show("show indirect")
    check(text.count("label is not used, as its route is not in the kernel") == 1, text)
    a.ip("-f", "mpls", "route", "del", "1001")
    lab.wait(lambda: len(of(1001)) == COUNT, 40, "labels for all routers")
    refusing = config(2).replace("table mtab; export all;", "table mtab; export where net.label != 1000;")
    a.reconfigure(refusing)
    lab.wait(lambda: not of(1000), 40, "usual next hops for the first router")
    a.reconfigure(config(2))
    lab.wait(lambda: len(of(1000)) == COUNT, 40, "the label of the first router")
    messages = [line.split("> ")[1] for line in a.log().splitlines() if "Route of label" in line]
    check(len(messages) == 4 and "is not in the kernel, its routes have usual next hops" in messages[0], messages)
    a.stop()
    return "labels of one router were not used while their route was missing"


def test_read_only_settings(lab):
    """With `mpls setup`, but settings which the daemon may not change, as in a container, routes have usual next hops until the
    administrator has entered the commands."""
    d = Diamond(lab)
    a = d.a
    # It turns out when protocol `indirect` asks for labels that there will be none.
    a.run("sh", "-c", "echo 1 > /proc/sys/net/mpls/conf/lo/input")
    fake(lab, a, "mount --bind /proc/sys /proc/sys", "mount -o remount,ro,bind /proc/sys")
    a.start("new", config(2))
    d.wait_for(lambda r: "nhid" not in r and " dev to-p " in r, "usual next hops")
    time.sleep(2)
    messages = [line.split("> ")[1] for line in a.log().splitlines() if "<WARN> i: " in line]
    check(messages == ["i: Routes have usual next hops: Kernel has no MPLS"], messages)
    check(a.proto_state("i")[1] == "Kernel has no MPLS" and not label_routes(a), f"{a.proto_state('i')} {label_routes(a)}")
    for c in commands(a):
        enter(a, c)
    d.wait_for_objects("labels")
    messages = [line.split("> ")[1] for line in a.log().splitlines() if "<WARN> i: " in line]
    check(len(messages) == 1, messages)
    a.stop()


def test_equal_routes(lab):
    """Routes with two egress routers use both, by a group of objects. Objects of other programs are left alone."""
    d = Diamond(lab)
    a = d.a
    # Numbers which the daemon would take
    for text in [f"id {0x42000000 + i} via 10.0.2.2 dev to-p" for i in (0, 1)] + ["id 7 blackhole"]:
        a.ip("nexthop", "add", *text.split())
    # This one does the same as one of ours will do.
    a.run("sh", "-c", "echo 100000 > /proc/sys/net/mpls/platform_labels")
    a.ip("nexthop", "add", "id", str(0x42000002), "encap", "mpls", "1000", "dev", "lo")
    others = d.objects()
    second = lambda way: f"""
        protocol static {{ ipv4; route 192.0.2.5/32 via 10.0.{way}.2 {{ igp_metric = 10; }}; }}
        protocol static {{ ipv6; route 2001:db8::5/128 via 2001:db8:{way}::2; }}
        protocol static {{ ipv4 {{ table lsp4; }}; route 192.0.2.5/32 via 10.0.{way}.2 mpls {way}04; }}"""
    twice = services() + services().replace("192.0.2.4", "192.0.2.5").replace("2001:db8::4", "2001:db8::5").replace("static s", "static t")
    # Routes of VPNs are not merged.
    both = lambda x, y: config(x, INDIRECT + second(y) + twice).replace("}; scan time 1;", "}; merge paths; scan time 1;", 3)
    a.start("new", both(2, 3))
    is_right = lambda r: r.startswith("nhid ") and r.count("nexthop ") in (0, 2) and "to-" not in r
    d.wait_for(is_right, "groups")
    check(sum("nexthop " in r for r in d.routes().values()) == 2 * COUNT, f"routes are {d.routes()}")
    ours = lambda: [line for line in d.objects() if " proto 12" in line]
    lab.wait(lambda: len(ours()) == 7, 10, f"four objects for groups, two groups and one for the VPN, there are {ours()}")
    check(sum(" group " in line for line in ours()) == 2, f"objects are {ours()}")

    sources = {d.c: [f"10.0.8.{i}" for i in range(101, 121)], d.v: ["10.0.9.1"]}
    for x in sources[d.c]:
        d.c.ip("addr", "add", f"{x}/24", "dev", "to-a")
    targets = {d.c: [f"198.51.100.{i}" for i in range(1, 11)], d.v: [f"203.0.113.{i}" for i in range(1, 11)]}

    def ways():
        """Numbers of packets over p and over q which have come to b"""
        d.counts.read()
        for n in (d.c, d.v):
            send_flows(n, sources[n], targets[n])
        time.sleep(0.2)
        found = Counter()
        for (node, iface, _), count in d.counts.read().items():
            found[iface] += count if node == "b" else 0
        check(sum(found.values()) == 210, f"{found} packets of 210 came")
        return found["to-p"], found["to-q"]

    divided = ways()
    check(min(divided) > 50, f"packets are divided as {divided}")
    changes = Changes(a, "inet")
    a.reconfigure(both(3, 3))
    lab.wait(lambda: ways()[0] == 0, 10, "packets over q only")
    changed = [line for line in changes.read() if "198.51.100." in line]
    check(not changed, f"routes of services have changed: {changed}")
    check_scans(lab, a, KERNELS, "groups")
    # Without the other routes, there are no groups.
    a.reconfigure(both(2, 3).replace(twice, services()))
    d.wait_for_objects_of(ours, "a single router")
    a.stop()
    check(d.objects() == others and len(others) == 4, f"left: {d.objects()}")
    return f"packets over two routers: {divided[0]} and {divided[1]}"


def test_restart(lab):
    """The daemon is killed. The next one gives other labels and makes other objects while the old ones are
    used, and removes those later. Without `-R` it cleans up at once."""
    d = Diamond(lab)
    a = d.a
    recovering = lambda text: text.replace("}; scan time 1;", "}; graceful restart; scan time 1;")

    def restart(text, *opts):
        """Returns the label routes and objects of the old daemon."""
        old = label_routes(a), d.objects(), d.routes()
        a.proc.send_signal(signal.SIGKILL)
        a.proc.wait(10)
        check((label_routes(a), d.objects(), d.routes()) == old, "something has changed without the daemon")
        a.start("new", text, *opts)
        return old

    a.start("new", recovering(config(2)))
    d.wait_for_objects("routes")
    stream = Stream(*d.flows)
    old, objects, routes = restart(recovering(config(2)), "-R")
    lab.wait(lambda: len(label_routes(a)) == 6, 20, "new labels beside the old ones")
    lab.wait(lambda: len(d.routes()) == 3 * COUNT and not set(routes.values()) & set(d.routes().values()), 20, "routes with new labels")
    check(label_routes(a).items() >= old.items(), f"{old} became {label_routes(a)}")
    lab.wait(lambda: old.keys().isdisjoint(label_routes(a)), 80, "the end of old labels")
    d.wait_for_objects("only the new labels")
    check(not set(objects) & set(d.objects()), f"old objects are {objects}, new ones {d.objects()}")
    count = stream.stop()

    # The same labels lead elsewhere, and some routes are gone.
    restart(config(3, INDIRECT + services()))
    d.wait_for_objects("another path after a restart without -R")
    lab.wait(lambda: len(label_routes(a)) == 3 and all(" to-q" in r for r in label_routes(a).values()), 10, "label routes over q")
    check_scans(lab, a, KERNELS, "after a restart without -R")
    restart(config(3, services("")))
    d.wait_for(lambda r: "nhid" not in r and "dev lo" not in r, "usual next hops")
    lab.wait(lambda: not d.objects() and not label_routes(a), 20, "the end of objects and labels of the old daemon")
    a.stop()
    return f"{count} packets, none lost in a restart with -R"


def test_kept_routes(lab):
    """All routes and objects stay when the daemon ends with `persist` or by the command `graceful restart`."""
    d = Diamond(lab)
    a = d.a
    with_option = lambda way, option: config(way).replace("}; scan time 1;", f"}}; {option}; scan time 1;").replace("mpls setup;", f"mpls setup; {option};")
    kept = lambda: (label_routes(a), d.objects(), d.routes())
    a.start("new", with_option(2, "persist"))
    d.wait_for_objects("routes")
    stream = Stream(*d.flows)
    for end, text, opts in (
        (a.stop, with_option(3, "graceful restart"), ()),
        (lambda: (a.cli("graceful restart"), a.proc.wait(10)), with_option(3, "graceful restart"), ("-R",)),
    ):
        before = kept()
        end()
        check(kept() == before, f"{before} became {kept()}")
        time.sleep(0.5)
        a.start("new", text, *opts)
        # Both daemons have the same routes, but `-R` gives other labels.
        lab.wait(lambda: opts == () or not set(before[2].values()) & set(d.routes().values()), 20, "new labels")
        lab.wait(lambda: all(" to-q" in r for label, r in label_routes(a).items() if label not in before[0] or not opts), 20, "paths over q")
        d.wait_for(lambda r: r.startswith("nhid ") and " mtu 1500" in r, "routes of the next daemon")
    count = stream.stop()
    a.stop(signal.SIGKILL)
    return f"{count} packets, none lost"


def test_many_paths(lab):
    """5000 paths move at once: that many label routes change, and no other route."""
    a, b = lab.node("a"), lab.node("b")
    lab.link(a, b, ("10.0.1.1/16", "10.0.1.2/16"))
    PATHS = 5000
    router_of = lambda i: f"10.{100 + i // 250}.{i % 250}.1"

    def conf(gw):
        paths = "\n".join(f"route {router_of(i)}/32 via 10.0.1.{gw};" for i in range(PATHS))
        routes = "\n".join(f"route 198.{18 + i // 65536}.{i // 256 % 256}.{i % 256}/32 recursive {router_of(i % PATHS)};" for i in range(2 * PATHS))
        return f"""
            router id 192.0.2.1;
            mpls domain labels; mpls table mtab;
            protocol device {{ }}
            protocol kernel k4 {{ ipv4 {{ export where net ~ 198.18.0.0/15; }}; scan time 5; debug {{ events }}; }}
            protocol kernel klabels {{ mpls {{ table mtab; export all; }}; mpls setup; scan time 5; }}
            {INDIRECT}
            protocol static {{ ipv4; {paths} }}
            protocol static {{ ipv4; gateway indirect; {routes} }}"""

    a.start("new", conf(2))
    services = lambda: a.ip("route", "show", "proto", "bird").splitlines()
    lab.wait(lambda: len(services()) == 2 * PATHS and all("nhid" in r for r in services()), 60, "routes")
    lab.wait(lambda: len(label_routes(a)) == PATHS, 20, "label routes")
    before = services()
    changes = [Changes(a, f) for f in ("inet", "mpls")]
    began = time.monotonic()
    a.reconfigure(conf(3))
    lab.wait(lambda: sum(" 10.0.1.3 " in r for r in label_routes(a).values()) == PATHS, 60, "the other paths")
    took = time.monotonic() - began
    scans = a.log().count("Scanning")
    lab.wait(lambda: a.log().count("Scanning") > scans + 1, 20, "scans")
    others, labels = (c.read() for c in changes)
    check(not others and services() == before, f"{len(others)} other routes have changed, such as {others[:3]}")
    check(len(labels) == PATHS, f"{len(labels)} changes of label routes")
    check(not refused(a), refused(a))
    a.stop()
    left = a.ip("nexthop", "show").splitlines(), services(), label_routes(a)
    check(not any(left), f"left: {[len(x) for x in left]}")
    return f"{PATHS} label routes changed in {took:.1f} s with the configuration, and none of {2 * PATHS} other ones"


BGP = """
ipv4 table red4; vpn4 table vpntab;
protocol direct {{ vrf "red"; ipv4 {{ table red4; }}; interface "site"; }}
protocol kernel k6 {{ ipv6 {{ export where source = RTS_BGP; }}; }}
protocol kernel kred {{ vrf "red"; ipv4 {{ table red4; export where source != RTS_DEVICE; }}; kernel table 100; }}
protocol l3vpn red {{
  vrf "red"; ipv4 {{ table red4; }}; vpn4 {{ table vpntab; }}; mpls {{ table mtab; label policy vrf; }};
  rd 65000:{i}; route target (rt, 65000, 1);
}}
protocol static {{ ipv4; route 198.51.100.{i}/32 blackhole; }}
protocol static {{ ipv6; route 2001:db8:100::{i}/128 blackhole; }}
protocol bgp far {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.{j} as 65000; connect delay time 1; connect retry time 2;
  ipv4 {{ igp table lsp4, master4; {gateway} import all; export where source = RTS_STATIC; }};
  ipv6 {{ extended next hop; igp table lsp4; {gateway} import all; export where source = RTS_STATIC; }};
  vpn4 mpls {{ table vpntab; igp table lsp4; {gateway} import all; export all; }};
  mpls {{ table mtab; }};
}}
"""


def test_bgp_over_ldp(lab):
    """Routes of BGP for IPv4, IPv6 and a VPN over paths of LDP, which move with the costs of OSPF. The first
    router sends the packets itself."""
    net = Network(lab, 4, [(1, 2), (1, 3), (2, 4), (3, 4)])
    r1, r4 = net.routers[1], net.routers[4]
    for i, n in net.routers.items():
        n.run("sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
        if i in (1, 4):
            add_site(n, i)
            # Not on `lo`, which OSPF announces
            n.ip("link", "add", "inside", "type", "dummy")
            n.ip("link", "set", "inside", "up")
            n.ip("addr", "add", f"198.51.100.{i}/32", "dev", "inside")
            n.ip("-6", "addr", "add", f"2001:db8:100::{i}/128", "dev", "inside", "nodad")

    def config(cost, gateway="gateway indirect;"):
        text = ldp_config(1, more=BGP.format(i=1, j=4, gateway=gateway) + INDIRECT)
        return text.replace('interface "to-*" {{ type ptp;'.replace("{{", "{"), f'interface "to-r2-*" {{ cost {cost}; type ptp; hello 1; dead 3; }}; interface "to-*" {{ type ptp;')

    net.start({1: config(1), 2: ldp_config(2), 3: ldp_config(3), 4: ldp_config(4, more=BGP.format(i=4, j=1, gateway=""))})
    lab.wait(net.has_paths, 40, "paths")
    services = lambda: [r1.ip("route", "show", "198.51.100.4"), r1.ip("-6", "route", "show", "2001:db8:100::4"), r1.ip("route", "show", "10.4.0.0/24", "table", "100")]
    is_indirect = lambda: all("nhid" in r and "dev lo" in r for r in services())
    lab.wait(is_indirect, 40, "routes of services")
    text = r1.show("show indirect")
    check(text.count("192.0.2.4 ") == 2, f"one label for each list of tables: {text}")
    stream = Stream(
        (r1, r4, "198.51.100.1", "198.51.100.4", None),
        (r1, r4, "2001:db8:100::1", "2001:db8:100::4", None),
        (r1, r4, "10.1.0.1", "10.4.0.1", "red"),
    )
    counts = Capture((net.routers[2], net.names[0, 2]), (net.routers[3], net.names[1, 3]))
    changes = [Changes(r1, f) for f in ("inet", "inet6")]
    before = services()
    for cost, way in ((50, "r3"), (1, "r2"), (50, "r3")):
        r1.reconfigure(config(cost))

        def is_moved():
            time.sleep(0.2)
            return {n for n, _, _ in counts.read()} == {way}

        lab.wait(is_moved, 10, f"packets over {way}")
    count = stream.stop()
    changed = [line for c in changes for line in c.read() if re.search(r"198\.51\.100|2001:db8:100|10\.4\.0", line)]
    check(not changed and services() == before, f"routes of services have changed: {changed}")
    metric = r1.show("show route 198.51.100.4/32 all")
    check("(100/20)" in metric, f"BGP does not know the metric: {metric}")
    # Without LDP, plain IP goes on by the IGP. The other services need labels.
    r1.cli("disable l")
    lab.wait(lambda: services()[1:] == ["", ""], 10, "the end of IPv6 and the VPN without a path")
    check("nhid" in services()[0], services()[0])
    r1.cli("enable l")
    lab.wait(is_indirect, 40, "routes of services after a pause of LDP")
    r1.reconfigure(config(50, ""))
    # The kernel refuses IPv6 then.
    lab.wait(lambda: not any("nhid" in r for r in services()[::2]), 20, "usual next hops")
    r1.reconfigure(config(50))
    lab.wait(is_indirect, 20, "labels again")
    check("Restarting protocol far" not in r1.log(), "the session of BGP was closed")
    # The last router cannot install routes for IPv6 with the next hops of LDP, which are for IPv4.
    r4.stop()
    for i in (1, 2, 3):
        net.routers[i].stop()
    check(all("RTA_VIA" in line for line in refused(r1)), refused(r1))
    check(not r1.ip("nexthop", "show") and not label_routes(r1), "objects or label routes are left")
    return f"{count} packets for IPv4, IPv6 and a VPN, none lost while the path moved between two routers"


def test_vpn_over_rsvp(lab):
    """The tunnel below a VPN moves around a ring under traffic. The label for the last router stays, and so does the route
    of the VPN in the kernel."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4), (4, 1)])
    r1, r3 = net.routers[1], net.routers[3]
    vpns = customers(net, 1, 3)
    vpn = INDIRECT + vpns[1].replace("igp table lsp4;", "igp table lsp4; gateway indirect;")

    def config(*hops):
        return rsvp_config(1, tunnel("t", 3, *hops, more="switch delay 200 ms;"), more=vpn)

    left, right = ("10.0.0.2", "10.0.1.3"), ("10.0.3.4", "10.0.2.3")
    net.start({1: config(*left), 2: rsvp_config(2), 3: rsvp_config(3, tunnel("back", 1), more=vpns[3]), 4: rsvp_config(4)})
    lab.wait(lambda: is_routed(net, 1, 3) and is_routed(net, 3, 1), 40, "routes of the VPN")
    route = lambda: r1.ip("route", "show", "table", "100", "10.3.0.0/24")
    lab.wait(lambda: "dev lo" in route(), 10, "the label of the router")
    before = route()
    counts = Capture((net.routers[2], net.names[0, 2]), (net.routers[4], net.names[3, 4]))
    changes = Changes(r1, "inet")
    stream = Stream((r1, r3, "10.1.0.1", "10.3.0.1", "red"))
    for hops, way in ((right, "r4"), (left, "r2")) * 2:
        r1.reconfigure(config(*hops))

        def is_moved():
            time.sleep(0.2)
            return {n for n, _, _ in counts.read()} == {way}

        lab.wait(is_moved, 10, f"packets over {way}")
    count = stream.stop()
    changed = [line for line in changes.read() if "10.3.0" in line]
    check(not changed and route() == before, f"the route of the VPN has changed: {changed}")
    # Without the tunnel, there is no way for labels.
    r1.cli("disable r")
    lab.wait(lambda: not is_routed(net, 1, 3), 10, "the end of the route")
    r1.cli("enable r")
    lab.wait(lambda: "dev lo" in route(), 20, "the route after a pause of rsvp")
    net.stop()
    check(not r1.ip("nexthop", "show") and not label_routes(r1), "objects or label routes are left")
    return f"{count} packets of a VPN, none lost while its tunnel moved four times"


def test_price(lab):
    """What packets notice: one more step of TTL, a place for the label in the MTU, and strict `rp_filter`."""
    d = Diamond(lab)
    a, b, c = d.a, d.b, d.c
    a.start("new", config(2, INDIRECT + services()))

    def exchange(x, y, source, target, size=100, count=5):
        """TTL of the datagrams which came"""
        came = []
        with inside(y):
            receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            receiver.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
            receiver.bind((target, PORT))
        with inside(x):
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
            sender.bind((source, 0))
        with sender, receiver:
            for _ in range(count):
                try:
                    sender.sendto(bytes(size - 28), (target, PORT))
                except OSError:
                    pass  # it knows the MTU of the path
                time.sleep(0.05)
            while select.select([receiver], [], [], 0.3)[0]:
                _, ancillary, *_ = receiver.recvmsg(2000, 100)
                came += [struct.unpack("i", data)[0] for _, _, data in ancillary]
        return came

    ttl, mtu = [], []
    path_mtu = lambda: int(re.search(r"mtu (\d+)", c.ip("route", "get", "198.51.100.1")).group(1))
    for text in (services(), services("")):
        a.reconfigure(config(2, INDIRECT + text))
        d.wait_for(lambda r: ("nhid" in r) == ("indirect" in text), "routes")
        c.ip("route", "flush", "cache")
        ttl += set(exchange(c, b, "10.0.8.1", "198.51.100.1"))
        # The router says what fits, instead of dropping it silently behind `lo`.
        exchange(c, b, "10.0.8.1", "198.51.100.1", 1500)
        mtu.append(path_mtu() if "mtu" in c.ip("route", "get", "198.51.100.1") else 1500)
    check(len(exchange(c, b, "10.0.8.1", "198.51.100.2", 1500)) == 5, "usual packets of 1500 octets are lost")
    check(ttl == [61, 62], f"TTL of packets which came is {ttl}")
    check(mtu == [1496, 1500], f"MTU of the path is {mtu}")

    # What `traceroute` shows: this router once, then nobody for the step behind `lo`.
    a.reconfigure(config(2, INDIRECT + services()))
    d.wait_for_objects("routes at last")
    with inside(c):
        icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    answers = []
    d.p.ip("route", "add", "10.0.8.0/24", "via", "10.0.2.1")
    with icmp, probe:
        for steps in (1, 2, 3):
            probe.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, steps)
            probe.sendto(b"probe", ("198.51.100.1", PORT))
            answers.append(icmp.recvfrom(1000)[1][0] if select.select([icmp], [], [], 0.5)[0] else None)
    check(answers == ["10.0.8.2", None, "10.0.2.2"], f"answers by TTL: {answers}")

    # Packets of the other direction
    b.ip("route", "add", "10.0.8.0/24", "via", "10.0.4.1")
    came = {}
    for mode in (0, 1, 2):
        a.run("sh", "-c", f"for i in all to-p; do echo {mode} > /proc/sys/net/ipv4/conf/$i/rp_filter; done")
        came[mode] = len(exchange(b, c, "198.51.100.1", "10.0.8.1"))
    check(came == {0: 5, 1: 0, 2: 5}, f"packets by rp_filter: {came}")
    # Each value gets to all routes, not just the first other one.
    for value in (1400, 9000):
        a.reconfigure(config(2, INDIRECT + services()).replace("mpls { table mtab; }; }\n", f"mpls {{ table mtab; }}; mtu {value}; }}\n"))
        lab.wait(lambda: all(f"mtu {value}" in r for r in d.routes().values()), 20, f"the MTU {value}")
    # Links are narrower than the option says.
    lab.wait(lambda: "do not fit into to-p with the MTU 1500, see option mtu" in a.log(), 20, "a warning about the MTU")
    a.stop()
    return f"TTL {ttl[0]} instead of {ttl[1]}, MTU {mtu[0]} instead of {mtu[1]}, strict rp_filter drops"


def test_transfer(lab):
    """Connections of TCP from this router and from a customer. The kernel puts their packets together to larger ones
    and has to divide them before `lo`. There are no regular scans."""
    d = Diamond(lab)
    a, p, b, c = d.a, d.p, d.b, d.c
    b.ip("route", "add", "10.0.8.0/24", "via", "10.0.4.1")
    p.ip("route", "add", "10.0.8.0/24", "via", "10.0.2.1")
    b.ip("route", "add", "192.0.2.1/32", "via", "10.0.4.1")
    p.ip("route", "add", "192.0.2.1/32", "via", "10.0.2.1")
    rarely = lambda text: text.replace("scan time 1;", "scan time 1000;")
    a.start("new", rarely(config(2)))
    is_indirect = lambda r: r.startswith("nhid ")
    d.wait_for(is_indirect, "routes")
    # The daemon does not wait for the next scan when somebody removes objects.
    a.ip("nexthop", "flush")
    d.wait_for(is_indirect, "routes which the kernel has removed with their objects")
    SIZE = 20_000_000

    def transfer(x, source, target):
        with inside(b):
            server = socket.create_server((target, PORT))
        with inside(x):
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with server, client:
            client.bind((source, 0))
            client.settimeout(10)
            client.connect((target, PORT))
            conn, _ = server.accept()
            conn.settimeout(10)
            sender = threading.Thread(target=client.sendall, args=(bytes(SIZE),), daemon=True)
            began, came = time.monotonic(), 0
            sender.start()
            with conn:
                while came < SIZE:
                    data = conn.recv(1 << 20)
                    check(data, "the connection was closed")
                    came += len(data)
            return SIZE / 1e6 / (time.monotonic() - began)

    # Over a path with a label the usual next hop has one, too.
    over_path = lambda text: text.replace("static s4 { ipv4;", "static s4 { ipv4; igp table lsp4;")
    results = []
    for change in (str, over_path):
        for gateway in ("", "gateway indirect;"):
            a.reconfigure(rarely(config(2, INDIRECT + change(services(gateway)))))
            d.wait_for(lambda r: is_indirect(r) == bool(gateway), "routes of the next transfer")
            rates = transfer(c, "10.0.8.1", "198.51.100.1"), transfer(a, "192.0.2.1", "198.51.100.2")
            results.append("{:.0f} and {:.0f}".format(*rates))
    a.stop()
    return "MB/s from a customer and from this router: {}, with the option {}; over a label {}, with the option {}".format(*results)


def test_mixed_routes(lab):
    """Next hops with and without labels of egress routers in one route"""
    d = Diamond(lab)
    a = d.a
    more = """
        protocol static { ipv4; route 192.0.2.5/32 via 10.0.3.2; }
        protocol static { ipv6; route 2001:db8::5/128 via 2001:db8:3::2; }
        """ + services("").split("protocol static svpn")[0].replace("192.0.2.4", "192.0.2.5").replace("2001:db8::4", "2001:db8::5").replace("static s", "static t")
    text = config(2, INDIRECT + services() + more).replace("}; scan time 1;", "}; merge paths; scan time 1;", 2)
    a.start("new", text)
    # Linux cannot mix them for IPv6, and one way is enough.
    is_mixed = lambda r: r.count("nexthop ") == 2 and " 1000 dev lo " in r and "via 10.0.3.2 dev to-q" in r
    is_right = lambda net, r: is_mixed(r) if net.startswith("198.51.100.") else r.startswith("nhid ") and "nexthop " not in r
    d.wait_for(lambda r: " mtu 1500" in r, "routes")
    lab.wait(lambda: all(is_right(net, r) for net, r in d.routes().items()), 10, f"mixed routes, there are {d.routes()}")
    d.links()
    send_flows(d.c, ["10.0.8.1"], [f"198.51.100.{i}" for i in range(1, COUNT + 1)])
    time.sleep(0.2)
    found = d.links()
    check(found == {x for x in OVER_P | OVER_Q if not x[2]}, f"packets are on {found}")
    check_scans(lab, a, KERNELS, "mixed routes")
    a.stop()
    check(not d.objects() and not label_routes(a) and not d.routes(), f"left: {d.objects()} {label_routes(a)} {d.routes()}")
    return "packets went over the label and over the plain next hop"
