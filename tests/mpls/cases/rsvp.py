"""Label switched paths made by RSVP-TE, with OSPF below and VPNs above them."""

import os
import signal
import time

from cases.kernel import enter, fake, setting
from cases.ldp import LOOPBACK, VPN, Network, accepting, add_site, chapters, commands, documented_vpn, end_of_documented
from netlab import check
from traffic import Capture, Stream, fill_in_checksums, label_routes, link, refused, router, send

COMMON = """
router id 192.0.2.{i};
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; merge paths on; }}
protocol kernel klabels {{ mpls {{ table mtab; export all; }}; mpls setup; scan time 1; }}
protocol ospf v2 {{
  ipv4 {{ import all; }};
  area 0 {{ interface "lo" {{ stub; }}; interface "to-*" {{ type ptp; hello 1; dead 3; }}; }};
}}
protocol rsvp r {{
  ipv4 {{ table {table}; }};
  mpls {{ table mtab; }};
  interface "to-*" {{ refresh 2 s; hello 1 s; }};
  {options}
}}
"""
COUNT = 200


def config(i, options="", table="lsp4", more=""):
    return COMMON.format(i=i, options=options, table=table) + more


def tunnel(name, to, *hops, more=""):
    path = f"path {{ {'; '.join(hops)}; }};" if hops else ""
    return f'tunnel "{name}" {{ to {LOOPBACK.format(to)}; {path} {more} }};'


def customers(net, first, last):
    """A VPN between two routers. The table of a VRF has its routes when the path below them is there."""
    ends = {first: last, last: first}
    for i in ends:
        add_site(net.routers[i], i)
    return {i: VPN.format(i=i, j=j) for i, j in ends.items()}


def is_routed(net, i, j):
    return "encap mpls" in net.routers[i].ip("route", "show", "table", "100", f"10.{j}.0.0/24")


def labels(net, i, to):
    """Labels of the path from a router to another one, as the table of paths has them"""
    words = " ".join(net.routers[i].routes("table lsp4").get(f"{LOOPBACK.format(to)}/32", [])).split()
    return tuple(int(x) for x in words[words.index("mpls") + 1].split("/")) if "mpls" in words else ()


def service_label(n):
    return next(int(line.split()[0]) for line in n.show("show mpls labels").splitlines() if " red " in line)


def test_vpn(lab):
    """Site 1 - r1 - r2 - r3 - r4 - site 4 over a tunnel with given hops there, and one along the way of OSPF back."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r4 = net.routers[1], net.routers[4]
    vpns = customers(net, 1, 4)
    configs = {
        1: config(1, tunnel("t", 4, "10.0.0.2", "10.0.1.3", "10.0.2.4"), more=vpns[1]),
        2: config(2),
        3: config(3),
        4: config(4, tunnel("t", 1), more=vpns[4]),
    }
    net.start(configs)
    has_routes = lambda: is_routed(net, 1, 4) and is_routed(net, 4, 1)
    lab.wait(has_routes, 40, "routes of the VPN")
    counts = Capture(*((net.routers[i], net.names[k, i]) for k, i in net.names))
    counts.read()

    def exchange(count=COUNT, patience=2):
        came = []
        for x, y, i, j in ((r1, r4, 1, 4), (r4, r1, 4, 1)):
            try:
                came.append(len(send(x, y, f"10.{i}.0.1", f"10.{j}.0.1", count, patience, vrf="red")))
            except OSError:
                came.append(0)  # the route of the VPN is unreachable
        return came

    came = exchange()
    check(came == [COUNT, COUNT], f"{came} packets of {COUNT} came")
    found = counts.read()
    # Labels of the tunnel on the first links, none on the last ones, and that of the VPN below them
    for way in ((1, 2, 3, 4), (4, 3, 2, 1)):
        service = service_label(net.routers[way[-1]])
        for a, b in zip(way, way[1:]):
            on_link = {k[2]: n for k, n in found.items() if k[:2] == (f"r{b}", net.names[min(a, b) - 1, b])}
            check(list(on_link.values()) == [COUNT], f"r{b} from r{a}: {on_link}")
            (stack,) = on_link
            check(stack[-1] == service and len(stack) == (1 if b == way[-1] else 2), f"r{b} from r{a}: {stack}")
    check(labels(net, 1, 4) != (), "no label in the table of paths")

    # A router in the middle ends and begins again. Nothing goes to a wrong place meanwhile.
    net.routers[2].stop()
    lab.wait(lambda: not has_routes(), 10, "the end of routes")
    lab.wait(lambda: not r1.routes("table lsp4") and not r4.routes("table lsp4"), 10, "the end of paths")
    check(exchange(20, 0.3) == [0, 0], "packets came without a path")
    net.start({2: configs[2]})
    lab.wait(has_routes, 60, "routes after a restart")
    lab.wait(lambda: exchange(5, 0.3) == [5, 5], 20, "packets of the VPN")
    net.stop()
    return f"{2 * COUNT} packets of a VPN over three links"


def test_settings_by_hand(lab):
    """Without `mpls setup`, the log has all which the administrator has to enter. The last routers want explicit null above
    the label of the VPN, so `lo` has to accept labels, too. Then the kernel in the middle accepts fewer labels."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    vpns = customers(net, 1, 3)
    configs = {i: config(i, "explicit null; " + tunnel("t", 4 - i), more=vpns[i]) for i in (1, 3)}
    net.start({i: text.replace("mpls setup;", "") for i, text in {**configs, 2: config(2)}.items()})
    for n in net.routers.values():
        lab.wait(lambda: n.proto_state("r") == ("start", "Kernel has no MPLS"), 5, f"{n.name} waits for its kernel")

    def obey():
        """Enter each command of the log."""
        for i, n in net.routers.items():
            want = (10000, net.links_of(i) | (set() if i == 2 else {"lo"}))
            lab.wait(lambda: [enter(n, c) for c in set(commands(n))] and accepting(n) == want, 10, f"settings {want} of {n.name}: {commands(n)}")

    has_routes = lambda: is_routed(net, 1, 3) and is_routed(net, 3, 1)
    counts = Capture((r1, net.names[0, 1]), (r3, net.names[1, 3]))

    def exchange(what):
        lab.wait(has_routes, 60, f"routes of the VPN {what}")
        time.sleep(0.5)
        counts.read()
        came = [len(send(x, y, f"10.{i}.0.1", f"10.{4 - i}.0.1", COUNT, vrf="red")) for x, y, i in ((r1, r3, 1), (r3, r1, 3))]
        want = {("r3", net.names[1, 3], (0, service_label(r3))): COUNT, ("r1", net.names[0, 1], (0, service_label(r1))): COUNT}
        found = counts.read()
        check((came, found) == ([COUNT, COUNT], want), f"{what}: {came} packets came, on links {found} instead of {want}")

    obey()
    exchange("at first")
    highest = max(label_routes(r2))
    setting(r2, "platform_labels", highest)
    lab.wait(lambda: "r: Kernel does not accept our labels" in r2.log(), 10, "the end of the present labels")
    problem = f"r: Kernel accepts only labels below {highest}. Protocol kernel has logged the command"
    lab.wait(lambda: problem in r2.log(), 40, problem)
    given = labels(net, 1, 3) + labels(net, 3, 1)
    check(all(x < highest for x in given), f"labels of r2 are {given}, limit {highest}")
    obey()
    exchange("after another limit")
    for n in net.routers.values():
        n.stop()
        check(label_routes(n) == {} and accepting(n)[0] == 10000 and not refused(n), f"{n.name}: {label_routes(n)} {accepting(n)} {refused(n)}")
    return f"{4 * COUNT} packets of a VPN below explicit null"


def test_read_only_settings(lab):
    """With `mpls setup`, but settings which the daemon may not change, as in a container: nobody gets a label from the router in the
    middle until the administrator has entered the commands."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    vpns = customers(net, 1, 3)
    net.start({i: config(i, "debug { packets }; " + tunnel("t", 4 - i), more=vpns[i]) for i in (1, 3)})
    fake(lab, r2, "mount --bind /proc/sys /proc/sys", "mount -o remount,ro,bind /proc/sys")
    net.start({2: config(2)})
    lab.wait(lambda: "r: Kernel does not accept our labels" in r2.log(), 5, "the end of protocol rsvp")
    lab.wait(lambda: r1.ip("route", "show", LOOPBACK.format(3)), 30, "the route of OSPF")
    time.sleep(3)
    check(r2.proto_state("r") == ("start", "Kernel has no MPLS"), f"{r2.proto_state('r')}")
    heard = lambda: any(f"Received from 10.0.{k}.2: Resv for" in n.log() for k, n in ((0, r1), (1, r3)))
    check(not heard() and not is_routed(net, 1, 3), "a neighbor has got a label")
    want = (10000, net.links_of(2) | {"lo"})
    lab.wait(lambda: [enter(r2, c) for c in set(commands(r2))] and accepting(r2) == want, 10, f"settings {want}: {commands(r2)}")
    lab.wait(lambda: is_routed(net, 1, 3) and is_routed(net, 3, 1) and heard(), 60, "routes of the VPN")
    time.sleep(0.5)
    check(len(send(r1, r3, "10.1.0.1", "10.3.0.1", COUNT, vrf="red")) == COUNT, "packets were lost")
    check(r2.log().count("Kernel does not accept our labels") == 1, r2.log())
    net.stop(others=(r2,))


def test_make_before_break(lab):
    """A ring. The tunnel of r1 to r3 changes its way under traffic, by configuration and by the metric of OSPF, and no
    packet gets lost. When a link fails, the other path takes over."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4), (4, 1)])
    vpns = customers(net, 1, 3)
    left, right = ("10.0.0.2", "10.0.1.3"), ("10.0.3.4", "10.0.2.3")
    first = lambda t: config(1, t, more=vpns[1])
    net.start({1: first(tunnel("t", 3, *left)), 2: config(2), 3: config(3, tunnel("back", 1), more=vpns[3]), 4: config(4)})
    r1, r3 = net.routers[1], net.routers[3]
    lab.wait(lambda: is_routed(net, 1, 3) and is_routed(net, 3, 1), 40, "routes of the VPN")
    counts = Capture(*((net.routers[i], net.names[k, i]) for k, i in net.names))

    def way():
        """Links where packets for r3 come now"""
        counts.read()
        check(len(send(r1, r3, "10.1.0.1", "10.3.0.1", 20, vrf="red")) == 20, "packets were lost")
        return {(node, iface) for node, iface, _ in counts.read()}

    over = {2: {("r2", net.names[0, 2]), ("r3", net.names[1, 3])}, 4: {("r4", net.names[3, 4]), ("r3", net.names[2, 3])}}
    check(way() == over[2], "packets are not on the way over r2")
    stream = Stream((r1, r3, "10.1.0.1", "10.3.0.1", "red"))
    changes = 0
    for hops, router in ((right, 4), (left, 2)) * 3:
        r1.reconfigure(first(tunnel("t", 3, *hops, more="switch delay 200 ms;")))
        next_hop = f"via {hops[0]} "
        lab.wait(lambda: next_hop in " ".join(r1.routes("table lsp4").get("192.0.2.3/32", [])), 10, f"the way over r{router}")
        time.sleep(1)
        changes += 1
    # Along the way of OSPF, which has two equal ones now, and then a better one
    r1.reconfigure(first(tunnel("t", 3)))
    time.sleep(2)
    for i, cost in ((2, 50), (4, 50), (2, 10)):
        net.routers[i].reconfigure(config(i).replace("type ptp;", f"type ptp; cost {cost};"))
        time.sleep(4)
    sent = stream.stop()
    check(" is down" not in r1.log(), r1.log()[-1500:])
    check(is_routed(net, 1, 3), "no route")

    # A link fails: the path which was not used takes over, after Hellos or the kernel have told r1.
    r1.reconfigure(first(tunnel("t", 3, *left, more=f"path {{ {'; '.join(right)}; }};")))
    lab.wait(lambda: "via 10.0.0.2 " in " ".join(r1.routes("table lsp4").get("192.0.2.3/32", [])), 20, "the first path")
    time.sleep(1)
    net.routers[2].ip("link", "set", net.names[1, 2], "down")
    began = time.monotonic()
    lab.wait(lambda: "via 10.0.3.4 " in " ".join(r1.routes("table lsp4").get("192.0.2.3/32", [])), 20, "the other path")
    took = time.monotonic() - began
    check(took < 3, f"the other path came after {took:.1f} s")
    lab.wait(lambda: is_routed(net, 1, 3), 10, "the route of the VPN")
    check(way() == over[4], "packets are not on the way over r4")
    net.stop()
    return f"no packet of {sent} lost during {changes + 3} changes, other path after {took:.1f} s"


def test_several_tunnels(lab):
    """Two tunnels over two sides of a ring to one router: packets of many flows use both. Paths are in the main table,
    and the last router wants explicit null."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4), (4, 1)])
    tunnels = tunnel("left", 3, "10.0.0.2", "10.0.1.3") + tunnel("right", 3, "10.0.3.4", "10.0.2.3")
    net.start({1: config(1, tunnels, "master4"), 2: config(2), 3: config(3, "explicit null;"), 4: config(4)})
    r1, r3 = net.routers[1], net.routers[3]
    target = LOOPBACK.format(3)
    lab.wait(lambda: r1.ip("route", "show", target).count("encap mpls") == 2, 40, "both paths")
    counts = Capture(*((net.routers[i], net.names[k, i]) for k, i in net.names))
    counts.read()
    # The kernel looks at addresses to choose a next hop.
    flows = 64
    r1.ip("link", "add", "sources", "type", "dummy")
    r1.ip("link", "set", "sources", "up")
    for i in range(flows):
        r1.ip("addr", "add", f"198.51.100.{i + 1}/32", "dev", "sources")
    came = sum(len(send(r1, r3, f"198.51.100.{i + 1}", target, 2)) for i in range(flows))
    check(came == 2 * flows, f"{came} packets of {2 * flows} came")
    found = counts.read()
    ends = [n for (node, _, stack), n in found.items() if node == "r3" and stack == (0,)]
    check(len(ends) == 2 and sum(ends) == 2 * flows and min(ends) > flows / 4, f"packets on both ways: {found}")
    # Without the first tunnel, all of them use the other one.
    r1.reconfigure(config(1, tunnel("right", 3, "10.0.3.4", "10.0.2.3"), "master4"))
    lab.wait(lambda: r1.ip("route", "show", target).count("encap mpls") == 1, 10, "one path")
    counts.read()
    check(len(send(r1, r3, LOOPBACK.format(1), target, COUNT)) == COUNT, "packets were lost")
    check(counts.read()["r3", net.names[2, 3], (0,)] == COUNT, "packets did not use the other tunnel")
    net.stop()
    return f"{ends[0]} and {ends[1]} packets on two ways"


def test_small_mtu(lab):
    """A link behind the next router takes small packets only. The first router knows that from the messages and
    divides packets, as routers on the path would drop them without a word."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    for i in (2, 3):
        net.routers[i].ip("link", "set", net.names[1, i], "mtu", "1300")
    net.start({1: config(1, tunnel("t", 3), "master4"), 2: config(2), 3: config(3)})
    r1, r3 = net.routers[1], net.routers[3]
    target = LOOPBACK.format(3)
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", target), 40, "the path")
    route = r1.ip("route", "show", target)
    check(" mtu 1300" in route, route)
    # The buffer of the receiver has no space for more of them.
    came = len(send(r1, r3, LOOPBACK.format(1), target, 50, size=1400))
    check(came == 50, f"{came} packets of 50 came")
    net.stop()


def test_neighbors_restart(lab):
    """A router in the middle is killed and starts again. Its kernel keeps old labels until the daemon removes them,
    and packets never come to a wrong place or twice. Then the first router does the same."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    vpns = customers(net, 1, 4)
    configs = {
        1: config(1, tunnel("t", 4), more=vpns[1]),
        2: config(2, tunnel("other", 4)),
        3: config(3, tunnel("other", 1)),
        4: config(4, tunnel("t", 1), more=vpns[4]),
    }
    net.start(configs)
    ready = lambda: is_routed(net, 1, 4) and is_routed(net, 4, 1)
    lab.wait(ready, 40, "routes of the VPN")
    exchange = lambda: [len(send(net.routers[a], net.routers[b], f"10.{a}.0.1", f"10.{b}.0.1", 20, 0.5, vrf="red")) for a, b in ((1, 4), (4, 1))]
    for i in (2, 1):
        net.routers[i].stop(9)
        time.sleep(1)
        net.start({i: configs[i]})

        def is_right():
            try:
                return ready() and exchange() == [20, 20]
            except OSError:
                return False

        lab.wait(is_right, 90, f"packets after the restart of r{i}")
    # Who begins after a crash does not know which settings were changed before it.
    net.stop(others=(net.routers[1], net.routers[2]))


def test_changes_under_traffic(lab):
    """Two equal ways from r1 to r4 with a VPN over them. The protocol begins again at one end, and the link in use fails
    far away: tunnels do not wait for a timer. A neighbor which forgets a new LSP, or an attempt over the same way as before,
    costs more than a second."""
    net = Network(lab, 4, [(1, 2), (2, 4), (1, 3), (3, 4)])
    r1, r4 = net.routers[1], net.routers[4]
    vpns = customers(net, 1, 4)
    net.start({1: config(1, tunnel("t", 4), more=vpns[1]), 2: config(2), 3: config(3), 4: config(4, tunnel("t", 1), more=vpns[4])})
    lab.wait(lambda: is_routed(net, 1, 4) and is_routed(net, 4, 1), 40, "routes of the VPN")
    way = lambda n: 2 if "to-r2-" in n.show("show rsvp tunnels") else 3
    # A tunnel which has just come up and fails waits for a second.
    time.sleep(11)

    def restart():
        r4.cli("restart r")

    def cut():
        cut.middle = way(r1)
        net.routers[cut.middle].ip("link", "set", net.names[{2: 1, 3: 3}[cut.middle], cut.middle], "down")

    sent = []
    for change in (restart, cut):
        stream = Stream((r1, r4, "10.1.0.1", "10.4.0.1", "red"), (r4, r1, "10.4.0.1", "10.1.0.1", "red"))
        time.sleep(1)
        change()
        time.sleep(11)
        # 4 ms and the time for sending between two of them
        sent.append(stream.stop(allowed=100))
    check(way(r1) != cut.middle, f"the tunnel still goes over r{cut.middle}")
    net.stop()
    return f"{sent} packets of a VPN"


def test_ldp_stands_in(lab):
    """Both protocols have paths in one table. That of LDP is used while the tunnel is down."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    vpns = customers(net, 1, 3)
    ldp = 'protocol ldp l { ipv4 { table lsp4; }; mpls { table mtab; }; interface "to-*" { hello 1; hold 3; }; }'
    more = {i: ldp + vpns.get(i, "") for i in net.routers}
    net.start({1: config(1, tunnel("t", 3), more=more[1]), 2: config(2, more=more[2]), 3: config(3, more=more[3])})
    r1, r2, r3 = net.routers.values()
    source = lambda: r1.routes("table lsp4 primary").get("192.0.2.3/32", [""])[0]
    exchange = lambda: (len(send(r1, r3, "10.1.0.1", "10.3.0.1", 20, 0.5, vrf="red")), len(send(r3, r1, "10.3.0.1", "10.1.0.1", 20, 0.5, vrf="red")))

    def wait_for(protocol):
        lab.wait(lambda: f"[{protocol} " in source() and is_routed(net, 1, 3) and is_routed(net, 3, 1), 40, f"the path of {protocol}")
        lab.wait(lambda: exchange() == (20, 20), 10, f"packets over the path of {protocol}")

    wait_for("r")
    r2.cli("disable r")
    wait_for("l")
    r2.cli("enable r")
    wait_for("r")
    net.stop()


def test_freertr(lab):
    """BIRD - freeRtr - BIRD: freeRtr changes labels of packets as we have told each other. The last router wants none,
    and then explicit null."""
    from scenarios import freertr

    if not freertr.is_there():
        return "skipped, freeRtr is not there"
    one, two = LOOPBACK.format(1), LOOPBACK.format(2)
    r1, r2, f = router(lab, "r1", one + "/32"), router(lab, "r2", two + "/32"), lab.node("f")
    link(lab, r1, f, ("10.0.1.1/24", "10.0.1.9/24"))
    link(lab, r2, f, ("10.0.2.2/24", "10.0.2.9/24"))
    ifaces = freertr.interface("eth1", "10.0.1.9/24") + freertr.interface("eth2", "10.0.2.9/24")
    x = freertr.FreeRtr(lab, f, ["to-r1", "to-r2"], ifaces + freertr.route(one, "10.0.1.1") + freertr.route(two, "10.0.2.2"))

    def text(i, options=""):
        static = f"protocol static {{ ipv4 {{ preference 100; }}; route {LOOPBACK.format(3 - i)}/32 via 10.0.{i}.9; }}"
        whole = config(i, tunnel("t", 3 - i, f"loose {LOOPBACK.format(3 - i)}") + options, "master4", static)
        ospf = whole.index("protocol ospf"), whole.index("protocol rsvp")
        return whole[: ospf[0]] + whole[ospf[1] :]

    # Programs see packets before a driver would fill in their checksums.
    for n in (r1, r2):
        fill_in_checksums(n, "to-f")
    counts = Capture((f, "to-r1"), (f, "to-r2"), (r1, "to-f"), (r2, "to-f"))
    counted = []
    for options, last in (("", ()), ("explicit null;", (0,))):
        for i, n in ((1, r1), (2, r2)):
            if n.proc:
                n.stop()
            n.start("new", text(i, options))
        routed = lambda: all("encap mpls" in n.ip("route", "show", to) for n, to in ((r1, two), (r2, one)))
        lab.wait(routed, 90, "paths through freeRtr")
        time.sleep(1)
        counts.read()
        # It is written in Java and gets its packets through a program in Python.
        there, back = send(r1, r2, one, two, 50, 10), send(r2, r1, two, one, 50, 10)
        found = counts.read()
        check((len(there), len(back)) == (50, 50), f"{len(there)} and {len(back)} packets of 50 came, {found} on links")
        ends = {(name, iface): stack for name, iface, stack in found}
        check(ends["r1", "to-f"] == ends["r2", "to-f"] == last, f"packets came to the last router as {found}")
        check(all(len(ends["f", i]) == 1 for i in ("to-r1", "to-r2")), f"packets came to freeRtr as {found}")
        counted.append(len(there) + len(back))
    for n in (r1, r2):
        n.stop()
        check(label_routes(n) == {} and not refused(n), f"{n.name}: {label_routes(n)} {refused(n)}")
    return f"{sum(counted)} packets through freeRtr"


def test_freertr_in_a_vpn(lab):
    """Two ways between r1 and r4, over freeRtr and over r3, with OSPF and BFD everywhere. Packets of a VPN go through
    freeRtr with two labels. When it stands still, BFD notices that, and the tunnels go over r3."""
    from scenarios import freertr

    if not freertr.is_there():
        return "skipped, freeRtr is not there"
    net = Network(lab, 4, [(1, 3), (3, 4)])
    r1, r4, f = net.routers[1], net.routers[4], net.routers[2]
    # BIRD sees to it that labels are accepted there.
    lab.link(r1, f, ("10.0.8.1/24", "10.0.8.2/24"), names=("to-r2", "to-r1"))
    lab.link(r4, f, ("10.0.9.4/24", "10.0.9.2/24"), names=("to-r2", "to-r4"))
    # Programs see packets before a driver would fill in their checksums.
    for n in (r1, r4):
        fill_in_checksums(n, "to-r2")
    ospf = "mpls enable\n mpls rsvp4\n router ospf4 1 enable\n router ospf4 1 area 0"
    # It begins a session of BFD only for a neighbor of OSPF.
    more = "\n router ospf4 1 network point2point\n router ospf4 1 hello-time 1000\n router ospf4 1 dead-time 3000\n router ospf4 1 bfd\n ipv4 bfd 300 300 3"
    ifaces = [("lo0", LOOPBACK.format(2) + "/32", ospf + "\n router ospf4 1 passive"), ("eth1", "10.0.8.2/24", ospf + more), ("eth2", "10.0.9.2/24", ospf + more)]
    head = f"router ospf4 1\n vrf v1\n router {LOOPBACK.format(2)}\n area 0 enable\n exit\n"
    x = freertr.FreeRtr(lab, f, ["to-r1", "to-r4"], head + "".join(freertr.interface(*i) for i in ifaces))

    def text(i, options="", more=""):
        whole = config(i, options, more=more + "protocol bfd {}")
        return whole.replace("dead 3;", "dead 3; bfd;").replace("hello 1 s;", "hello 1 s; bfd;")

    vpns = customers(net, 1, 4)
    paths = lambda to, link_: tunnel("t", to, f"10.0.{link_}.2", f"loose {LOOPBACK.format(to)}", more="path igp;")
    net.start({1: text(1, paths(4, 8), vpns[1]), 3: text(3), 4: text(4, paths(1, 9), vpns[4])})
    lab.wait(lambda: is_routed(net, 1, 4) and is_routed(net, 4, 1), 60, "routes of the VPN")
    is_over = lambda n, what: f" on {what}" in n.show("show rsvp tunnels")
    both = lambda one, four: is_over(r1, one) and is_over(r4, four)
    lab.wait(lambda: both("to-r2", "to-r2"), 60, "tunnels over freeRtr")
    watched = lambda n: any("to-r2" in line and line.endswith("Up") for line in n.show("show rsvp neighbors").splitlines())
    lab.wait(lambda: watched(r1) and watched(r4), 30, "BFD with freeRtr")
    counts = Capture((f, "to-r1"), (f, "to-r4"))
    came = [len(send(a, b, f"10.{i}.0.1", f"10.{j}.0.1", 50, 10, vrf="red")) for a, b, i, j in ((r1, r4, 1, 4), (r4, r1, 4, 1))]
    found = counts.read()
    check(came == [50, 50], f"{came} packets of 50 came, {found} on links")
    check(sorted(found.values()) == [50, 50] and all(len(k[2]) == 2 for k in found), f"packets came to freeRtr as {found}")

    os.kill(x.proc.pid, signal.SIGSTOP)
    begin = time.monotonic()
    lab.wait(lambda: both(net.names[0, 1], net.names[1, 4]), 10, "tunnels over r3")
    took = time.monotonic() - begin
    lab.wait(lambda: len(send(r1, r4, "10.1.0.1", "10.4.0.1", 10, 0.5, vrf="red")) == 10, 5, "packets over r3")
    os.kill(x.proc.pid, signal.SIGCONT)
    lab.wait(lambda: both("to-r2", "to-r2"), 90, "tunnels over freeRtr again")
    del net.routers[2]
    net.stop()
    return f"100 packets of a VPN through freeRtr, another way {took:.1f} s after its end"


def test_documented_vpn(lab):
    """The example of docs/MPLS.md for RSVP-TE with its settings of the kernel."""
    nodes, _, _ = documented_vpn(lab, chapters()[0], mark="```bird complete rsvp\n")
    end_of_documented(nodes)
    return f"{2 * COUNT} packets between customers"
