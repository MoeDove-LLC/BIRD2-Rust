"""Label switched paths made by segment routing, with OSPF below and VPNs above them."""

import os
import re
import signal
import time

from netlab import check
from traffic import Capture, Stream, label_routes, refused, send

from cases.kernel import enter, fake
from cases.ldp import COUNT, LOOPBACK, VPN, Network, accepting, add_site, commands, documented, documented_vpn, end_of_documented
from cases.rsvp import tunnel

COMMON = """
router id 192.0.2.{i};
ipv4 table lsp4;
mpls domain labels {{ label range srgb {{ start {block}; length 1000; }}; }}
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; merge paths on; {restart} }}
protocol kernel klabels {{ mpls {{ table mtab; export all; }}; mpls setup on; scan time 1; {restart} }}
protocol ospf v2 o {{
  ipv4 {{ import all; }}; ecmp on; {restart}
  area 0 {{ interface "lo" {{ stub; }}; interface "to-*" {{ type ptp; hello 1; dead 3; }}; }};
}}
"""
SR = """protocol sr s {{
  ipv4 {{ table {table}; preference 165; }};
  mpls {{ table mtab; }};
  prefix sid 192.0.2.{i}/32 index {i} {{ {flag} }};
  {options}
}}
"""
LDP = 'protocol ldp l { ipv4 { table lsp4; }; mpls { table mtab; }; interface "to-*" { hello 1; hold 3; }; }\n'


def first_label(i):
    """Blocks of the routers are different."""
    return 16000 + 1000 * i


def config(i, block=None, flag="", options="", table="lsp4", restart="", more="", has_sr=True):
    text = COMMON.format(i=i, block=block or first_label(i), restart=restart)
    return text + (SR.format(i=i, table=table, flag=flag, options=options) if has_sr else "") + more


def wait_for_vpn(lab, a, b):
    routed = lambda n, to: "encap mpls" in n.ip("route", "show", "table", "100", to)
    lab.wait(lambda: routed(a, "10.4.0.0/24") and routed(b, "10.1.0.0/24"), 40, "routes of the VPN")


def service_label(n):
    """The label of the VPN at a router"""
    return next(int(line.split()[0]) for line in n.show("show mpls labels").splitlines() if " red " in line)


def test_vpn(lab):
    """Site 1 - r1 - r2 - r3 - r4 - site 4: each router has other labels, and the last one says what it wants to see."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r4 = net.routers[1], net.routers[4]
    for i, n in ((1, r1), (4, r4)):
        add_site(n, i)
    ends = lambda flag, i, **more: config(i, flag=flag, more=VPN.format(i=i, j=5 - i), **more)
    net.start({1: ends("", 1), 2: config(2), 3: config(3), 4: ends("", 4)})
    lab.wait(net.has_paths, 30, "paths")
    wait_for_vpn(lab, r1, r4)
    counts, total = Capture(*net.places), 0

    def exchange(what, outer=lambda b, last: first_label(b) + last, at_end=None):
        """Packets in both directions have these labels above that of the VPN. `at_end` is what the last router gets."""
        nonlocal total
        counts.read()
        pairs = (r1, r4, "10.1.0.1", "10.4.0.1"), (r4, r1, "10.4.0.1", "10.1.0.1")
        came = [len(send(*p, COUNT, vrf="red")) for p in pairs]
        check(came == [COUNT, COUNT], f"{what}: {came} packets of {COUNT} came")
        service, expected = {1: service_label(r1), 4: service_label(r4)}, {}
        for way, last in (((1, 2, 3, 4), 4), ((4, 3, 2, 1), 1)):
            for a, b in zip(way, way[1:]):
                k = min(a, b) - 1
                stack = ((outer(b, last),) if b != last else () if at_end is None else (at_end(last),)) + (service[last],)
                expected[f"r{b}", net.names[k, b], stack] = COUNT
        found = counts.read()
        check(found == expected, f"{what}: packets on links are {found} instead of {expected}")
        total += 2 * COUNT

    exchange("the usual way")
    paths = lambda n, last: n.routes("table lsp4")[f"{LOOPBACK.format(last)}/32"][1]
    for flag, at_end, sent in (("php off;", lambda last: first_label(last) + last, " mpls "), ("explicit null;", lambda last: 0, " mpls 0")):
        for i, n in ((1, r1), (4, r4)):
            n.reconfigure(ends(flag, i))
        lab.wait(lambda: sent in paths(net.routers[2], 1) and sent in paths(net.routers[3], 4), 20, f"labels with {flag}")
        lab.wait(lambda: len(label_routes(net.routers[2])) == 6, 5, "entries")
        time.sleep(0.5)
        exchange(flag, at_end=at_end)

    # The block of a router in the middle moves while packets flow, and later with other meanings of its labels.
    stream = Stream((r1, r4, "10.1.0.1", "10.4.0.1", "red"), (r4, r1, "10.4.0.1", "10.1.0.1", "red"))
    time.sleep(0.5)
    net.routers[2].reconfigure(config(2, block=40000))
    lab.wait(lambda: "mpls 40004" in paths(r1, 4), 20, "a label of the new block")
    check({18001, 18004, 40001, 40004} <= label_routes(net.routers[2]).keys(), f"labels of r2 are {label_routes(net.routers[2])}")
    lab.wait(lambda: 18004 not in label_routes(net.routers[2]), 40, "the end of old labels")
    total += stream.stop()
    exchange("the moved block", lambda b, last: (40000 if b == 2 else first_label(b)) + last, at_end=lambda last: 0)
    net.routers[2].reconfigure(config(2, block=39999))
    lab.wait(lambda: r1.routes("table lsp4").keys() == {"192.0.2.2/32"}, 20, "the end of paths")
    lab.wait(net.has_paths, 50, "paths with the block which has other meanings")
    wait_for_vpn(lab, r1, r4)
    exchange("the block with other meanings", lambda b, last: (39999 if b == 2 else first_label(b)) + last, at_end=lambda last: 0)
    net.stop()
    return f"{total} packets of a VPN over three links"


def test_documented_vpn(lab):
    """The example of docs/MPLS.md, where the daemon changes the settings of the kernel itself."""
    nodes, _ = documented_vpn(lab, documented("sr"))
    end_of_documented(nodes)
    return f"{2 * COUNT} packets between customers"


def test_equal_paths(lab):
    """Two ways to the last router, which divide behind the first one, with a VPN over them. One of them fails and comes back
    while packets flow."""
    net = Network(lab, 4, [(1, 2), (2, 3), (2, 3), (3, 4)])
    r1, r2, r4 = (net.routers[i] for i in (1, 2, 4))
    for i, n in ((1, r1), (4, r4)):
        add_site(n, i)
        n.ip("addr", "add", f"10.{i}.1.1/20", "dev", "site")
        for x in range(2, 66):
            n.ip("addr", "add", f"10.{i}.1.{x}/32", "dev", "site")
    net.start({i: config(i, more=VPN.format(i=i, j=5 - i) if i in (1, 4) else "") for i in net.routers})
    lab.wait(net.has_paths, 30, "paths")
    wait_for_vpn(lab, r1, r4)
    both = lambda: len(label_routes(r2).get(first_label(2) + 4, "").split("nexthop")) == 3
    lab.wait(both, 10, "both next hops")
    counts = Capture(*net.places)
    counts.read()
    # The kernel looks at addresses to choose a link.
    flows = [(f"10.1.1.{x}", f"10.4.1.{x}") for x in range(2, 66)]
    came = sum(len(send(r1, r4, a, b, 2, vrf="red")) for a, b in flows)
    check(came == 2 * len(flows), f"{came} packets of {2 * len(flows)} came")
    stack = first_label(3) + 4, service_label(r4)
    found = counts.read()
    ways = [found.get(("r3", net.names[k, 3], stack), 0) for k in (1, 2)]
    check(sum(ways) == 2 * len(flows) and min(ways) > len(flows) / 4, f"packets on both links: {ways}, all: {found}")

    stream = Stream(*((r1, r4, a, b, "red") for a, b in flows[:8]))
    time.sleep(1)
    # Both ends see that there is no carrier.
    r2.ip("link", "set", net.names[1, 2], "down")
    lab.wait(lambda: not both(), 10, "one next hop")
    time.sleep(2)
    sent, lost = stream.end()
    # The kernel does not use a dead link of several ones, whatever we do.
    check(lost <= len(flows[:8]) * 3, f"{lost} packets of {sent} were lost at the failure")
    r2.ip("link", "set", net.names[1, 2], "up")
    lab.wait(both, 20, "both next hops again")
    net.stop()
    return f"{ways[0]} and {ways[1]} packets on two links, {lost} of {sent} lost at a failure"


def test_adjacencies(lab):
    """Labels of links lead over them and nowhere else. Two of the links between r2 and r3 have no addresses of their own, so the
    neighbor has the same address on both."""
    net = Network(lab, 4, [(1, 2), (2, 3), (2, 3), (2, 3), (3, 4)])
    r1, r2, _, r4 = net.routers.values()
    for k in (1, 2):
        for i in (2, 3):
            net.routers[i].ip("addr", "flush", "dev", net.names[k, i])
            net.routers[i].ip("addr", "add", f"192.0.2.{i}/32", "dev", net.names[k, i])
    links = {k: net.names[k, 2] for k in (1, 2, 3)}
    configs = {i: config(i) for i in net.routers}
    configs[2] = config(2, options=f'interface "{links[2]}" {{ adjacency sid 15002; }};')
    net.start(configs)
    lab.wait(net.has_paths, 40, "paths")

    def adjacencies():
        """Labels of r2 for its links"""
        found = re.findall(r"^adjacency to \S+ via \S+ on (\S+): label (\d+)", r2.show("show sr sids"), re.M)
        return {name: int(label) for name, label in found}

    lab.wait(lambda: len(adjacencies()) == 4, 20, "adjacencies of r2")
    labels = adjacencies()
    check(labels[links[2]] == 15002 and len(set(labels.values())) == 4, f"labels are {labels}")
    r4.ip("addr", "add", "10.9.0.4/32", "dev", "lo")
    counts = Capture(*net.places)
    # Behind the link, the packet follows the usual way of r3 to r4.
    rest = first_label(3) + 4
    for k, name in links.items():
        r1.ip("route", "replace", "10.9.0.4/32", "encap", "mpls", f"{labels[name]}/{rest}", "via", "10.0.0.2")
        counts.read()
        came = len(send(r1, r4, "192.0.2.1", "10.9.0.4", COUNT))
        expected = {("r2", net.names[0, 2], (labels[name], rest)): COUNT, ("r3", net.names[k, 3], (rest,)): COUNT, ("r4", net.names[4, 4], ()): COUNT}
        found = counts.read()
        check(came == COUNT and found == expected, f"over {name}: {came} packets, on links {found} instead of {expected}")
    # A label of a lost link leads nowhere, and is the same again when the link comes back.
    r2.ip("link", "set", links[2], "down")
    lab.wait(lambda: 15002 not in label_routes(r2), 10, "the end of the label")
    check(net.has_paths(), "paths are missing")
    r2.ip("link", "set", links[2], "up")
    lab.wait(lambda: links[2] in label_routes(r2).get(15002, ""), 20, "the label again")
    net.stop()
    return f"{len(links) * COUNT} packets over three links"


def test_beside_ldp(lab):
    """r1 does segment routing only, r2 both, r3 LDP only, r4 both: labels of LDP carry packets with SIDs through r3,
    and a VPN between r1 and r4 works."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r2, r3, r4 = net.routers.values()
    for i, n in ((1, r1), (4, r4)):
        add_site(n, i)
    net.start(
        {
            1: config(1, more=VPN.format(i=1, j=4)),
            2: config(2, more=LDP),
            3: config(3, more=LDP, has_sr=False),
            4: config(4, more=LDP + VPN.format(i=4, j=1)),
        }
    )
    lab.wait(lambda: "192.0.2.4/32" in r1.routes("table lsp4") and "192.0.2.1/32" in r4.routes("table lsp4"), 40, "paths")
    label = first_label(2) + 4
    lab.wait(lambda: "as to" in label_routes(r2).get(label, ""), 20, "the label of LDP in the entry")
    to_r3 = int(re.search(r"as to (\d+)", label_routes(r2)[label])[1])
    check(to_r3 < 10000, f"the label for r3 is {to_r3}")
    lab.wait(lambda: "encap mpls" in r1.ip("route", "show", "table", "100", "10.4.0.0/24"), 40, "the route of the VPN")
    counts = Capture(*net.places)
    counts.read()
    came = len(send(r1, r4, "10.1.0.1", "10.4.0.1", COUNT, vrf="red"))
    check(came == COUNT, f"{came} packets of {COUNT} came")
    service = service_label(r4)
    expected = {("r2", net.names[0, 2], (label, service)): COUNT, ("r3", net.names[1, 3], (to_r3, service)): COUNT, ("r4", net.names[2, 4], (service,)): COUNT}
    found = counts.read()
    check(found == expected, f"packets on links are {found} instead of {expected}")
    net.stop()
    return f"{COUNT} packets over SIDs and LDP"


def test_migration(lab):
    """A network with a VPN changes from LDP to segment routing in the steps of docs/MPLS.md, router by router. No packet is
    lost."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    for i, n in ((1, r1), (4, r3)):
        add_site(n, i)
    vpn = lambda i: "" if i == 2 else VPN.format(i=i, j=4 - i)
    beside = lambda i: config(i, more=LDP + vpn(i))
    steps = [lambda i: beside(i).replace("preference 165; ", ""), beside, lambda i: config(i, more=vpn(i))]
    net.start({i: config(i, more=LDP + vpn(i), has_sr=False) for i in net.routers})
    lab.wait(net.has_paths, 30, "paths")
    wait_for_vpn(lab, r1, r3)
    outer = lambda n, to: re.search(r"encap mpls +(\d+)/", n.ip("route", "show", "table", "100", to))
    used = lambda: [int(m[1]) if m else None for m in (outer(r1, "10.4.0.0/24"), outer(r3, "10.1.0.0/24"))]
    labels = [first_label(2) + 3, first_label(2) + 1]
    of_ldp = used()
    check(None not in of_ldp and max(of_ldp) < 10000, f"labels of LDP are {of_ldp}")
    stream = Stream((r1, r3, "10.1.0.1", "10.4.0.1", "red"), (r3, r1, "10.4.0.1", "10.1.0.1", "red"))
    for k, step in enumerate(steps):
        for i, n in net.routers.items():
            n.reconfigure(step(i))
            time.sleep(1)
        knows_all = lambda n: all(f" {first_label(i)}-" in n.show("show sr nodes") for i in net.routers)
        lab.wait(lambda: all(map(knows_all, net.routers.values())), 20, "blocks of all routers")
        # The way of packets is the choice of the first router alone.
        lab.wait(lambda: used() == (labels if k else of_ldp), 20, f"the labels in step {k + 1}")
        time.sleep(1)
    total = stream.stop()
    for n in net.routers.values():
        paths = n.show("show route table lsp4")
        check(paths.count("[s ") == 2 and "[l " not in paths, f"paths of {n.name}: {paths}")
    net.stop()
    return f"{total} packets while three routers change"


def test_restart(lab):
    """The daemon in the middle of a VPN and that at one end are upgraded one after the other. No packet is lost."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    for i, n in ((1, r1), (4, r3)):
        add_site(n, i)
    gr = "graceful restart;"
    vpn = lambda i, j, site: VPN.format(i=i, j=j).replace("kernel table 100;", "kernel table 100; " + gr).replace("connect delay", gr + " connect delay")
    configs = {i: config(i, restart=gr, more=vpn(i, 4 - i, i) if i != 2 else "") for i in net.routers}
    net.start(configs)
    lab.wait(net.has_paths, 30, "paths")
    wait_for_vpn(lab, r1, r3)
    # OSPF helps nobody to restart who has not acknowledged the last changes yet (RFC 3623 3.1).
    time.sleep(8)
    old = {n: label_routes(n) for n in (r1, r2)}
    stream = Stream((r1, r3, "10.1.0.1", "10.4.0.1", "red"), (r3, r1, "10.4.0.1", "10.1.0.1", "red"))
    time.sleep(0.5)
    for i, n in ((2, r2), (1, r1)):
        n.cli("graceful restart")
        n.proc.wait(10)
        n.stop()
        check(label_routes(n) == old[n], f"{n.name}: {old[n]} became {label_routes(n)} without the daemon")
        n.start("new", configs[i], "-R")
        lab.wait(lambda: "Graceful restart done" in n.log().rsplit("Graceful restart started", 1)[-1], 60, f"the recovery of {n.name}")
        lab.wait(net.has_paths, 20, "paths after the restart")
        time.sleep(3)
    total = stream.stop()
    # Old labels of adjacencies are removed later.
    lab.wait(lambda: all(len(label_routes(n)) == len(old[n]) for n in (r1, r2)), 80, "the end of old labels")
    check(all(first_label(i) + j in label_routes(n) for i, n in ((1, r1), (2, r2)) for j in (1, 2, 3)), "labels of SIDs changed")
    # A new daemon does not know the settings from before the old one.
    net.stop(others=(r1, r2))
    return f"{total} packets"


def test_start_without_a_neighbor(lab):
    """The computer of the router in the middle starts again, with -R, and one of its neighbors does not come back. The kernel has no
    entries then, so those for the others must not wait for the end of the recovery."""
    net = Network(lab, 4, [(1, 2), (2, 3), (2, 4)])
    r1, r2, r3, r4 = net.routers.values()
    configs = {i: config(i, restart="graceful restart;") for i in net.routers}
    net.start(configs)
    lab.wait(net.has_paths, 30, "paths")
    time.sleep(8)
    r2.cli("graceful restart")
    r2.proc.wait(10)
    r4.proc.send_signal(signal.SIGSTOP)
    for family in "inet", "mpls":
        r2.ip("-f", family, "route", "flush", "proto", "bird")
    check(not label_routes(r2), f"entries are left: {label_routes(r2)}")
    r2.start("new", configs[2], "-R")
    lab.wait(lambda: {first_label(2) + 1, first_label(2) + 3} <= label_routes(r2).keys(), 10, "entries for r1 and r3")
    came = send(r1, r3, LOOPBACK.format(1), LOOPBACK.format(3), COUNT)
    check(len(came) == COUNT, f"{len(came)} packets of {COUNT} came")
    check("Graceful restart recovery in progress" in r2.show("show status"), "r2 does not wait for r4")
    check(first_label(2) + 4 not in label_routes(r2), "there is an entry for r4")
    r4.proc.send_signal(signal.SIGCONT)


def longest_gap(lost):
    """The most datagrams in a row which were lost in a flow, from their numbers."""
    longest = run = 0
    for before, number in zip([None, *lost], lost):
        run = run + 1 if before == number - 1 else 1
        longest = max(longest, run)
    return longest


def test_protocol_restart(lab):
    """The protocol in the middle of a VPN is started again some times. OSPF, which looks once a second at what it has to
    announce, does not withdraw anything, so packets get lost for a moment only."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    for i, n in ((1, r1), (4, r3)):
        add_site(n, i)
    net.start({1: config(1, more=VPN.format(i=1, j=3)), 2: config(2), 3: config(3, more=VPN.format(i=3, j=1))})
    lab.wait(net.has_paths, 30, "paths")
    wait_for_vpn(lab, r1, r3)
    stream, began = Stream((r1, r3, "10.1.0.1", "10.4.0.1", "red"), (r3, r1, "10.4.0.1", "10.1.0.1", "red")), time.monotonic()
    for _ in range(14):
        r2.cli("restart s")
        time.sleep(1.07)
    lab.wait(net.has_paths, 20, "paths after the restarts")
    time.sleep(1)
    duration = time.monotonic() - began
    gaps = [longest_gap(lost) * duration / stream.sent for lost in stream.finish()]
    check(max(gaps) < 0.6, f"packets were lost for {gaps} s")
    net.stop()
    return f"longest gap {max(gaps) * 1000:.0f} ms"


def test_renamed_interface(lab):
    """An interface gets a name which OSPF does not use, as a port which is for somebody else now. It does not accept labels any
    more, although the daemon has allowed that under the old name. Then it comes back."""
    net = Network(lab, 2, [(1, 2)])
    r1, _ = net.routers.values()
    net.start({i: config(i) for i in net.routers})
    lab.wait(net.has_paths, 30, "paths")

    def rename(old, new):
        r1.run("sh", "-c", f"ip link set {old} down; ip link set {old} name {new}; ip link set {new} up")

    accepts = lambda name: r1.run("cat", f"/proc/sys/net/mpls/conf/{name}/input").strip() == "1"
    check(accepts("to-r2-0"), "no labels are accepted at first")
    rename("to-r2-0", "port")
    lab.wait(lambda: not accepts("port"), 50, "the end of labels from the port")
    rename("port", "to-r2-0")
    lab.wait(lambda: net.has_paths() and accepts("to-r2-0"), 20, "paths over the old interface")
    # All settings are as before then.
    net.stop()


def test_settings(lab):
    """Without `mpls setup`, the protocol waits for the administrator, and says what he has to do."""
    net = Network(lab, 2, [(1, 2)])
    r1, r2 = net.routers.values()
    by_hand = config(1).replace("mpls setup on;", "")
    net.start({1: by_hand, 2: config(2)})
    setting = lambda name, value: r1.run("sh", "-c", f"echo {value} > /proc/sys/net/mpls/{name}")
    state = lambda: r1.proto_state("s")
    lab.wait(lambda: state() == ("start", "Kernel has no MPLS"), 5, "the first message")
    lab.wait(lambda: r2.proto_state("s") == ("up", "1 neighbor"), 20, "the neighbor")
    check(r2.routes("table lsp4") == {}, "a path to a router which takes no labels")
    commands = lambda: re.findall(r"run: sysctl -w net\.mpls\.(\S+)=(\d+)", r1.log())
    lab.wait(lambda: ("platform_labels", "18000") in commands(), 5, "the command")
    setting("platform_labels", 10000)
    lab.wait(lambda: state() == ("start", "Kernel accepts only labels below 10000"), 5, "the second message")
    for line in ("s: Kernel accepts only labels below 10000. Protocol kernel has logged the command", "klabels: Kernel accepts only labels below 10000, run: sysctl -w net.mpls.platform_labels=18000"):
        check(line in r1.log(), r1.log())
    setting("platform_labels", 18000)
    lab.wait(net.has_paths, 20, "paths")
    # Each interface needs a setting, too.
    lab.wait(lambda: {name for name, _ in commands()} >= {"conf.to-r2-0.input", "conf.lo.input"}, 5, "commands for interfaces")
    for name in ("conf/to-r2-0/input", "conf/lo/input"):
        setting(name, 1)
    # The block moves beyond the limit. The old one is used as long as the kernel does not take the new one.
    r1.reconfigure(by_hand.replace(f"start {first_label(1)}", "start 40000"))
    lab.wait(lambda: ("platform_labels", "41000") in commands(), 5, "the command for the new block")
    time.sleep(2)
    check(net.has_paths() and first_label(1) + 2 in label_routes(r1), f"labels of r1 are {label_routes(r1)}")
    setting("platform_labels", 41000)
    lab.wait(lambda: 40002 in label_routes(r1) and "40000-40999" in r2.show("show sr nodes"), 10, "the new block")
    # Then the limit is lost, and with it all routes above.
    setting("platform_labels", 0)
    lab.wait(lambda: state()[0] == "start" and r2.routes("table lsp4") == {}, 10, "the end")
    setting("platform_labels", 41000)
    lab.wait(net.has_paths, 20, "paths again")
    for name in ("platform_labels", "conf/to-r2-0/input", "conf/lo/input"):
        setting(name, 0)
    net.stop()


def test_read_only_settings(lab):
    """With `mpls setup`, but settings which the daemon may not change, as in a container: nobody hears of a block before the
    administrator has entered the command, neither at the beginning nor when it moves."""
    net = Network(lab, 3, [(1, 2), (2, 3)])
    r1, r2, r3 = net.routers.values()
    net.start({i: config(i) for i in (1, 3)})
    fake(lab, r2, "mount --bind /proc/sys /proc/sys", "mount -o remount,ro,bind /proc/sys")
    net.start({2: config(2)})
    lab.wait(lambda: r1.ip("route", "show", LOOPBACK.format(3)), 30, "the route of OSPF")
    time.sleep(3)
    check(r2.proto_state("s") == ("start", "Kernel has no MPLS"), f"{r2.proto_state('s')}")
    announced = lambda: [line.split()[1:3] for line in r1.show("show sr nodes").splitlines() if line.startswith("192.0.2.2 ")]
    check(announced() == [["---", "---"]] and r1.routes("table lsp4") == {}, f"r1 has heard of {announced()}")

    def obey(limit):
        # Interfaces are named when there are neighbors.
        want = (limit, net.links_of(2) | {"lo"})
        lab.wait(lambda: [enter(r2, c) for c in commands(r2)] and accepting(r2) == want, 10, f"settings {want}: {commands(r2)}")

    pairs = (r1, r3, LOOPBACK.format(1), LOOPBACK.format(3)), (r3, r1, LOOPBACK.format(3), LOOPBACK.format(1))
    table = config(1).replace("ipv4 { table lsp4; preference 165; }", "ipv4 { table master4; preference 165; }")
    r1.reconfigure(table)
    r3.reconfigure(table.replace("192.0.2.1", "192.0.2.3").replace("index 1 ", "index 3 ").replace(f"start {first_label(1)}", f"start {first_label(3)}"))
    has_paths = lambda block: all(f"encap mpls  {block + int(p[3][-1])} " in p[0].ip("route", "show", p[3]) for p in pairs)
    obey(first_label(2) + 1000)
    lab.wait(lambda: has_paths(first_label(2)), 30, "paths")
    r2.reconfigure(config(2, block=40000))
    stays = "s: Kernel accepts only labels below 19000, so our blocks stay as they were until then. Protocol kernel has logged the command"
    lab.wait(lambda: stays in r2.log(), 5, stays)
    time.sleep(3)
    check(r2.proto_state("s")[0] == "up" and has_paths(first_label(2)) and announced()[0][0] == "18000-18999", f"{r2.proto_state('s')} {announced()}")
    check([len(send(*p, COUNT)) for p in pairs] == [COUNT, COUNT], "packets were lost")
    obey(41000)
    lab.wait(lambda: has_paths(40000), 20, "paths by the new block")
    time.sleep(0.5)
    check([len(send(*p, COUNT)) for p in pairs] == [COUNT, COUNT], "packets were lost with the new block")
    net.stop(others=(r2,))


def test_frr(lab):
    """BIRD - ospfd - BIRD - ospfd: each takes off or changes labels for the other one."""
    from scenarios import others

    if not os.path.exists(others.FRR + "ospfd"):
        return "skipped, FRR is not there"
    c = others.SrChain(lab, "new", ["bird", "frr", "bird", "frr"])
    more = "protocol kernel { mpls { table mtab; export all; }; } protocol kernel lsps { ipv4 { table lsp4; export all; }; kernel table 10; }"
    c.more, c.flags = [more, "", more, ""], ["", "", "php off;", "explicit null;"]
    for i, n in enumerate(c.nodes):
        accept = "; ".join(f"echo 1 > /proc/sys/net/mpls/conf/{x}/input" for x in ("lo", *c.ifaces(i)))
        n.run("sh", "-c", f"echo 1048575 > /proc/sys/net/mpls/platform_labels; {accept}")
        c.start(i)
    c.wait("labels")
    places = [(c.nodes[i], f"to-r{j + 1}") for i in range(4) for j in (i - 1, i + 1) if 0 <= j < 4]
    counts = Capture(*places)
    # BIRD sends packets by its table of paths, zebra puts labels into the main table.
    c.nodes[0].ip("rule", "add", "to", "4.4.4.4", "lookup", "10", "pref", "100")
    c.nodes[2].ip("rule", "add", "to", "1.1.1.1", "lookup", "10", "pref", "100")
    lab.wait(lambda: "encap mpls" in c.nodes[0].ip("route", "show", "table", "10", "4.4.4.4"), 10, "the path of BIRD")
    lab.wait(lambda: 17004 in label_routes(c.nodes[1]) and 17001 in label_routes(c.nodes[1]), 10, "entries of ospfd")
    counts.read()
    pairs = [(c.nodes[0], c.nodes[3], "1.1.1.1", "4.4.4.4"), (c.nodes[2], c.nodes[0], "3.3.3.3", "1.1.1.1")]
    came = [len(send(*p, COUNT)) for p in pairs]
    check(came == [COUNT, COUNT], f"{came} packets of {COUNT} came")
    want = {("r2", "to-r1", (17004,)): COUNT, ("r3", "to-r2", (18004,)): COUNT, ("r4", "to-r3", (0,)): COUNT}
    want |= {("r2", "to-r3", (17001,)): COUNT, ("r1", "to-r2", ()): COUNT}
    found = counts.read()
    check(found == want, f"packets on links are {found} instead of {want}")
    for i in (0, 2):
        c.nodes[i].stop()
        check(not refused(c.nodes[i]) and label_routes(c.nodes[i]) == {}, f"{refused(c.nodes[i])}")
    return f"{sum(want.values())} packets with ospfd"


def test_beside_rsvp(lab):
    """All in one daemon: a VPN with `gateway indirect` over a tunnel of RSVP, whose traffic goes over segment routing while there
    is no tunnel. The route of the VPN stays the same."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4), (4, 1)])
    r1, r3 = net.routers[1], net.routers[3]
    rsvp = 'protocol rsvp r {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "to-*" {{ refresh 2; hello 1; }}; {} }}\n'
    # The long way, so that both can be told apart
    more = {1: rsvp.format(tunnel("t", 3, "10.0.3.4", "10.0.2.3")), 2: "", 3: rsvp.format(tunnel("back", 1)), 4: rsvp.format("")}
    ends = {1: 3, 3: 1}
    for i, j in ends.items():
        add_site(net.routers[i], i)
        vpn = VPN.format(i=i, j=j).replace("igp table lsp4;", "igp table lsp4; gateway indirect;")
        more[i] += vpn + "protocol indirect i { mpls { table mtab; }; }\n"
    cost = 'interface "to-r4-*" { type ptp; hello 1; dead 3; cost 50; }; interface "to-*"'
    net.start({i: config(i, more=text).replace('interface "to-*"', cost, 1 if i == 1 else 0) for i, text in more.items()})
    route = lambda n, to: n.ip("route", "show", "table", "100", f"10.{to}.0.0/24")
    lab.wait(lambda: "dev lo" in route(r1, 3) and "dev lo" in route(r3, 1), 40, "routes of the VPN")
    source = lambda: r1.routes("table lsp4 primary").get("192.0.2.3/32", [""])[0]
    lab.wait(lambda: "[r " in source(), 40, "the tunnel")
    before = route(r1, 3)
    counts = Capture((net.routers[2], net.names[0, 2]), (net.routers[4], net.names[3, 4]))

    def wait_for(way):
        def is_there():
            time.sleep(0.2)
            return {n for n, _, _ in counts.read()} == {way}

        lab.wait(is_there, 20, f"packets over {way}")

    stream = Stream((r1, r3, "10.1.0.1", "10.3.0.1", "red"))
    wait_for("r4")
    for _ in range(2):
        r1.cli("disable r")
        wait_for("r2")
        check("[s " in source(), source())
        r1.cli("enable r")
        wait_for("r4")
    sent = stream.stop(allowed=10)
    check(route(r1, 3) == before, f"the route of the VPN has changed: {route(r1, 3)}")
    net.stop()
    return f"{sent} packets of a VPN, whose path changed four times between a tunnel and segment routing"
