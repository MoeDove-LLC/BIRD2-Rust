"""Forwarding by labels while a router restarts with `-R`: no packet is lost, and no label gets another
meaning before the neighbors have new ones (RFC 4781 5)."""

import re
import signal
import time

from netlab import check
from traffic import Changes, Stream, label_routes, link, refused, router

BASE = """
router id 192.0.2.{number};
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ mpls {{ table mtab; export all; }}; graceful restart; scan time 5; debug {{ events, packets }}; mpls setup; }}
template bgp session {{
    connect delay time 1; connect retry time 2; error wait time 1, 2; graceful restart; direct;
    mpls {{ table mtab; label policy {policy}; }};
}}
"""


def set_up(node):
    """Forget settings made by the test, as the daemon has to do them."""
    node.run("sh", "-c", "cd /proc/sys/net/mpls; echo 0 > platform_labels; echo 0 > conf/lo/input")


def restart(lab, node, config, how, slow, stream):
    """Restart the daemon and wait until neighbors have new labels and the old ones are gone. Meanwhile
    old routes must not change. The recovery waits for the neighbor `slow`."""
    old = label_routes(node)
    changes = Changes(node)
    stream.checkpoint(lab)
    slow.proc.send_signal(signal.SIGSTOP)
    how()
    node.proc.wait(10)
    node.stop()
    check(label_routes(node) == old, f"{old} became {label_routes(node)} without the daemon")
    stream.checkpoint(lab)
    node.start("new", config, "-R")
    began = time.monotonic()
    is_done = lambda: "Graceful restart done" in node.log().rsplit("Graceful restart started", 1)[-1]
    lab.wait(lambda: len(label_routes(node)) > len(old), 10, "new labels before the end of the recovery")
    check(not is_done(), "the recovery did not wait")
    stream.checkpoint(lab)
    slow.proc.send_signal(signal.SIGCONT)
    lab.wait(is_done, 60, "the recovery")
    lab.wait(lambda: len(label_routes(node)) >= 2 * len(old), 20, "new labels")
    both = label_routes(node)
    check(both | old == both, f"{old} became {both}")
    lab.wait(lambda: label_routes(node).keys().isdisjoint(old), 80, "old labels to be removed")
    kept = time.monotonic() - began
    stream.checkpoint(lab)
    # Each label had one meaning, from its first use to its removal.
    meanings = {**old}
    for line in changes.read():
        words = line.removeprefix("Deleted ").split(maxsplit=1)
        if words and words[0].isdigit():
            known = meanings.setdefault(int(words[0]), words[1].strip())
            check(line.startswith("Deleted ") or known == words[1].strip(), f"label {words[0]}: {known} became {words[1]}")
    check(not refused(node), refused(node))
    return kept, len(meanings) - len(old)


def test_labelled_bgp(lab):
    """a sends to networks of c and d through p, which is told to restart. Routes come in another
    order after that."""
    a, p, c, d = (router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate("apcd", 1))
    for i, n in enumerate((a, c, d), 1):
        link(lab, p, n, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"))
    kernel = "protocol kernel { ipv4 { export where source = RTS_BGP; }; graceful restart; }"
    channel = "ipv4 mpls { import all; export all; next hop self; };"

    def edge(number, i, net):
        # Each network has a label of its own at the last router, too.
        for x in (1, 2, 3):
            {1: a, 2: c, 3: d}[i].ip("addr", "add", f"198.51.{net}.{x}/32", "dev", "lo")
        routes = "".join(f'route 198.51.{net}.{x}/32 via "lo";' for x in (1, 2, 3))
        return BASE.format(number=number, policy="prefix") + f"""{kernel}
            protocol static {{ ipv4; mpls {{ table mtab; label policy prefix; }}; {routes} }}
            protocol bgp from session {{ local 10.0.{i}.2 as 6500{number}; neighbor 10.0.{i}.1 as 65002; {channel} }}"""

    a.start("new", edge(1, 1, 1))
    c.start("new", edge(3, 2, 2))
    d.start("new", edge(4, 3, 3))
    session = lambda i: f"protocol bgp b{i} from session {{ local 10.0.{i}.1 as 65002; neighbor 10.0.{i}.2 as 6500{i + (i > 1)}; {channel} }}\n"
    config = BASE.format(number=2, policy="prefix") + kernel + "".join(map(session, (1, 2, 3)))
    set_up(p)
    p.start("new", config)
    lab.wait(lambda: len(label_routes(p)) == 9, 30, "labels of p")
    old = label_routes(p)
    lab.wait(lambda: len(a.kernel_routes().splitlines()) == 6, 20, "routes of a")
    check(p.run("cat", "/proc/sys/net/mpls/platform_labels").strip() == "10000", "the limit of p")

    flows = [(a, n, "198.51.1.1", f"198.51.{net}.{x}", None) for n, net in ((c, 2), (d, 3)) for x in (1, 2, 3)]
    stream = Stream(*flows)
    # The networks of c are the last ones now. Without the marks, others would get their labels.
    kept, new = restart(lab, p, config, lambda: p.cli("graceful restart"), slow=c, stream=stream)
    lab.wait(lambda: not any(f" {label} " in a.kernel_routes() for label in old), 5, "other labels at a")
    count = stream.stop()
    check(kept > 60, f"old labels were there for {kept:.0f} s")
    for n in (a, c, d, p):
        n.stop()
    return f"{count} packets, old labels gone after {kept:.0f} s, {new} new ones"


VPN = """
ipv4 table red4; ipv4 table blue4; vpn4 table vpntab;
protocol kernel {{ ipv4 {{ export where source = RTS_BGP; }}; graceful restart; }}
protocol kernel {{ vrf "red"; kernel table 100; ipv4 {{ table red4; export where source != RTS_DEVICE; }}; graceful restart; }}
protocol kernel {{ vrf "blue"; kernel table 200; ipv4 {{ table blue4; export where source != RTS_DEVICE; }}; graceful restart; }}
{vrfs}
protocol direct {{ ipv4; }}
protocol bgp from session {{ local 10.0.1.{number} as 65000; neighbor 10.0.1.{other} as 65000;
    vpn4 mpls {{ table vpntab; import all; export all; next hop self; }}; }}
"""


def test_l3vpn(lab):
    """Two routers have the same two VPNs with the same addresses. The daemon of one of them is killed. The
    new one has the VPNs in another order, so they would exchange their labels."""
    routers = [router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate(("pe1", "pe2"), 1)]
    link(lab, *routers, ("10.0.1.1/24", "10.0.1.2/24"))
    for i, n in enumerate(routers, 1):
        for vrf, table in (("red", 100), ("blue", 200)):
            n.ip("link", "add", vrf, "type", "vrf", "table", table)
            n.ip("link", "set", vrf, "up")
            n.ip("link", "add", f"c-{vrf}", "type", "dummy")
            n.ip("link", "set", f"c-{vrf}", "master", vrf, "up")
            n.ip("addr", "add", f"10.{i}.0.1/24", "dev", f"c-{vrf}")
            n.ip("route", "add", "unreachable", "default", "metric", "9999", "vrf", vrf)
        set_up(n)

    def config(i, *vrfs):
        def vpn(name, number):
            return f"""protocol direct {{ vrf "{name}"; ipv4 {{ table {name}4; }}; }}
                protocol l3vpn {name} {{ vrf "{name}"; ipv4 {{ table {name}4; }}; vpn4 {{ table vpntab; }};
                    mpls {{ table mtab; label policy vrf; }}; rd 65000:{i}{number}; route target (rt, 65000, {number}); }}"""

        text = "\n".join(vpn(n, {"red": 1, "blue": 2}[n]) for n in vrfs)
        return BASE.format(number=i, policy="prefix") + VPN.format(vrfs=text, number=i, other=3 - i)

    pe1, pe2 = routers
    pe1.start("new", config(1, "red", "blue"))
    pe2.start("new", config(2, "red", "blue"))
    path = lambda n, net: [n.ip("route", "show", "vrf", v, "proto", "bird", net) for v in ("red", "blue")]
    lab.wait(lambda: all("encap mpls" in r for n, net in ((pe1, "10.2.0.0/24"), (pe2, "10.1.0.0/24")) for r in path(n, net)), 30, "routes")
    old = label_routes(pe2)
    check({"red", "blue"} <= {r.split()[1] for r in old.values()}, f"labels are {old}")
    # Both directions, and the same addresses in both VPNs
    flows = [(a, b, f"10.{i}.0.1", f"10.{3 - i}.0.1", v) for a, b, i in ((pe1, pe2, 1), (pe2, pe1, 2)) for v in ("red", "blue")]
    stream = Stream(*flows)
    kept, new = restart(lab, pe2, config(2, "blue", "red"), lambda: pe2.proc.send_signal(signal.SIGKILL), slow=pe1, stream=stream)
    lab.wait(lambda: not any(f" {label} " in r for label in old for r in path(pe1, "10.2.0.0/24")), 5, "other labels at pe1")
    count = stream.stop()
    check(kept > 60, f"old labels were there for {kept:.0f} s")
    for n in routers:
        n.stop()
    return f"{count} packets, old labels gone after {kept:.0f} s, {new} new ones"


def test_old_labels(lab):
    """What happens to old labels in the minute after a restart: one of them gets a new route, others are
    removed at the end of the daemon."""
    p = router(lab, "p", "192.0.2.1/32")
    p.ip("link", "add", "d0", "type", "dummy")
    p.ip("addr", "add", "10.0.1.1/24", "dev", "d0")
    p.ip("link", "set", "d0", "up")

    def config(**labels):
        routes = "".join(f"route mpls {label[1:]} via 10.0.1.{gw};" for label, gw in labels.items())
        # Nothing here may depend on scans.
        return BASE.format(number=1, policy="prefix").replace("scan time 5", "scan time 1000") + f"protocol static {{ mpls {{ table mtab; }}; {routes} }}"

    def expect(what, **labels):
        want = {int(label[1:]): f"10.0.1.{gw}" for label, gw in labels.items()}
        found = lambda: {label: re.search(r"10\.0\.1\.\d+", route)[0] for label, route in label_routes(p).items()}
        lab.wait(lambda: found() == want, 5, f"{what}, there are {found()}")
        check(not refused(p), f"{what}: {refused(p)}")

    p.start("new", config(l100=2, l101=3, l102=4))
    expect("routes at first", l100=2, l101=3, l102=4)
    p.proc.send_signal(signal.SIGKILL)
    p.proc.wait(10)
    p.start("new", config(l101=3), "-R")
    lab.wait(lambda: "102: kept for neighbors with old labels" in p.log(), 5, "the first scan")
    expect("old routes", l100=2, l101=3, l102=4)
    text = p.show("show mpls labels 102")
    check("in the kernel since before the restart" in text, text)
    # The administrator gives an old label another meaning.
    p.reconfigure(config(l101=3, l100=9))
    expect("a new route for an old label", l100=9, l101=3, l102=4)
    p.reconfigure(config(l101=3))
    expect("the end of the new route", l101=3, l102=4)
    # A new instance of the protocol still knows old labels, unless it has to clean up.
    other = lambda text: text.replace("export all;", "export where net.label < 1000;").replace("protocol kernel {", "protocol kernel other {")
    p.reconfigure(other(config(l101=3)))
    lab.wait(lambda: p.proto_state("other")[0] == "up", 5, "the other protocol")
    time.sleep(0.5)
    expect("the same for another protocol", l101=3, l102=4)
    p.reconfigure(other(config(l101=3, l102=8)))
    expect("a new route for an old label by another protocol", l101=3, l102=8)
    p.reconfigure(other(config(l102=8)))
    expect("the end of a route which the other protocol has found", l102=8)
    p.stop()
    expect("the end of the daemon")
    # A protocol which begins later finds old labels, too.
    p.start("new", config(l100=2, l101=3))
    expect("routes at first", l100=2, l101=3)
    p.proc.send_signal(signal.SIGKILL)
    p.proc.wait(10)
    count = p.log().count("kept for neighbors")
    late = config(l100=9).replace("protocol kernel {", "protocol kernel late { disabled;").replace("protocol static {", "protocol static new { disabled;")
    p.start("new", late, "-R")
    lab.wait(lambda: p.cli("enable late"), 5, "the daemon")
    lab.wait(lambda: p.log().count("kept for neighbors") == count + 2, 5, "the first scan")
    p.cli("enable new")
    expect("a new route after a late start", l100=9, l101=3)


def test_small_range(lab):
    """There are no other labels than those of the previous daemon, so they are used again."""
    p = router(lab, "p", "192.0.2.1/32")
    p.ip("link", "add", "d0", "type", "dummy")
    p.ip("addr", "add", "10.0.1.1/24", "dev", "d0")
    p.ip("link", "set", "d0", "up")

    def config(*nets):
        text = BASE.format(number=1, policy="prefix").replace("scan time 5", "scan time 1000")
        text = text.replace("mpls domain labels;", "mpls domain labels { label range small { start 500; length 3; }; }")
        routes = "".join(f"route 198.51.{n}.0/24 via 10.0.1.{n};" for n in nets)
        return text + f"protocol static {{ ipv4; mpls {{ table mtab; label range small; label policy prefix; }}; {routes} }}"

    def expect(*nets):
        """The kernel has the routes of labels which are in the table."""
        def is_right():
            labels = {re.search(r"mpls_label: (\d+)", "\n".join(r))[1]: n for n, r in p.routes("table master4 all").items()}
            found = {str(label): re.search(r"via inet 10\.0\.1\.(\d+)", r)[1] for label, r in label_routes(p).items()}
            return len(labels) == len(nets) and all(found.get(x) == n.split(".")[2] for x, n in labels.items())

        lab.wait(is_right, 5, f"routes to {nets}, there are {label_routes(p)}")
        check(sorted(label_routes(p)) == [500, 501, 502] and not refused(p), f"{label_routes(p)} {refused(p)}")

    p.start("new", config(11, 12, 13))
    expect(11, 12, 13)
    p.proc.send_signal(signal.SIGKILL)
    p.proc.wait(10)
    p.start("new", config(12), "-R")
    lab.wait(lambda: "kept for neighbors with old labels" in p.log(), 5, "the first scan")
    check("MPLS range small is too small for a restart" in p.log(), p.log())
    expect(12)
    # These get labels with routes which nobody has removed.
    p.reconfigure(config(12, 13, 11))
    expect(11, 12, 13)
