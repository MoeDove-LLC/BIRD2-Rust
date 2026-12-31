"""Preserve existing label bindings across a restart (RFC 4781 §5).
Peers withdraw unconfirmed routes at OPEN (RFC 4724 §4.2)."""

import errno
import re
import signal
import time

from netlab import check
from traffic import PORT, Changes, Stream, label_routes, link, refused, router

BASE = """
router id 192.0.2.{number};
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ mpls {{ table mtab; export all; }}; graceful restart; scan time 5; debug {{ events, packets }}; mpls setup; }}
template bgp session {{
    connect delay time 1; connect retry time 2; error wait time 1, 2; graceful restart; long lived graceful restart; direct;
    mpls {{ table mtab; label policy {policy}; }};
}}
"""


def set_up(node):
    """Forget settings made by the test, as the daemon has to do them."""
    node.run("sh", "-c", "cd /proc/sys/net/mpls; echo 0 > platform_labels; echo 0 > conf/lo/input")


def restart(lab, node, config, *, how, slow, stream, withdrawals, on_open=None):
    """The new process cannot prove ownership of old labels. Recovery
    must leave them intact while peers switch to fresh bindings."""
    old = label_routes(node)
    changes = Changes(node)
    stream.checkpoint(lab)
    slow.proc.send_signal(signal.SIGSTOP)
    how()
    node.proc.wait(10)
    node.stop()
    check(label_routes(node) == old, f"{old} became {label_routes(node)} without the daemon")
    stream.checkpoint(lab)
    if on_open:
        stream.withdrawing = withdrawals
    node.start("new", config, "-R")
    is_done = lambda: "Graceful restart done" in node.log().rsplit("Graceful restart started", 1)[-1]
    lab.wait(lambda: len(label_routes(node)) > len(old), 10, "new labels before the end of the recovery")
    check(not is_done(), "the recovery did not wait")
    if on_open:
        on_open()
    else:
        # The only peer is still stopped and cannot process OPEN yet.
        stream.checkpoint(lab)
        stream.withdrawing = withdrawals
    slow.proc.send_signal(signal.SIGCONT)
    lab.wait(is_done, 60, "the recovery")
    lab.wait(lambda: len(label_routes(node)) >= 2 * len(old), 20, "new labels")
    both = label_routes(node)
    check(both | old == both, f"{old} became {both}")
    # Each label had one meaning, from its first use to its removal.
    meanings = {**old}
    for line in changes.read():
        words = line.removeprefix("Deleted ").split(maxsplit=1)
        if words and words[0].isdigit():
            label = int(words[0])
            check(not line.startswith("Deleted ") or label not in old, f"old label removed: {line}")
            known = meanings.setdefault(label, words[1].strip())
            check(line.startswith("Deleted ") or known == words[1].strip(), f"label {words[0]}: {known} became {words[1]}")
    check(not refused(node), refused(node))
    return both.keys() - old.keys()


def using_new_labels(paths, labels, count):
    """Every expected route must carry a label known to the new process."""
    used = re.findall(r"encap mpls\s+(\d+)", paths)
    return len(used) == count and all(int(label) in labels for label in used)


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
            protocol bgp upstream from session {{ local 10.0.{i}.2 as 6500{number}; neighbor 10.0.{i}.1 as 65002; {channel} }}"""

    a.start("new", edge(1, 1, 1))
    c.start("new", edge(3, 2, 2))
    d.start("new", edge(4, 3, 3))
    session = lambda i: f"protocol bgp b{i} from session {{ local 10.0.{i}.1 as 65002; neighbor 10.0.{i}.2 as 6500{i + (i > 1)}; {channel} }}\n"
    config = BASE.format(number=2, policy="prefix") + kernel + "".join(map(session, (1, 2, 3)))
    set_up(p)
    p.start("new", config)
    lab.wait(lambda: len(label_routes(p)) == 9, 30, "labels of p")
    lab.wait(lambda: len(a.kernel_routes().splitlines()) == 6, 20, "routes of a")
    check(p.run("cat", "/proc/sys/net/mpls/platform_labels").strip() == "10000", "the limit of p")

    flows = [(a, n, "198.51.1.1", f"198.51.{net}.{x}", None) for n, net in ((c, 2), (d, 3)) for x in (1, 2, 3)]
    # Label delivery uses lo, which predates netlab's default rp_filter
    # setting. A withdrawal of the return route must not drop the probe.
    for node in (c, d):
        node.run("sh", "-c", "echo 0 > /proc/sys/net/ipv4/conf/lo/rp_filter")
    # A second source keeps sending the original labels even when the
    # helper must withdraw the corresponding BGP routes from the main table.
    original = a.kernel_routes()
    for route in original.splitlines():
        a.ip("route", "add", "table", "77", *route.split())
    a.ip("rule", "add", "from", "198.51.1.2", "table", "77")
    stream = Stream(*flows)
    pinned = Stream(*[(a, n, "198.51.1.2", dst, None) for _, n, _, dst, _ in flows], port=PORT + 1)

    def on_open():
        lab.wait(lambda: not a.kernel_routes(), 10, "old routes withdrawn before the new feed")
        paths = a.routes("table master4 protocol upstream")
        check(not paths, f"old paths left in the RIB: {paths}")
        caps = a.show("show protocols all upstream").partition("Neighbor capabilities")[2]
        flags = re.findall(r"AF preserved: *([^\n]*)", caps)
        check("Restart recovery" in caps and flags == ["", ""], caps)
        stream.checkpoint(lab, withdrawn=True)
        pinned.checkpoint(lab)

    # The new process requests a label still in use towards c for a
    # different next hop at d. It must not redirect even one old packet.
    old = re.search(r"(?m)^198\.51\.2\.1\s+encap mpls\s+(\d+)", original)[1]
    config += f"protocol static taken {{ mpls {{ table mtab; }}; route mpls {old} via 10.0.3.2; }}"
    withdrawals = dict.fromkeys(range(len(flows)), errno.ENETUNREACH)
    new = restart(lab, p, config, how=lambda: p.cli("graceful restart"), slow=c,
                  stream=stream, withdrawals=withdrawals, on_open=on_open)
    check(p.proto_state("taken")[0] == "up", "conflicting static protocol did not start")
    lab.wait(lambda: using_new_labels(a.kernel_routes(), new, 6), 5, "fresh labels at a")
    stream.withdrawing = {}
    stream.checkpoint(lab)
    pinned.checkpoint(lab)
    count = stream.stop()
    old_count = pinned.stop()
    for n in (a, c, d, p):
        n.stop()
    return f"{count} packets, {sum(map(len, stream.unreachable))} ENETUNREACH, {old_count} pinned, {len(new)} new labels"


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
    # The VRF's explicit unreachable default reports EHOSTUNREACH at the helper.
    withdrawals = {i: errno.EHOSTUNREACH for i, flow in enumerate(flows) if flow[0] is pe1}
    new = restart(lab, pe2, config(2, "blue", "red"), how=lambda: pe2.proc.send_signal(signal.SIGKILL),
                  slow=pe1, stream=stream, withdrawals=withdrawals)
    lab.wait(lambda: all(using_new_labels(r, new, 1) for r in path(pe1, "10.2.0.0/24")), 5, "fresh labels at pe1")
    stream.withdrawing = {}
    stream.checkpoint(lab)
    count = stream.stop()
    for n in routers:
        n.stop()
    return f"{count} packets, {sum(map(len, stream.unreachable))} EHOSTUNREACH, {len(new)} new labels"


def restarted_router(lab):
    p = router(lab, "p", "192.0.2.1/32")
    p.ip("link", "add", "d0", "type", "dummy")
    p.ip("addr", "add", "10.0.1.1/24", "dev", "d0")
    p.ip("link", "set", "d0", "up")
    return p


def test_old_labels(lab):
    """A late writer must leave the previous process's labels intact, even on shutdown."""
    p = restarted_router(lab)

    def config(*labels):
        routes = "".join(f"route mpls {label} via 10.0.1.{gw};" for label, gw in labels)
        return BASE.format(number=1, policy="prefix") + f"protocol static {{ mpls {{ table mtab; }}; {routes} }}"

    p.start("new", config((100, 2), (101, 3)))
    lab.wait(lambda: set(label_routes(p)) == {100, 101}, 5, "initial labels")
    old = label_routes(p)
    p.stop(signal.SIGKILL)
    late = config((100, 9), (102, 4)).replace("protocol kernel {", "protocol kernel late { disabled;")
    p.start("new", late, "-R")
    p.cli("enable late")
    # An uncontended route makes completion observable without waiting for a log line.
    lab.wait(lambda: 102 in label_routes(p), 5, "an uncontended label after the restart")
    check(old.items() <= label_routes(p).items(), label_routes(p))
    p.reconfigure(config((101, 8), (103, 5)))
    lab.wait(lambda: set(label_routes(p)) == {100, 101, 103}, 5, "the new kernel protocol")
    check(old.items() <= label_routes(p).items(), label_routes(p))
    p.stop()
    check(label_routes(p) == old, label_routes(p))


def test_small_range(lab):
    """Exhaustion preserves unknown bindings. Extending the pool lets the new route recover."""
    p = restarted_router(lab)

    def config(size, *nets):
        text = BASE.format(number=1, policy="prefix").replace(
            "mpls domain labels;", f"mpls domain labels {{ label range small {{ start 500; length {size}; }}; }}"
        )
        routes = "".join(f"route 198.51.{n}.0/24 via 10.0.1.{n};" for n in nets)
        return text + f"protocol static s {{ ipv4; mpls {{ table mtab; label range small; }}; {routes} }}"

    p.start("new", config(3, 11, 12, 13))
    lab.wait(lambda: set(label_routes(p)) == {500, 501, 502}, 5, "initial labels")
    old = label_routes(p)
    p.stop(signal.SIGKILL)
    p.start("new", config(3, 14), "-R")
    lab.wait(lambda: p.proto_state("s")[0] == "up", 5, "the new static protocol")
    check(not p.routes("table master4"), p.routes("table master4"))
    check(label_routes(p) == old, label_routes(p))
    p.reconfigure(config(4, 14))
    lab.wait(lambda: "10.0.1.14" in label_routes(p).get(503, "").split(), 5, "a label in the added space")
    check(old.items() <= label_routes(p).items(), label_routes(p))
    check("198.51.14.0/24" in p.routes("table master4"), p.routes("table master4"))
