"""OSPF where this implementation follows RFCs and the original does not, together with
routers of the original, which have to understand it."""

import re

from netlab import check

HEAD = """
router id 10.255.0.{i};
debug protocols {{ states, events }};
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export where source != RTS_DEVICE; }}; }}
protocol kernel {{ ipv6 {{ export where source != RTS_DEVICE; }}; }}
"""
FAST = "hello 1; dead 5; wait 2; retransmit 2;"


def ospf(areas, routes="", routes6="", filter4="all", filter6="all", options=""):
    """OSPFv2 as `o2` and OSPFv3 as `o3` with the same areas, and static routes exported to them."""
    return f"""
protocol static s4 {{ ipv4; {routes} }}
protocol static s6 {{ ipv6; {routes6} }}
protocol ospf v2 o2 {{ {options} ipv4 {{ import all; export {filter4}; }}; {areas} }}
protocol ospf v3 o3 {{ {options} ipv6 {{ import all; export {filter6}; }}; {areas} }}
"""


def routers(lab, count):
    return [lab.node(f"r{i}") for i in range(1, count + 1)]


def connect(lab, a, b, area, link):
    """The interface l<link> on both routers, with addresses 10.<area>.<link>.<router> and
    2001:db8:<area>:<link>::<router>."""
    x, y = int(a.name[1:]), int(b.name[1:])
    lab.link(a, b, *[(f"{net}{x}/{n}", f"{net}{y}/{n}") for net, n in ((f"10.{area}.{link}.", 24), (f"2001:db8:{area}:{link}::", 64))], names=(f"l{link}", f"l{link}"))


def ptp(*links, more=""):
    return "".join(f'interface "l{n}" {{ type ptp; {FAST} {more} }}; ' for n in links)


def kernel(node):
    return node.kernel_routes() + node.ip("-6", "route", "show", "proto", "bird")


def wait_routes(lab, node, present, absent=(), timeout=40):
    """Present are regular expressions of kernel routes, absent just their beginnings."""
    def ok():
        text = kernel(node)
        return all(re.search(p, text, re.M) for p in present) and not any(re.search("^" + p, text, re.M) for p in absent)

    lab.wait(ok, timeout, f"routes {present} without {absent} on {node.name}")


def test_address_of_peer(lab, a, b):
    """A route through the other end of a link with addresses of hosts only, which runs no routing
    protocol, is usable for others."""
    r1, r2 = routers(lab, 2)
    ext = lab.node("ext")
    connect(lab, r1, r2, 0, 1)
    lab.link(r1, ext, names=("l9", "l9"))
    for n, x, y in ((r1, 1, 2), (ext, 2, 1)):
        n.ip("addr", "add", f"10.9.0.{x}", "peer", f"10.9.0.{y}/32", "dev", "l9")
        n.ip("addr", "add", f"2001:db8:9::{x}", "peer", f"2001:db8:9::{y}/128", "dev", "l9", "nodad")
        n.ip("route", "add", *("default", "via", f"10.9.0.{y}") if n is ext else ("10.99.0.0/24", "dev", "lo"))
        n.ip("-6", "route", "add", *("default", "via", f"2001:db8:9::{y}") if n is ext else ("2001:db8:99::/64", "dev", "lo"))
    routes = "route 10.77.0.0/16 via 10.9.0.2;", "route 2001:db8:77::/48 via 2001:db8:9::2;"
    r1.start(a, HEAD.format(i=1) + ospf(f"area 0 {{ {ptp(1, 9)} }};", *routes))
    r2.start(b, HEAD.format(i=2) + ospf(f"area 0 {{ {ptp(1)} }};"))
    wait_routes(lab, r2, ["^10.77.0.0/16 via", "^10.9.0.2 via", "^2001:db8:77::/48 via", "^2001:db8:9::2 via"])
    for text in (r2.show("show ospf state all o2"), r2.show("show ospf state all o3")):
        check(re.search(r"external .* via (10\.9\.0\.2|2001:db8:9::2)", text), text)
    for dst in ("10.9.0.2", "2001:db8:9::2"):
        lab.wait(lambda: " 0% packet loss" in r2.run("ping", "-c1", "-W1", dst, check=False), 15, f"ping {dst}")


def nssa_routers(lab):
    """r1 --- area 1 --- r2 --- area 0 --- r3"""
    r1, r2, r3 = nodes = routers(lab, 3)
    connect(lab, r1, r2, 1, 1)
    connect(lab, r2, r3, 0, 2)
    return nodes


def test_nssa(lab, a, b):
    """Border and boundary routers of an NSSA with default options."""
    r1, r2, r3 = nodes = nssa_routers(lab)
    local = "filter {{ if net ~ [ {} ] then ospf_propagate = false; accept; }}"
    routes1 = "route 10.71.0.0/16 blackhole; route 10.72.0.0/16 blackhole;"
    routes1_6 = "route 2001:db8:71::/48 blackhole; route 2001:db8:72::/48 blackhole;"
    filters = (local.format("10.72.0.0/16"), local.format("2001:db8:72::/48")) if a == "new" else ("all", "all")
    # The next hop is in the NSSA, but it is not a router of OSPF.
    routes2 = "route 10.73.0.0/16 via 10.1.1.99; route 10.74.0.0/16 blackhole;"
    routes2_6 = "route 2001:db8:73::/48 via 2001:db8:1:1::99; route 2001:db8:74::/48 blackhole;"
    r1.start(a, HEAD.format(i=1) + ospf(f"area 1 {{ nssa; {ptp(1)} }};", routes1, routes1_6, *filters))
    r2.start("new", HEAD.format(i=2) + ospf(f"area 1 {{ nssa; {ptp(1)} }}; area 0 {{ {ptp(2)} }};", routes2, routes2_6))
    r3.start(b, HEAD.format(i=3) + ospf(f"area 0 {{ {ptp(2)} }};"))
    # Summaries, a default route and that of the border router
    inside = ["^10.0.2.0/24 via", "^default via 10.1.1.2 ", "^10.73.0.0/16 via 10.1.1.99 ", "^2001:db8:0:2::/64 via", "^default via fe80", "^2001:db8:73::/48 via"]
    wait_routes(lab, r1, inside, ["10.74.0.0/16", "2001:db8:74::/48"])
    outside = [rf"^10.{n}.0.0/16 via" for n in (71, 73, 74)] + [rf"^2001:db8:{n}::/48 via" for n in (71, 73, 74)]
    wait_routes(lab, r3, outside, ["10.72.0.0/16", "2001:db8:72::/48", "default"])
    wait_routes(lab, r2, ["^10.72.0.0/16 via", "^2001:db8:72::/48 via"], ["default"])
    for n in nodes:
        check(not re.search("Received unexpected self-originated|collision", n.log()), n.log())


def test_discard_routes(lab, a, b):
    """The rest of an address range is unreachable on the border router. Nobody else hears about
    that but the kernel."""
    r1, r2, r3 = nssa_routers(lab)
    net = "10.1.0.0/16", "2001:db8:1::/48"
    ranges = lambda v: f"networks {{ {net[v]}; }};"
    r1.start(b, HEAD.format(i=1) + ospf(f"area 1 {{ {ptp(1)} }};"))
    config = HEAD.format(i=2) + ospf("area 1 { RANGE " + ptp(1) + "}; area 0 { " + ptp(2) + " };")
    config = config.replace("RANGE", ranges(0), 1).replace("RANGE", ranges(1), 1)
    config += "protocol rip x4 { ipv4 { export all; }; }\nprotocol rip ng x6 { ipv6 { export all; }; }\n"
    r2.start("new", config)
    r3.start(b, HEAD.format(i=3) + ospf(f"area 0 {{ {ptp(2)} }};"))
    wait_routes(lab, r3, ["^10.1.0.0/16 via", "^2001:db8:1::/48 via"])
    wait_routes(lab, r2, ["^unreachable 10.1.0.0/16", "^unreachable 2001:db8:1::/48"])
    ping = r3.run("ping", "-c1", "-W1", "10.1.77.7", check=False)
    check("Unreachable" in ping, ping)
    for n, x in zip(net, ("x4", "x6")):
        check("unreachable" in r2.show(f"show route {n}"), r2.show(f"show route {n}"))
        text = r2.show(f"show route export {x}")
        check(n not in text and r2.show(f"show route {n} exported {x}").count(n) == 0, text)
    r2.reconfigure(config.replace("area 1", "discard routes no; area 1"))
    wait_routes(lab, r2, [], ["unreachable"])


def test_border_router_without_backbone(lab, a, b):
    """r2 and r3 are border routers of areas 0 (r1) and 1. When r2 loses its link to the
    backbone, it uses the other one."""
    r1, r2, r3 = nodes = routers(lab, 3)
    connect(lab, r1, r2, 0, 1)
    connect(lab, r1, r3, 0, 2)
    connect(lab, r2, r3, 1, 3)
    routes = "route 10.77.0.0/16 blackhole;", "route 2001:db8:77::/48 blackhole;"
    for n, impl, links, extra in ((r1, b, (1, 2), routes), (r2, "new", (1,), ()), (r3, b, (2,), ())):
        area1 = f"area 1 {{ {ptp(3)} }};" if n is not r1 else ""
        n.start(impl, HEAD.format(i=nodes.index(n) + 1) + ospf(f"area 0 {{ {ptp(*links)} }}; {area1}", *extra))
    wait_routes(lab, r2, ["^10.0.2.0/24 via 10.0.1.1", "^10.77.0.0/16 via 10.0.1.1", "^2001:db8:77::/48 .* dev l1"])
    r2.ip("link", "set", "l1", "down")
    wait_routes(lab, r2, ["^10.0.2.0/24 via 10.1.3.3", "^10.77.0.0/16 via 10.1.3.3", "^2001:db8:0:2::/64 .* dev l3", "^2001:db8:77::/48 .* dev l3"])
    r2.ip("link", "set", "l1", "up")
    r2.ip("addr", "add", "2001:db8:0:1::2/64", "dev", "l1", "nodad", check=False)
    wait_routes(lab, r2, ["^10.0.2.0/24 via 10.0.1.1", "^10.77.0.0/16 via 10.0.1.1", "^2001:db8:77::/48 .* dev l1"])


def test_new_router_id(lab, a, b):
    """Nothing remains of the old router ID in databases of others."""
    r1, r2, r3 = nodes = routers(lab, 3)
    connect(lab, r1, r2, 0, 1)
    connect(lab, r2, r3, 0, 2)
    routes = " ".join(f"route 10.77.{i}.0/24 blackhole;" for i in range(200)), "route 2001:db8:77::/48 blackhole;"
    config = HEAD.format(i=1) + ospf(f"area 0 {{ {ptp(1)} }};", *routes)
    r1.start(a, config)
    r2.start(b, HEAD.format(i=2) + ospf(f"area 0 {{ {ptp(1, 2)} }};"))
    r3.start(b, HEAD.format(i=3) + ospf(f"area 0 {{ {ptp(2)} }};"))
    wait_routes(lab, r3, ["^10.77.199.0/24 via", "^2001:db8:77::/48 via"])
    r1.reconfigure(config.replace("router id 10.255.0.1;", "router id 10.255.0.9;"))
    lsas = lambda n, rid: n.show(f"show ospf lsadb router {rid} o2") + n.show(f"show ospf lsadb router {rid} o3")
    for n in nodes[1:]:
        lab.wait(lambda: "10.255.0.1 " not in lsas(n, "10.255.0.1"), 15, f"flush on {n.name}")
        lab.wait(lambda: lsas(n, "10.255.0.9").count(" 10.255.0.9 ") > 200, 30, f"new LSAs on {n.name}")
    wait_routes(lab, r3, ["^10.77.199.0/24 via", "^2001:db8:77::/48 via"])


def test_traffic_engineering(lab, a, b):
    """LSAs of links pass through a router in the middle, follow changes of the configuration and disappear
    with the option. Routes stay as they are."""
    r1, r2, r3 = routers(lab, 3)
    connect(lab, r1, r2, 0, 1)
    connect(lab, r2, r3, 0, 2)
    r1.ip("addr", "add", "192.0.2.1/32", "dev", "lo")

    def config(i, link, te="te metric 20; admin group 3, 40; srlg 100;", options="traffic engineering; router information;"):
        area = f'area 0 {{ interface "lo" {{ stub; }}; {ptp(link, more=te)} }};'
        return HEAD.format(i=i) + f"protocol ospf v2 o2 {{ {options} ipv4 {{ import all; }}; {area} }}"

    r1.start(a, config(1, 1))
    r2.start(b, HEAD.format(i=2) + ospf(f"area 0 {{ {ptp(1, 2)} }};"))
    r3.start(a, config(3, 2))
    link = "te link router 10.255.0.2 local 10.0.1.1 remote 10.0.1.2"
    words = lambda *lines: lambda: all(f"\t\t{x}\n" in r3.show("show ospf state o2") + "\n" for x in lines)
    # The router ID is not an address here.
    address = "te address 192.0.2.1"
    lab.wait(words(address, f"{link}, te metric 20, groups 3 40, srlg 100", "capabilities help with graceful restart, stub router, traffic engineering"), 40, "LSAs of the first router")
    check("te link router 10.255.0.2 local 10.0.2.3 remote 10.0.2.2" in r1.show("show ospf lsadb router 10.255.0.3"), "words in the database")
    wait_routes(lab, r3, ["^192.0.2.1 via"])
    before = len(re.findall("Starting routing table calculation", r3.log()))
    r1.reconfigure(config(1, 1, "te metric 30;"))
    lab.wait(words(address, f"{link}, te metric 30"), 20, "another metric")
    calculations = len(re.findall("Starting routing table calculation", r3.log())) - before
    check(calculations == 0, f"{calculations} calculations of routes for a change of an attribute")
    r1.reconfigure(config(1, 1, "", "router information;"))
    lab.wait(lambda: "te " not in r3.show("show ospf state o2").split("router 10.255.0.2")[0], 20, "no LSAs")
    lab.wait(words("capabilities help with graceful restart, stub router"), 20, "other router information")
    wait_routes(lab, r3, ["^192.0.2.1 via"])


for test in (test_address_of_peer, test_nssa, test_discard_routes, test_border_router_without_backbone, test_new_router_id, test_traffic_engineering):
    test.new_only = True
