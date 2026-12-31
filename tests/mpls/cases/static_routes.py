"""Label switched paths made of static routes."""

from netlab import check
from traffic import Capture, label_routes, link, refused, router, send

COMMON = """
router id 192.0.2.{number};
mpls domain labels {{ label range static {{ start 100; length 900; }}; }}
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ {family} {{ export all; }}; }}
protocol kernel {{ mpls {{ table mtab; export all; }}; }}
protocol static pushes {{ {family}; {pushes} }}
protocol static swaps {{ mpls {{ table mtab; }}; {swaps} }}
"""
COUNT = 200


def test_chain(lab):
    return chain(lab, "ipv4", ["192.0.2.1", "192.0.2.2", "192.0.2.3"], "10.0.{}.{}", 0)


def test_chain_ip6(lab):
    return chain(lab, "ipv6", ["2001:db8::1", "2001:db8::2", "2001:db8::3"], "2001:db8:{}::{}", 2)


def chain(lab, family, own, on_link, null):
    """a - p - b: packets are sent with a label, which p swaps or takes off, both ways. `own` are the
    addresses of the routers and `on_link` those of links; `null` is the label for explicit null."""
    is_ip6 = family == "ipv6"
    host, net = (128, 64) if is_ip6 else (32, 24)
    a, p, b = (router(lab, n, f"{addr}/{host}") for n, addr in zip("apb", own))
    for i, (x, y) in enumerate(((a, p), (p, b)), 1):
        link(lab, x, y, (f"{on_link.format(i, 1)}/{net}", f"{on_link.format(i, 2)}/{net}"))
    counts = Capture((p, "to-a"), (b, "to-p"), (p, "to-b"), (a, "to-p"))

    def conf(number, pushes="", swaps=""):
        return COMMON.format(number=number, family=family, pushes=pushes, swaps=swaps)

    a.start("new", conf(1, f"route {own[2]}/{host} via {on_link.format(1, 2)} mpls 100;", 'route mpls 400 via "lo";'))
    b.start("new", conf(3, f"route {own[0]}/{host} via {on_link.format(2, 1)} mpls 300;", 'route mpls 200 via "lo";'))
    back = f"route mpls 300 via {on_link.format(1, 1)} mpls 400;"
    kernel_route = lambda node, to: node.ip("-6" if is_ip6 else "-4", "route", "show", "proto", "bird", to)
    # What the last router wants: its own label, explicit null, or implicit null, which is no label
    for name, last, arrives in (("label", "mpls 200", (200,)), ("explicit null", f"mpls {null}", (null,)), ("implicit null", "", ())):
        config = conf(2, swaps=f"route mpls 100 via {on_link.format(2, 2)} {last}; {back}")
        if not p.proc:
            p.start("new", config)
        else:
            p.reconfigure(config)
        want = f"as to {arrives[0]} via" if arrives else "via"
        lab.wait(lambda: label_routes(p).get(100, "").startswith(want), 10, f"the label route of p with {name}")
        lab.wait(lambda: 200 in label_routes(b) and 400 in label_routes(a), 10, "label routes of a and b")
        lab.wait(lambda: " 100 " in kernel_route(a, own[2]) and " 300 " in kernel_route(b, own[0]), 10, "routes of a and b")

        counts.read()
        there, returned = send(a, b, own[0], own[2], COUNT), send(b, a, own[2], own[0], COUNT)
        check(len(there) == len(returned) == COUNT, f"{name}: {len(there)} and {len(returned)} packets of {COUNT} came")
        expected = {("p", "to-a", (100,)): COUNT, ("b", "to-p", arrives): COUNT, ("p", "to-b", (300,)): COUNT, ("a", "to-p", (400,)): COUNT}
        found = counts.read()
        check(found == expected, f"{name}: packets on links are {found}")

    # Without the label route, p drops the packets and does not look below the label.
    p.reconfigure(conf(2, swaps=back))
    lab.wait(lambda: 100 not in label_routes(p), 10, "the label route of p to be removed")
    check(send(a, b, own[0], own[2], 20, patience=0.3) == [], "packets with an unknown label came")
    check(counts.read() == {("p", "to-a", (100,)): 20}, "packets with an unknown label were forwarded")

    for n in (a, p, b):
        n.stop()
        check(label_routes(n) == {}, f"{n.name} left {label_routes(n)}")
        check(not refused(n), f"{n.name}: {refused(n)}")
    return f"{2 * COUNT} packets each with a label, explicit and implicit null"
