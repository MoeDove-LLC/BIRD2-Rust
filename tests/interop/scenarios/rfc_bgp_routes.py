"""Messages and routes of BGP where the original does not follow an RFC, see docs/RFC.md."""

from netlab import check

NODE = """router id 10.1.0.{i};
protocol device {{ scan time 1; }}
template bgp t {{ local 10.1.0.{i} as 6500{i}; hold time 9; connect delay time 1; connect retry time 1; error wait time 1, 2; }}
"""


def nodes(lab, *impls):
    """Nodes n1, n2... in one network and beginnings of their configurations"""
    hub, out = lab.node("hub"), []
    hub.ip("link", "add", "br0", "type", "bridge")
    hub.ip("link", "set", "br0", "up")
    for i, _ in enumerate(impls, 1):
        n = lab.node(f"n{i}")
        lab.link(n, hub, names=("eth0", f"p{i}"))
        hub.ip("link", "set", f"p{i}", "master", "br0")
        n.ip("addr", "add", f"10.1.0.{i}/24", "dev", "eth0")
        out.append(n)
    return out, [NODE.format(i=i) for i, _ in enumerate(impls, 1)]


def session(peer, body, options=""):
    return f"protocol bgp b{peer} from t {{ neighbor 10.1.0.{peer} as 6500{peer}; {options} {body} }}\n"


def attribute(node, net, name, args=""):
    lines = node.routes(f"{args} all").get(net, [])
    return next((x.split(": ", 1)[1:] or [""] for x in map(str.strip, lines) if x.startswith(f"BGP.{name}:")), [None])[0]


def test_as_zero(lab, a, b):
    """RFC 7607: the original sends AS 0 when a filter asks for it, and accepts it."""
    (n1, n2), (c1, c2) = nodes(lab, a, b)
    routes = "protocol static s { ipv4; route 10.10.0.0/16 blackhole; route 10.11.0.0/16 blackhole; route 10.12.0.0/16 blackhole; }\n"
    export = "ipv4 { import all; export filter { if source != RTS_STATIC then reject; if net = 10.X1.0.0/16 then bgp_path.prepend(0); accept; }; };"
    n1.start(a, c1 + routes + session(2, export.replace("X", "1")))
    n2.start(b, c2 + routes.replace("10.1", "10.2") + session(1, export.replace("X", "2")))
    for n, peer, i in ((n1, "b2", 2), (n2, "b1", 1)):
        lab.wait_up(n, peer, "Established")
        lab.wait(lambda: {f"10.{i}0.0.0/16", f"10.{i}2.0.0/16"} <= n.routes(f"protocol {peer}").keys(), 10, "routes")
        check(f"10.{i}1.0.0/16" not in n.routes(f"protocol {peer}"), n.show("show route all"))
    check("b2: Malformed AS_PATH attribute - reserved AS number (0)" in n1.log(), n1.log())


def test_route_server(lab, a, b):
    """RFC 7947 2.2.4: clients get routes with communities for them. Attributes which are not
    transitive are passed, too."""
    (n1, n2, n3), (c1, c2, c3) = nodes(lab, a, b, b)
    channel = "ipv4 { import all; export all; };"
    n1.start(a, c1 + session(2, channel, "rs client;") + session(3, channel, "rs client;"))
    routes = "protocol static { ipv4; route 10.20.0.0/16 blackhole; }\n"
    marked = "ipv4 { import all; export filter { bgp_community.add((65535,65281)); bgp_med = 7; accept; }; };"
    n2.start(b, c2 + routes + session(1, marked, "interpret communities off;"))
    n3.start(b, c3 + session(1, channel))
    lab.wait_up(n1, "b3", "Established")
    lab.wait(lambda: attribute(n3, "10.20.0.0/16", "community") == "(65535,65281)", 15, "a route with NO_EXPORT")
    check(attribute(n3, "10.20.0.0/16", "med") == "7", n3.show("show route all"))
    n1.reconfigure(c1 + session(2, channel, "rs client;") + session(3, channel, "rs client; interpret communities;"))
    lab.wait_up(n1, "b3", "Established")
    lab.wait(lambda: "10.20.0.0/16" in n1.routes() and "10.20.0.0/16" not in n3.routes(), 15, "a withdrawal")


def test_atomic_aggregate(lab, a, b):
    """RFC 4271 5.1.6: an aggregate without AS numbers of its parts"""
    (n1, n2), (c1, c2) = nodes(lab, a, b)
    parts = "".join(f"route 10.30.{i}.0/24 blackhole {{ bgp_path.prepend({64500 + i}); }}; " for i in range(2))
    aggregate = f"""ipv4 table sums; ipv4 table parts;
protocol static {{ ipv4 {{ table parts; }}; {parts} }}
protocol static whole {{ ipv4 {{ table sums; }}; route 10.30.0.0/16 blackhole; }}
protocol aggregator {{
  table parts; peer table sums; export all;
  aggregate on net;
  merge by {{ bgp_path.empty; bgp_atomic_aggr = true; accept; }};
}}
"""
    n1.start(a, c1 + aggregate + session(2, "ipv4 { table sums; import none; export all; };"))
    n2.start(b, c2 + session(1, "ipv4 { import all; export none; };"))
    lab.wait(lambda: len(n2.routes("protocol b1")) == 3, 15, "aggregates")
    for net, wanted in (("10.30.0.0/24", ""), ("10.30.1.0/24", ""), ("10.30.0.0/16", None)):
        check(attribute(n2, net, "atomic_aggr") == wanted, n2.show("show route all"))
    check(attribute(n2, "10.30.0.0/24", "as_path") == "65001", n2.show("show route all"))


LABELS = """mpls domain d; mpls table m; ipv4 table labelled;
protocol static {{ ipv4 {{ table labelled; }}; route 10.{i}1.0.0/16 via 10.1.0.9 mpls 300; }}
protocol static stacks {{ ipv4 {{ table labelled; }}; route 10.{i}0.0.0/16 via 10.1.0.9 mpls 100/200; }}
"""


def test_multiple_labels(lab, a, b):
    """RFC 8277 2: stacks of labels are sent to neighbors which can receive them."""
    (n1, n2), (c1, c2) = nodes(lab, a, b)
    body = "mpls {{ label policy static; }}; ipv4 mpls {{ table labelled; import all; export where source = RTS_STATIC; {} }};".format
    n1.start(a, c1 + LABELS.format(i=1) + session(2, body("")))
    # The original always sends stacks. The second label is a part of the network for us then, so
    # the session would be lost.
    stacks = LABELS.format(i=2) if b == "new" else LABELS.format(i=2).replace("stacks {", "stacks { disabled;")
    n2.start(b, c2 + stacks + session(1, body("")))
    lab.wait_up(n1, "b2", "Established")
    stack = lambda n, i, peer: attribute(n, f"10.{i}.0.0/16", "mpls_label_stack", f"table labelled protocol {peer}")
    both = b == "new"
    lab.wait(lambda: stack(n2, 11, "b1") == "300", 10, "a network with a label")
    lab.wait(lambda: stack(n1, 21, "b2") == "300", 10, "a network with a label")
    lab.wait(lambda: stack(n2, 10, "b1") == ("100/200" if both else None), 5, "a network with two labels")
    check(("Too many MPLS labels for the neighbor (2)" in n1.log()) != both, n1.log())
    text = n1.show("show protocols all b2")
    check(text.count("Multiple labels") == (2 if both else 1), text)
    if both:
        return lab.wait(lambda: stack(n1, 20, "b2") == "100/200", 5, "a network with two labels")
    # The old behaviour
    n1.reconfigure(c1 + LABELS.format(i=1) + session(2, body("multiple labels always;")))
    n2.cli("enable stacks")
    lab.wait(lambda: stack(n2, 10, "b1") == stack(n1, 20, "b2") == "100/200", 15, "networks with two labels")


RPKI = """roa4 table r {{ min settle time 100 ms; max settle time 200 ms; }}
protocol static roas {{ disabled; roa4 {{ table r; }}; route 10.40.0.0/16 max 16 as 65009; }}
{}
"""


def test_rpki_changes(lab, a, b):
    """RFC 6811 4 and RFC 9324 5: a change of ROA is applied without a route refresh."""
    (n1, n2), (c1, c2) = nodes(lab, a, b)
    checked = "ipv4 {{ import where roa_check(r, net, bgp_path.last) != ROA_INVALID; export none; {} }};".format
    n1.start(a, c1 + RPKI.format(session(2, checked(""))))
    n2.start(b, "debug protocols all;\n" + c2 + "protocol static { ipv4; route 10.40.0.0/16 blackhole; }\n" + session(1, "ipv4 { import none; export all; };"))
    net = "10.40.0.0/16"
    has_route = lambda: net in n1.routes("table master4 protocol b2")

    def expect_route(wanted, timeout=5):
        lab.wait(lambda: has_route() == wanted, timeout, f"route {net} present={wanted}")
        path = attribute(n1, net, "as_path", "import table b2.ipv4")
        check(path == "65002", f"expected retained AS_PATH 65002, got {path!r}")

    def change_roas():
        for command, wanted in (("enable", False), ("disable", True)):
            n1.cli(f"{command} roas")
            expect_route(wanted)

    expect_route(True, 15)
    change_roas()
    # A rejected attempt to disable retention must leave local revalidation working.
    reply = n1.reconfigure(c1 + RPKI.format(session(2, checked("import table off;"))))
    code, text = reply[-1]
    check(code == 8002 and "b2.ipv4" in text and "import table off" in text, reply)
    check(has_route(), "the rejected configuration changed the route")
    change_roas()
    log = n2.log()
    check(log.count("b1: BGP session established") == 1, "expected one BGP session")
    check(log.count("b1: Sending UPDATE") == 1, "expected one announcement")
    check("Got ROUTE-REFRESH" not in log, "the neighbor was asked")


for t in [v for k, v in list(globals().items()) if k.startswith("test_")]:
    t.new_only = True
