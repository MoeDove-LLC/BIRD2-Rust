"""Next hops of BGP which are looked for in a table of paths and then in the main table."""

from netlab import check
from traffic import Capture, label_routes, link, refused, router, send

COMMON = """
router id 192.0.2.{number};
mpls domain labels {{ label range static {{ start 100; length 900; }}; }}
mpls table mtab;
ipv4 table lsp4; ipv4 table labelled;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol kernel {{ ipv4 {{ table labelled; export all; }}; kernel table 7; }}
protocol kernel {{ mpls {{ table mtab; export all; }}; }}
"""
SESSION = """
protocol bgp {{
  local 192.0.2.{own} as 65000; neighbor 192.0.2.{other} as 65000; multihop; connect delay time 1;
  ipv4 {{ igp table lsp4, master4; import all; export where source = RTS_STATIC && net.len = 24; }};
  ipv4 mpls {{ table labelled; igp table lsp4; import all; export where source = RTS_STATIC; }};
  mpls {{ table mtab; }};
}}
"""
COUNT = 100


def test_fallback(lab):
    """a - p - b: b has two networks. One is announced as plain IP and one with a label."""
    a, p, b = (router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate("apb", 1))
    for i, (x, y) in enumerate(((a, p), (p, b)), 1):
        link(lab, x, y, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"))
    for address in ("198.51.100.3/32", "203.0.113.3/32"):
        b.ip("addr", "add", address, "dev", "lo")
    # The packets with labels are found in the other table of a.
    a.ip("rule", "add", "to", "203.0.113.0/24", "lookup", "7")

    igp = "protocol static {{ ipv4; route 192.0.2.{}/32 via {}; }}\n"
    path = "protocol static { ipv4 { table lsp4; }; route 192.0.2.3/32 via 10.0.1.2 mpls 100; }\n"
    conf = lambda number, *more: COMMON.format(number=number) + "".join(more)
    of_a = conf(1, igp.format(3, "10.0.1.2"), SESSION.format(own=1, other=3))
    a.start("new", of_a + path)
    # Without a label, p has to know the network.
    p.start("new", conf(2, """
protocol static { ipv4; route 192.0.2.1/32 via 10.0.1.1; route 192.0.2.3/32 via 10.0.2.2; route 198.51.100.0/24 via 10.0.2.2; }
protocol static { mpls { table mtab; }; route mpls 100 via 10.0.2.2; }
"""))
    b.start("new", conf(3, igp.format(1, "10.0.2.1"), SESSION.format(own=3, other=1), """
protocol static { ipv4; route 198.51.100.0/24 blackhole; }
protocol static { ipv4 { table labelled; }; mpls { table mtab; label policy prefix; }; route 203.0.113.3/32 via "lo"; }
"""))
    lab.wait(lambda: 100 in label_routes(p) and label_routes(b), 10, "label routes")
    own = max(label_routes(b))
    main = lambda: a.ip("route", "show", "198.51.100.0/24")
    other = lambda: a.ip("route", "show", "table", "7")
    reply = lambda command: "\n".join(text for _, text in a.cli(command))
    counts = Capture((p, "to-a"), (b, "to-p"))

    def check_traffic(what, expected, *targets):
        """`expected` are labels on links."""
        counts.read()
        came = [len(send(a, b, "192.0.2.1", to, COUNT)) for to in targets]
        found = counts.read()
        check(found == dict.fromkeys(expected, COUNT), f"{what}: packets on links are {found}")
        check(came == [COUNT] * len(targets), f"{what}: {came} packets came")

    for what in ("a path", "the path again"):
        lab.wait(lambda: " 100 " in main() and f" 100/{own} " in other(), 30, f"routes of a with {what}")
        # p takes its label off.
        plain, labelled = [("p", "to-a", (100,)), ("b", "to-p", ())], [("p", "to-a", (100, own)), ("b", "to-p", (own,))]
        check_traffic(what, plain + labelled, "198.51.100.3", "203.0.113.3")
        a.reconfigure(of_a)
        lab.wait(lambda: main() and "encap" not in main() and not other(), 10, "routes of a without a path")
        check_traffic("no path", [("p", "to-a", ()), ("b", "to-p", ())], "198.51.100.3")
        text = reply("show route table labelled")
        check("not used: next hop 192.0.2.3 is not reachable in table lsp4" in text, text)
        text = reply("show mpls path 192.0.2.3 table lsp4, master4")
        check("path without labels in table master4" in text and "lsp4: no route" in text, text)
        a.reconfigure(of_a + path)

    for n in (a, p, b):
        n.stop()
        check(not refused(n), f"{n.name}: {refused(n)}")
    return f"{COUNT} packets each as plain IP and with a label, with and without a path"
