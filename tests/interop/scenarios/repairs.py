"""Versioned differences. Each implementation must satisfy its own expectations."""

from netlab import check
from scenarios._bgp_messages import Message, ORIGIN
from scenarios.bgp_update import Speaker


def test_failed_recursion(lab, impl):
    """A usable path wins over a failed recursive lookup here, even after reload."""
    hot, cold = lab.node("hot"), lab.node("cold")
    for n in (hot, cold):
        n.ip("link", "add", "eth0", "type", "dummy")
        n.ip("addr", "add", "10.9.0.1/24", "dev", "eth0")
        n.ip("link", "set", "eth0", "up")
    config = """
router id 10.0.0.1;
protocol device {}
ipv4 table underlay;
protocol static preferred { ipv4 { preference 170; }; igp table underlay;
    route 198.51.100.0/24 recursive 192.0.2.1; }
protocol static fallback { ipv4 { preference 100; }; route 198.51.100.0/24 via 10.9.0.4; }
"""
    support = "protocol static support { ipv4 { table underlay; }; route 192.0.2.0/24 via 10.9.0.2; }"

    def expect(node, best):
        def selected():
            rows = node.routes("table master4 primary").get("198.51.100.0/24", [])
            return rows and best in rows[0] and "*" in rows[0]

        lab.wait(selected, 10, f"{node.name} to select {best}")

    hot.start(impl, config + support)
    expect(hot, "unicast [preferred ")
    check(hot.reconfigure(config)[-1][0] in (3, 4), "reload rejected")
    cold.start(impl, config)
    for n in (hot, cold):
        expect(n, "unreachable [preferred " if impl == "ref" else "unicast [fallback ")


def test_as_zero(lab, impl):
    """A replacement with AS 0 withdraws the old path here. BIRD 2.20.1 accepts it."""
    router, peer = lab.node("router"), lab.node("peer")
    lab.link(router, peer, ("10.0.0.1/24", "10.0.0.2/24"))
    router.start(impl, """
router id 10.0.0.1;
protocol device {}
protocol bgp feed {
    local 10.0.0.1 as 65000;
    neighbor 10.0.0.2 as 65001;
    passive;
    ipv4 { import all; export none; };
}
""")
    speaker = Speaker(peer)
    speaker.do("open", "feed", "10.0.0.2", "10.0.0.1", 65001, ["1/1"], [])
    lab.wait_up(router, "feed", "Established")

    def replace(path, nets, expected):
        attrs = [ORIGIN, (0x40, 2, path), (0x40, 3, "0a000002")]
        error = speaker.do("send", "feed", [Message(attrs=attrs, nets=nets).hex()])
        check(error is None, error)
        routes = router.routes("protocol feed all")
        check("192.0.2.0/24" in routes, "control prefix disappeared")
        paths = [s.strip() for s in routes.get("198.51.100.0/24", []) if "BGP.as_path:" in s]
        check(paths == ([f"BGP.as_path: {expected}"] if expected else []), routes)
        check(("198.51.100.0/24" in routes) == bool(expected), routes)

    replace("02010000fde9", "18c0000218c63364", "65001")
    replace("02020000fde900000000", "18c63364", "65001 0" if impl == "ref" else None)
    replace("02010000fde9", "18c63364", "65001")
