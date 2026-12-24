"""Protocol direct: options, templates, reconfiguration."""

import re

from netlab import check

BASE = """
router id 1.1.1.1;
protocol device { scan time 1; }
template direct td { ipv4; ipv6; OPTIONS }
protocol direct d1 from td { MORE }
"""


def config(options="", more=""):
    return BASE.replace("OPTIONS", options).replace("MORE", more)


def nets(node, args="protocol d1"):
    """Networks with the interfaces of their routes."""
    out = {}
    for net, lines in node.routes(args).items():
        out[net] = sorted(m[1] for l in lines if (m := re.match(r"\tdev (\S+)", l)))
    return out


def setup(n):
    for i, link in enumerate(("eth0", "eth1")):
        n.ip("link", "add", link, "type", "veth", "peer", "name", f"peer{i}")
        n.ip("link", "set", f"peer{i}", "up")
        n.ip("link", "set", link, "up")
    n.ip("addr", "add", "10.0.0.1/24", "dev", "eth0")
    n.ip("addr", "add", "10.0.0.2/24", "dev", "eth0")  # secondary
    n.ip("addr", "add", "10.0.1.1/24", "dev", "eth1")
    n.ip("addr", "add", "2001:db8::1/64", "dev", "eth0", "nodad")


PREFIXES = {"10.0.0.0/24": ["eth0"], "10.0.1.0/24": ["eth1"], "2001:db8::/64": ["eth0"]}


def test_options(lab, a, b):
    """The same routes from both implementations for various options."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    configs = [
        config(),
        config('interface "eth1";'),
        config('interface -"eth1", "eth*";'),
        config('interface 10.0.1.0/24;'),
        config('interface "eth0";', 'interface "eth1";'),
        config("host yes;"),
        config("host yes; prefix no;"),
        config("prefix no;", "host yes; prefix yes;"),
        config("check link yes;"),
    ]
    results = []
    for n, impl in ((n1, a), (n2, b)):
        setup(n)
        n.ip("link", "set", "peer1", "down")
        out = []
        for c in configs:
            n.start(impl, c)
            lab.wait(lambda: n.proto_state("d1")[0] == "up", 10, "start")
            out.append((nets(n), n.show("show route protocol d1 all").count("Type: device univ")))
            n.stop()
        results.append(out)
    for c, x, y in zip(configs, *results):
        check(x == y, f"different routes for\n{c}\n{a}: {x}\n{b}: {y}")
    check(results[0][0][0] == PREFIXES, f"unexpected routes {results[0][0]}")
    check(results[0][5][0].keys() >= {"10.0.0.2/32", "2001:db8::1/128"}, f"host routes are missing: {results[0][5]}")
    check("10.0.1.0/24" not in results[0][8][0], "route of an interface without link")


def test_changes(lab, a, b):
    """Routes follow addresses and interfaces."""
    n = lab.node("n1")
    setup(n)
    n.start(a, config())
    lab.wait(lambda: nets(n) == PREFIXES, 10, "routes")
    n.ip("addr", "add", "10.0.2.1/24", "dev", "eth1")
    lab.wait(lambda: nets(n).get("10.0.2.0/24") == ["eth1"], 10, "route of a new address")
    n.ip("addr", "del", "10.0.2.1/24", "dev", "eth1")
    lab.wait(lambda: nets(n) == PREFIXES, 10, "removal of the route")
    n.ip("link", "set", "eth1", "down")
    lab.wait(lambda: "10.0.1.0/24" not in nets(n), 10, "removal of routes of an interface")
    n.ip("link", "set", "eth1", "up")
    lab.wait(lambda: nets(n) == PREFIXES, 10, "return of the routes")
    # A change of link state only
    n.reconfigure(config("check link yes;"))
    lab.wait(lambda: nets(n) == PREFIXES, 10, "routes with check link")
    n.ip("link", "set", "peer1", "down")
    lab.wait(lambda: "10.0.1.0/24" not in nets(n), 10, "removal of a route without link")
    n.ip("link", "set", "peer1", "up")
    lab.wait(lambda: nets(n) == PREFIXES, 10, "return of the route with the link")


def test_defects(lab, a, b):
    """Behaviour which is wrong in the original, see DIFFERENCES.md."""
    n = lab.node("n1")
    setup(n)
    n.start(a, config())
    lab.wait(lambda: nets(n) == PREFIXES, 10, "routes")

    # Changes of options are applied without a restart.
    since = n.show("show protocols d1").splitlines()[-1]
    n.reconfigure(config("host yes;"))
    hosts = {"10.0.0.1/32", "10.0.0.2/32", "10.0.1.1/32", "2001:db8::1/128"}
    lab.wait(lambda: set(nets(n)) == hosts | set(PREFIXES), 10, "host routes")
    n.reconfigure(config("host yes; prefix no;"))
    lab.wait(lambda: set(nets(n)) == hosts, 10, "removal of prefix routes")
    n.reconfigure(config())
    lab.wait(lambda: nets(n) == PREFIXES, 10, "original routes")
    check(n.show("show protocols d1").splitlines()[-1] == since, "the protocol was restarted")

    # The route of a network stays with its last address.
    n.ip("addr", "add", "2001:db8::2/64", "dev", "eth0", "nodad")
    lab.wait(lambda: "2001:db8::2/64" in n.show("show interfaces"), 10, "the second address")
    n.ip("addr", "del", "2001:db8::1/64", "dev", "eth0")
    lab.wait(lambda: "2001:db8::1/64" not in n.show("show interfaces"), 10, "removal of the first address")
    check(nets(n) == PREFIXES, f"the route was withdrawn: {nets(n)}")
    n.ip("addr", "del", "2001:db8::2/64", "dev", "eth0")
    lab.wait(lambda: "2001:db8::/64" not in nets(n), 10, "removal of the route")
    n.stop()

    # Host routes in a SADR table
    n.ip("addr", "add", "2001:db8::1/64", "dev", "eth0", "nodad")
    n.start(a, "router id 1.1.1.1; ipv6 sadr table s6; protocol device {}\nprotocol direct d1 { ipv6 sadr { table s6; }; host; }")
    want = {"2001:db8::/64 from ::/0", "2001:db8::1/128 from ::/0"}
    lab.wait(lambda: set(nets(n, "table s6")) == want, 10, "SADR routes")


test_defects.new_only = True
