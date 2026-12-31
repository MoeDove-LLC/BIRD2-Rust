"""Babel: features beyond the basic exchange of routes, and packets of a
hand-made neighbor."""

import ipaddress
import random
import re
import signal
import struct
import time

from netlab import check

from ._raw import Udp, lan, link_local, no_generated_address, wait_ready
from .rip import has, lacks, pair, vrf_pair

BASE = """
log stderr all;
router id {i}.{i}.{i}.{i};
debug protocols all;
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; {more4} }}
protocol static s6 {{ ipv6; route 2001:db8:{i}::/48 blackhole; {more6} }}
"""
BABEL = """
protocol babel bb {{ {opts}
  ipv4 {{ import all; export where source ~ [RTS_STATIC, RTS_BABEL]; }};
  ipv6 {{ import all; export where source ~ [RTS_STATIC, RTS_BABEL]; }};
  interface "{ifs}" {{ {iface} }};
}}
"""
FAST = "hello interval 300 ms; update interval 2 s;"


def config(i, more4="", more6="", ifs="to-*", opts="", iface=FAST, extra=""):
    text = BASE.format(i=i, more4=more4, more6=more6)
    return text + BABEL.format(opts=opts, ifs=ifs, iface=iface) + extra


def exchanged(n1, n2):
    """Both have routes of the other one."""
    return (
        has(n1, "10.2.0.0/16", "via") and has(n2, "10.1.0.0/16", "via")
        and has(n1, "2001:db8:2::/48", "via") and has(n2, "2001:db8:1::/48", "via")
    )  # fmt: skip


def is_lost(node, net):
    """The route is not there, or it is unreachable for a while."""
    return lacks(node, net) or has(node, net, "unreachable")


def column(node, command, key, index):
    """Item of a table shown by a command, on the line with a text."""
    line = next((x for x in node.show(command).splitlines() if key in x), "")
    words = line.split()
    return words[index] if len(words) > abs(index) or index < 0 and words else None


# Two daemons


def test_algorithms(lab, a, b):
    """All algorithms, one after another by reconfiguration of keys."""
    algorithms = [
        "hmac sha1", "hmac sha256", "hmac sha384", "hmac sha512",
        "blake2s128", "blake2s256", "blake2b256", "blake2b512",
    ]  # fmt: skip

    def conf(i, k):
        key = "0123456789abcdef" * (1 if "blake" in algorithms[k] or k % 2 else 9)
        auth = f'authentication mac; password "{key}" {{ algorithm {algorithms[k]}; }};'
        return config(i, more4=f"route 10.{i}.{k}.0/24 blackhole;", iface=FAST + auth)

    n1, n2 = pair(lab, a, b, conf(1, 0), conf(2, 0))
    for k, alg in enumerate(algorithms):
        if k:
            n1.reconfigure(conf(1, k))
            n2.reconfigure(conf(2, k))
        lab.wait(lambda: has(n1, f"10.2.{k}.0/24") and has(n2, f"10.1.{k}.0/24"), 15, f"routes with {alg}")
    check(" Yes " in n1.show("show babel neighbors"), n1.show("show babel neighbors"))


def test_authentication(lab, a, b):
    """Wrong keys, missing keys, the permissive mode."""
    def auth(key, mode="mac"):
        return FAST + f'authentication {mode}; password "{key}";'

    n1, n2 = pair(lab, a, b, config(1, iface=auth("abcd")), config(2, iface=auth("dcba")))
    for n, addr in ((n1, link_local(n2, "to-n1")), (n2, link_local(n1, "to-n2"))):
        lab.wait(lambda: f"Authentication failed for {addr} on to-" in n.log() and "no matching key" in n.log(), 10, "a message")
    check(not has(n1, "10.2.0.0/16") and not has(n2, "10.1.0.0/16"), "routes with a wrong key")
    n1.reconfigure(config(1))
    lab.wait(lambda: "no MAC signature" in n2.log(), 10, "a message about a missing signature")
    check(not has(n2, "10.1.0.0/16"), "routes without a signature")
    # Authentication can be introduced step by step.
    n2.reconfigure(config(2, iface=auth("abcd", "mac permissive")))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes in the permissive mode")
    check(column(n2, "show babel interfaces", "to-n1", 2) == "Perm", n2.show("show babel interfaces"))
    n1.reconfigure(config(1, iface=auth("abcd")))
    lab.wait(lambda: " Yes " in n2.show("show babel neighbors"), 10, "an authenticated neighbor")
    n2.reconfigure(config(2, iface=auth("abcd")))
    # Hellos lost before the next challenge is answered may break the link for a while.
    time.sleep(2)
    lab.wait(lambda: exchanged(n1, n2), 15, "routes with authentication on both sides")
    check(all(" Yes " in n.show("show babel neighbors") for n in (n1, n2)), "authenticated neighbors")


def test_key_rollover(lab, a, b):
    """Keys with limited validity: the second one replaces the first one without
    any loss."""
    def at(t):
        return time.strftime('"%Y-%m-%d %H:%M:%S"', time.localtime(t))

    now = time.time()
    keys = f"""authentication mac; passwords {{
      password "first" {{ id 1; generate to {at(now + 5)}; accept to {at(now + 60)}; }};
      password "second" {{ id 2; algorithm hmac sha512; generate from {at(now + 5)}; accept from {at(now - 60)}; }};
    }};"""
    n1, n2 = pair(lab, a, b, config(1, iface=FAST + keys), config(2, iface=FAST + keys))
    lab.wait(lambda: exchanged(n1, n2), 10, "routes")
    while time.time() < now + 9:
        check(exchanged(n1, n2), "lost routes")
        time.sleep(0.3)
    # Packets in flight could be signed by a key which has just expired.
    check("no matching key" not in n1.log() + n2.log(), "messages about authentication")


def test_restart_auth(lab, a, b):
    """A restarted router has a new index of packets and has to answer a challenge."""
    iface = 'hello interval 1 s; authentication mac; password "abcd";'
    n1, n2 = pair(lab, a, b, config(1, iface=iface, opts="randomize router id;"), config(2, iface=iface))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes")
    n1.stop(signal.SIGKILL)
    n1.start(a, config(1, more4="route 10.1.1.0/24 blackhole;", iface=iface, opts="randomize router id;"))
    lab.wait(lambda: has(n2, "10.1.1.0/24", "via") and exchanged(n1, n2), 10, "routes after a restart")
    check("Sending challenge request to" in n2.log() and "Sending challenge reply to" in n1.log(), "challenges")


def test_metrics(lab, a, b):
    """Costs of links are added, attributes can be used in filters."""
    more = "".join(f"route 10.1.{k}.0/24 blackhole;" for k in range(1, 4))
    export = """filter {
      if net = 10.1.1.0/24 then babel_metric = 1000;
      if net = 10.1.2.0/24 then babel_metric = 65535;
      if net = 10.1.3.0/24 then babel_metric = 70000;
      accept;
    }"""
    conf1 = config(1, more, iface=FAST + "rxcost 200;").replace("export where source ~ [RTS_STATIC, RTS_BABEL]", "export " + export, 1)
    imported = 'filter { if babel_metric > 500 then preference = 50; accept; }'
    n1, n2 = pair(lab, a, b, conf1, config(2, iface=FAST).replace("import all", "import " + imported))
    # The cost is determined by the receiver of packets, so by the other side.
    lab.wait(lambda: has(n2, "10.1.0.0/16", "metric: 200", "(130/200) [00:00:00:00:01:01:01:01]", "router_id: 00:00:00:00:01:01:01:01"), 15, "a metric")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 96", "(130/96)"), 15, "a metric of the other direction")
    lab.wait(lambda: has(n2, "10.1.1.0/24", "metric: 1200", "(50/1200)"), 15, "a metric from a filter")
    check(lacks(n2, "10.1.2.0/24") and lacks(n2, "10.1.3.0/24"), "unreachable routes")
    check("bb: Invalid babel_metric value 70000 for route 10.1.3.0/24" in n1.log(), "a message")
    n1.reconfigure(config(1, more, iface=FAST + "rxcost 300;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "metric: 300"), 15, "a new cost")


def test_wireless(lab, a, b):
    """The quality of a link is estimated from hellos (ETX)."""
    n1, n2 = pair(lab, a, b, config(1, iface=FAST + "type wireless;"), config(2, iface=FAST + "type wireless; rxcost 100;"))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 256") and has(n2, "10.1.0.0/16", "metric: 256") or has(n1, "10.2.0.0/16", "metric: 100"), 15, "routes")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 100") and has(n2, "10.1.0.0/16", "metric: 256"), 15, "nominal costs")
    # Half of hellos is missing when they come in twice as long intervals.
    lab.wait(lambda: column(n1, "show babel neighbors", "to-n2", 4) == "16", 10, "the whole history")


def test_rtt(lab, a, b):
    """The round trip time increases costs of tunnels."""
    tunnel = FAST + "type tunnel; rtt min 1 us; rtt max 2 us; rtt cost 1000; rtt decay 128;"
    n1, n2 = pair(lab, a, b, config(1, iface=tunnel), config(2, iface=FAST))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 1096") and has(n2, "10.1.0.0/16", "metric: 96"), 15, "routes")
    check(re.search(r"Added RTT cost 1000 to nbr fe80::\S+ on to-n2 with srtt \d+\.\d{3} ms", n1.log()), "a message")
    n2.reconfigure(config(2, iface=FAST + "send timestamps off;"))
    n1.reconfigure(config(1, iface=FAST))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 96"), 15, "a route without the additional cost")


def test_next_hops(lab, a, b):
    """IPv4 routes on links with and without IPv4 addresses."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2)
    n1.start(a, config(1, extra="protocol kernel { ipv4 { export all; }; }"))
    n2.start(b, config(2))
    ll1, ll2 = link_local(n1, "to-n2"), link_local(n2, "to-n1")
    lab.wait(lambda: has(n1, "10.2.0.0/16", f"via {ll2} on to-n2") and has(n2, "10.1.0.0/16", f"via {ll1} on to-n1"), 15, "IPv6 next hops")
    lab.wait(lambda: f"10.2.0.0/16 via inet6 {ll2} dev to-n2" in n1.kernel_routes(), 10, "the route in the kernel")
    # A new address is used at once.
    n1.ip("addr", "add", "192.0.2.1/24", "dev", "to-n2")
    lab.wait(lambda: has(n2, "10.1.0.0/16", "via 192.0.2.1 on to-n1"), 10, "an IPv4 next hop")
    # It is not in the network of the other side.
    check(has(n2, "10.1.0.0/16", "onlink"), str(n2.routes("10.1.0.0/16")))
    n1.reconfigure(config(1, iface=FAST + "next hop prefer ipv6; next hop ipv6 fe80::77;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "via fe80::77 on to-n1") and has(n2, "2001:db8:1::/48", "via fe80::77"), 10, "the configured IPv6 next hop")
    n1.reconfigure(config(1, iface=FAST + "next hop ipv4 192.0.2.77;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "via 192.0.2.77 on to-n1"), 10, "the configured IPv4 next hop")
    n1.reconfigure(config(1, iface=FAST + "extended next hop off;"))
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16"), 15, "refusal of an IPv6 next hop")
    n1.ip("addr", "del", "192.0.2.1/24", "dev", "to-n2")
    lab.wait(lambda: "Missing IPv4 next hop address for to-n2" in n1.log(), 5, "a message")
    lab.wait(lambda: is_lost(n2, "10.1.0.0/16"), 25, "expiration of the route")
    check(has(n1, "2001:db8:2::/48") and has(n2, "2001:db8:1::/48"), "IPv6 routes")


SADR = """
ipv6 sadr table specific;
protocol static ss {{ ipv6 sadr {{ table specific; }}; route 2001:db8:{i}::/48 from 2001:db8:f::/64 blackhole; route 2001:db8:7{i}::/48 from ::/0 blackhole; }}
protocol babel bs {{
  ipv6 sadr {{ table specific; export where source ~ [RTS_STATIC, RTS_BABEL]; }};
  interface "to-*" {{ hello interval 300 ms; update interval 1 s; }};
}}
"""


def test_source_specific(lab, a, b):
    """Source-specific routes, also with a router which does not know them."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("2001:db8:f0::1/64", "2001:db8:f0::2/64"))
    base = "router id {i}.{i}.{i}.{i}; debug protocols all; protocol device {{ scan time 1; }}"
    n1.start(a, base.format(i=1) + SADR.format(i=1))
    n2.start(b, base.format(i=2) + SADR.format(i=2))

    def routes(n):
        return set(n.routes("table specific where source = RTS_BABEL"))

    lab.wait(lambda: routes(n1) == {"2001:db8:2::/48 from 2001:db8:f::/64", "2001:db8:72::/48 from ::/0"}, 15, "routes")
    lab.wait(lambda: routes(n2) == {"2001:db8:1::/48 from 2001:db8:f::/64", "2001:db8:71::/48 from ::/0"}, 15, "routes")
    n2.reconfigure(config(2))
    lab.wait(lambda: has(n2, "2001:db8:71::/48", "via"), 15, "the route for all sources")
    check(lacks(n2, "2001:db8:1::/48"), "a source-specific route in a plain table")
    lab.wait(lambda: "2001:db8:2::/48 from ::/0" in routes(n1), 15, "a plain route")


def test_reconfigure(lab, a, b):
    """Changes of options with and without a restart of the interface."""
    n1, n2 = pair(lab, a, b, config(1), config(2))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes")
    n1.reconfigure(config(1, iface="hello interval 200 ms; update interval 1 s; limit 5; check link off; tx length 1000; rx buffer 2000;"))
    time.sleep(1)
    check("Reconfiguring interface to-n2" in n1.log() and "Restarting" not in n1.log(), "a restart")
    check(exchanged(n1, n2), "lost routes")
    other = FAST + "port 7000; tx class 0x20; tx priority 5;"
    n1.reconfigure(config(1, iface=other))
    n2.reconfigure(config(2, iface=other))
    lab.wait(lambda: "bb: Restarting interface to-n2" in n1.log(), 5, "a restart of the interface")
    lab.wait(lambda: exchanged(n1, n2), 15, "routes with another port")
    n1.reconfigure(config(1, ifs="none"))
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16") and is_lost(n1, "2001:db8:2::/48"), 5, "removal of the interface")
    n1.reconfigure(config(1, iface=other))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes after the return")


def test_link(lab, a, b):
    """Loss of a carrier removes routes at once, unless it is not to be checked."""
    # A missing hello would be noticed later.
    slow = "hello interval 6 s; update interval 20 s;"
    n1, n2 = pair(lab, a, b, config(1, iface=slow), config(2, iface=slow + "check link off;"))
    lab.wait(lambda: exchanged(n1, n2), 25, "routes")
    n2.ip("link", "set", "to-n1", "down")
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16") and is_lost(n1, "2001:db8:2::/48"), 5, "removal of routes")
    check(column(n1, "show babel interfaces", "to-n2", 1) == "Down", n1.show("show babel interfaces"))
    n2.ip("addr", "add", "2001:db8:f0::2/64", "dev", "to-n1", check=False)
    n2.ip("link", "set", "to-n1", "up")
    lab.wait(lambda: exchanged(n1, n2), 25, "return of routes")
    n1.ip("link", "set", "to-n2", "down")
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16"), 5, "removal of routes")
    check(has(n2, "10.1.0.0/16", "via"), "the route without a check of link")


def test_vrf(lab, a, b):
    """An instance in a VRF uses only its interfaces."""
    red = """ipv4 table red4;
      protocol babel red { vrf "red"; ipv4 { table red4; export none; }; interface "*" { hello interval 300 ms; }; }"""
    n1, n2 = vrf_pair(lab, a, b, config(1, opts="vrf default;", extra=red), config(2))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via 192.0.2.2 on to-n2") and has(n2, "10.1.0.0/16", "on to-n1"), 15, "routes of the main table")
    lab.wait(lambda: "via 192.0.2.6 on to-n2-1" in str(n1.routes("table red4 all")), 15, "routes of the VRF")
    check("to-n2-1" not in n1.show("show babel interfaces bb"), "an interface of the VRF")
    check("to-n2-1" in n1.show("show babel interfaces red") and "to-n2 " not in n1.show("show babel interfaces red"), n1.show("show babel interfaces red"))


def test_dead_neighbor(lab, a, b):
    """Routes of a killed router are lost when hellos do not come. Those of a
    stopped one are lost at once."""
    n1, n2 = pair(lab, a, b, config(1), config(2))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes")
    n2.stop(signal.SIGKILL)
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16") and is_lost(n1, "2001:db8:2::/48"), 10, "loss of routes")
    lab.wait(lambda: "to-n2" not in n1.show("show babel neighbors"), 10, "loss of the neighbor")
    lab.wait(lambda: lacks(n1, "10.2.0.0/16"), 20, "removal of unreachable routes")
    slow = "hello interval 20 s; update interval 20 s;"
    n1.reconfigure(config(1, iface=slow))
    n2.start(b, config(2, iface=slow, opts="randomize router id;"))
    lab.wait(lambda: exchanged(n1, n2), 25, "routes")
    n2.stop()
    lab.wait(lambda: is_lost(n1, "10.2.0.0/16") and is_lost(n1, "2001:db8:2::/48"), 5, "farewell")


def test_triggered(lab, a, b):
    """New and lost routes are announced long before the next regular update."""
    slow = "hello interval 1 s; update interval 100 s;"
    n1, n2 = pair(lab, a, b, config(1, iface=slow), config(2, iface=slow))
    lab.wait(lambda: exchanged(n1, n2), 15, "the first exchange")
    n1.reconfigure(config(1, "route 10.1.1.0/24 blackhole;", "route 2001:db8:1:1::/64 blackhole;", iface=slow))
    lab.wait(lambda: has(n2, "10.1.1.0/24") and has(n2, "2001:db8:1:1::/64"), 5, "new routes")
    n1.reconfigure(config(1, iface=slow))
    lab.wait(lambda: is_lost(n2, "10.1.1.0/24") and is_lost(n2, "2001:db8:1:1::/64"), 5, "withdrawal")


def ring(lab, impls, conf):
    """Every two of the nodes are connected."""
    nodes = [lab.node(f"n{i + 1}") for i in range(len(impls))]
    for i, x in enumerate(nodes):
        for j, y in enumerate(nodes[:i]):
            lab.link(y, x, (f"192.0.2.{16 * i + 4 * j + 1}/30", f"192.0.2.{16 * i + 4 * j + 2}/30"))
    for i, (n, impl) in enumerate(zip(nodes, impls), 1):
        n.start(impl, conf(i))
    return nodes


def test_alternative_paths(lab, a, b):
    """Other ways are found when a link is lost, also when they need a new
    sequence number of the source; and the best one is used again later."""
    def conf(i):
        # The direct link from n1 to n3 is much better than the way through n2.
        costs = 'interface "to-n2" { hello interval 300 ms; update interval 2 s; rxcost 500; };'
        return config(i, opts=costs)

    n1, n2, n3 = ring(lab, (a, b, a), conf)

    def through(n, net, iface):
        return has(n, net, f"on {iface}")

    lab.wait(lambda: through(n1, "10.3.0.0/16", "to-n3") and through(n3, "10.1.0.0/16", "to-n1") and through(n1, "10.2.0.0/16", "to-n2"), 15, "direct routes")
    n1.ip("link", "set", "to-n3", "down")
    lab.wait(lambda: through(n1, "10.3.0.0/16", "to-n2") and through(n3, "10.1.0.0/16", "to-n2"), 15, "the other way")
    lab.wait(lambda: through(n1, "2001:db8:3::/48", "to-n2") and through(n3, "2001:db8:1::/48", "to-n2"), 15, "the other way of IPv6")
    n1.ip("link", "set", "to-n3", "up")
    n1.ip("addr", "add", "192.0.2.33/30", "dev", "to-n3", check=False)
    lab.wait(lambda: through(n1, "10.3.0.0/16", "to-n3") and through(n3, "10.1.0.0/16", "to-n1"), 20, "the direct way again")


def distances(source, costs):
    """The shortest ways of routers to a source, computed by the test. Costs of links are
    in the direction from the first router to the second one."""
    best = {source: 0}
    for _ in range(len(costs)):
        for (x, y), cost in costs.items():
            if y in best and best[y] + cost < best.get(x, 65535):
                best[x] = best[y] + cost
    return best


def test_random_network(lab, a, b):
    """Everybody finds the shortest ways in a mixed network, also after changes of costs and
    failures of links."""
    r = random.Random(7)
    count = 5
    nodes = [lab.node(f"n{i}") for i in range(1, count + 1)]
    links = {(r.randrange(i), i) for i in range(1, count)} | {tuple(sorted(r.sample(range(count), 2))) for _ in range(4)}
    cost = {}
    for k, (i, j) in enumerate(sorted(links)):
        lab.link(nodes[i], nodes[j], (f"192.0.2.{4 * k + 1}/30", f"192.0.2.{4 * k + 2}/30"))
        cost[i, j], cost[j, i] = r.choices((1, 10, 96, 300, 1000), k=2)
    is_down = set()

    def conf(i):
        """The cost of packets is told by their receiver."""
        ifaces = "".join(f'interface "to-n{j + 1}" {{ {FAST} rxcost {cost[j, i]}; }}; ' for j in range(count) if (j, i) in cost)
        return config(i + 1, ifs="none", opts=ifaces)

    def metrics(n):
        text = n.show("show route table master4 where source = RTS_BABEL") + n.show("show route table master6 where source = RTS_BABEL")
        found = {}
        for net, dest in re.findall(r"^(\S+/\d+) +(.*)", text, re.M):
            if "unreachable" not in dest:
                found[net] = int(re.search(r"\(\d+/(\d+)\)", dest)[1])
        return found

    def is_right():
        working = {k: c for k, c in cost.items() if tuple(sorted(k)) not in is_down}
        ways = [distances(i, working) for i in range(count)]
        for x, n in enumerate(nodes):
            expected = {f(i + 1): ways[i][x] for i in range(count) for f in ("10.{}.0.0/16".format, "2001:db8:{}::/48".format) if i != x and x in ways[i]}
            if metrics(n) != expected:
                return False
        return True

    for i, n in enumerate(nodes):
        n.start((a, b)[i % 2], conf(i))
    lab.wait(is_right, 40, "the shortest ways")
    for _ in range(8):
        i, j = r.choice(sorted(links))
        if (i, j) in is_down or r.random() < 0.4:
            is_down ^= {(i, j)}
            nodes[i].ip("link", "set", f"to-n{j + 1}", "down" if (i, j) in is_down else "up")
            nodes[i].ip("addr", "replace", f"192.0.2.{4 * sorted(links).index((i, j)) + 1}/30", "dev", f"to-n{j + 1}", check=False)
        else:
            cost[i, j] = r.choice((1, 10, 96, 300, 1000))
            nodes[j].reconfigure(conf(j))
        time.sleep(r.choice((0, 0.5, 3)))
        if r.random() < 0.5:
            lab.wait(is_right, 60, f"the shortest ways without {is_down}, costs {cost}")
    lab.wait(is_right, 60, f"the shortest ways without {is_down}, costs {cost}")


def test_lan(lab, a, b):
    """Three routers on one link."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    lan(lab, nodes, [(f"192.0.2.{i}/24", f"fe80::{i}/64") for i in (1, 2, 3)])
    for i, (n, impl) in enumerate(zip(nodes, (a, b, a)), 1):
        n.start(impl, config(i, ifs="eth-lan"))

    def is_direct(i, j):
        return has(nodes[i - 1], f"10.{j}.0.0/16", f"via 192.0.2.{j} on eth-lan", f"from fe80::{j}", "metric: 96") and has(
            nodes[i - 1], f"2001:db8:{j}::/48", f"via fe80::{j} on eth-lan"
        )

    lab.wait(lambda: all(is_direct(i, j) for i in (1, 2, 3) for j in (1, 2, 3) if i != j), 15, "direct routes")
    nodes[2].stop()
    lab.wait(lambda: all(lacks(n, "10.3.0.0/16") for n in nodes[:2]), 25, "removal of routes of the third one")
    check(is_direct(1, 2) and is_direct(2, 1), "lost routes")


def test_many_routes(lab, a, b):
    """Tables which need many packets, their change and withdrawal. A neighbor sends all of
    them at once, and the original loses the last ones when there are more of them."""
    num = 5000 if a == b == "new" else 1500

    def conf(i):
        r4 = "".join(f"route 10.{100 + i}.{k // 256}.{k % 256}/32 blackhole;" for k in range(num))
        r6 = "".join(f"route 2001:db8:{i}:{k:x}::/64 blackhole;" for k in range(num))
        return config(i, r4, r6, iface="hello interval 1 s; update interval 4 s;")

    n1, n2 = pair(lab, a, b, conf(1), conf(2))

    def count(n, table):
        m = re.search(r"(\d+) of \d+ routes", "\n".join(t for _, t in n.cli(f"show route table {table} where dest != RTD_UNREACHABLE count")))
        return int(m[1])

    lab.wait(lambda: all(count(n, t) == 2 * num + 2 for n in (n1, n2) for t in ("master4", "master6")), 60, "all routes")
    n1.reconfigure(config(1, iface="hello interval 1 s; update interval 4 s;"))
    lab.wait(lambda: all(count(n2, t) == num + 2 for t in ("master4", "master6")), 60, "withdrawal")


def test_shows(lab, a, b):
    """Output of commands is the same except for times."""
    n1, n2 = pair(lab, a, b, config(1), config(1, opts="router id 2.2.2.2;"))
    commands = [f"show babel {w} {x}" for w in ("interfaces", "neighbors") for x in ("", "bb", 'bb "to-*"', '"to-*"', 'bb "none"', "s4", "none")]
    commands += [f"show babel {w} {x}" for w in ("entries", "routes") for x in ("", "bb", "s4")]
    commands += ["show babel", "show protocols all bb", "show route all where source = RTS_BABEL"]
    lab.wait(lambda: all(column(n, "show babel neighbors", "to-", 4) == "16" for n in (n1, n2)), 10, "the whole history")

    def view(n):
        out = []
        for c in commands:
            for code, t in n.cli(c):
                t = re.sub(r", expecting .*", "", t)
                t = re.sub(r"\d+\.\d{3}", "T", t).replace("to-n1", "IFACE").replace("to-n2", "IFACE")
                t = re.sub(r"192.0.2.[12]|fe80::\S+", "ADDR", t).replace("01:01:01:01", "ID").replace("02:02:02:02", "ID").replace("2.2.2.2", "ID")
                out.append((c, code, re.sub(r"[\d:]{8}(\.\d+)?", "T", re.sub(r" +", " ", t))))
        return [x for x in out if not re.search("import|export|Preference|Import|Export|Router ID: ", x[2])]

    def same():
        v1, v2 = view(n1), view(n2)
        diff = [x for x in v1 if x not in v2], [x for x in v2 if x not in v1]
        check(v1 == v2, str(diff))
        return True

    lab.wait(same, 10, "the same output")
    n1.reconfigure(config(1).replace("protocol babel bb", "protocol babel bb { disabled; ipv4; } protocol babel cc"))
    lab.wait(lambda: "bb: is not up" in n1.show("show babel interfaces bb"), 5, "a message about a disabled protocol")


# Other protocols during the phase when a lost route is unreachable


def test_unreachable_kernel(lab, a, b):
    """A lost route blocks packets which could use a less specific one for a
    while, then it disappears."""
    extra = """protocol kernel k4 { ipv4 { export where source != RTS_STATIC; }; }
      protocol kernel k6 { ipv6 { export where source != RTS_STATIC; }; }"""
    n1, n2 = pair(lab, a, b, config(1, extra=extra), config(2, more4="route 10.2.2.0/24 blackhole;", more6="route 2001:db8:2:2::/64 blackhole;"))
    n1.ip("route", "add", "10.2.0.0/15", "via", "192.0.2.2")

    def kernel():
        return n1.kernel_routes() + n1.ip("-6", "route", "show", "proto", "bird")

    lab.wait(lambda: "10.2.2.0/24 via 192.0.2.2" in kernel() and "2001:db8:2:2::/64 via" in kernel(), 15, "routes in the kernel")
    n2.reconfigure(config(2))
    lab.wait(lambda: "unreachable 10.2.2.0/24" in kernel() and "unreachable 2001:db8:2:2::/64" in kernel(), 5, "unreachable routes")
    check(has(n1, "10.2.2.0/24", "unreachable", "(1/-)") or has(n1, "10.2.2.0/24", "unreachable", "(1/65535)"), str(n1.routes("10.2.2.0/24 all")))
    # It is removed four update intervals later.
    lab.wait(lambda: "10.2.2.0/24" not in kernel() and "2001:db8:2:2::/64" not in kernel(), 20, "removal")
    check("10.2.0.0/16 via" in kernel(), "loss of another route")


CORE = {
    "bgp": """
protocol bgp up{i} {{ local 192.0.2.{x} as {i}; neighbor 192.0.2.{y} as {j}; hold time 9; connect delay time 1;
  ipv4 {{ import all; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; ipv6 {{ import all; next hop address 2001:db8:f0::{x}; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; }}""",
    "ospf": """
protocol ospf v2 up{i} {{ ipv4 {{ import all; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; area 0 {{ interface "to-*" {{ type ptp; hello 1; dead count 4; }}; }}; }}
protocol ospf v3 vp{i} {{ ipv6 {{ import all; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; area 0 {{ interface "to-*" {{ type ptp; hello 1; dead count 4; }}; }}; }}""",
    "rip": """
protocol rip up{i} {{ ipv4 {{ import all; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; interface "to-*" {{ update time 1; }}; }}
protocol rip ng vp{i} {{ ipv6 {{ import all; export where source ~ [RTS_BABEL, RTS_STATIC]; }}; interface "to-*" {{ update time 1; }}; }}""",
}


def redistribution(lab, a, b, kind):
    """Routes from Babel are exported to another protocol. When they are lost and
    return, all routers have the right ones; there is no endless loop. Babel is
    between n2 and n3, the other protocol between n1 and n2."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("192.0.2.1/30", "192.0.2.2/30"), ("2001:db8:f0::1/64", "2001:db8:f0::2/64"))
    lab.link(n2, n3, ("192.0.2.5/30", "192.0.2.6/30"), ("2001:db8:f1::1/64", "2001:db8:f1::2/64"), names=("ba-n3", "ba-n2"))
    more = "route 10.3.3.0/24 blackhole;", "route 2001:db8:3:3::/64 blackhole;"
    end = CORE[kind].format(i=1, j=2, x=1, y=2)
    n1.start(b, BASE.format(i=1, more4="", more6="") + end)
    n2.start(a, config(2, ifs="ba-*", extra=CORE[kind].format(i=2, j=1, x=2, y=1)))
    n3.start(b, config(3, *more, ifs="ba-*"))
    nets = "10.3.3.0/24", "2001:db8:3:3::/64"
    for _ in range(2):
        lab.wait(lambda: all(has(n1, x, "via") for x in nets), 40, "routes at the other side")
        n3.reconfigure(config(3, ifs="ba-*"))
        lab.wait(lambda: all(is_lost(n2, x) for x in nets), 10, "loss of routes")
        lab.wait(lambda: all(lacks(n, x) for x in nets for n in (n1, n2)), 40, "removal everywhere")
        check(has(n1, "10.3.0.0/16", "via") and has(n1, "2001:db8:3::/48", "via"), "loss of another route")
        n3.reconfigure(config(3, *more, ifs="ba-*"))
    lab.wait(lambda: all(has(n1, x, "via") for x in nets), 40, "return of routes")


def test_redistribution_bgp(lab, a, b):
    redistribution(lab, a, b, "bgp")


def test_redistribution_ospf(lab, a, b):
    redistribution(lab, a, b, "ospf")


def test_redistribution_rip(lab, a, b):
    redistribution(lab, a, b, "rip")


def test_damping(lab, a, b):
    """The loss and the return of a route count as one flap."""
    damping = "import damping { half life 1000; reuse 750; suppress 2500; max suppress time 4000; readvertise penalty 0; };"
    more = "route 10.2.2.0/24 blackhole;"
    n1, n2 = pair(lab, a, b, config(1).replace("import all;", "import all; " + damping, 1), config(2, more))
    for k in (1, 2, 3):
        lab.wait(lambda: has(n1, "10.2.2.0/24", "via"), 15, "the route")
        n2.reconfigure(config(2))
        # The unreachable phase is short here, as nobody has the route from us (RFC 8966 3.5.4).
        lab.wait(lambda: is_lost(n1, "10.2.2.0/24"), 5, "loss of the route")
        # The second time without its end, unless that was quicker.
        lab.wait(lambda: k == 2 or lacks(n1, "10.2.2.0/24"), 20, "the end")
        row = column(n1, "show damping bb", "10.2.2.0/24", 4)
        check(row == str(k), n1.show("show damping bb"))
        n2.reconfigure(config(2, more))
    lab.wait(lambda: "10.2.2.0/24" in n1.routes("damped"), 15, "a suppressed route")


# Hand-made packets

GROUP = "ff02::1:6"
PEER_ID = bytes.fromhex("0000000009090909")


def packet(*tlvs):
    body = b"".join(tlvs)
    return struct.pack("!BBH", 42, 2, len(body)) + body


def tlv(kind, data):
    return bytes([kind, len(data)]) + data


def hello(seqno, interval=400, flags=0):
    return tlv(4, struct.pack("!HHH", flags, seqno, interval))


def ihu(cost=96, interval=1200):
    return tlv(5, struct.pack("!BBHH", 0, 0, cost, interval))


def router_id(value=PEER_ID):
    return tlv(6, bytes(2) + value)


def next_hop(addr):
    a = ipaddress.ip_address(addr).packed
    return tlv(7, bytes([1 if len(a) == 4 else 2, 0]) + a)


def prefix(net):
    """Encoding, length and octets."""
    n = ipaddress.ip_network(net)
    return (1 if n.version == 4 else 2), n.prefixlen, n.network_address.packed[: (n.prefixlen + 7) // 8]


def update(net, metric, seqno=1, interval=1600, flags=0):
    ae, length, octets = prefix(net) if net else (0, 0, b"")
    return tlv(8, struct.pack("!BBBBHHH", ae, flags, length, 0, interval, seqno, metric) + octets)


def request(net):
    ae, length, octets = prefix(net) if net else (0, 0, b"")
    return tlv(9, bytes([ae, length]) + octets)


def parse(data):
    """TLVs of a packet in a readable form."""
    out, pos, last, rid, hop = [], 4, {}, None, None
    end = 4 + struct.unpack("!H", data[2:4])[0]
    while pos < end:
        kind, size = data[pos], data[pos + 1]
        d = data[pos + 2 : pos + 2 + size]
        pos += 2 + size
        if kind == 2:
            out.append(("ack request", struct.unpack("!HH", d[2:6])[0]))
        elif kind == 3:
            out.append(("ack", struct.unpack("!H", d[:2])[0]))
        elif kind == 4:
            out.append(("hello", *struct.unpack("!HH", d[2:6])))
        elif kind == 5:
            out.append(("ihu", *struct.unpack("!HH", d[2:6])))
        elif kind == 6:
            rid = d[2:10].hex()
        elif kind == 7:
            hop = d[2:].hex()
        elif kind == 8:
            ae, flags, length, omitted, interval, seqno, metric = struct.unpack("!BBBBHHH", d[:10])
            octets = last.get(ae, b"")[:omitted] + d[10 : 10 + (length + 7) // 8 - omitted]
            if flags & 0x80:
                last[ae] = octets
            net = None
            if ae in (1, 2, 4):
                net = str(ipaddress.ip_network((octets.ljust(16 if ae == 2 else 4, b"\0"), length)))
            source = (rid, hop if ae != 2 else None) if metric < 65535 else ()
            out.append(("update", ae, net, interval, seqno, metric, *source))
        elif kind == 9:
            ae, length = d[0], d[1]
            net = str(ipaddress.ip_network((d[2:].ljust(16 if ae == 2 else 4, b"\0"), length))) if ae else None
            out.append(("request", net))
        elif kind == 10:
            ae, length, seqno, hops = struct.unpack("!BBHB", d[:5])
            net = str(ipaddress.ip_network((d[14:].ljust(16 if ae == 2 else 4, b"\0"), length)))
            out.append(("seqno request", net, seqno, hops, d[6:14].hex()))
        else:
            out.append((kind, d))
    return out


def common_part(data):
    """The packet up to a TLV which the original refuses, as it does not read what is behind it, or
    which has another meaning for it: a router ID of zeros or in an IPv4 prefix, or bits behind the
    length of a prefix."""
    pos, state = 4, {"hop": False, "id": False}
    end = 4 + struct.unpack("!H", data[2:4])[0]
    while pos < end <= len(data):
        size = 1 if data[pos] == 0 else 2 + int.from_bytes(data[pos + 1 : pos + 2])
        if pos + max(size, 2) > end and data[pos]:
            break
        if data[pos] and is_refused(data[pos], data[pos + 2 : pos + size], state):
            return packet(data[4:pos])
        pos += size
    return data


def is_refused(kind, d, state):
    """Does the original refuse a TLV? It updates the state of the packet."""
    least = {2: 6, 4: 6, 5: 6, 6: 10, 7: 2, 8: 10, 9: 2, 10: 14}.get(kind, 0)
    if not least:
        return False
    if len(d) < least:
        return True
    bad_ids = bytes(8), b"\xff" * 8
    ae, size, rest = d[0], 0, d[least:]
    if kind == 6:
        state["id"] = True
        return d[2:10] in bad_ids
    if kind in (5, 7):
        size = {0: 0, 1: 4, 2: 16, 3: 8}.get(ae)
        if ae == 4 or size and size > len(rest) or kind == 7 and ae == 0:
            return True
        if kind == 7 and ae == 1:
            state["hop"] = any(rest[:4])
        if kind == 7 or size is None:
            return False
    if kind in (8, 9, 10):
        flags, plen, omitted = (d[1], d[2], d[3]) if kind == 8 else (0, d[1], 0)
        is_finite, longest = kind == 8 and d[8:10] != b"\xff\xff", {0: 0, 1: 32, 2: 128, 4: 32}.get(ae)
        if kind == 10 and (d[4] == 0 or ae == 0 or d[6:14] in bad_ids) or flags & 0x40 and ae != 2:
            return True
        size = (plen + 7) // 8 - omitted
        if longest is None and not (kind == 8 and not 0 <= size <= len(rest)):
            return kind > 8 and ae == 3
        if longest is None or plen > longest or not 0 <= size <= len(rest) or omitted and ae not in state:
            return True
        octets = state.get(ae, b"")[:omitted] + rest[:size]
        if plen % 8 and octets[-1] & 0xFF >> plen % 8 or is_finite and (ae == 0 or ae == 1 and not state["hop"]):
            return True
        if flags & 0x80:
            state[ae] = octets.ljust(16, b"\0")
        if flags & 0x40:
            state["id"] = True
            if octets.ljust(16, b"\0")[8:] in bad_ids:
                return True
        if is_finite and not state["id"]:
            return True
    while size < len(rest):
        sub, value = rest[size], rest[size + 2 :][: int.from_bytes(rest[size + 1 : size + 2])]
        if sub and len(value) != int.from_bytes(rest[size + 1 : size + 2]) or sub and size + 2 > len(rest):
            return True
        if sub == 3 and len(value) < {4: 4, 5: 8}.get(kind, 256):
            return True
        if sub >= 128:
            is_source = sub == 128 and value and 1 <= value[0] <= 128 and len(value) > (value[0] + 7) // 8
            return sub == 128 and not (is_source and kind >= 8)
        size += 2 + len(value) if sub else 1
    return False


def alone(lab, impl, i=1, conf=None, **kw):
    """A daemon and a socket of its hand-made neighbor."""
    n, peer = lab.node(f"n{i}"), lab.node(f"p{i}")
    no_generated_address(n)
    no_generated_address(peer)
    lab.link(n, peer, ("192.0.2.1/24", "192.0.2.2/24"), ("fe80::1/64", "fe80::2/64"), names=("to-peer", "to-n"))
    wait_ready(lab, n, "to-peer")
    wait_ready(lab, peer, "to-n")
    u = Udp(peer, "to-n", 6696, GROUP)
    n.start(impl, conf or config(1, **kw))
    return n, u


def to_all_links(impl):
    """Option of an interface for scenarios where neighbors look at their own routes. Without it,
    we do not send them back, and the original always does."""
    return "split horizon no;" if impl == "new" else ""


def expect_tlv(u, cond, what, timeout=10):
    """Wait for a TLV and return it."""
    return u.expect(lambda d, _: next((t for t in parse(d) if cond(t)), None), what, timeout)


SLOW = "hello interval 60 s; update interval 60 s;"


def test_sent_packets(lab, a, b):
    """Both implementations send the same first packet and the same answers."""
    seen = []
    for i, impl in enumerate((a, b), 1):
        n, u = alone(lab, impl, i, iface=SLOW + "send timestamps off;" + to_all_links(impl), more4="route 10.1.1.0/24 blackhole; route 10.0.0.0/8 blackhole; route 0.0.0.0/0 blackhole;")
        u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
        u.drain()
        u.send(packet(hello(1), ihu()), GROUP)
        answers = [expect_tlv(u, lambda t: t[0] == "ihu", "IHU")]
        u.send(packet(router_id(), update("2001:db8:7:7::/64", 10), next_hop("192.0.2.2"), update("10.7.0.0/16", 20)), GROUP)
        lab.wait(lambda: has(n, "10.7.0.0/16", "metric: 116") and has(n, "2001:db8:7:7::/64", "metric: 106"), 5, "routes")

        def whole_table():
            """All updates in one packet, after a request."""
            u.drain()
            u.send(packet(request(None)), "fe80::1")
            return u.expect(lambda d, _: len(parse(d)) >= 7 and (len(d), sorted(map(str, parse(d)))), "the table", 70)

        # The original answers with the next hello, unless it has another reason.
        n.reconfigure(config(1, iface="hello interval 1 s; update interval 60 s; send timestamps off;" + to_all_links(impl), more4="route 10.1.1.0/24 blackhole; route 10.0.0.0/8 blackhole; route 0.0.0.0/0 blackhole;"))
        answers.append([t for t in whole_table()[1] if "hello" not in t and "ihu" not in t])
        u.send(packet(tlv(2, struct.pack("!HHH", 0, 77, 20))), GROUP)
        answers.append(expect_tlv(u, lambda t: t[0] == "ack", "an acknowledgement"))
        u.send(packet(request("2001:db8:55::/48")), GROUP)
        answers.append(expect_tlv(u, lambda t: t[0] == "update" and t[2] == "2001:db8:55::/48", "a retraction"))
        u.send(packet(tlv(10, struct.pack("!BBHBB", 1, 16, 2, 9, 0) + bytes.fromhex("0000000001010101") + bytes([10, 1]))), GROUP)
        answers.append(expect_tlv(u, lambda t: t[0] == "update" and t[2] == "10.1.0.0/16" and t[4] == 2, "an update with a new number"))
        u.send(packet(update("10.7.0.0/16", 65535)), GROUP)
        answers.append(expect_tlv(u, lambda t: t[0] == "seqno request", "a request for a new route"))
        answers.append(expect_tlv(u, lambda t: t[0] == "update" and t[2] == "10.7.0.0/16" and t[5] == 65535, "a retraction"))
        seen.append(answers)
    check(seen[0] == seen[1], "\n".join(f"{x}\n  {y}" for x, y in zip(*seen) if x != y))


def test_refused_packets(lab, a, b):
    """Both implementations log the same about damaged packets."""
    logs = []
    for i, impl in enumerate((a, b), 1):
        n, u = alone(lab, impl, i, iface=SLOW)
        u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
        lab.nodes[f"p{i}"].ip("addr", "add", "2001:db8:5::2/64", "dev", "to-n", "nodad")
        other = Udp(lab.nodes[f"p{i}"], "to-n", 6696, GROUP, bind_port=7000)

        def send(*packets, via=u):
            """The rate of messages is limited."""
            for p in packets:
                via.send(p, "fe80::1")
                time.sleep(1.05)

        send(packet(hello(1)), via=other)
        send(b"*", packet(hello(1))[:-1], b"\x2a\2\0\1", b"\x2a\1\0\0", b"\x2b\2\0\0")
        send(packet(b"\4\6\0\0"), packet(tlv(4, bytes(5))), packet(tlv(5, bytes(4))), packet(tlv(5, bytes([4, 0, 0, 1, 0, 1]))))
        send(packet(tlv(7, b"\0\0")), packet(tlv(7, b"\1\0\1")), packet(update("10.7.0.0/16", 10)), packet(router_id(), update("10.7.0.0/16", 10)))
        send(packet(tlv(8, bytes(9))), packet(tlv(8, struct.pack("!BBBBHHH", 1, 0, 33, 0, 100, 1, 65535) + bytes(5))))
        send(packet(tlv(8, struct.pack("!BBBBHHH", 1, 0, 16, 1, 100, 1, 65535) + bytes(1))), packet(tlv(8, struct.pack("!BBBBHHH", 0, 0, 0, 0, 100, 1, 5))))
        send(packet(tlv(9, b"\1\x18\0")), packet(tlv(10, bytes(13))), packet(tlv(10, bytes([1, 0, 0, 1, 0]) + bytes(9))), packet(tlv(2, bytes(4))))
        # An unknown mandatory sub-TLV, an incomplete one, and at last a good packet.
        send(packet(tlv(4, struct.pack("!HHH", 0, 9, 100) + b"\xff\0")), packet(tlv(4, struct.pack("!HHH", 0, 9, 100) + b"\3\4\0")))
        send(packet(hello(1), ihu(), router_id(), next_hop("192.0.2.2"), update("10.7.0.0/16", 10)))
        lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2", "metric: 106"), 5, "the last packet")
        text = n.log()
        # The original calculates some positions wrongly.
        text = re.sub(r"pos \d+ - framing", "framing", text)
        logs.append(re.findall(r"<(?:RMT|AUTH|WARN|ERR)> (.*)", text) + re.findall(r"Strange packet.*", text))
    check(logs[0] == logs[1], "\n".join(["different messages:"] + [f"{x}\n  {y}" for x, y in zip(logs[0], logs[1]) if x != y] + [str(logs)]))
    check(len(logs[0]) > 18, str(logs[0]))


def test_packet_length(lab, a, b):
    """Packets have at most the configured length, also with authentication."""
    for i, impl in enumerate((a, b), 1):
        more = "".join(f"route 2001:db8:{k:x}:{k * 7:x}::/64 blackhole;" for k in range(300))
        for mtu, auth in ((1500, ""), (900, ""), (700, 'authentication mac; password "a" { algorithm hmac sha512; }; password "b";')):
            k = f"{i}{mtu}"
            n, u = alone(lab, impl, k, more6=more, iface=f"hello interval 1 s; update interval 3 s; send timestamps off; tx length {mtu}; {auth}")
            packets, seen, end = [], set(), time.monotonic() + 10
            while len(seen) < 301 and time.monotonic() < end:
                r = u.receive(1)
                if r:
                    packets.append(len(r[0]) + 48)
                    seen |= {t[2] for t in parse(r[0]) if t[0] == "update" and t[1] == 2 and t[2]}
            check(len(seen) == 301, f"{len(seen)} networks")
            check(max(packets) <= mtu and sorted(packets)[len(packets) // 2] > mtu - 60, f"{impl} {mtu}: {packets}")
            n.stop()


def test_acknowledgements(lab, a, b):
    """A retraction which was not acknowledged is sent again."""
    n, u = alone(lab, a, iface=SLOW, more4="route 10.1.1.0/24 blackhole;")
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    u.send(packet(hello(1, 6000), ihu(96, 18000)), GROUP)
    lab.wait(lambda: column(n, "show babel neighbors", "to-peer", 2) == "96", 5, "the neighbor")
    expect_tlv(u, lambda t: t[0] == "update" and t[2] == "10.1.1.0/24" and t[5] == 0, "the route")

    def retraction(d, _):
        """Regular updates, which are not acknowledged, may come at any time."""
        r = parse(d)
        nonce = next((t[1] for t in r if t[0] == "ack request"), None)
        if nonce is not None and any(t[0] == "update" and t[2] == "10.1.1.0/24" and t[5] == 65535 for t in r):
            return nonce, time.monotonic()
        return None

    n.reconfigure(config(1, iface=SLOW))
    first = u.expect(retraction, "a retraction")
    second = u.expect(retraction, "a repetition")
    check(first[0] != second[0] and 0.3 < second[1] - first[1] < 1.5, f"{first} {second}")
    u.send(packet(tlv(3, struct.pack("!H", second[0]))), "fe80::1")
    time.sleep(0.2)
    u.drain()
    end = time.monotonic() + 3
    while time.monotonic() < end:
        r = u.receive(end - time.monotonic())
        check(not r or not retraction(*r), "a repetition of an acknowledged update")


def test_unicast_hello(lab, a, b):
    """A neighbor which sends hellos by unicast only can be used, as can one
    without a regular interval."""
    n, u = alone(lab, a, iface=SLOW)
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    route = router_id() + next_hop("192.0.2.2") + update("10.7.0.0/16", 10)
    u.send(packet(hello(1, 100, flags=0x8000), ihu(), route), "fe80::1")
    lab.wait(lambda: has(n, "10.7.0.0/16", "metric: 106"), 5, "the route")
    lab.wait(lambda: is_lost(n, "10.7.0.0/16"), 5, "expiration of the neighbor")
    u.send(packet(hello(1, 0), ihu(), route), "fe80::1")
    lab.wait(lambda: has(n, "10.7.0.0/16", "metric: 106"), 5, "the route again")
    time.sleep(3)
    check(has(n, "10.7.0.0/16", "metric: 106"), "expiration of an unscheduled hello")


def test_smoothing(lab, a, b):
    """A better route is not used until it is better for some time."""
    n = lab.node("n1")
    p1, p2 = lab.node("p1"), lab.node("p2")
    lan(lab, [n, p1, p2], [("192.0.2.1/24", "fe80::1/64"), ("192.0.2.2/24", "fe80::2/64"), ("192.0.2.3/24", "fe80::3/64")])
    u1, u2 = (Udp(p, "eth-lan", 6696, GROUP) for p in (p1, p2))
    n.start(a, config(1, ifs="eth-lan", iface=SLOW, opts="metric smoothing 2 s;"))
    u1.expect(lambda d, _: ("request", None) in parse(d), "the first packet")

    def announce(u, addr, metric):
        u.send(packet(hello(1, 6000), ihu(96, 18000), router_id(), next_hop(addr), update("10.7.0.0/16", metric)), GROUP)

    announce(u1, "192.0.2.2", 200)
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2"), 5, "the first route")
    time.sleep(6)
    announce(u2, "192.0.2.3", 100)
    lab.wait(lambda: "192.0.2.3" in n.show("show babel routes"), 5, "the second route")
    start = time.monotonic()
    check(has(n, "10.7.0.0/16", "via 192.0.2.2"), "an immediate change")
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.3"), 40, "the change")
    check(time.monotonic() - start > 2, "the change was too early")
    # A lost route is replaced at once.
    u2.send(packet(update("10.7.0.0/16", 65535)), GROUP)
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2"), 2, "the first route again")


def test_older_routes(lab, a, b):
    """A route of another neighbor is not used when we have advertised a better metric since
    it was received: that neighbor could use us now. It is asked for a newer one instead."""
    n = lab.node("n1")
    peers = lab.node("p1"), lab.node("p2")
    lan(lab, [n, *peers], [("192.0.2.1/24", "fe80::1/64"), ("192.0.2.2/24", "fe80::2/64"), ("192.0.2.3/24", "fe80::3/64")])
    u1, u2 = (Udp(p, "eth-lan", 6696, GROUP) for p in peers)
    n.start(a, config(1, ifs="eth-lan", iface="hello interval 60 s; update interval 1 s;" + to_all_links(a)))
    u1.expect(lambda d, _: ("request", None) in parse(d), "the first packet")

    def announce(u, addr, metric):
        u.send(packet(hello(1, 6000), ihu(1, 18000), router_id(), next_hop(addr), update("10.7.0.0/16", metric)), GROUP)

    announce(u2, "192.0.2.3", 50)
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.3", "metric: 51"), 5, "the first route")
    announce(u1, "192.0.2.2", 5)
    expect_tlv(u2, lambda t: t[0] == "update" and t[2] == "10.7.0.0/16" and t[5] == 6, "a better metric")
    u2.drain()
    u1.send(packet(update("10.7.0.0/16", 65535)), GROUP)
    expect_tlv(u2, lambda t: t[0] == "seqno request" and t[1] == "10.7.0.0/16" and t[2] == 2, "a request")
    check(is_lost(n, "10.7.0.0/16"), "a route which may be a part of a loop")
    u2.send(packet(router_id(), next_hop("192.0.2.3"), update("10.7.0.0/16", 50, 2)), GROUP)
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.3"), 5, "the newer route")


def test_identity(lab, a, b):
    """A change of the router ID is used after reconfiguration, a change of a
    filter does not need a restart."""
    n1, n2 = pair(lab, a, b, config(1), config(2))
    lab.wait(lambda: exchanged(n1, n2), 15, "routes")
    starts = n1.log().count("bb: Starting\n")
    n1.reconfigure(config(1).replace("import all;", "import filter { if net = 10.2.0.0/16 then reject; accept; };", 1))
    lab.wait(lambda: lacks(n1, "10.2.0.0/16"), 5, "the new filter")
    n1.reconfigure(config(1))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via"), 5, "the old filter")
    check(n1.log().count("bb: Starting\n") == starts, "a restart")
    n1.reconfigure(config(1, opts="router id 9.9.9.9;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "[00:00:00:00:09:09:09:09]"), 20, "the new router ID")
    n1.reconfigure(config(1).replace("router id 1.1.1.1;", "router id 8.8.8.8;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "[00:00:00:00:08:08:08:08]"), 20, "the new global router ID")


for t in (test_damping, test_acknowledgements, test_unicast_hello, test_smoothing, test_older_routes, test_identity):
    t.new_only = True
