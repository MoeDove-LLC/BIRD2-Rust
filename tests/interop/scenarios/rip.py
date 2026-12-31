"""RIPv1, RIPv2 and RIPng: features beyond the basic exchange of routes, and
packets of a hand-made neighbor."""

import hashlib
import ipaddress
import os
import re
import shutil
import signal
import struct
import time

from netlab import check

from ._raw import Udp, lan, link_local, no_generated_address, wait_ready

BASE = """
log stderr all;
router id {rid};
debug protocols all;
protocol device {{ scan time 1; }}
"""
STATIC = """
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; {more4} }}
protocol static s6 {{ ipv6; route 2001:db8:{i}::/48 blackhole; {more6} }}
"""
RIP = """
protocol rip r4 {{ {opts}
  ipv4 {{ import all; export all; }};
  interface "{ifs}" {{ {iface} {iface4} }};
}}
protocol rip ng r6 {{ {opts}
  ipv6 {{ import all; export all; }};
  interface "{ifs}" {{ {iface} {iface6} }};
}}
"""


def config(i, more4="", more6="", ifs="to-*", opts="", iface="update time 2;", iface4="", iface6="", extra=""):
    text = BASE.format(rid=f"{i}.{i}.{i}.{i}") + STATIC.format(i=i, more4=more4, more6=more6)
    return text + RIP.format(opts=opts, ifs=ifs, iface=iface, iface4=iface4, iface6=iface6) + extra


def pair(lab, a, b, conf1, conf2, count=1):
    """Two nodes with one or more links."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    for k in range(count):
        names = ("to-n2", "to-n1") if k == 0 else (f"to-n2-{k}", f"to-n1-{k}")
        v4, v6 = (f"192.0.2.{4 * k + 1}/30", f"192.0.2.{4 * k + 2}/30"), (f"2001:db8:f{k}::1/64", f"2001:db8:f{k}::2/64")
        lab.link(n1, n2, v4, v6, names=names)
    n1.start(a, conf1)
    n2.start(b, conf2)
    return n1, n2


def has(node, net, *texts, missing=()):
    """Is there a route containing all the texts?"""
    r = "\n".join(node.routes(f"{net} all").get(net, []))
    return bool(r) and all(t in r for t in texts) and not any(t in r for t in missing)


def lacks(node, net):
    return net not in node.routes()


# Two daemons


def test_v1(lab, a, b):
    """RIPv1 announces just classful networks, hosts and the default route."""
    more = "route 0.0.0.0/0 blackhole; route 10.0.0.0/8 blackhole; route 192.168.7.0/24 blackhole; route 192.168.8.0/25 blackhole; route 172.16.5.5/32 blackhole;"
    # The original refuses all its own routes by the default check.
    check_zero = "" if b == "new" else "check zero off;"
    n1, n2 = pair(lab, a, b, config(1, more, iface4="version 1;"), config(2, iface4="version 1;" + check_zero))
    want = ["0.0.0.0/0", "10.0.0.0/8", "192.168.7.0/24", "172.16.5.5/32"]
    lab.wait(lambda: all(has(n2, w, "via 192.0.2.1") for w in want), 15, "routes")
    check(lacks(n2, "192.168.8.0/25") and lacks(n2, "10.1.0.0/16"), str(n2.routes()))


def test_versions(lab, a, b):
    """RIPv2 accepts RIPv1 unless it is forbidden. Broadcast and multicast can be
    chosen for both."""
    v1 = "version 1; mode multicast; version only off;"
    v2 = "version 2; mode multicast; check zero off;"
    n1, n2 = pair(lab, a, b, config(1, "route 10.0.0.0/8 blackhole;", iface4=v1), config(2, iface4=v2))
    lab.wait(lambda: has(n2, "10.0.0.0/8", "via 192.0.2.1"), 15, "a route from RIPv1")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via 192.0.2.2"), 15, "a route from RIPv2")
    n2.reconfigure(config(2, iface4=v2 + "version only;"))
    lab.wait(lambda: re.search(r"Bad packet from 192.0.2.1 via to-n1 - wrong version \(1\)", n2.log()), 15, "a message")
    v2 = "version 2; mode broadcast;"
    # Another metric tells new routes from the old ones.
    n1.reconfigure(config(1, iface4=v2 + "metric 3;"))
    n2.reconfigure(config(2, iface4=v2 + "metric 3;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16", "via 192.0.2.1", "metric: 4"), 15, "a route by broadcast")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via 192.0.2.2", "metric: 4"), 15, "a route by broadcast")


def test_plaintext(lab, a, b):
    auth = 'authentication plaintext; password "0123456789abcdef";'
    n1, n2 = pair(lab, a, b, config(1, iface4=auth), config(2, iface4=auth))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16"), 15, "routes")
    n1.reconfigure(config(1, iface4='authentication plaintext; password "other";'))
    lab.wait(lambda: "Authentication failed for 192.0.2.1 on to-n1 - wrong password (0)" in n2.log(), 15, "a message")
    n1.reconfigure(config(1))
    lab.wait(lambda: "Authentication failed for 192.0.2.1 on to-n1 - authentication method mismatch (0)" in n2.log(), 15, "a message")
    lab.wait(lambda: "Authentication failed for 192.0.2.2 on to-n2 - authentication method mismatch (2)" in n1.log(), 15, "a message")


ALGORITHMS = [
    "keyed md5", "keyed sha1", "keyed sha256", "keyed sha384", "keyed sha512",
    "hmac md5", "hmac sha1", "hmac sha256", "hmac sha384", "hmac sha512",
    "blake2s128", "blake2s256", "blake2b256", "blake2b512",
]  # fmt: skip


def test_algorithms(lab, a, b):
    """All algorithms, one after another by reconfiguration of keys."""

    def conf(i, k, impl):
        # The branch `bird5` follows RFC 4822 for long keys of HMAC, unless it is told otherwise.
        keys = "authentication long keys whole;" if impl == "new" else ""
        # A long key is hashed or cut; the password is at least as long as Blake2 wants.
        key = "0123456789abcdef" * (2 if k % 2 else 5) if "blake" not in ALGORITHMS[k] else "0123456789abcdef"
        auth = f'{keys} authentication cryptographic; password "{key}" {{ id {k + 1}; algorithm {ALGORITHMS[k]}; }};'
        return config(i, more4=f"route 10.{i}.{k}.0/24 blackhole;", iface4="update time 1;" + auth)

    n1, n2 = pair(lab, a, b, conf(1, 0, a), conf(2, 0, b))
    for k, alg in enumerate(ALGORITHMS):
        if k:
            n1.reconfigure(conf(1, k, a))
            n2.reconfigure(conf(2, k, b))
        lab.wait(lambda: has(n1, f"10.2.{k}.0/24") and has(n2, f"10.1.{k}.0/24"), 10, f"routes with {alg}")


def test_key_rollover(lab, a, b):
    """Keys with limited validity: the second one replaces the first one without
    any loss, a neighbor with a wrong clock is not a problem of sequence numbers."""
    def at(t):
        return time.strftime('"%Y-%m-%d %H:%M:%S"', time.localtime(t))

    now = time.time()
    keys = f"""authentication cryptographic; passwords {{
      password "first" {{ id 1; generate to {at(now + 5)}; accept to {at(now + 60)}; }};
      password "second" {{ id 2; algorithm hmac sha256; generate from {at(now + 5)}; accept from {at(now - 60)}; }};
    }};"""
    conf = [config(i, iface4="update time 1; timeout time 4;" + keys) for i in (1, 2)]
    n1, n2 = pair(lab, a, b, *conf)
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16"), 10, "routes")
    while time.time() < now + 11:
        check(has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16"), "lost routes")
        time.sleep(0.3)
    check("Authentication failed" not in n1.log() + n2.log(), "messages about authentication")


def test_ecmp(lab, a, b):
    """The same routes by three links, two of them with the same metric."""

    def conf(i, opts):
        extra = f'interface "to-*-2" {{ update time 1; metric 2; }}; interface "to-*-1" {{ update time 1; ecmp weight {5 + i}; }};'
        return config(i, opts=opts + extra, iface="update time 1; timeout time 4;")

    n1, n2 = pair(lab, a, b, conf(1, ""), conf(2, ""), count=3)

    def nexthops(n, net):
        return set(re.findall(r"via (\S+ on \S+)( weight \d+)?", "\n".join(n.routes(f"{net} primary all").get(net, []))))

    one, two = "192.0.2.2 on to-n2", "192.0.2.6 on to-n2-1"
    lab.wait(lambda: nexthops(n1, "10.2.0.0/16") == {(one, " weight 1"), (two, " weight 6")}, 15, "two next hops")
    lab.wait(lambda: len(nexthops(n2, "2001:db8:1::/48")) == 2, 15, "two next hops of IPv6")
    kernel = """protocol kernel { ipv4 { export all; }; merge paths; }"""
    n1.reconfigure(conf(1, "") + kernel)
    lab.wait(lambda: "weight 6" in n1.kernel_routes(), 15, "multipath route in the kernel")
    n1.reconfigure(conf(1, "ecmp off;"))
    lab.wait(lambda: len(nexthops(n1, "10.2.0.0/16")) == 1, 15, "one next hop")
    n1.reconfigure(conf(1, "ecmp on limit 1;"))
    lab.wait(lambda: len(nexthops(n1, "10.2.0.0/16")) == 1, 15, "one next hop by limit")
    n1.reconfigure(conf(1, "ecmp on limit 2;"))
    lab.wait(lambda: len(nexthops(n1, "10.2.0.0/16")) == 2, 15, "two next hops again")
    # The remaining equal link and then the worse one take over.
    n2.ip("link", "set", "to-n1", "down")
    lab.wait(lambda: nexthops(n1, "10.2.0.0/16") == {(two, "")}, 15, "the second link")
    n2.ip("link", "set", "to-n1-1", "down")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via 192.0.2.10 on to-n2-2", "metric: 3"), 15, "the third link")


def test_metric_tag(lab, a, b):
    """Metrics are summed, tags and infinity transferred. Attributes set by
    filters are used."""
    export = """
filter outgoing {
  if net = 10.1.1.0/24 then rip_metric = 5;
  if net = 10.1.2.0/24 then rip_tag = 4660;
  if net = 10.1.3.0/24 then rip_metric = 16;
  if net = 10.1.4.0/24 then rip_metric = 14;
  if net = 10.1.5.0/24 then rip_metric = 13;
  if net = 10.1.6.0/24 then rip_metric = 17;
  if net = 10.1.7.0/24 then rip_tag = 70000;
  accept;
}
protocol rip x4 { ipv4 { export filter outgoing; }; interface "to-*" { update time 2; }; }
"""
    more = "".join(f"route 10.1.{k}.0/24 blackhole;" for k in range(1, 8))
    conf1 = re.sub(r"protocol rip r4 .*?\n}\n", "", config(1, more), flags=re.S) + export
    n1, n2 = pair(lab, a, b, conf1, config(2, iface="metric 2; update time 2;"))
    lab.wait(lambda: has(n2, "10.1.1.0/24", "RIP.metric: 7", "(120/7)", missing=["[1234]"]), 15, "a metric")
    lab.wait(lambda: has(n2, "10.1.2.0/24", "RIP.metric: 3", "RIP.tag: 1234", "(120/3) [1234]"), 15, "a tag")
    lab.wait(lambda: has(n2, "10.1.5.0/24", "RIP.metric: 15"), 15, "the highest metric")
    for k in (3, 4, 6, 7):
        check(lacks(n2, f"10.1.{k}.0/24"), f"unreachable route {k}")
    for text in ("Invalid rip_metric value 17 for route 10.1.6.0/24", "Invalid rip_tag value 70000 for route 10.1.7.0/24"):
        check(f"x4: {text}" in n1.log(), text)


def test_infinity(lab, a, b):
    """Longer networks are possible with a higher infinity."""
    conf = [config(i, opts="infinity 100;", iface="update time 2; metric 40;") for i in (1, 2)]
    n1, n2 = pair(lab, a, b, *conf)
    lab.wait(lambda: has(n1, "10.2.0.0/16", "RIP.metric: 41") and has(n2, "2001:db8:1::/48", "RIP.metric: 41"), 15, "routes")
    n1.reconfigure(config(1, opts="infinity 40;", iface="update time 2; metric 39;"))
    lab.wait(lambda: lacks(n1, "10.2.0.0/16"), 15, "unreachable route")


def test_triggered(lab, a, b):
    """Changes are announced long before the next regular update."""
    slow = "update time 100; timeout time 600; garbage time 600;"
    n1, n2 = pair(lab, a, b, config(1, iface=slow), config(2, iface=slow))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 10, "the first exchange")
    n1.reconfigure(config(1, "route 10.1.1.0/24 blackhole;", "route 2001:db8:1:1::/64 blackhole;", iface=slow))
    lab.wait(lambda: has(n2, "10.1.1.0/24") and has(n2, "2001:db8:1:1::/64"), 12, "new routes")
    n1.reconfigure(config(1, iface=slow))
    lab.wait(lambda: lacks(n2, "10.1.1.0/24") and lacks(n2, "2001:db8:1:1::/64"), 12, "withdrawal")


def test_dead_neighbor(lab, a, b):
    """Routes of a killed router expire, a neighbor too."""
    fast = "update time 1; timeout time 4; garbage time 3;"
    n1, n2 = pair(lab, a, b, config(1, iface=fast), config(2, iface=fast))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48"), 10, "routes")
    lab.wait(lambda: "192.0.2.2" in n1.show("show rip neighbors r4"), 5, "the neighbor")
    n2.stop(signal.SIGKILL)
    lab.wait(lambda: lacks(n1, "10.2.0.0/16") and lacks(n1, "2001:db8:2::/48"), 10, "expiration of routes")
    lab.wait(lambda: "192.0.2.2" not in n1.show("show rip neighbors r4"), 5, "expiration of the neighbor")


def test_bfd(lab, a, b):
    """A dead neighbor is recognized by BFD, long before its routes expire."""
    slow = "update time 2; timeout time 300; bfd;"
    bfd = 'protocol bfd { interface "to-*" { interval 200 ms; multiplier 4; }; }'
    n1, n2 = pair(lab, a, b, config(1, iface=slow, extra=bfd), config(2, iface=slow, extra=bfd))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48"), 10, "routes")
    lab.wait(lambda: n1.show("show bfd sessions").count(" Up ") == 2, 15, "sessions")
    n2.stop(signal.SIGKILL)
    lab.wait(lambda: lacks(n1, "10.2.0.0/16") and lacks(n1, "2001:db8:2::/48"), 10, "removal of routes")
    n2.start(b, config(2, iface=slow, extra=bfd))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48"), 15, "return of routes")


def vrf_pair(lab, a, b, conf1, conf2):
    """Two nodes with two links; the second one is in a VRF at `n1`."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    n1.ip("link", "add", "red", "type", "vrf", "table", "10")
    n1.ip("link", "set", "red", "up")
    lab.link(n1, n2, ("192.0.2.1/30", "192.0.2.2/30"))
    lab.link(n1, n2, names=("to-n2-1", "to-n1-1"))
    n1.ip("link", "set", "to-n2-1", "master", "red")
    n1.ip("addr", "add", "192.0.2.5/30", "dev", "to-n2-1")
    n2.ip("addr", "add", "192.0.2.6/30", "dev", "to-n1-1")
    n1.start(a, conf1)
    n2.start(b, conf2)
    return n1, n2


def test_vrf(lab, a, b):
    """An instance in a VRF uses only its interfaces."""
    red = """ipv4 table red4;
      protocol rip red { vrf "red"; ipv4 { table red4; export none; }; interface "*" { update time 2; }; }"""
    n1, n2 = vrf_pair(lab, a, b, config(1, opts="vrf default;", extra=red), config(2))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "via 192.0.2.2 on to-n2") and has(n2, "10.1.0.0/16", "on to-n1"), 15, "routes of the main table")
    lab.wait(lambda: "via 192.0.2.6 on to-n2-1" in str(n1.routes("table red4 all")), 15, "routes of the VRF")
    check("to-n2-1" not in n1.show("show rip interfaces r4"), "an interface of the VRF")
    check("to-n2-1" in n1.show("show rip interfaces red") and not re.search(r"to-n2 ", n1.show("show rip interfaces red")), n1.show("show rip interfaces red"))


def test_same_port(lab, a, b):
    """RIP and RIPng may use the same port on one interface."""
    port = "update time 2; port 1520;"
    n1, n2 = pair(lab, a, a, config(1, iface=port), config(2, iface=port))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48") and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes")


def test_link(lab, a, b):
    """Loss of a carrier removes routes at once, unless it is not to be checked."""
    slow = "update time 3; timeout time 300;"
    n1, n2 = pair(lab, a, b, config(1, iface=slow), config(2, iface=slow, iface4="check link off;"))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes")
    n1.ip("link", "set", "to-n2", "down")
    lab.wait(lambda: lacks(n1, "10.2.0.0/16") and lacks(n2, "2001:db8:1::/48"), 10, "removal of routes")
    check(re.search(r"to-n1 +Down", n2.show("show rip interfaces r6")), n2.show("show rip interfaces"))
    check(re.search(r"to-n1 +Up", n2.show("show rip interfaces r4")), n2.show("show rip interfaces"))
    check(has(n2, "10.1.0.0/16"), "the route without a check of link")
    n1.ip("link", "set", "to-n2", "up")
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48") and has(n2, "2001:db8:1::/48"), 20, "return of routes")


def test_lan(lab, a, b):
    """Three routers on one link. Routes via the third one are announced with
    its address as the next hop, so packets do not go through the announcer."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    lan(lab, nodes, [(f"192.0.2.{i}/24", f"fe80::{i}/64") for i in (1, 2, 3)])
    other = "protocol static far { ipv4; route 10.99.0.0/16 via 192.0.2.3; } protocol static far6 { ipv6; route 2001:db8:99::/48 via fe80::3%'eth-lan'; }"
    nodes[0].start(a, config(1, ifs="eth-lan", extra=other))
    nodes[1].start(b, config(2, ifs="eth-lan"))
    # The original forgets the source when multipath routes are enabled.
    source = ("from 192.0.2.1", "from fe80::1") if b == "new" else ("", "")
    lab.wait(lambda: has(nodes[1], "10.99.0.0/16", "via 192.0.2.3 on eth-lan", source[0]), 15, "a foreign next hop")
    lab.wait(lambda: has(nodes[1], "2001:db8:99::/48", "via fe80::3 on eth-lan", source[1]), 15, "a foreign next hop of IPv6")
    check(has(nodes[1], "10.1.0.0/16", "via 192.0.2.1 on eth-lan"), "own next hop")
    nodes[2].start(a, config(3, ifs="eth-lan"))
    lab.wait(lambda: all(has(nodes[i], f"10.{j + 1}.0.0/16") for i in range(3) for j in range(3)), 15, "all routes")
    # The metric proves that the split horizon works.
    check(all(has(nodes[i], f"10.{j + 1}.0.0/16", "RIP.metric: 2") for i in range(3) for j in range(3) if i != j), "metrics")


def test_passive(lab, a, b):
    """A passive interface only listens."""
    n1, n2 = pair(lab, a, b, config(1, iface="update time 2; passive;"), config(2))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48"), 15, "routes")
    check(lacks(n2, "10.1.0.0/16") and lacks(n2, "2001:db8:1::/48"), "routes from the passive side")
    check("192.0.2.1" not in n2.show("show rip neighbors r4"), "the passive neighbor")
    n1.reconfigure(config(1))
    lab.wait(lambda: has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes from the active side")


def test_reconfigure(lab, a, b):
    """Changes of options with and without a restart of the interface."""
    n1, n2 = pair(lab, a, b, config(1), config(2))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 2") and has(n2, "10.1.0.0/16"), 15, "routes")
    n1.reconfigure(config(1, iface="update time 1; metric 5;"))
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 6"), 15, "the new metric")
    check("Restarting" not in n1.log(), "restart after a change of metric")
    for i, n in ((1, n1), (2, n2)):
        n.reconfigure(config(i, iface="update time 1; tx class 0x20; tx priority 5; ttl security;", iface4="port 1520;", iface6="port 1521;"))
    lab.wait(lambda: "r4: Restarting interface to-n2" in n1.log() and "r6: Restarting interface to-n2" in n1.log(), 5, "restart of interfaces")
    lab.wait(lambda: has(n1, "10.2.0.0/16", "metric: 2") and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes with another port")
    n1.reconfigure(config(1, ifs="none"))
    lab.wait(lambda: lacks(n1, "10.2.0.0/16") and lacks(n1, "2001:db8:2::/48"), 15, "removal of the interface")
    n1.reconfigure(config(1, opts="infinity 30;", iface="update time 1; tx class 0x20; tx priority 5; ttl security;", iface4="port 1520;", iface6="port 1521;"))
    lab.wait(lambda: has(n1, "10.2.0.0/16"), 15, "restart of the protocol")


def test_ttl_security(lab, a, b):
    """Packets with a lower TTL are refused."""
    on, off = "update time 1; ttl security on;", "update time 1; ttl security off;"
    n1, n2 = pair(lab, a, b, config(1, iface=on), config(2, iface=off))
    for proto, addr in (("r4", "192.0.2.2"), ("r6", link_local(n2, "to-n1"))):
        lab.wait(lambda: f"{proto}: Bad packet from {addr} via to-n2 - wrong TTL (1)" in n1.log(), 10, "a message")
    check(lacks(n1, "10.2.0.0/16") and lacks(n1, "2001:db8:2::/48"), "refused routes")
    n2.reconfigure(config(2, iface="update time 1; ttl security tx only;"))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n1, "2001:db8:2::/48"), 10, "routes")


def test_many_routes(lab, a, b):
    """Tables which need many packets, their change and withdrawal. A loaded
    computer may lose some of them, regular updates repair it."""

    def conf(i, tag=0):
        r4 = "".join(f"route 10.{100 + i}.{k // 256}.{k % 256}/32 blackhole;" for k in range(2000))
        r6 = "".join(f"route 2001:db8:{i}:{k:x}::/64 blackhole;" for k in range(2000))
        return config(i, r4, r6, iface="update time 5;")

    n1, n2 = pair(lab, a, b, conf(1), conf(2))

    def count(n, table):
        m = re.search(r"(\d+) of \d+ routes", "\n".join(t for _, t in n.cli(f"show route table {table} count")))
        return int(m[1])

    lab.wait(lambda: all(count(n, t) == 4002 for n in (n1, n2) for t in ("master4", "master6")), 60, "all routes")
    n1.reconfigure(config(1, iface="update time 5;"))
    lab.wait(lambda: all(count(n2, t) == 2002 for t in ("master4", "master6")), 60, "withdrawal")


def test_shows(lab, a, b):
    """Output of commands is the same except for times."""
    n1, n2 = pair(lab, a, b, config(1, iface="update time 1;"), config(1, iface="update time 1;"))
    lab.wait(lambda: has(n1, "10.1.0.0/16") and has(n2, "10.1.0.0/16"), 5, "routes")
    commands = [f'show rip {w} {x}' for w in ("interfaces", "neighbors") for x in ("", "r4", 'r4 "to-*"', '"to-*"', 'r6 "none"', "s4", "none")]
    commands += ["show rip", "show protocols all r4"]
    lab.wait(lambda: all("to-" in n.show(f"show rip neighbors {p}") for n in (n1, n2) for p in ("r4", "r6")), 10, "neighbors")

    def view(n):
        out = []
        for c in commands:
            for code, t in n.cli(c):
                t = re.sub(r", expecting .*", "", t)
                t = re.sub(r"\d+\.\d{3}", "T", t).replace("to-n1", "IFACE").replace("to-n2", "IFACE")
                t = re.sub(r"192.0.2.[12]|fe80::\S+", "ADDR", t)
                out.append((c, code, re.sub(r"[\d:]{8}(\.\d+)?", "T", re.sub(r" +", " ", t))))
        return [x for x in out if not re.search("import|export|Preference|Import|Export", x[2])]

    def same():
        v1, v2 = view(n1), view(n2)
        diff = [x for x in v1 if x not in v2], [x for x in v2 if x not in v1]
        check(v1 == v2, str(diff))
        return True

    lab.wait(same, 10, "the same output")


# Demand circuits

DEMAND = "demand circuit; retransmit time 500 ms;"


def test_demand(lab, a, b):
    """Routes are not repeated, changes are acknowledged."""
    n1, n2 = pair(lab, a, b, config(1, iface=DEMAND + "update time 1; timeout time 3; garbage time 3;"), config(2, iface=DEMAND + "update time 1; timeout time 3; garbage time 3;"))

    def together():
        return has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16") and has(n1, "2001:db8:2::/48") and has(n2, "2001:db8:1::/48")

    lab.wait(together, 15, "routes")
    count = n2.log().count("Response received")
    end = time.monotonic() + 5
    while time.monotonic() < end:
        check(together(), "lost routes")
        time.sleep(0.2)
    check(n2.log().count("Response received") <= count + 4, "regular updates on a demand circuit")
    n1.reconfigure(config(1, "route 10.1.1.0/24 blackhole;", "route 2001:db8:1:1::/64 blackhole;", iface=DEMAND))
    lab.wait(lambda: has(n2, "10.1.1.0/24") and has(n2, "2001:db8:1:1::/64"), 12, "new routes")
    n1.reconfigure(config(1, iface=DEMAND))
    lab.wait(lambda: lacks(n2, "10.1.1.0/24") and lacks(n2, "2001:db8:1:1::/64"), 12, "withdrawal")
    n1.stop()
    lab.wait(lambda: lacks(n2, "10.1.0.0/16") and lacks(n2, "2001:db8:1::/48"), 15, "farewell")
    n1.start(a, config(1, iface=DEMAND))
    lab.wait(together, 20, "routes after a restart")


def test_demand_many(lab, a, b):
    """More packets, each of them acknowledged."""
    r4 = "".join(f"route 10.101.{k // 256}.{k % 256}/32 blackhole;" for k in range(1000))
    n1, n2 = pair(lab, a, b, config(1, r4, iface=DEMAND), config(2, iface=DEMAND))
    lab.wait(lambda: len(n2.routes("where source = RTS_RIP")) == 1002, 30, "all routes")


# Hand-made packets


def header(command, version=2):
    return struct.pack("!BBH", command, version, 0)


def update(command, seq, flush=0, version=2):
    return header(command, version) + struct.pack("!BBH", 1, flush, seq)


def block4(net, metric, tag=0, via="0.0.0.0", family=2):
    n = ipaddress.ip_network(net, strict=False)
    return struct.pack("!HH", family, tag) + n.network_address.packed + n.netmask.packed + ipaddress.ip_address(via).packed + struct.pack("!I", metric)


def block6(net, metric, tag=0):
    n = ipaddress.ip_network(net, strict=False)
    return n.network_address.packed + struct.pack("!HBB", tag, n.prefixlen, metric)


def hop6(addr):
    return ipaddress.ip_address(addr).packed + struct.pack("!HBB", 0, 0, 255)


WHOLE4 = bytes(16) + struct.pack("!I", 16)
WHOLE6 = bytes(16) + struct.pack("!HBB", 0, 0, 16)


def routes4(data, start=4):
    """Routes of a packet: network -> (metric, tag, next hop)."""
    out = {}
    for pos in range(start, len(data) - 19, 20):
        family, tag, net, mask, via, metric = struct.unpack("!HH4s4s4sI", data[pos : pos + 20])
        if family == 2:
            out[f"{ipaddress.ip_address(net)}/{bin(int.from_bytes(mask)).count('1')}"] = (metric, tag, str(ipaddress.ip_address(via)))
    return out


def routes6(data, start=4):
    out, via = {}, "::"
    for pos in range(start, len(data) - 19, 20):
        net, tag, plen, metric = struct.unpack("!16sHBB", data[pos : pos + 20])
        if metric == 255:
            via = str(ipaddress.ip_address(net))
        else:
            out[f"{ipaddress.ip_address(net)}/{plen}"] = (metric, tag, via)
    return out


def alone(lab, impl, i=1, v4=("192.0.2.1/24", "192.0.2.2/24"), **kw):
    """A daemon and sockets of its hand-made neighbor."""
    n, peer = lab.node(f"n{i}"), lab.node(f"p{i}")
    no_generated_address(n)
    no_generated_address(peer)
    lab.link(n, peer, v4, ("fe80::1/64", "fe80::2/64"), names=("to-peer", "to-n"))
    wait_ready(lab, n, "to-peer")
    wait_ready(lab, peer, "to-n")
    sockets = Udp(peer, "to-n", 520, "224.0.0.9"), Udp(peer, "to-n", 521, "ff02::9", ttl=255)
    n.start(impl, config(1, **kw))
    return n, *sockets


def test_refused_packets(lab, a, b):
    """Both implementations log the same about damaged packets and ignored routes."""
    md5 = 'authentication cryptographic; password "abc" { id 7; };'
    logs = []
    for i, impl in enumerate((a, b), 1):
        n, u4, u6 = alone(lab, impl, i, iface="update time 60;")
        u4.expect(lambda d, _: d[0] == 2, "an update")
        u6.expect(lambda d, _: d[0] == 2, "an update")

        def send(u, *packets):
            """The rate of messages is limited."""
            to = "fe80::1" if u is u6 else "192.0.2.1"
            for p in packets:
                u.send(p, to)
                time.sleep(1.05)

        ok4, ok6 = block4("10.7.0.0/16", 1), block6("2001:db8:7::/48", 1)
        send(u4, header(2, 0) + ok4, b"\2", header(2) + ok4[:-1], header(9) + ok4, header(5) + ok4)
        send(u4, header(9), struct.pack("!BBHBBH", 9, 2, 0, 2, 0, 0), struct.pack("!BBHBBH", 9, 2, 0, 1, 2, 0), update(10, 1) + ok4)
        send(u4, header(2) + struct.pack("!HH16s", 0xFFFF, 2, b"password") + ok4)
        send(u4, header(2) + block4("127.0.0.0/8", 1) + block4("169.254.0.0/16", 1) + block4("10.9.0.0/16", 17) + block4("224.0.0.0/8", 1))
        send(u4, header(2) + b"\0\2\0\0\x0a\1\2\3\xff\0\xff\0\0\0\0\0\0\0\0\1", header(2, 1) + block4("10.0.0.0/8", 1))
        send(u6, header(2, 1) + ok6[:-3], header(0, 1) + ok6, header(2, 1) + block6("fe80::/10", 1) + block6("::/0", 17) + block6("ff00::/8", 1))
        send(u6, header(2, 1) + bytes(16) + struct.pack("!HBB", 0, 129, 1))
        n.reconfigure(config(1, iface="update time 60;", iface4=md5))
        auth = lambda size, alen, seq, id=7: struct.pack("!HHHBBIII", 0xFFFF, 3, size, id, alen, seq, 0, 0)  # noqa: E731
        tail = b"\xff\xff\0\1"
        send(u4, header(2) + ok4, header(2) + auth(44, 20, 1, 8) + ok4 + tail + bytes(16), header(2) + auth(20, 20, 1) + ok4 + tail + bytes(16))
        send(u4, header(2) + auth(45, 20, 1) + ok4 + tail + bytes(16), header(2) + auth(44, 20, 1) + ok4 + tail + bytes(15), header(2) + auth(44, 17, 1) + ok4 + tail + bytes(16))
        send(u4, header(2) + auth(44, 20, 1) + ok4 + bytes(20), header(2) + auth(44, 20, 1) + ok4 + tail + bytes(16))

        def signed(seq, size):
            p = header(2) + auth(44, size, seq) + ok4 + tail
            return p + hashlib.md5(p + b"abc".ljust(16, b"\0")).digest()

        send(u4, signed(5, 16), signed(4, 20), signed(0, 20))
        lab.wait(lambda: has(n, "10.7.0.0/16", "metric: 2"), 5, "the last good packet")
        # Sockets of both protocols are independent.
        logs.append(sorted(re.findall(r"<(?:RMT|AUTH|WARN|ERR)> (.*)", n.log()), key=lambda line: line[:3]))
    check(logs[0] == logs[1], "\n".join(["different messages:"] + [f"{x}\n  {y}" for x, y in zip(logs[0], logs[1]) if x != y] + [str(logs)]))
    check(len(logs[0]) > 25, str(logs[0]))


def test_advertised(lab, a, b):
    """Packets sent to a hand-made neighbor: split horizon, poison reverse, next
    hops and answers to requests."""
    for i, impl in enumerate((a, b), 1):
        third = "protocol static far { ipv4; route 10.99.0.0/16 via 192.0.2.3; } protocol static far6 { ipv6; route 2001:db8:99::/48 via fe80::3%'to-peer'; }"
        n, u4, u6 = alone(lab, impl, i, iface="update time 60;", extra=third)
        check(u4.expect(lambda d, _: d[0] == 1 and d, "a request") == header(1) + WHOLE4, "request")
        check(u6.expect(lambda d, _: d[0] == 1 and d, "a request") == header(1, 1) + WHOLE6, "request")
        u4.send(header(2) + block4("10.7.0.0/16", 1, 5), "192.0.2.1")
        u6.send(header(2, 1) + block6("2001:db8:7::/48", 1, 5), "fe80::1")
        lab.wait(lambda: has(n, "10.7.0.0/16", "(120/2) [0005]") and has(n, "2001:db8:7::/48", "(120/2) [0005]"), 5, "routes")

        def table(u, whole, parse, to):
            u.drain()
            u.send(whole, to)
            return u.expect(lambda d, _: d[0] == 2 and parse(d), "an answer")

        def is_right4():
            r = table(u4, header(1) + WHOLE4, routes4, "192.0.2.1")
            return r == {"10.1.0.0/16": (1, 0, "0.0.0.0"), "10.7.0.0/16": (16, 5, "0.0.0.0"), "10.99.0.0/16": (1, 0, "192.0.2.3")}

        def is_right6():
            r = table(u6, header(1, 1) + WHOLE6, routes6, "fe80::1")
            return r == {"2001:db8:1::/48": (1, 0, "::"), "2001:db8:7::/48": (16, 5, "::"), "2001:db8:99::/48": (1, 0, "fe80::3")}

        lab.wait(is_right4, 5, "a poisoned route")
        lab.wait(is_right6, 5, "a poisoned route of IPv6")
        n.reconfigure(config(1, iface="update time 60; poison reverse off;", extra=third))
        lab.wait(lambda: "10.7.0.0/16" not in table(u4, header(1) + WHOLE4, routes4, "192.0.2.1"), 5, "a hidden route")
        n.reconfigure(config(1, iface="update time 60; split horizon off;", extra=third))
        lab.wait(lambda: table(u4, header(1) + WHOLE4, routes4, "192.0.2.1").get("10.7.0.0/16") == (2, 5, "192.0.2.2"), 5, "a returned route")


def test_ipv6_next_hop(lab, a, b):
    """An IPv4 route with an IPv6 next hop is advertised without it."""
    far = "protocol static far { ipv4; route 10.99.0.0/16 via fe80::2%'to-peer'; }"
    n, u4, _ = alone(lab, a, iface="update time 1;", extra=far)
    route = u4.expect(lambda d, _: d[0] == 2 and routes4(d).get("10.99.0.0/16"), "the route")
    check(route == (1, 0, "0.0.0.0"), str(route))


def test_tag_change(lab, a, b):
    """A changed tag is sent at once, not with the next regular update."""
    n, u4, _ = alone(lab, a, iface="update time 100;")
    u4.expect(lambda d, _: d[0] == 2 and routes4(d).get("10.1.0.0/16") == (1, 0, "0.0.0.0"), "the first update")
    conf = config(1, iface="update time 100;").replace("export all;", "export filter { rip_tag = 7; accept; };", 1)
    n.reconfigure(conf)
    u4.expect(lambda d, _: d[0] == 2 and routes4(d).get("10.1.0.0/16", (0, 0))[1] == 7, "the new tag", 10)


def test_queries(lab, a, b):
    """Diagnostic requests: for given routes, and from any port."""
    router, sender = "10.0.1.1", "10.0.1.2"
    extra = "route 10.0.3.0/24 blackhole; route 172.17.1.0/32 blackhole;"
    n, *_ = alone(lab, a, v4=(router + "/24", sender + "/24"), iface="update time 60;", more4=extra)
    peer = lab.nodes["p1"]
    u4, u6 = Udp(peer, "to-n", 520, "224.0.0.9", bind_port=0), Udp(peer, "to-n", 521, "ff02::9", bind_port=0, ttl=255)
    lab.wait(lambda: n.show("show rip interfaces").count(" Up ") == 2, 5, "interfaces")

    def ask(u, data, to, parse):
        u.send(data, to)
        return u.expect(lambda d, _: d[0] == 2 and parse(d), "an answer", 1)

    table = dict.fromkeys(("10.1.0.0/16", "10.0.3.0/24", "172.17.1.0/32"), (1, 0, "0.0.0.0"))
    lab.wait(lambda: ask(u4, header(1) + WHOLE4, router, routes4) == table, 5, "the table")
    lab.wait(lambda: ask(u6, header(1, 1) + WHOLE6, "fe80::1", routes6) == {"2001:db8:1::/48": (1, 0, "::")}, 5, "the table of IPv6")
    r = ask(u4, header(1) + block4("10.1.0.0/16", 0) + block4("10.2.0.0/16", 0), router, routes4)
    check(r == {"10.1.0.0/16": (1, 0, "0.0.0.0"), "10.2.0.0/16": (16, 0, "0.0.0.0")}, str(r))
    # No mask: use the sender's /24, but never guess a foreign /32.
    query = b"".join(
        struct.pack("!HH4s12x", 2, 0, ipaddress.ip_address(ip).packed)
        for ip in ("10.0.3.0", "172.17.1.0")
    )
    r = ask(u4, header(1) + query, router, routes4)
    check({key: v[0] for key, v in r.items()} == {"10.0.3.0/0": 1, "172.17.1.0/0": 16}, str(r))
    r = ask(u6, header(1, 1) + block6("2001:db8:2::/48", 0) + block6("2001:db8:1::/48", 0), "fe80::1", routes6)
    check(r == {"2001:db8:1::/48": (1, 0, "::"), "2001:db8:2::/48": (16, 0, "::")}, str(r))
    check(sender not in n.show("show rip neighbors"), "a neighbor created by a query")
    # Others must not come from another port.
    u4.send(header(2) + block4("10.7.0.0/16", 1), router)
    lab.wait(lambda: f"Bad packet from {sender} via to-peer - wrong src port" in n.log(), 5, "a message")
    check(lacks(n, "10.7.0.0/16"), "a route from another port")


def test_auth_length(lab, a, b):
    """Both meanings of the length of authentication data can be sent."""
    n, u4, _ = alone(lab, a)
    for alg, kind, want in (("keyed md5", "rfc", 16), ("keyed md5", "trailer", 20), ("keyed md5", "auto", 20), ("hmac sha256", "auto", 32), ("hmac sha256", "trailer", 36)):
        n.reconfigure(config(1, iface="update time 1;", iface4=f'authentication cryptographic; authentication length {kind}; password "abc" {{ algorithm {alg}; }};'))
        u4.expect(lambda d, _: d[0] == 2 and len(d) > 24 and d[4:8] == b"\xff\xff\0\3" and d[11] == want, f"length {want} for {alg}")


def test_no_key(lab, a, b):
    """Nothing is sent without a valid key. The last one is not used any more when it is wanted."""
    n, u4, _ = alone(lab, a, iface4='authentication cryptographic; authentication fail secure; password "abc" { to "2001-01-01"; };')
    lab.wait(lambda: "r4: No suitable password found for authentication" in n.log(), 5, "a message")
    check(u4.receive(3) is None, "a packet without authentication")


def test_demand_repetition(lab, a, b):
    """An update which was not acknowledged is repeated with growing delays. An
    acknowledgement goes to the sender. Alternatives are not forgotten."""
    n = lab.node("n1")
    p1, p2 = lab.node("p1"), lab.node("p2")
    lan(lab, [n, p1, p2], [("192.0.2.1/24",), ("192.0.2.2/24",), ("192.0.2.3/24",)])
    u1, u2 = (Udp(p, "eth-lan", 520, "224.0.0.9") for p in (p1, p2))
    n.start(a, config(1, ifs="eth-lan", iface="demand circuit; retransmit time 400 ms;"))

    def response(d, _):
        return d[0] == 10 and (struct.unpack("!H", d[6:8])[0], d[5], routes4(d, 8), time.monotonic())

    # The first one may be sent before the route is known.
    first = u1.expect(lambda d, a: (r := response(d, a)) and "10.1.0.0/16" in r[2] and r, "the route")
    seen = [first] + [u1.expect(response, "an update") for _ in range(3)]
    check(all(s[1] == 1 and "10.1.0.0/16" in s[2] for s in seen), str(seen))
    gaps = [y[3] - x[3] for x, y in zip(seen, seen[1:])]
    check(gaps[0] < gaps[1] < gaps[2] and 0.35 < gaps[0] < 1.2, f"delays {gaps}")

    # Both become neighbors, so both have to acknowledge.
    for u, metric in ((u1, 1), (u2, 5)):
        u.send(update(10, 100, 1) + block4("10.7.0.0/16", metric), "192.0.2.1")
        got = u.expect(lambda d, s: d[0] == 11 and d, "an acknowledgement")
        check(got == update(11, 100, 1), got.hex())
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2", "metric: 2"), 5, "the better route")

    def acked(us, cond=lambda s: True):
        """Acknowledge the next update by some neighbors."""
        s = us[0].expect(lambda d, a: (r := response(d, a)) and cond(r) and r, "an update")
        for u in us:
            u.send(update(11, s[0], s[1]), "192.0.2.1")
        return s

    s = acked([u1])
    s = u1.expect(lambda d, a: (r := response(d, a)) and r[0] > s[0] and r, "a repetition for the other neighbor")
    acked([u1, u2])
    u1.send(update(10, 101) + block4("10.7.0.0/16", 16), "192.0.2.1")
    lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.3", "metric: 6"), 5, "the worse route")


def test_demand_empty(lab, a, b):
    """A router without routes answers a request on a demand circuit, too."""
    n, peer = lab.node("n1"), lab.node("p1")
    lab.link(n, peer, ("192.0.2.1/24", "192.0.2.2/24"), names=("to-peer", "to-n"))
    text = BASE.format(rid="1.1.1.1") + 'protocol rip r4 { ipv4 { export all; }; interface "to-*" { demand circuit; }; }'
    u = Udp(peer, "to-n", 520, "224.0.0.9")
    n.start(a, text)
    d = u.expect(lambda d, _: d[0] == 10 and d, "an update")
    check(len(d) == 8 and d[5] == 1, d.hex())
    u.send(update(11, struct.unpack("!H", d[6:8])[0], 1), "192.0.2.1")
    u.send(update(9, 0) + WHOLE4, "192.0.2.1")
    d = u.expect(lambda d, _: d[0] == 10 and d, "an answer")
    check(len(d) == 8 and d[5] == 1, d.hex())


def test_demand_three(lab, a, b):
    """More neighbors on a demand circuit; one of them is lost for a while and
    learns what has changed when it returns."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    switch = lan(lab, nodes, [(f"192.0.2.{i}/24", f"fe80::{i}/64") for i in (1, 2, 3)])
    demand = "demand circuit; retransmit time 200 ms;"

    def conf(i, more=""):
        return config(i, more, ifs="eth-lan", iface=demand)

    for i, n in enumerate(nodes, 1):
        n.start((a, b, a)[i - 1], conf(i))
    lab.wait(lambda: all(has(n, f"10.{j}.0.0/16") and has(n, f"2001:db8:{j}::/48") for n in nodes for j in (1, 2, 3)), 30, "routes")
    switch.ip("link", "set", "p-n3", "nomaster")
    nodes[0].reconfigure(conf(1, "route 10.1.1.0/24 blackhole;"))
    lab.wait(lambda: has(nodes[1], "10.1.1.0/24"), 15, "a change for the remaining neighbor")
    check(lacks(nodes[2], "10.1.1.0/24"), "the third one is not separated")
    # Others gave up; the first sign of life is answered by the table.
    time.sleep(10)
    switch.ip("link", "set", "p-n3", "master", "br0")
    nodes[2].reconfigure(conf(3, "route 10.3.1.0/24 blackhole;"))
    lab.wait(lambda: has(nodes[2], "10.1.1.0/24") and has(nodes[0], "10.3.1.0/24"), 15, "changes of the meantime")


def test_slow_link(lab, a, b):
    """The link is slower than updates. Answers for diagnostic programs, which are asking all
    the time, must not get to the place of a waiting packet, or updates would stop."""
    many = "".join(f"route 10.101.{k // 256}.{k % 256}/32 blackhole;" for k in range(9000))
    n, peer = lab.node("n1"), lab.node("p1")
    lab.link(n, peer, ("192.0.2.1/24", "192.0.2.2/24"), names=("to-peer", "to-n"))
    tc = shutil.which("tc", path=os.environ["PATH"] + ":/usr/sbin:/sbin")
    n.run(*f"{tc} qdisc add dev to-peer root tbf rate 1mbit burst 3000 latency 60s".split())
    u, q = Udp(peer, "to-n", 520, "224.0.0.9"), Udp(peer, "to-n", 520, bind_port=0)
    n.start(a, config(1, many, iface="update time 4;").replace("debug protocols all;", ""))
    lab.wait(lambda: "10.101.0.0/32" in n.routes("10.101.0.0/32"), 20, "routes")
    end = time.monotonic() + 10
    while time.monotonic() < end:
        q.send(header(1) + block4("10.1.0.0/16", 0), "192.0.2.1")
        time.sleep(0.05)
    u.drain()
    end, count = time.monotonic() + 10, 0
    while time.monotonic() < end:
        count += u.receive(1) is not None
    check(count > 300, f"just {count} packets in 10 seconds")


FAST_DEMAND = "demand circuit; retransmit time 300 ms; timeout time 4; garbage time 4;"


def test_demand_metric(lab, a, b):
    """A changed metric applies to routes which were received before."""
    n1, n2 = pair(lab, a, b, config(1, iface=FAST_DEMAND), config(2, iface=FAST_DEMAND))
    for metric in (1, 4, 15, 2):
        n1.reconfigure(config(1, iface=f"{FAST_DEMAND} metric {metric};"))
        nets = ("10.2.0.0/16", "2001:db8:2::/48")
        if metric == 15:
            lab.wait(lambda: all(lacks(n1, net) for net in nets), 15, "no route")
        else:
            lab.wait(lambda: all(has(n1, net, f"metric: {metric + 1}") for net in nets), 15, f"routes with the metric {metric}")


def test_demand_horizon(lab, a, b):
    """The split horizon determines what neighbors have to know, so they are told about it."""
    n, u, _ = alone(lab, a, iface=FAST_DEMAND)
    known, sent = {}, iter(range(1, 1000))

    def expect(want):
        end = time.monotonic() + 8
        while time.monotonic() < end:
            d, _ = u.receive(1) or (b"\0", None)
            if d[0] == 9:
                u.send(update(10, next(sent), 1) + block4("10.7.0.0/16", 1), "192.0.2.1")
            elif d[0] == 10:
                u.send(update(11, struct.unpack("!H", d[6:8])[0], d[5]), "192.0.2.1")
                if d[5]:
                    known.clear()
                known.update({net: r[0] for net, r in routes4(d, 8).items()})
            if "10.1.0.0/16" in known and known.get("10.7.0.0/16") == want:
                return
        check(False, f"advertised {known} instead of the metric {want}")

    expect(16)
    for options, want in (("split horizon no;", 2), ("poison reverse no;", None), ("", 16)):
        n.reconfigure(config(1, iface=f"{FAST_DEMAND} {options}"))
        expect(want)


def test_demand_bfd(lab, a, b):
    """Two of three routers on a demand circuit do not hear each other for a while."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    switch = lan(lab, nodes, [(f"192.0.2.{i}/24", f"fe80::{i}/64") for i in (1, 2, 3)])
    bfd = 'protocol bfd { interface "eth-*" { interval 200 ms; multiplier 5; }; }'
    for i, n in enumerate(nodes, 1):
        n.start((a, b, a)[i - 1], config(i, ifs="eth-lan", iface=f"{FAST_DEMAND} bfd;", extra=bfd))

    def together():
        return all(has(n, f"10.{j}.0.0/16") and has(n, f"2001:db8:{j}::/48") for n in nodes for j in (1, 2, 3))

    def separate(switch_on):
        for i in (1, 2):
            switch.ip("link", "set", f"p-n{i}", "type", "bridge_slave", "isolated", switch_on)

    lab.wait(together, 30, "routes")
    lab.wait(lambda: all(n.show("show bfd sessions").count(" Up ") == 4 for n in nodes), 20, "sessions")
    separate("on")
    lab.wait(lambda: lacks(nodes[0], "10.2.0.0/16") and lacks(nodes[1], "10.1.0.0/16"), 15, "loss of routes")
    # Triggered updates of these changes would make them known to each other again.
    time.sleep(9)
    separate("off")
    lab.wait(together, 40, "return of routes")


def test_demand_same_number(lab, a, b):
    """An update which comes again with the same number (RFC 2091) is acknowledged again."""
    n, u, _ = alone(lab, a, iface=FAST_DEMAND)
    lab.wait(lambda: n.show("show rip interfaces").count(" Up ") == 2, 5, "interfaces")
    pkt = update(10, 7, 1) + block4("10.7.0.0/16", 1)
    for _ in range(3):
        u.send(pkt, "192.0.2.1")
        u.expect(lambda d, _: d[0] == 11 and d[4:8] == pkt[4:8], "an acknowledgement", 2)


def test_demand_unseen(lab, a, b):
    """A router is restarted while one of its neighbors does not hear it."""
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    switch = lan(lab, nodes, [(f"192.0.2.{i}/24", f"fe80::{i}/64") for i in (1, 2, 3)])

    def conf(i, more4="", more6=""):
        return config(i, more4, more6, ifs="eth-lan", iface=FAST_DEMAND)

    def together():
        return all(has(n, f"10.{j}.0.0/16") and has(n, f"2001:db8:{j}::/48") for n in nodes for j in (1, 2, 3))

    for i, n in enumerate(nodes, 1):
        n.start((a, b, a)[i - 1], conf(i, "route 10.99.0.0/16 blackhole;" if i == 1 else ""))
    lab.wait(lambda: together() and has(nodes[2], "10.99.0.0/16"), 30, "routes")
    switch.ip("link", "set", "p-n3", "nomaster")
    nodes[0].stop()
    nodes[0].start(a, conf(1))
    lab.wait(lambda: has(nodes[1], "10.1.0.0/16") and lacks(nodes[1], "10.99.0.0/16"), 20, "the restarted router")
    time.sleep(3)
    switch.ip("link", "set", "p-n3", "master", "br0")
    # The first packet makes them known to each other. Without any change, nobody would send one.
    nodes[2].reconfigure(conf(3, "route 10.98.0.0/16 blackhole;", "route 2001:db8:98::/48 blackhole;"))
    lab.wait(lambda: together() and lacks(nodes[2], "10.99.0.0/16"), 30, "the right state")


def test_demand_late(lab, a, b):
    """A router which was alone for a long time answers the first neighbor at once."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/30", "192.0.2.2/30"), names=("to-n2", "to-n1"))
    n1.start(a, config(1, iface="demand circuit;"))
    time.sleep(33)
    n2.start(b, config(2, iface="demand circuit;"))
    lab.wait(lambda: has(n2, "10.1.0.0/16") and has(n1, "10.2.0.0/16"), 8, "routes")



for t in (test_same_port, test_ipv6_next_hop, test_tag_change, test_queries, test_auth_length, test_no_key, test_demand_repetition, test_demand_empty, test_demand_three, test_demand_metric, test_demand_horizon, test_demand_bfd, test_demand_unseen):
    t.new_only = True
