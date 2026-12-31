"""OSPF: adjacencies, authentication, network types, graceful restart and
changes of configuration."""

import os
import re
import select
import subprocess
import sys

from netlab import Failure, check
from scenarios.ospf_networks import command, configure

HEAD = """
router id {rid};
debug protocols {{ states, events }};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol kernel {{ ipv6 {{ export all; }}; }}
protocol static s6 {{ ipv6; route 2001:db8:{i}::/48 blackhole; }}
"""
V2 = "protocol ospf v2 o2 {{ {opts} ipv4 {{ import all; export where source = RTS_STATIC; }}; {areas} }}\n"
V3 = "protocol ospf v3 o3 {{ {opts} ipv6 {{ import all; export where source = RTS_STATIC; }}; {areas} }}\n"
FAST = "hello 1; dead count 4; wait 2; retransmit 2;"
BOTH = ("o2", "o3")


def conf(i, areas, opts="", v2=True, v3=True):
    s = HEAD.format(rid=f"{i}.{i}.{i}.{i}", i=i)
    if v2:
        s += V2.format(areas=areas, opts=opts)
    if v3:
        s += V3.format(areas=areas, opts=opts)
    return s


def area(ifaces='"*"', opts="", id=0, more=""):
    return f"area {id} {{ {more} interface {ifaces} {{ {FAST} {opts} }}; }};"


def neighbors(node, proto):
    """States of neighbors by their router IDs, for example `Full/DR`."""
    rows = [line.split() for line in node.show(f"show ospf neighbors {proto}").splitlines()[2:]]
    return {r[0]: r[2] for r in rows}


def full(lab, node, count, protos=BOTH, timeout=30):
    def ok():
        for p in protos:
            s = node.show(f"show ospf neighbors {p}")
            if s.count("Full/") != count or len(s.splitlines()) != count + 2:
                raise Failure(s)
        return True

    lab.wait(ok, timeout, f"{count} full neighbors of {node.name}")


def interface(node, proto, name):
    """Values of `show ospf interface` as a dictionary."""
    lines = node.show(f'show ospf interface {proto} "{name}"').splitlines()[2:]
    return dict(re.split(r":\s*", x.strip(), maxsplit=1) for x in lines)


def advertised_routes(i, protos=BOTH):
    return {x for p, x in (("o2", f"10.{i}.0.0/16"), ("o3", f"2001:db8:{i}::/48")) if p in protos}


def has_routes(lab, node, others, protos=BOTH, timeout=20):
    want = {x for i in others for x in advertised_routes(i, protos)}
    lab.wait(lambda: want <= set(node.routes("where source != RTS_STATIC")), timeout, f"routes {want} of {node.name}")


def two(lab):
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), names=("eth0", "eth0"))
    return n1, n2


def lan(lab, count):
    """Nodes connected by a bridge."""
    sw = lab.node("sw")
    sw.ip("link", "add", "br0", "type", "bridge")
    sw.ip("link", "set", "br0", "up")
    nodes = []
    for i in range(1, count + 1):
        n = lab.node(f"n{i}")
        lab.link(n, sw, names=("eth0", f"p{i}"))
        # The link-local address is fe80::ff:fe00:<i>
        n.ip("link", "set", "eth0", "down")
        n.ip("link", "set", "eth0", "address", f"02:00:00:00:00:0{i}")
        n.ip("link", "set", "eth0", "up")
        n.ip("addr", "add", f"192.0.2.{i}/24", "dev", "eth0")
        sw.ip("link", "set", f"p{i}", "master", "br0")
        nodes.append(n)
    return nodes


def test_auth_algorithms(lab, a, b):
    """All methods of authentication, each on a link of its own."""
    v2 = ["simple", "keyed md5", "keyed sha1", "keyed sha256", "hmac md5", "hmac sha1", "hmac sha256", "hmac sha384", "hmac sha512"]
    v3 = [x for x in v2 if x.startswith("hmac")]
    n1, n2 = lab.node("n1"), lab.node("n2")
    for i in range(len(v2)):
        lab.link(n1, n2, (f"192.0.2.{4 * i + 1}/30", f"192.0.2.{4 * i + 2}/30"), names=(f"e{i}", f"e{i}"))

    def areas(algs):
        ifaces = []
        for i, alg in enumerate(algs):
            key = 'authentication simple; password "abc";' if alg == "simple" else 'authentication cryptographic; password "a longer password" { id %d; algorithm %s; };' % (i + 1, alg)
            ifaces.append(f'interface "e{i}" {{ {FAST} type ptp; {key} }};')
        return "area 0 { " + " ".join(ifaces) + " };"

    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf(i, areas(v2), v3=False) + V3.format(opts="", areas=areas(v3)))
    for n in (n1, n2):
        full(lab, n, len(v2), ("o2",))
        full(lab, n, len(v3), ("o3",))


def test_auth_change(lab, a, b):
    """A wrong password is refused; keys and methods change without a new adjacency."""
    n1, n2 = two(lab)

    def c(i, auth):
        return conf(i, area(opts=f"type ptp; {auth}"))

    crypt = "authentication cryptographic; "
    n1.start(a, c(1, crypt + 'password "one" { id 1; };'))
    n2.start(b, c(2, crypt + 'password "two" { id 1; };'))
    for n in (n1, n2):
        lab.wait(lambda: n.log().count("Authentication failed") >= 4, 20, f"refused packets on {n.name}")
        check(not neighbors(n, "o2") and not neighbors(n, "o3"), "there is a neighbor in spite of a wrong password")
    # The first key is used for sending
    configure(n2, c(2, crypt + 'password "one" { id 1; }; password "two" { id 2; };'))
    full(lab, n1, 1)
    full(lab, n2, 1)
    configure(n1, c(1, crypt + 'password "two" { id 2; }; password "one" { id 1; };'))
    configure(n2, c(2, crypt + 'password "two" { id 2; }; password "one" { id 1; };'))
    configure(n1, c(1, crypt + 'password "two" { id 2; };'))
    configure(n2, c(2, crypt + 'password "two" { id 2; };'))
    n1.cli("disable s4")
    n1.cli("disable s6")
    lost_routes(lab, n2, 1)
    for n in (n1, n2):
        full(lab, n, 1)
        for p in BOTH:
            r = re.findall(rf"{p}: Neighbor \S+ on eth0 changed state from Full", n.log())
            check(not r, f"adjacency of {p} was lost on {n.name}")


def roles(node, proto):
    i = interface(node, proto, "eth0")
    return i["State"], i["Designated router (ID)"], i["Backup designated router (ID)"]


def test_election(lab, a, b):
    """Designated routers of a network, and their replacement."""
    nodes = lan(lab, 4)
    impls = (a, b, a, b)

    def start(i, prio):
        nodes[i - 1].start(impls[i - 1], conf(i, area(opts=f"type broadcast; priority {prio};")))

    def wait(who, dr, bdr):
        for i in who:
            me = {dr: "DR", bdr: "Backup"}.get(i, "DROther")
            want = (me, f"{dr}.{dr}.{dr}.{dr}", f"{bdr}.{bdr}.{bdr}.{bdr}")
            for p in BOTH:
                lab.wait(lambda: roles(nodes[i - 1], p) == want or check(False, f"{p}: {roles(nodes[i - 1], p)} is not {want}"), 30, f"roles seen by {nodes[i - 1].name}")

    start(1, 2)
    start(2, 1)
    wait((1, 2), 1, 2)
    # Routers which come later do not take the roles, whatever their priority is
    start(3, 9)
    start(4, 0)
    wait((1, 2, 3, 4), 1, 2)
    for n in nodes[:2]:
        full(lab, n, 3)
    lab.wait(lambda: neighbors(nodes[2], "o2") == {"1.1.1.1": "Full/DR", "2.2.2.2": "Full/BDR", "4.4.4.4": "2-Way/Other"}, 20, "states on n3")
    # The backup is promoted and the best of others becomes the backup
    nodes[0].stop()
    wait((2, 3, 4), 2, 3)
    for n in nodes[1:]:
        has_routes(lab, n, {2, 3, 4} - {int(n.name[1])})
    # A router without priority cannot be any of them
    nodes[1].stop()
    lab.wait(lambda: roles(nodes[2], "o2")[:2] == ("DR", "3.3.3.3"), 30, "the last router")
    check(roles(nodes[2], "o2")[2] == "0.0.0.0", "unexpected backup")


def test_nbma(lab, a, b):
    """Configured neighbors of a network without multicast."""
    nodes = lan(lab, 3)
    def c(i):
        prio = (2, 1, 0)[i - 1]
        v4 = "".join(f"192.0.2.{j}{' eligible' if j < 3 else ''}; " for j in (1, 2, 3) if j != i)
        v6 = "".join(f"fe80::ff:fe00:{j}{' eligible' if j < 3 else ''}; " for j in (1, 2, 3) if j != i)
        opts = f"type nbma; poll 2; strict nonbroadcast; priority {prio}; neighbors {{ %s}};"
        return conf(i, area(opts=opts % v4), v3=False) + V3.format(opts="", areas=area(opts=opts % v6))

    for i, (n, impl) in enumerate(zip(nodes, (a, b, a)), 1):
        n.start(impl, c(i))
    for n in nodes:
        full(lab, n, 2)
        has_routes(lab, n, {1, 2, 3} - {int(n.name[1])})
    check(roles(nodes[2], "o2") == ("DROther", "1.1.1.1", "2.2.2.2"), str(roles(nodes[2], "o2")))
    # A lost neighbor is polled
    nodes[1].stop()
    full(lab, nodes[0], 1)
    nodes[1].start(b, c(2))
    for n in nodes:
        full(lab, n, 2)


def test_ptmp(lab, a, b):
    """A partial mesh: n1 and n3 communicate only through n2."""
    nodes = lan(lab, 3)
    for i, (n, impl) in enumerate(zip(nodes, (a, b, a)), 1):
        peers = {1: (2,), 2: (1, 3), 3: (2,)}[i]
        opts = "type ptmp; strict nonbroadcast; neighbors { %s };"
        v4 = " ".join(f"192.0.2.{j};" for j in peers)
        v6 = " ".join(f"fe80::ff:fe00:{j};" for j in peers)
        n.start(impl, conf(i, area(opts=opts % v4), v3=False) + V3.format(opts="", areas=area(opts=opts % v6)))
    for n, count in zip(nodes, (1, 2, 1)):
        full(lab, n, count)
    for n in nodes:
        has_routes(lab, n, {1, 2, 3} - {int(n.name[1])})
    r = "\n".join(nodes[0].routes("where source != RTS_STATIC")["10.3.0.0/16"])
    check("via 192.0.2.2" in r, r)


def vlinks(lab, impls, auth, protos):
    """The backbone is connected through another area."""
    n1, n2, n3, n4 = nodes = [lab.node(f"n{i}") for i in (1, 2, 3, 4)]
    for i, (x, y) in enumerate(zip(nodes, nodes[1:]), 1):
        lab.link(x, y, (f"192.0.2.{16 * i + 1}/28", f"192.0.2.{16 * i + 2}/28"), (f"2001:db8:f{i}::1/64", f"2001:db8:f{i}::2/64"))
    link = "virtual link %s { hello 1; dead count 4; retransmit 2; " + auth + " };"
    # n2 and n3 are border routers, area 1 is between them, n4 has just area 2
    areas = [
        area(),
        area('"to-n1"') + area('"to-n3"', id=1, more=link % "3.3.3.3"),
        area('"to-n2"', id=1, more=link % "2.2.2.2") + "area 0 { };" + area('"to-n4"', id=2),
        area(id=2),
    ]
    for i, (n, impl, ar) in enumerate(zip(nodes, impls, areas), 1):
        n.start(impl, conf(i, ar, v2="o2" in protos, v3="o3" in protos))

    def up():
        for n in (n2, n3):
            full(lab, n, 3, protos, timeout=60)
        has_routes(lab, n1, (2, 3, 4), protos, timeout=30)
        has_routes(lab, n4, (1, 2, 3), protos, timeout=30)

    up()
    peer = {"o2": "192.0.2.34", "o3": "2001:db8:f2::2"}
    for p in protos:
        s = n2.show(f'show ospf interface {p} "vlink*"')
        check("Virtual link vlink0 to 3.3.3.3" in s and f"Peer IP: {peer[p]}" in s and "State: PtP" in s, s)
    # It goes down together with the path, and up again
    n3.ip("link", "set", "to-n2", "down")
    for p in protos:
        lab.wait(lambda: 'State: Down' in n2.show(f'show ospf interface {p} "vlink0"'), 30, "vlink down")
    n3.ip("link", "set", "to-n2", "up")
    n3.ip("addr", "add", "2001:db8:f2::2/64", "dev", "to-n2", check=False)
    up()


VLINK_AUTH = 'authentication cryptographic; password "abc" { algorithm hmac sha256; };'


def test_vlink(lab, a, b):
    vlinks(lab, (a, b, a, b), "", BOTH)


def test_vlink_auth(lab, a, b):
    """The original does not authenticate OSPFv3 virtual links properly."""
    vlinks(lab, (a, b, a, b), VLINK_AUTH, BOTH if a == b == "new" else ("o2",))


GR = "graceful restart yes; graceful restart time 20;"


LSA = re.compile(r": +(Originating LSA:|LSA) +Type: (\w+), Id: (\S+), Rt: (\S+), Seq: (\w+)")


def acknowledged(lab, node, protos, peer):
    """Wait until the peer acknowledges the helper's own LSAs for each protocol.

    An LSA is acknowledged also by receiving the same one. Packets of OSPFv2 have
    just the last digits of types."""

    def check_log():
        own, seen, source = {}, set(), None
        for line in node.log().splitlines():
            line = line.split("> ", 1)[-1]
            name = line.split(":")[0]
            if m := re.match(r"\w+: (\w+) packet (?:received from nbr (\S+))?", line):
                source = name if m[1] in ("LSACK", "LSUPD") and m[2] == peer else None
            elif name in protos and (m := LSA.search(line)):
                key = (name, m[2][-2:] if name == "o2" else m[2], m[3], m[4])
                if m[1] == "Originating LSA:":
                    own[key] = m[5]
                elif source == name:
                    seen.add((key, m[5]))
        return {key[0] for key in own} == set(protos) and own.items() <= seen

    lab.wait(check_log, 20, f"acknowledgements of LSAs of {node.name}")


def leave(node):
    """The daemon stops for a graceful restart."""
    node.cli("graceful restart")
    node.proc.wait(10)
    node.proc = None


def restart(lab, helper, node, impl, config, protos, peers=1):
    """Restart gracefully. The helper must not lose any route."""
    acknowledged(lab, helper, protos, f"{node.name[1]}." * 3 + node.name[1])
    routes = "where source != RTS_STATIC"
    before = set(helper.routes(routes))
    check(advertised_routes(node.name[1], protos) <= before, f"missing routes before restart on {helper.name}")
    start = len(helper.log())
    def seen(text, node=helper):
        return re.search(text, node.log()[start if node is helper else 0 :])

    leave(node)
    for p in protos:
        lab.wait(lambda: seen(rf"{p}: Neighbor \S+ on \S+ started graceful restart"), 10, f"{p}: helper mode of {helper.name}")
    check(before <= set(helper.routes(routes)), f"routes lost on {helper.name} while {node.name} was down")
    node.start(impl, config, "-R")
    lab.wait(lambda: "Graceful restart done" in node.log(), 40, f"end of the restart of {node.name}")
    # The original flushes its router-LSA at the end of a restart, which may be
    # sooner than the end of the help.
    end = "finished graceful restart" if node.impl == "new" else "(finished graceful restart|Graceful restart canceled)"
    for p in protos:
        lab.wait(lambda: seen(rf"{p}: (Neighbor \S+ on \S+ )?{end}"), 40, f"{p}: end of restart on {helper.name}")
        lab.wait(lambda: seen(f"{p}: Graceful restart finished", node), 10, f"{p}: end of restart on {node.name}")
    full(lab, node, peers, protos)
    # The original forgets routes when it calculates them during the restart
    if helper.impl == node.impl == "new":
        full(lab, helper, peers, protos)
        removed = set(re.findall(r"> removed \[\w+\] (\S+)", helper.log()[start:]))
        lost = (before - set(helper.routes(routes))) | (before & removed)
        check(not lost, f"routes lost on {helper.name}: {lost}")


def gr_conf(i, areas):
    c = conf(i, areas, opts=GR).replace("import all;", "import all; debug { routes };")
    return c.replace("debug protocols { states, events };", "debug protocols { states, events, packets };")


def test_graceful_restart(lab, a, b):
    n1, n2 = two(lab)
    ar = area(opts="type ptp;")
    n1.start(a, gr_conf(1, ar))
    n2.start(b, gr_conf(2, ar))
    for n, o in ((n1, 2), (n2, 1)):
        full(lab, n, 1)
        has_routes(lab, n, (o,))
    restart(lab, n2, n1, a, gr_conf(1, ar), BOTH)
    has_routes(lab, n1, (2,))
    has_routes(lab, n2, (1,))


def test_graceful_restart_dr(lab, a, b):
    """The designated router restarts and takes its role again."""
    nodes = lan(lab, 3)
    ar = [area(opts=f"type broadcast; priority {p}; wait 5;") for p in (9, 5, 1)]
    impls = (a, b, a)
    for i, n in enumerate(nodes):
        n.start(impls[i], gr_conf(i + 1, ar[i]))
    for n in nodes:
        full(lab, n, 2)
        lab.wait(lambda: roles(n, "o2")[1:] == ("1.1.1.1", "2.2.2.2") == roles(n, "o3")[1:], 20, "roles")
        has_routes(lab, n, {1, 2, 3} - {int(n.name[1])})
    restart(lab, nodes[1], nodes[0], a, gr_conf(1, ar[0]), BOTH, 2)
    for p in BOTH:
        check(roles(nodes[0], p) == ("DR", "1.1.1.1", "2.2.2.2"), f"{p}: {roles(nodes[0], p)}")


test_graceful_restart_dr.new_only = True


def lost_routes(lab, node, i):
    lab.wait(lambda: not advertised_routes(i) & set(node.routes()), 20, f"removal of routes of n{i} on {node.name}")


def test_graceful_restart_fails(lab, a, b):
    """A helper gives up when the topology changes, or when it takes too long."""
    n1, n2 = two(lab)
    ar = area(opts="type ptp;")
    n1.start(a, gr_conf(1, ar))
    n2.start(b, gr_conf(2, ar))
    has_routes(lab, n2, (1,))
    acknowledged(lab, n2, BOTH, "1.1.1.1")
    leave(n1)
    helps = lambda: [p for p in BOTH if re.search(rf"{p}: Neighbor \S+ on \S+ started graceful restart", n2.log())]
    lab.wait(lambda: len(helps()) == 2, 10, "helper mode")
    check(advertised_routes(1) <= set(n2.routes()), "routes were lost at once")
    configure(n2, gr_conf(2, area(opts="type ptp; cost 33;")))
    lost_routes(lab, n2, 1)
    for p in BOTH:
        check(f"{p}: Graceful restart canceled for nbr 1.1.1.1 on eth0" in n2.log(), n2.log()[-3000:])
        check(not neighbors(n2, p), "the neighbor stayed")

    n1.start(a, gr_conf(1, ar).replace("restart time 20", "restart time 6"))
    has_routes(lab, n2, (1,))
    acknowledged(lab, n2, BOTH, "1.1.1.1")
    leave(n1)
    lost_routes(lab, n2, 1)
    for p in BOTH:
        check(f"{p}: Graceful restart timer expired for nbr 1.1.1.1 on eth0" in n2.log(), n2.log()[-3000:])


def bulk_routes(count):
    v4 = [f"10.{100 + i // 256}.{i % 256}.0/24" for i in range(count)]
    v6 = ["2001:db8:9::/64"] + [f"2001:db8:9:{i:x}::/64" for i in range(1, count)]
    return v4, v6


def statics(routes):
    return "".join(
        f"protocol static m{family} {{ ipv{family}; " + "".join(f"route {n} blackhole; " for n in nets) + "}\n"
        for family, nets in zip((4, 6), routes, strict=True)
    )


def check_flooding(lab, n1, n2, routes, timeout):
    def external(node):
        return set(node.routes("where source ~ [RTS_OSPF_EXT1, RTS_OSPF_EXT2]"))

    # The original per-router routes stay after the bulk inputs go away.
    permanent = advertised_routes(1)
    all_routes = permanent.union(*routes)
    lab.wait(lambda: external(n2) == all_routes, timeout, "all external routes")
    lab.wait(lambda: external(n1) == advertised_routes(2), timeout, "routes of n2")
    command(n1, "disable m4")
    command(n1, "disable m6")
    lab.wait(lambda: external(n2) == permanent, timeout, "withdrawal of the extra routes")


def test_large_database(lab, a, b):
    """Many LSAs and LSAs longer than the MTU."""
    n1, n2 = two(lab)
    for n in (n1, n2):
        n.ip("link", "set", "eth0", "mtu", "1300")

    def stubs(fmt):
        return " ".join(f"stubnet {fmt.format(i // 256, i % 256, i)} {{ cost 5; }};" for i in range(300))

    v4 = V2.format(opts="", areas=area(opts="type ptp;", more=stubs("172.16.{0}.{1}/32")))
    v6 = V3.format(opts="", areas=area(opts="type ptp;", more=stubs("2001:db8:77:{2:x}::/64")))
    routes = bulk_routes(3000)
    n1.start(a, conf(1, "", v2=False, v3=False) + statics(routes) + v4 + v6)
    n2.start(b, conf(2, "", v2=False, v3=False) + v4.replace("172.16.", "172.18.") + v6.replace(":77:", ":78:"))
    check_flooding(lab, n1, n2, routes, 60)
    lab.wait(lambda: {"172.18.1.43/32", "2001:db8:78:12b::/64"} <= set(n1.routes("where source = RTS_OSPF")), 20, "stub networks of n2")

    def flushed():
        # Only one permanent external LSA per router should remain.
        for p in BOTH:
            text = n2.show(f"show ospf lsadb global {p}")
            routers = re.findall(r"^ [04]005 +\S+ +(\S+)", text, re.M)
            if sorted(routers) != ["1.1.1.1", "2.2.2.2"]:
                return False
        return True

    lab.wait(flushed, 30, "removal of flushed LSAs")


def lossy_link(lab):
    n1, n2, sw = lab.node("n1"), lab.node("n2"), lab.node("sw")
    for i, n in enumerate((n1, n2), 1):
        lab.link(n, sw, names=("eth0", f"p{i}"))
        n.ip("addr", "add", f"192.0.2.{i}/24", "dev", "eth0")
        sw.ip("link", "set", f"p{i}", "promisc", "on")
    tool = os.path.join(os.path.dirname(__file__), "../tools/lossy.py")

    def connect(pattern):
        wire = sw.popen(sys.executable, tool, "p1", "p2", pattern, stdout=subprocess.PIPE)
        with wire.stdout:
            check(select.select([wire.stdout], [], [], 5)[0] and wire.stdout.readline() == b"ready\n", "lossy link failed")
        return wire

    return n1, n2, connect


def test_loss(lab, a, b):
    """Lost packets are sent again."""
    n1, n2, connect = lossy_link(lab)
    connect(".x.")
    routes = bulk_routes(400)
    ar = area(opts="type ptp;").replace("dead count 4", "dead count 8")
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf(i, ar) + (statics(routes) if i == 1 else ""))
    check_flooding(lab, n1, n2, routes, 90)


def test_link(lab, a, b):
    """The state follows the link, unless it is not checked."""
    n1, n2 = two(lab)
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf(i, area()))
    full(lab, n1, 1)

    def states(what):
        return lambda: all(interface(n1, p, "eth0")["State"] == what for p in BOTH)

    n2.ip("link", "set", "eth0", "down")
    lab.wait(states("Loopback"), 10, "loss of link")
    check(not neighbors(n1, "o2") and not neighbors(n1, "o3"), "neighbors without a link")
    n2.ip("link", "set", "eth0", "up")
    full(lab, n1, 1)
    configure(n1, conf(1, area(opts="check link no;")))
    n2.ip("link", "set", "eth0", "down")
    # The link is not checked, so it is the end of neighbors which matters
    lab.wait(lambda: not neighbors(n1, "o2") and not neighbors(n1, "o3"), 20, "inactivity")
    check(not states("Loopback")(), "link was checked")
    configure(n1, conf(1, area()))
    lab.wait(states("Loopback"), 10, "check of the link after a change")
    n2.ip("link", "set", "eth0", "up")
    full(lab, n1, 1)


def test_instances(lab, a, b):
    """More protocols on one link are distinguished by instance IDs."""
    n1, n2 = two(lab)
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        c = conf(i, area(opts="type ptp;"))
        c += V2.format(opts="instance id 5;", areas=area(opts="type ptp;")).replace("o2", "p2")
        c += V3.format(opts="", areas=area('"eth0" instance 5', "type ptp;")).replace("o3", "p3")
        n.start(impl, c)
    protos = ("o2", "o3", "p2", "p3")
    for n in (n1, n2):
        full(lab, n, 1, protos)
    # An ID known just to one side
    configure(n2, conf(2, area('"eth0" instance 7', "type ptp;")))
    for p in protos:
        lab.wait(lambda: not neighbors(n1, p), 20, f"no neighbors of {p}")


def test_instances_of_one_protocol(lab, a, b):
    """LSAs with link scope of interfaces on one device do not collide."""
    n1, n2 = two(lab)
    both = area('"eth0"', "type ptp;") + area('"eth0" instance 5', "type ptp;", id=1)
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf(i, both))
    for n in (n1, n2):
        full(lab, n, 2)
    # The original has one LSA for both of them
    for n in [n for n in (n1, n2) if n.impl == "new"]:
        lsas = lambda: re.findall(r"^Link|^ 0008", n.show("show ospf lsadb link self o3"), re.M)
        lab.wait(lambda: lsas() == ["Link", " 0008"] * 2, 10, "link-LSAs in two domains")
    return None if "new" in (a, b) else "nothing to test in this pair"


test_instances_of_one_protocol.new_only = True


def test_secondary(lab, a, b):
    """An interface may be created for a secondary address."""
    n1, n2 = two(lab)
    n1.ip("addr", "add", "192.0.2.5/24", "dev", "eth0")
    n1.start(a, conf(1, area("192.0.2.5/32", "type ptp; secondary;"), v3=False))
    n2.start(b, conf(2, area(opts="type ptp;"), v3=False))
    full(lab, n2, 1, ("o2",))
    check("192.0.2.5" in n2.show("show ospf neighbors o2"), n2.show("show ospf neighbors o2"))
    configure(n1, conf(1, area(opts="type ptp; secondary;"), v3=False))
    lab.wait(lambda: "192.0.2.1" in n2.show("show ospf neighbors o2"), 20, "the primary address")
    full(lab, n2, 1, ("o2",))


test_secondary.new_only = True


def test_unnumbered(lab, a, b):
    """Point-to-point links with addresses of peers."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, names=("eth0", "eth0"))
    n1.ip("addr", "add", "192.0.2.1", "peer", "198.51.100.2/32", "dev", "eth0")
    n2.ip("addr", "add", "198.51.100.2", "peer", "192.0.2.1/32", "dev", "eth0")
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf(i, area()))
    for n, o in ((n1, 2), (n2, 1)):
        full(lab, n, 1)
        has_routes(lab, n, (o,))
        check(interface(n, "o2", "eth0")["Type"] == "ptp", n.show("show ospf interface o2"))


def test_ttl_security(lab, a, b):
    n1, n2 = two(lab)

    def c(i, sec):
        return conf(i, area(opts=f"type ptp; ttl security {sec};"))

    n1.start(a, c(1, "yes"))
    n2.start(b, c(2, "yes"))
    full(lab, n1, 1)
    full(lab, n2, 1)
    # Without it, packets are sent with TTL 1
    configure(n2, c(2, "no"))
    lab.wait(lambda: "wrong TTL (1)" in n1.log() and not neighbors(n1, "o2") and not neighbors(n1, "o3"), 20, "check of TTL")
    configure(n2, c(2, "tx only"))
    full(lab, n1, 1)
    full(lab, n2, 1)


def test_real_broadcast(lab, a, b):
    nodes = lan(lab, 3)
    for i, (n, impl) in enumerate(zip(nodes, (a, b, a)), 1):
        n.ip("addr", "del", f"192.0.2.{i}/24", "dev", "eth0")
        n.ip("addr", "add", f"192.0.2.{i}/24", "brd", "+", "dev", "eth0")
        n.start(impl, conf(i, area(opts="type broadcast; real broadcast;"), v3=False))
    for n in nodes:
        full(lab, n, 2, ("o2",))
        has_routes(lab, n, {1, 2, 3} - {int(n.name[1])}, ("o2",))
        check("broadcast (real)" in n.show("show ospf interface o2"), n.show("show ospf interface o2"))


def test_reconfigure(lab, a, b):
    """Options change without a loss of the adjacency when that is possible."""
    n1, n2 = two(lab)
    base = "type ptp;"
    n1.start(a, conf(1, area(opts=base)))
    n2.start(b, conf(2, area(opts=base)))
    full(lab, n1, 1)
    has_routes(lab, n2, (1,))

    def soft(opts, more="", **what):
        configure(n1, conf(1, area(opts=base + opts), more))
        for p in BOTH:
            lab.wait(lambda: what.items() <= interface(n1, p, "eth0").items(), 5, f"new values of {opts}")
        full(lab, n1, 1)
        check("changed state from Full" not in n1.log(), f"adjacency was lost by {opts}")

    soft("cost 77;", Cost="77")
    lab.wait(lambda: "(150/77)" in str(n1.routes("where source != RTS_STATIC")), 15, "the new cost")
    soft("cost 77; priority 9; ecmp weight 3; transmit delay 3; retransmit 3;", Priority="9")
    soft("rx buffer large; tx length 600;", Cost="10")
    soft("", "ecmp no; stub router; merge external; tick 2; graceful restart no;")
    soft("", "", Cost="10")
    # The type changes the interface
    configure(n1, conf(1, area(opts="type broadcast;")))
    for p in BOTH:
        lab.wait(lambda: interface(n1, p, "eth0").get("Type") == "broadcast", 5, f"broadcast {p}")
    configure(n2, conf(2, area(opts="type broadcast;")))
    full(lab, n1, 1)
    # Different intervals refuse each other
    configure(n1, conf(1, area(opts="type broadcast;").replace("hello 1;", "hello 2;")))
    lab.wait(lambda: "hello interval mismatch" in n2.log() and not neighbors(n2, "o2") and not neighbors(n2, "o3"), 25, "mismatch")
    configure(n2, conf(2, area(opts="type broadcast;").replace("hello 1;", "hello 2;")))
    full(lab, n1, 1)
    # Check the applied area type independently of how the daemon changes it.
    for kind, nssa in (("nssa;", "Yes"), ("", "No")):
        for i, node in enumerate((n1, n2), 1):
            configure(node, conf(i, "area 0 { };" + area(id=1, more=kind)))
        full(lab, n1, 1)
        for node in (n1, n2):
            for p in BOTH:
                status = node.show(f"show ospf {p}").partition("Area: 0.0.0.1 ")[2]
                check(f"NSSA:\t{nssa}" in status, f"{node.name} {p}: {status}")
    for i, node in enumerate((n1, n2), 1):
        configure(node, conf(i, area()))
    full(lab, n1, 1)
    has_routes(lab, n1, (2,))
    # Removal
    configure(n1, conf(1, "area 0 { };"))
    lab.wait(lambda: not neighbors(n2, "o2") and not neighbors(n2, "o3"), 10, "goodbye")


INTERFACES = {
    "o2": """o2:
Interface eth0 (192.0.2.0/24)
	Type: broadcast
	Area: 0.0.0.0 (0)
	State: DR
	Priority: 9
	Cost: 10
	ECMP weight: 1
	Hello timer: 1
	Wait timer: 2
	Dead timer: 4
	Retransmit timer: 2
	Designated router (ID): 1.1.1.1
	Designated router (IP): 192.0.2.1
	Backup designated router (ID): 2.2.2.2
	Backup designated router (IP): 192.0.2.2
Interface eth1 (peer 198.51.100.2)
	Type: ptp
	Area: 0.0.0.1 (1)
	State: PtP
	Priority: 1
	Cost: 5
	ECMP weight: 7
	Hello timer: 1
	Wait timer: 2
	Dead timer: 4
	Retransmit timer: 2
Interface dum0 (203.0.113.0/24)
	Type: nbma (strict)
	Area: 1.2.3.4 (16909060)
	State: DROther (stub)
	Priority: 0
	Cost: 10
	ECMP weight: 1
	Hello timer: 10
	Poll timer: 20
	Wait timer: 40
	Dead timer: 40
	Retransmit timer: 5
	Designated router (ID): 0.0.0.0
	Designated router (IP): 0.0.0.0
	Backup designated router (ID): 0.0.0.0
	Backup designated router (IP): 0.0.0.0""",
}


def test_show(lab, a, b):
    """Commands have the same output."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), names=("eth0", "eth0"))
    lab.link(n1, n2, names=("eth1", "eth1"))
    n1.ip("addr", "add", "192.0.2.1", "peer", "198.51.100.2/32", "dev", "eth1")
    n2.ip("addr", "add", "198.51.100.2", "peer", "192.0.2.1/32", "dev", "eth1")
    n1.ip("link", "add", "dum0", "type", "dummy")
    n1.ip("addr", "add", "203.0.113.1/24", "dev", "dum0")
    n1.ip("link", "set", "dum0", "up")
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        areas = area('"eth0"', f"priority {9 // i};")
        areas += area('"eth1"', "type ptp; cost 5; ecmp weight 7;", id=1)
        areas += 'area 1.2.3.4 { interface "dum0" { stub; type nbma; strict nonbroadcast; priority 0; }; };'
        n.start(impl, conf(i, areas, "ecmp yes;"))
        if i == 1:
            lab.wait(lambda: roles(n1, "o2")[0] == "DR" == roles(n1, "o3")[0], 20, "election")
    full(lab, n1, 2)
    lab.wait(lambda: roles(n1, "o2")[2] == "2.2.2.2", 20, "backup")
    s = n1.show("show ospf interface o2")
    check(s == INTERFACES["o2"], s)
    check(n1.show('show ospf interface o2 "eth1"') == "\n".join(s.splitlines()[:1] + s.splitlines()[16:27]), "one interface")
    check(n1.show('show ospf interface o2 "nothing"') == "o2:", "no interface")
    six = n1.show("show ospf interface o3")
    for x in ("Interface eth0 (IID 0)", "Designated router (IP): fe80::", "Interface dum0 (IID 0)", "Backup designated router (IP): ::"):
        check(x in six, six)
    s = re.sub(r" \d\.\d{3}\t", " T\t", n1.show("show ospf neighbors o2"))
    want = (
        "o2:\n"
        "Router ID   \tPri\t     State     \tDTime\tInterface  Router IP\n"
        "2.2.2.2     \t  4\tFull/BDR  \t T\teth0       192.0.2.2\n"
        "2.2.2.2     \t  1\tFull/PtP  \t T\teth1       198.51.100.2"
    )
    check(s.replace("\t  T", "\t T") == want, s)
    check(n1.show('show ospf neighbors o2 "eth1"').count("2.2.2.2") == 1, "pattern")
    n1.cli("disable o2")
    for what in ("interface", "neighbors"):
        check(n1.show(f"show ospf {what} o2") == "o2: is not up", n1.show(f"show ospf {what} o2"))
        r = n1.cli(f"show ospf {what} nothing")
        check(r[-1][0] >= 8000, str(r))


def test_bfd(lab, a, b):
    """A failure is found by BFD much sooner than by missing Hello packets."""
    nodes = lan(lab, 2)
    n1, n2 = nodes
    sw = lab.nodes["sw"]

    def c(i, bfd):
        ar = area(opts=f"type ptp; bfd {bfd};").replace("dead count 4", "dead count 100")
        return conf(i, ar) + 'protocol bfd { interface "*" { interval 100 ms; multiplier 5; }; }\n'

    for i, (n, impl) in enumerate(zip(nodes, (a, b)), 1):
        n.start(impl, c(i, "yes"))
    for n in nodes:
        full(lab, n, 1)
        lab.wait(lambda: n.show("show bfd sessions").count(" Up ") == 2, 20, f"BFD sessions of {n.name}")
    sw.ip("link", "set", "p2", "nomaster")
    for n in nodes:
        lab.wait(lambda: not neighbors(n, "o2") and not neighbors(n, "o3"), 20, f"loss of neighbors of {n.name}")
        for p in BOTH:
            check(re.search(rf"{p}: BFD session down for nbr \S+ on eth0", n.log()), n.log()[-2000:])
    sw.ip("link", "set", "p2", "master", "br0")
    for n in nodes:
        full(lab, n, 1)
        lab.wait(lambda: n.show("show bfd sessions").count(" Up ") == 2, 20, f"new BFD sessions of {n.name}")
    # An administrative end of sessions is not a failure
    lost = lambda n: n.log().count("changed state from Full")
    before = [lost(n) for n in nodes]
    configure(n1, c(1, "no"))
    lab.wait(lambda: " Up " not in n2.show("show bfd sessions"), 20, "end of sessions")
    configure(n2, c(2, "no"))
    lab.wait(lambda: "192.0.2.1" not in n2.show("show bfd sessions"), 10, "removal of sessions")
    for n in nodes:
        full(lab, n, 1)
    # The original just removes its session, so the other side takes it for a failure
    if n1.impl == "new":
        check([lost(n) for n in nodes] == before, "adjacencies were lost")


DAMPING = "damping { half life 10; reuse 700; suppress 1500; max suppress time 30; withdraw penalty 1000; };"


def test_link_damping(lab, a, b):
    """A link which flaps is not used for some time."""
    n1, n2 = two(lab)
    n1.start(a, conf(1, area(opts=f"type ptp; link {DAMPING}")))
    n2.start(b, conf(2, area(opts="type ptp;")))
    full(lab, n1, 1)
    damping = lambda p: interface(n1, p, "eth0")["Link damping"]
    check(all(damping(p) == "penalty 0" for p in BOTH), damping("o2"))
    for _ in range(10):
        n2.ip("link", "set", "eth0", "down")
        lab.wait(lambda: all(interface(n1, p, "eth0")["State"] == "Loopback" for p in BOTH), 10, "loss of link")
        done = all("suppressed for" in damping(p) for p in BOTH)
        n2.ip("link", "set", "eth0", "up")
        if done:
            break
        lab.wait(lambda: all(interface(n1, p, "eth0")["State"] == "PtP" for p in BOTH), 10, "return of link")
    for p in BOTH:
        lab.wait(lambda: f"{p}: Link of eth0 is not stable, suppressed for" in n1.log(), 10, "suppression")
        check(interface(n1, p, "eth0")["State"] == "Loopback", n1.show("show ospf interface"))
    full(lab, n1, 1, timeout=40)
    check(all("suppressed" not in damping(p) for p in BOTH), damping("o2"))


test_link_damping.new_only = True


def test_neighbor_damping(lab, a, b):
    """An adjacency which flaps is not established for some time."""
    n1, n2 = two(lab)
    ar = area(opts="type ptp;")
    n1.start(a, conf(1, area(opts=f"type ptp; neighbor {DAMPING}")))
    n2.start(b, conf(2, ar))
    damped = lambda p: "(damped for" in n1.show(f"show ospf neighbors {p}")
    for _ in range(10):
        full(lab, n1, 1)
        for p in BOTH:
            n2.cli(f"disable {p}")
            lab.wait(lambda: not neighbors(n1, p) or neighbors(n1, p) == {"2.2.2.2": "Init/PtP"}, 10, "goodbye")
        for p in BOTH:
            n2.cli(f"enable {p}")
        lab.wait(lambda: all(neighbors(n1, p).get("2.2.2.2", "") not in ("", "Init/PtP") for p in BOTH), 10, "return of neighbors")
        if all(damped(p) for p in BOTH):
            break
    for p in BOTH:
        check(neighbors(n1, p) == {"2.2.2.2": "2-Way/PtP"}, n1.show(f"show ospf neighbors {p}"))
    # Without damping, there is no reason to wait
    configure(n1, conf(1, ar))
    full(lab, n1, 1, timeout=8)


test_neighbor_damping.new_only = True
