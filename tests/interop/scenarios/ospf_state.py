"""OSPF: adjacencies, authentication, network types, graceful restart and
changes of configuration."""

import re

from netlab import Failure, check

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


def has_routes(lab, node, others, protos=BOTH, timeout=20):
    want = [x for i in others for p, x in (("o2", f"10.{i}.0.0/16"), ("o3", f"2001:db8:{i}::/48")) if p in protos]
    lab.wait(lambda: set(want) <= set(node.routes("where source != RTS_STATIC")), timeout, f"routes {want} of {node.name}")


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
    n2.reconfigure(c(2, crypt + 'password "one" { id 1; }; password "two" { id 2; };'))
    full(lab, n1, 1)
    full(lab, n2, 1)
    n1.reconfigure(c(1, crypt + 'password "two" { id 2; }; password "one" { id 1; };'))
    n2.reconfigure(c(2, crypt + 'password "two" { id 2; }; password "one" { id 1; };'))
    n1.reconfigure(c(1, crypt + 'password "two" { id 2; };'))
    n2.reconfigure(c(2, crypt + 'password "two" { id 2; };'))
    n1.cli("disable s4")
    n1.cli("disable s6")
    old = {"10.1.0.0/16", "2001:db8:1::/48"}
    lab.wait(lambda: not old & set(n2.routes()), 15, "withdraw with the new key")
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


def restart(lab, helper, node, impl, config, protos, peers=1):
    """Restart gracefully. The helper must not lose any route."""
    start = len(helper.log())

    def seen(text, node=helper):
        return re.search(text, node.log()[start if node is helper else 0 :])

    node.cli("graceful restart")
    node.proc.wait(10)
    node.proc = None
    for p in protos:
        lab.wait(lambda: seen(rf"{p}: Neighbor \S+ on \S+ started graceful restart"), 10, f"{p}: helper mode of {helper.name}")
    node.start(impl, config, "-R")
    for p in protos:
        lab.wait(lambda: seen(rf"{p}: Neighbor \S+ on \S+ finished graceful restart"), 40, f"{p}: end of restart on {helper.name}")
        lab.wait(lambda: seen(f"{p}: Graceful restart finished", node), 10, f"{p}: end of restart on {node.name}")
    full(lab, node, peers, protos)
    # The original forgets routes when it calculates them during the restart
    if helper.impl == "new":
        check(not seen("removed"), f"routes or neighbors were lost on {helper.name}")


def gr_conf(i, areas):
    return conf(i, areas, opts=GR).replace("import all;", "import all; debug { routes };")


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
