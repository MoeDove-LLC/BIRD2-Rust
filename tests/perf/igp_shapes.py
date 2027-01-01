#!/usr/bin/env python3
"""Loads of interior gateway protocols which are not usual, but where a wrong choice of a
data structure shows: many areas, neighbors, interfaces and protocols, large LSAs, colliding
identifiers, networks in random order with attributes of their own.

    igp_shapes.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                  [--size PERCENT] [load...]

Neighbors of the tested daemon are parts of the script, see `ospf_area.py` and
`distance_vector.py`. The size is a multiple of the usual one in percents, so that growth of
times can be seen.
"""

import os
import random
import resource
import socket
import struct
import threading
import time

import distance_vector
import meter
import ospf_area
from benchmark import count as route_count
from ospf_area import TESTED, V2, Speaker
from phases import check, parse_arguments, plan, run_loads, start_measured

HEAD = "router id 10.255.0.1; protocol device { scan time 3600; }\n"


def scaled(args, n):
    return max(1, n * args.size // 100)


class Links:
    """Links l0, l1, ... between this namespace and the node, removed at the end."""

    def __init__(self, node, count, address="10.0.{}"):
        self.count = count
        os.system("echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad")
        for i in range(count):
            a = address.format(i)
            os.system(f"ip link add l{i} type veth peer name l{i} netns {node.ns} && ip addr add {a}.2/24 dev l{i} && ip link set l{i} up")
            node.ip("addr", "add", f"{a}.1/24", "dev", f"l{i}")
            node.ip("link", "set", f"l{i}", "up")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for i in range(self.count):
            os.system(f"ip link del l{i} 2> /dev/null")


class Reader:
    """Flow control for speakers"""

    def __init__(self, pid):
        self.pid = pid

    wait_for_reader = meter.Meter.wait_for_reader


def count(node, proto):
    return route_count(node, f"protocol {proto}")


def settle(m, quiet, deadline=None):
    """Wait until there is only little regular work, as checks of a large database every
    second."""
    end = m.node.lab.phase_deadline = m.t + 300 if deadline is None else deadline
    m.last_activity = meter.wait_quiet(m, (time.monotonic(), m.cpu_time()), quiet, 0.02, end)
    m.end = m.cpu_time(), m.read()
    check(time.monotonic() < end, "the daemon is still busy")


def phase(m, what, action, condition=None, quiet=1.2, timeout=120, seen_by=()):
    """Measure the daemon's activity and when speakers saw their last change."""
    m.restart()
    end = m.node.lab.phase_deadline = m.t + timeout
    action()
    while condition and not condition():
        check(time.monotonic() < end, f"{what}: timeout")
        time.sleep(0.1)
    settle(m, quiet, end)
    m.report(what, delivered=max((s.last_change for s in seen_by), default=None))


# OSPF


def in_area(area):
    """Formats of OSPFv2 for another area than the backbone"""

    class Format(V2):
        @staticmethod
        def packet(kind, rid, body):
            head = struct.pack("!BBHIIHHQ", 2, kind, 24 + len(body), rid, area, 0, 0, 0)
            return head[:12] + struct.pack("!H", ospf_area.checksum(head + body + bytes(len(body) % 2))) + head[14:] + body

    return Format


def router_lsa(speaker, rid, links, flags=0):
    """Links are (type, ID, data, metric)."""
    body = struct.pack("!BBH", flags, 0, len(links))
    body += b"".join(struct.pack("!IIBBH", a, b, t, 0, m) for t, a, b, m in links)
    return speaker.add(V2.ROUTER, rid, rid, body)


def to_tested(speaker):
    return 1, TESTED, speaker.address, 10


def star(speaker, base, routers, nets, metric=10):
    """Routers connected to the speaker, each of them with some networks. Returns a function
    which changes the metric of one of them."""

    def leaf(i, metric=metric):
        links = [(1, speaker.rid, base + i, metric)]
        links += [(3, base + (i * nets + n << 8), 0xFFFFFF00, 10) for n in range(nets)]
        return router_lsa(speaker, base + i + 1, links)

    router_lsa(speaker, speaker.rid, [to_tested(speaker), *((1, base + i + 1, base + i, 10) for i in range(routers))])
    for i in range(routers):
        leaf(i)
    return leaf


class Speakers:
    """Running speakers, stopped at the end"""

    def __init__(self, node, m, formats):
        index = lambda i: int(node.ip("-o", "link", "show", f"l{i}").split(":")[0])
        self.list = [Speaker(fmt, i, index(i)) for i, fmt in enumerate(formats)]
        for s in self.list:
            s.meter = Reader(m.pid)

    def __enter__(self):
        return self.list

    def __exit__(self, *_):
        for s in self.list:
            s.running = False
        for s in self.list:
            if s.is_alive():
                s.join()


def ospf(options="", areas=None, links='interface "l*" { type ptp; hello 1; dead count 30; };', channel="ipv4 { import all; export all; };"):
    areas = areas or f"area 0 {{ {links} }};"
    return f"protocol ospf v2 o {{ {channel} {options} {areas} }}\n"


def one_by_one(changes, wait=1.1):
    for change in changes:
        change()
        time.sleep(wait)


def ospf_areas(args, node, impl):
    """Border router of many areas"""
    areas, routers = scaled(args, 20), 50
    config = HEAD + ospf(areas="".join(f'area {i} {{ interface "l{i}" {{ type ptp; hello 1; dead count 30; }}; }};' for i in range(areas)))
    with Links(node, areas):
        m = start_measured(node, impl, config)
        with Speakers(node, m, [in_area(i) for i in range(areas)]) as speakers:
            settle(m, 1.5)
            changes = [star(s, 0x14000000 + (i << 20), routers, 4) for i, s in enumerate(speakers)]
            nets = areas * routers * 4 + areas
            phase(m, "databases learned", lambda: [s.start() for s in speakers], lambda: count(node, "o") == nets, 7)
            for what, speaker, change in ("the backbone", speakers[0], changes[0]), ("another area", speakers[-1], changes[-1]):
                phase(m, f"10 changes in {what}", lambda: one_by_one(lambda i=i: speaker.flood([change(i, 20)]) for i in range(10)))
            phase(m, "nothing for 5 s", lambda: time.sleep(5))
            phase(m, "protocol disabled", lambda: node.cli("disable o"))
            return [m]


def ospf_forwarding(args, node, impl):
    """External routes with many forwarding addresses"""
    routes = scaled(args, 50_000)
    with Links(node, 1):
        m = start_measured(node, impl, HEAD + ospf())
        with Speakers(node, m, [V2]) as [s]:
            settle(m, 1.5)
            change = star(s, 0x14000000, 60, 8)

            def external(i, metric=100):
                addr = 0x14000000 + (i % 480 << 8) + 1 + i // 480 % 250
                return s.add(V2.EXTERNAL, 0x28000000 + (i << 8), 0x14000001, struct.pack("!IIII", 0xFFFFFF00, 0x80000000 | metric, addr, 0))

            s.add(V2.ROUTER, 0x14000001, 0x14000001, b"\2" + s.db[struct.pack("!HII", V2.ROUTER, 0x14000001, 0x14000001)][21:])
            for i in range(routes):
                external(i)
            phase(m, "database learned", s.start, lambda: count(node, "o") == routes + 60 * 8 + 1, 6)
            phase(m, "10 changes of links", lambda: one_by_one(lambda i=i: s.flood([change(i, 20)]) for i in range(1, 11)))
            phase(m, "10 changes of external routes", lambda: one_by_one(lambda i=i: s.flood([external(i, 200)]) for i in range(10)))
            return [m]


def exported(args, node, impl, nets, options="", attributes=lambda i: "", via="blackhole", rounds=2):
    """Static routes sent to one neighbor and withdrawn"""
    routes = "\n".join(f"route {n} {via} {attributes(i)};" for i, n in enumerate(nets))
    with Links(node, 2):
        config = HEAD + ospf(options, links='interface "l0" { type ptp; hello 1; dead count 30; }; interface "l1" { stub; };')
        m = start_measured(node, impl, config + f"protocol static s {{ disabled; ipv4; {routes} }}\n")
        with Speakers(node, m, [V2]) as [s]:
            router_lsa(s, s.rid, [to_tested(s)])
            s.start()
            settle(m, 6)
            kind = struct.pack("!H", V2.EXTERNAL)
            # The original does not export networks without an ID.
            seen = lambda old: lambda: s.count(kind, old, TESTED) >= len(nets) // 2
            for i in range(rounds):
                phase(m, ["exported", "exported again"][i], lambda: node.cli("enable s"), seen(False), 6, seen_by=[s])
                phase(m, ["withdrawn", "withdrawn again"][i], lambda: node.cli("disable s"), seen(True), 6, seen_by=[s])
            return [m]


def ospf_ids(args, node, impl):
    """Hosts with addresses which are the best LSA IDs of their networks"""
    n = scaled(args, 10_000)
    nets = [f"40.{i >> 8}.{i & 255}.0/24" for i in range(n)] + [f"40.{i >> 8}.{i & 255}.{0 if i % 2 else 255}/32" for i in range(n)]
    # The original exports just a part of them for the second time.
    return exported(args, node, impl, nets, rounds=1)


def ospf_attributes(args, node, impl):
    """Exported networks in random order, each with its own attributes and one of many next hops"""
    nets = [f"40.{i >> 16}.{i >> 8 & 255}.{i & 255}/32" for i in random.Random(1).sample(range(1 << 21), scaled(args, 30_000))]
    attributes = lambda i: f"via 10.0.1.{2 + i % 250} {{ ospf_metric2 = {1 + i}; ospf_tag = {i * 7}; }}"
    return exported(args, node, impl, nets, attributes=attributes, via="")


def ospf_ecmp(args, node, impl):
    """Grid of routers with equal metrics, so there are many paths, through all neighbors"""
    side, neighbors = 40 * max(1, round((args.size / 100) ** 0.5 * 10)) // 10, 4
    with Links(node, neighbors):
        m = start_measured(node, impl, HEAD + ospf("ecmp limit 16;"))
        with Speakers(node, m, [V2] * neighbors) as speakers:
            settle(m, 1.5)
            first = speakers[0]
            # Neighbors are on one side of the grid.
            rid = lambda x, y: speakers[x].rid if y == 0 and x < neighbors else 0x0A000000 + y * side + x

            def router(x, y, metric=10):
                near = [(x + a, y + b) for a, b in ((-1, 0), (1, 0), (0, -1), (0, 1))]
                number = y * side + x
                links = [(1, rid(a, b), 0x64400000 + number, metric) for a, b in near if 0 <= a < side and 0 <= b < side]
                links.append((3, 0x14000000 + (number << 8), 0xFFFFFF00, 10))
                if y == 0 and x < neighbors:
                    links.append(to_tested(speakers[x]))
                return router_lsa(first, rid(x, y), links)

            for x in range(side):
                for y in range(side):
                    router(x, y)
            for s in speakers[1:]:
                s.start()
            settle(m, 6)
            phase(m, "database learned", first.start, lambda: count(node, "o") >= side * side, 6)
            phase(m, "20 changes of links", lambda: one_by_one(lambda i=i: first.flood([router(5 + i, side // 2, 9 + i % 3)]) for i in range(20)))
            return [m]


def ospf_large_lsas(args, node, impl):
    """A router with thousands of links and one with thousands of networks"""
    n = scaled(args, 4000)
    with Links(node, 1):
        m = start_measured(node, impl, HEAD + ospf())
        with Speakers(node, m, [V2]) as [s]:
            settle(m, 1.5)
            change = star(s, 0x14000000, n, 1)

            def networks(metric):
                links = [(1, s.rid, 0x32000000, 10)] + [(3, 0x32000000 + (i << 8), 0xFFFFFF00, metric) for i in range(n)]
                return router_lsa(s, 0x32000001, links)

            links = [to_tested(s), (1, 0x32000001, 0x32000001, 10), *((1, 0x14000001 + i, 0x14000000 + i, 10) for i in range(n))]
            router_lsa(s, s.rid, links)
            networks(10)
            phase(m, "database learned", s.start, lambda: count(node, "o") == 2 * n + 1, 6)
            phase(m, "10 changes of a leaf", lambda: one_by_one(lambda i=i: s.flood([change(i, 20)]) for i in range(10)))
            phase(m, "10 changes of all networks", lambda: one_by_one(lambda i=i: s.flood([networks(20 + i)]) for i in range(10)))
            return [m]


def ospf_neighbors(args, node, impl):
    """Flooding to many neighbors"""
    neighbors, routes = scaled(args, 40), 3000
    with Links(node, neighbors):
        m = start_measured(node, impl, HEAD + ospf())
        with Speakers(node, m, [V2] * neighbors) as speakers:
            first, *others = speakers
            for s in others:
                router_lsa(s, s.rid, [to_tested(s)])
                s.start()
            settle(m, 7)
            router_lsa(first, first.rid, [to_tested(first)], 2)
            external = lambda i, metric: first.add(V2.EXTERNAL, 0x28000000 + (i << 8), first.rid, struct.pack("!IIII", 0xFFFFFF00, 0x80000000 | metric, 0, 0))
            for i in range(routes):
                external(i, 100)
            kind = struct.pack("!H", V2.EXTERNAL)
            phase(m, "database flooded", first.start, lambda: all(s.count(kind) == routes for s in others), 6, seen_by=others)
            changed = [external(i, 200) for i in range(routes)]
            phase(m, "all changed", lambda: first.flood(changed, True), lambda: not first.pending, 6, seen_by=others)
            phase(m, "nothing for 5 s", lambda: time.sleep(5))
            # Every second neighbor is lost.
            phase(m, "a half of neighbors lost", lambda: [node.ip("link", "set", f"l{i}", "down") for i in range(1, neighbors, 2)], quiet=6)
            return [m]


def ospf_interfaces(args, node, impl):
    """Many interfaces of the daemon itself"""
    n = scaled(args, 500)
    batch = "".join(f"link add d{i} type dummy\naddr add 20.{i >> 8}.{i & 255}.1/24 dev d{i}\nlink set d{i} up\n" for i in range(n))
    nets = "\n".join(f"route 40.{i >> 8}.{i & 255}.0/24 via 20.{i % n >> 8}.{i % n & 255}.2;" for i in range(20_000))
    with Links(node, 1):
        node.ip("-batch", node.write("ifaces", batch))
        config = HEAD + ospf(links='interface "l0" { type ptp; hello 1; dead count 30; }; interface "d*" { type ptp; };')
        m = start_measured(node, impl, config + f"protocol static s {{ disabled; ipv4; {nets} }}\n")
        with Speakers(node, m, [V2]) as [s]:
            router_lsa(s, s.rid, [to_tested(s)])
            s.start()
            settle(m, 6)
            m.report("start")
            kind = struct.pack("!H", V2.EXTERNAL)
            phase(m, "static routes exported", lambda: node.cli("enable s"), lambda: s.count(kind) == 20_000, 6, seen_by=[s])
            phase(m, "nothing for 20 s", lambda: time.sleep(20))
            change = lambda i, to: lambda: node.ip("link", "set", f"d{i}", to)
            phase(m, "10 interfaces go down", lambda: one_by_one([change(i, "down") for i in range(10)], 0.5), quiet=6)
            phase(m, "they come up", lambda: one_by_one([change(i, "up") for i in range(10)], 0.5), quiet=6)
            phase(m, "protocol restarted", lambda: node.cli("restart o"), quiet=6)
            return [m]


def dummies(node, n):
    batch = "".join(f"link add d{i} type dummy\naddr add 20.{i >> 8}.{i & 255}.1/24 dev d{i}\nlink set d{i} up\n" for i in range(n))
    node.ip("-batch", node.write("ifaces", batch))


def instances(args, node, impl, body):
    """Many protocols, each with an interface and the same table"""
    n, routes = scaled(args, 150), 1000
    dummies(node, n)
    nets = "\n".join(f"route 40.{i >> 8}.{i & 255}.0/24 blackhole;" for i in range(routes))
    m = start_measured(node, impl, HEAD + "".join(body.replace("%", str(i)) + "\n" for i in range(n)) + f"protocol static s {{ disabled; ipv4; {nets} }}\n")
    settle(m, 6)
    m.report("start")
    phase(m, "static routes exported", lambda: node.cli("enable s"), quiet=6)
    phase(m, "nothing for 20 s", lambda: time.sleep(20))
    phase(m, "static routes withdrawn", lambda: node.cli("disable s"), quiet=6)
    phase(m, "configure", lambda: node.cli("configure"), quiet=6)
    phase(m, "protocols disabled", lambda: node.cli('disable "p*"'), quiet=2)
    return [m]


def ospf_instances(args, node, impl):
    return instances(args, node, impl, 'protocol ospf v2 p% { ipv4 { import all; export all; }; area 0 { interface "d%" { type ptp; }; }; }')


def rip_instances(args, node, impl):
    return instances(args, node, impl, 'protocol rip p% { ipv4 { import all; export all; }; interface "d%" { }; }')


def babel_instances(args, node, impl):
    return instances(args, node, impl, 'protocol babel p% { ipv4 { import all; export all; }; interface "d%" { type wired; }; }')


# RIP and Babel


class Neighbor:
    """One of many neighbors on the link l0"""

    def __init__(self, fmt, number, m):
        self.fmt, self.number, self.reader = fmt, number, Reader(m.pid)
        self.sk = socket.socket(socket.AF_INET6 if fmt.ng else socket.AF_INET, socket.SOCK_DGRAM)
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        index = socket.if_nametoindex("l0")
        if fmt.ng:
            self.sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            self.sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            self.sk.bind((f"fe80::{0x100 + number:x}", fmt.port, 0, index))
            self.to = (*fmt.group, 0, index)
        else:
            self.sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.0.0.2"))
            self.sk.bind((self.address(number), fmt.port))
            self.to = fmt.group

    @staticmethod
    def address(number):
        return f"10.0.0.{3 + number}"

    def send(self, packets):
        for i, p in enumerate(packets):
            self.sk.sendto(p, self.to)
            if i % 16 == 15:
                self.reader.wait_for_reader()


def rip_packets(items):
    """Items are networks with lengths, metrics and tags."""
    blocks = [struct.pack("!HHIIII", 2, tag, net, 0xFFFFFFFF << 32 - length & 0xFFFFFFFF, 0, metric) for net, length, metric, tag in items]
    return [struct.pack("!BBH", 2, 2, 0) + b"".join(blocks[i : i + 25]) for i in range(0, len(blocks), 25)]


def babel_packets(items, router):
    """The same with the metric multiplied by ten; the tag selects one of router IDs."""
    packets, body, last = [], b"", None
    for net, length, metric, tag in items:
        size = (length + 7) // 8
        tlv = struct.pack("!BBBBBBHHH", 8, 10 + size, 1, 0, length, 0, 60000, 1, min(metric * 10, 0xFFFF)) + net.to_bytes(4)[:size]
        source = router << 16 | tag & 0xFF
        if not body:
            # The next hop of IPv4
            body, last = struct.pack("!BBBB4s", 7, 6, 1, 0, socket.inet_aton(Neighbor.address(router))), None
        if source != last:
            body, last = body + struct.pack("!BBHQ", 6, 10, 0, source), source
        body += tlv
        if len(body) > 1300:
            packets.append(distance_vector.Babel.packet(body))
            body = b""
    return packets + ([distance_vector.Babel.packet(body)] if body else [])


def random_networks(n):
    rnd, nets = random.Random(5), set()
    while len(nets) < n:
        length = rnd.choice([16, 20, 22, 24, 24, 28, 32])
        nets.add((rnd.randrange(0x14000000, 0x50000000) >> 32 - length << 32 - length, length))
    return rnd.sample(sorted(nets), n)


def vectors(args, node, impl, protocol, neighbors, routes, options="", ifaces=0):
    """Several neighbors on a link announce the same networks, each of them in another order."""
    fmt = {"rip": distance_vector.Rip, "babel": distance_vector.Babel}[protocol]
    interface = {
        "rip": "timeout time 6000; garbage time 20; update time 600;",
        "babel": "type wired; hello interval 4 s; update interval 600 s; next hop ipv4 10.0.0.1;",
    }[protocol]
    with Links(node, 1):
        for i in range(neighbors):
            if fmt.ng:
                os.system(f"ip addr add fe80::{0x100 + i:x}/64 dev l0 nodad")
            else:
                os.system(f"ip addr add {Neighbor.address(i)}/24 dev l0")
        dummies(node, ifaces)
        config = HEAD + f'protocol {protocol} p {{ ipv4 {{ import all; export all; }}; {options} interface "l0" {{ {interface} }}; interface "d*" {{ {interface} }}; }}\n'
        m = start_measured(node, impl, config)
        settle(m, 6)
        senders = [Neighbor(fmt, i, m) for i in range(neighbors)]
        running = threading.Event()
        running.set()

        def keep_alive():
            seqno = 0
            while running.is_set():
                for s in senders:
                    s.sk.sendto(fmt.keep_alive(seqno), s.to)
                seqno += 1
                end = time.monotonic() + (0.2 if seqno < 20 else 4)
                while running.is_set() and time.monotonic() < end:
                    time.sleep(0.1)

        thread = threading.Thread(target=keep_alive, daemon=True)
        if fmt.keep_alive:
            thread.start()
        nets = random_networks(routes)
        rnd = random.Random(7)
        own = {i: rnd.sample(nets, len(nets)) for i in range(neighbors)}

        def announce(which, metric, tag=lambda x: 0):
            for i in which:
                items = [(net, length, metric(x), tag(x)) for x, (net, length) in enumerate(own[i])]
                senders[i].send(babel_packets(items, i) if fmt.ng else rip_packets(items))

        everybody = range(neighbors)
        try:
            all_there = lambda: count(node, "p") == routes
            # Babel does not use a link before it has heard several messages.
            time.sleep(5 if fmt.keep_alive else 0)
            phase(m, "equal metrics", lambda: announce(everybody, lambda x: 5), all_there, 6)
            phase(m, "the same again", lambda: announce(everybody, lambda x: 5), quiet=6)
            phase(m, "random metrics and tags", lambda: announce(everybody, lambda x: 2 + x * 7 % 11, lambda x: x), quiet=6)
            phase(m, "one after another is worse", lambda: announce(everybody, lambda x: 14), quiet=6)
            phase(m, "one after another is better", lambda: [announce([i], lambda x: max(2, 13 - i)) for i in everybody], quiet=6)
            check(all_there(), "missing routes")
            phase(m, "one after another withdraws", lambda: announce(everybody, lambda x: 16 if fmt is distance_vector.Rip else 0xFFFF), quiet=6)
            phase(m, "nothing for 30 s", lambda: time.sleep(30))
            phase(m, "protocol disabled", lambda: node.cli("disable p"))
        finally:
            running.clear()
            if fmt.keep_alive:
                thread.join()
        return [m]


def rip_neighbors(args, node, impl):
    return vectors(args, node, impl, "rip", scaled(args, 40), 1000)


def rip_single_path(args, node, impl):
    return vectors(args, node, impl, "rip", scaled(args, 40), 1000, "ecmp no;")


def rip_random(args, node, impl):
    return vectors(args, node, impl, "rip", 3, scaled(args, 10_000))


def rip_interfaces(args, node, impl):
    return vectors(args, node, impl, "rip", 2, 2000, ifaces=scaled(args, 200))


def babel_neighbors(args, node, impl):
    return vectors(args, node, impl, "babel", scaled(args, 40), 1000)


def babel_random(args, node, impl):
    return vectors(args, node, impl, "babel", 3, scaled(args, 10_000))


def babel_interfaces(args, node, impl):
    return vectors(args, node, impl, "babel", 2, 2000, ifaces=scaled(args, 100))


INSTANCES = plan("start", "static routes exported", "nothing for 20 s", "static routes withdrawn", "configure", "protocols disabled")
VECTORS = plan(
    "equal metrics", "the same again", "random metrics and tags", "one after another is worse", "one after another is better",
    "one after another withdraws", "nothing for 30 s", "protocol disabled",
)
LOADS = {
    ospf_areas: plan("databases learned", "10 changes in the backbone", "10 changes in another area", "nothing for 5 s", "protocol disabled"),
    ospf_forwarding: plan("database learned", "10 changes of links", "10 changes of external routes"),
    ospf_ids: plan("exported", "withdrawn", delivery=True),
    ospf_attributes: plan("exported", "withdrawn", "exported again", "withdrawn again", delivery=True),
    ospf_ecmp: plan("database learned", "20 changes of links"),
    ospf_large_lsas: plan("database learned", "10 changes of a leaf", "10 changes of all networks"),
    ospf_neighbors: plan("nothing for 5 s", "a half of neighbors lost"),
    ospf_interfaces: plan("start", "nothing for 20 s", "10 interfaces go down", "they come up", "protocol restarted")
                     + plan("static routes exported", delivery=True),
    ospf_instances: INSTANCES, rip_neighbors: VECTORS, rip_single_path: VECTORS, rip_random: VECTORS, rip_interfaces: VECTORS,
    rip_instances: INSTANCES, babel_neighbors: VECTORS, babel_random: VECTORS, babel_interfaces: VECTORS, babel_instances: INSTANCES,
}

if __name__ == "__main__":
    # The original needs space on its stack for every changed route of OSPF.
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    resource.setrlimit(resource.RLIMIT_STACK, (hard, hard))
    args = parse_arguments(__doc__, LOADS, size=100)
    LOADS[ospf_neighbors] += plan("database flooded", "all changed", delivery=scaled(args, 40) > 1)
    run_loads(args, LOADS)
