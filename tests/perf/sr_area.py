#!/usr/bin/env python3
"""Segment routing in a large area, in the whole daemon with OSPF. The original has no segment routing, so OSPF alone is
measured for comparison, and with `--ospfd` that of FRR, which has to be in the directory OTHERS (see
`scenarios/others.py`). The numbers of the state machine alone come from
`cargo run --release -p bird-proto-sr --example sr_load`.

    sr_area.py [--new target/release/bird] [--routers 5000] [--sids 4] [--repeat 1] [--ospfd]

Four neighbors of the tested daemon are parts of this script, see `ospf_area.py`. Each of them is a next hop of all routes.
Behind them is one router and behind that a tree of others, which all have the given number of prefixes with SIDs.
"""

import argparse
import json
import os
import struct
import time

from meter import Meter, check, enter_namespace
from benchmark import Lab
from ospf_area import TESTED, V2, Speaker
from scenarios import others

NEIGHBORS = 4
# Children of each router in the tree
WIDTH = 4
ROUTER, OPAQUE = V2.ROUTER, 0x020A
ROUTER_INFO, EXT_PREFIX = 4 << 24, 7 << 24
FIRST_INDEX = 100


class WithOpaque(V2):
    """Neighbors get opaque LSAs only when they say in descriptions of the database that they know them."""

    @staticmethod
    def dbdes(flags, seq):
        return struct.pack("!HBBI", 1500, 0x42, flags, seq)


def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + bytes(-len(value) % 4)


def link(ident, data, kind, metric):
    return struct.pack("!IIBBH", ident, data, kind, 0, metric)


class Area:
    """LSAs of all routers but the tested one. The first routers are its neighbors, and then comes the one behind them."""

    def __init__(self, speakers, args):
        self.speakers, self.args = speakers, args
        self.size = NEIGHBORS + 1 + args.routers
        self.links = [[] for _ in range(self.size)]
        for k in range(NEIGHBORS):
            self.connect(k, NEIGHBORS)
        for i in range(NEIGHBORS + 1, self.size):
            self.connect((i - NEIGHBORS - 1) // WIDTH + NEIGHBORS, i)
        for i in range(self.size):
            self.router(i)
            self.info(i, 16000)
            for n in range(args.sids if i > NEIGHBORS else 0):
                self.prefix(i, n)

    def connect(self, a, b):
        self.links[a].append(b)
        self.links[b].append(a)

    def id(self, i):
        return self.speakers[i].rid if i < NEIGHBORS else 0x0A000000 + i

    @staticmethod
    def network(i, n):
        return 0x0B000000 + (i << 8) + n

    def add(self, kind, ident, i, body):
        """A new version of an LSA"""
        return self.speakers[0].add(kind, ident, self.id(i), body)

    def router(self, i, metric=1):
        links = [link(self.id(j), 0x64400000 + i, 1, metric if j == NEIGHBORS else 1) for j in self.links[i]]
        links += [link(self.network(i, n), 0xFFFFFFFF, 3, 0) for n in range(self.args.sids if i > NEIGHBORS else 0)]
        if i < NEIGHBORS:
            links.append(link(TESTED, self.speakers[i].address, 1, 10))
        return self.add(ROUTER, self.id(i), i, struct.pack("!BBH", 0, 0, len(links)) + b"".join(links))

    def info(self, i, start):
        block = struct.pack("!I", 100000 << 8) + tlv(1, struct.pack("!I", start)[1:])
        return self.add(OPAQUE, ROUTER_INFO, i, tlv(8, b"\0") + tlv(9, block))

    def prefix(self, i, n, change=0):
        index = FIRST_INDEX + (i - NEIGHBORS - 1) * self.args.sids + n + change
        sid = tlv(2, struct.pack("!BBBBI", 0, 0, 0, 0, index))
        return self.add(OPAQUE, EXT_PREFIX + n + 1, i, tlv(1, struct.pack("!BBBBI", 1, 32, 0, 0x40, self.network(i, n)) + sid))


OSPF = """
router id 10.255.0.1;
protocol device { scan time 1000; }
protocol ospf v2 o { ipv4 { import all; }; ecmp on;
  area 0 { interface "lo" { stub; }; interface "l*" { type ptp; hello 1; dead count 30; }; }; }
"""
SR = """
ipv4 table lsp4;
mpls domain labels {{ label range srgb {{ start {start}; length 100000; }}; }}
mpls table mtab;
protocol sr s {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; prefix sid 10.255.0.1/32 index 1; }}
"""


class Bird:
    name, has_sr = "OSPF alone", False

    def __init__(self, lab, node, args):
        self.node, self.args = node, args
        node.start("new", self.config())
        self.meter = Meter(lab, node)

    def config(self, start=200000):
        return OSPF

    def check(self, expected, network, hops, label):
        text = self.node.show("show route count protocol o")
        check(int(text.split()[0]) > expected, text)


class WithSids(Bird):
    name, has_sr = "OSPF and segment routing", True

    def config(self, start=200000):
        return OSPF + SR.format(start=start)

    def check(self, expected, network, hops, label):
        text = self.node.show("show route count table lsp4")
        check(text.split()[0] == str(expected), f"{text} instead of {expected} paths")
        route = "\n".join(self.node.routes(f"table lsp4 for {network}").popitem()[1])
        check(route.count("via ") == hops and f"mpls {label}" in route, f"{hops} next hops and {label} in {route}")

    def move_block(self):
        self.node.reconfigure(self.config(400000))

    def show(self):
        self.node.cli("show sr sids")


class Ospfd:
    """ospfd of FRR, which has to be in the directory OTHERS. The work of zebra is not measured."""

    name, has_sr = "ospfd", True
    CONFIG = """
router ospf
 ospf router-id 10.255.0.1
 network 0.0.0.0/0 area 0
 capability opaque
 mpls-te on
 router-info area
 segment-routing on
 segment-routing global-block 200000 299999
 segment-routing prefix 10.255.0.1/32 index 1
"""

    def __init__(self, lab, node, args):
        ifaces = "".join(f"interface l{i}\n ip ospf network point-to-point\n ip ospf hello-interval 1\n ip ospf dead-interval 30\nexit\n" for i in range(NEIGHBORS))
        self.frr = others.Frr(lab, node, ospfd=ifaces + self.CONFIG)
        node.proc, node.impl = self.frr.procs["ospfd"], self.name
        self.meter = Meter(lab, node)

    def show(self):
        return self.frr.show("ospfd", "show ip ospf database segment-routing json")

    def check(self, expected, network, hops, label):
        prefixes = {p["prefix"]: p for n in json.loads(self.show())["srNodes"] for p in n.get("extendedPrefix", [])}
        labels = [x["outputLabel"] for x in prefixes[f"{network}/32"].get("prefixRoute", [])]
        check(len(prefixes) == expected + 1 and len(labels) == hops and label in labels, f"{len(prefixes)} prefixes, the last one has {labels}")

    def move_block(self):
        self.frr.show("ospfd", "configure terminal", "router ospf", "segment-routing global-block 400000 499999", "end")


def run(args, lab, program):
    dut = lab.node("dut")
    dut.ip("addr", "add", "10.255.0.1/32", "dev", "lo")
    speakers = []
    try:
        for i in range(NEIGHBORS):
            os.system(f"ip link add l{i} type veth peer name l{i} netns {dut.ns}")
            os.system(f"ip addr add 10.0.{i}.2/24 dev l{i}; ip link set l{i} up")
            dut.ip("addr", "add", f"10.0.{i}.1/24", "dev", f"l{i}")
            dut.ip("link", "set", f"l{i}", "up")
            speakers.append(Speaker(WithOpaque, i, 0))
        load(args, lab, program(lab, dut, args), speakers)
    finally:
        for s in speakers:
            s.running = False
            if s.is_alive():
                s.join()
        for i in range(NEIGHBORS):
            os.system(f"ip link del l{i} 2> /dev/null")


def load(args, lab, tested, speakers):
    first, count = speakers[0], args.routers * args.sids
    area = Area(speakers, args)
    for s in speakers[1:]:
        s.start()
    lab.wait(lambda: all(s.is_full for s in speakers[1:]), 60, "neighbors")
    first.meter = m = tested.meter
    m.settle(quiet=6)
    # The last network is the farthest one.
    network = ".".join(map(str, area.network(area.size - 1, 0).to_bytes(4, "big")))
    last = FIRST_INDEX + count - args.sids

    is_flooded = lambda: all(len(s.received) >= len(first.db) and s.sees_link_to(first.rid) for s in speakers[1:])
    m.measure("the area is learned", first.start, is_flooded, quiet=6)
    tested.check(count, network, NEIGHBORS, 16000 + last)
    m.measure("one next hop of all routes is lost", lambda: first.flood([area.router(1, metric=50)]), quiet=6)
    tested.check(count, network, NEIGHBORS - 1, 16000 + last)
    m.measure("it comes back", lambda: first.flood([area.router(1)]), quiet=6)
    if tested.has_sr:
        m.measure("another block of a neighbor", lambda: first.flood([area.info(1, 300000)]))
        tested.check(count, network, NEIGHBORS, 300000 + last)
        m.measure("another SID of a router", lambda: first.flood([area.prefix(area.size - 1, 0, change=50000 - last)]))
        m.measure("our own block moves", tested.move_block)
        m.measure("old labels are removed", lambda: time.sleep(31))
        m.measure("all SIDs are shown", tested.show)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new", default="target/release/bird")
    p.add_argument("--routers", type=int, default=5000)
    p.add_argument("--sids", type=int, default=4)
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--ospfd", action="store_true", help="measure ospfd of FRR, too")
    # Given to all load tests by tools/original.py
    p.add_argument("--ref", help=argparse.SUPPRESS)
    p.add_argument("--ref-libs", help=argparse.SUPPRESS)
    args = p.parse_args()
    enter_namespace()
    for program in [Bird, WithSids, *([Ospfd] if args.ospfd else [])] * args.repeat:
        print(f"sr_area, {program.name}:", flush=True)
        lab = Lab({"new": args.new})
        try:
            run(args, lab, program)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
