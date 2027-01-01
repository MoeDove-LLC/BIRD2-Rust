#!/usr/bin/env python3
"""BGP loads of unusual shapes: attributes, orders of networks, paths, tables and neighbors.

    bgp_shapes.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                  [--size 1] [--repeat 1] [names...]

`bgp_replay.py` measures the usual ones. Every shape here is a function `shape_*`, which
says what neighbors of the tested daemon send. Sizes are multiplied by `--size`, so two
runs show what grows faster than the load.
"""

import random
import struct

from bgp_replay import DUT_AS, UPDATE, Family, Neighbor, attribute, lab_link, message, nlri, remove_link
from bgp_table import Meter, compare, finish, networks
from benchmark import Lab, common_arguments, count, enter_namespace, parse_loads, scale
from netlab import check, sh
from phases import plan

ADD_PATH = b"\x45\x04\0\x01\x01\x03"
REFRESH = b"\x02\0\x46\0"
FLOW4 = b"\x01\x04\0\x01\0\x85"


def attributes(path, communities=(), med=None, more=b"", local_pref=None):
    """Attributes without a next hop. Paths longer than a segment have more of them."""
    parts = [path[i : i + 255] for i in range(0, len(path), 255)]
    data = attribute(1, 0x40, b"\0")
    data += attribute(2, 0x40, b"".join(struct.pack(f"!BB{len(p)}I", 2, len(p), *p) for p in parts))
    if med is not None:
        data += attribute(4, 0x80, struct.pack("!I", med))
    if local_pref is not None:
        data += attribute(5, 0x40, struct.pack("!I", local_pref))
    if communities:
        data += attribute(8, 0xC0, b"".join(struct.pack("!HH", *c) for c in communities))
    return data + more


class Bench:
    """Tested daemon with neighbors."""

    def __init__(self, args, impl, lab):
        self.args, self.impl, self.lab = args, impl, lab
        self.family, self.neighbors, self.rnd = Family(False), [], random.Random(1)
        self.dut = lab.node("dut")

    def size(self, n):
        return max(1, round(n * self.args.size))

    def nets(self, n):
        """Encoded networks in ascending order"""
        return [nlri(x) for x in networks(self.size(n))]

    def peers(self, count, **options):
        first = len(self.neighbors) + 1
        new = [(i, options) for i in range(first, first + count)]
        self.neighbors += new
        return range(first - 1, first - 1 + count)

    def protocol(self, i, channel, options="", asn=None, family="ipv4"):
        """Configuration of the session with a neighbor given by its position."""
        f, i = self.family, i + 1
        return (
            f"protocol bgp n{i} {{ local {f.address(0)} as {DUT_AS}; neighbor {f.address(i)} as {asn or 65000 + i};"
            f" connect delay time 1; connect retry time 1; error wait time 1, 1; {options} {family} {{ {channel} }}; }}\n"
        )

    def start(self, config, wait=True):
        lab_link(self.dut, self.family, len(self.neighbors))
        self.neighbors = [Neighbor(self.family, i, **options) for i, options in self.neighbors]
        self.config = "router id 192.0.2.100; protocol device {}\n" + config
        self.dut.start(self.impl, self.config)
        for i in range(len(self.neighbors)):
            self.lab.wait_up(self.dut, f"n{i + 1}", "Established" if wait else "")
        self.meter = Meter(self.lab, self.dut)

    def pack(self, i, attrs, nets):
        """Messages in which a neighbor announces networks with the same attributes."""
        out, part, size = [], [], 0
        for n in [*nets, None]:
            if n is None or len(attrs) + size + len(n) > 4000:
                out.append(self.family.announce(attrs, self.family.next_hop(i + 1), b"".join(part)))
                part, size = [], 0
            if n is not None:
                part.append(n)
                size += len(n)
        return b"".join(out)

    def withdraw(self, nets, per_message=700):
        return b"".join(self.family.withdraw(b"".join(nets[i : i + per_message])) for i in range(0, len(nets), per_message))

    def step(self, what, *sent, action=None):
        """Send messages `(neighbor, data)` or do something, and wait until the daemon has
        nothing to do."""
        m = self.meter
        m.restart()
        for i, data in sent:
            self.neighbors[i].send(data)
        if action:
            action()
        finish([self.dut], self.lab.phase_deadline, quiet=0.2)
        m.report(f"{self.name}: {what}")

    def expect(self, routes, what="", *, table="master4"):
        found = count(self.dut, what, table=table)
        check(found == routes, f"{self.name}: {found} routes instead of {routes}")

    def one_to_one(self, channel="import all; export none;", **options):
        """A sender and a receiver of everything"""
        s, r = [*self.peers(1, **options), *self.peers(1)]
        self.start(self.protocol(s, channel) + self.protocol(r, "import none; export all;"))
        return s

    def some_attributes(self, i, seed, **more):
        rnd = random.Random(seed)
        path = [65001 + i, *(rnd.randrange(70000, 400000) for _ in range(rnd.randrange(1, 6)))]
        communities = [(rnd.randrange(1, 65000), rnd.randrange(65000)) for _ in range(rnd.randrange(6))]
        return attributes(path, communities, **more)


# Attributes and orders of networks


def shape_equal(b):
    """All networks have the same attributes."""
    s, nets = b.one_to_one(), b.nets(200_000)
    b.step("announced", (s, b.pack(s, b.some_attributes(s, 1), nets)))
    b.step("changed", (s, b.pack(s, b.some_attributes(s, 2), nets)))
    b.step("announced again", (s, b.pack(s, b.some_attributes(s, 2), nets)))
    b.expect(len(nets))
    b.step("withdrawn", (s, b.withdraw(nets)))
    b.step("withdrawn again", (s, b.withdraw(nets)))


def shape_distinct(b):
    """No two networks have the same attributes."""
    s, nets = b.one_to_one(), b.nets(100_000)
    table = lambda seed: b"".join(b.pack(s, b.some_attributes(s, seed + i, med=i), [n]) for i, n in enumerate(nets))
    b.step("announced", (s, table(0)))
    b.step("changed", (s, table(1)))
    b.step("announced again", (s, table(1)))
    b.expect(len(nets))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_scattered(b):
    """Networks with the same attributes are not together, each has a message of its own."""
    s, nets = b.one_to_one(), b.nets(100_000)
    b.rnd.shuffle(nets)
    attrs = [b.some_attributes(s, i) for i in range(2000)]
    table = lambda k: b"".join(b.pack(s, attrs[(i * k) % len(attrs)], [n]) for i, n in enumerate(nets))
    b.step("announced", (s, table(1)))
    b.step("changed", (s, table(7)))
    b.expect(len(nets))
    b.step("withdrawn one by one", (s, b.withdraw(nets, 1)))


def shape_long(b):
    """Long paths and lists of communities"""
    s, nets, rnd = b.one_to_one(), b.nets(10_000), b.rnd
    def one(i, n):
        path = [65001 + s, *(rnd.randrange(70000, 400000) for _ in range(200))]
        return b.pack(s, attributes(path, [(rnd.randrange(1, 65000), rnd.randrange(65000)) for _ in range(300)]), [n])
    b.step("announced", (s, b"".join(one(i, n) for i, n in enumerate(nets))))
    b.step("changed", (s, b"".join(one(i, n) for i, n in enumerate(nets))))
    b.expect(len(nets))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_flaps(b):
    """One network changes all the time."""
    s, nets, n = b.one_to_one(), b.nets(1000), b.size(100_000)
    attrs = [b.some_attributes(s, i) for i in range(10)]
    b.step("other networks", (s, b.pack(s, attrs[0], nets)))
    one = [b.pack(s, a, nets[5:6]) for a in attrs]
    b.step("changes of attributes", (s, b"".join(one[i % 10] for i in range(n))))
    b.step("announced and withdrawn", (s, b"".join(one[i % 10] + b.withdraw(nets[5:6]) for i in range(n // 2))))


def shape_slow_receiver(b):
    """The table changes ten times while a neighbor does not read."""
    s, nets = b.one_to_one(), b.nets(50_000)
    receiver = b.neighbors[1]
    receiver.reads.clear()
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    table = lambda k: b"".join(b.pack(s, b.some_attributes(s, i * k), g) for i, g in enumerate(groups))
    b.step("ten tables", *((s, table(k)) for k in range(1, 11)))
    one = [b.pack(s, b.some_attributes(s, i), nets[:1]) for i in range(2)]
    b.step("one network changes", (s, b"".join(one[i % 2] for i in range(b.size(50_000)))))
    b.step("the neighbor reads", action=receiver.reads.set)
    check(len(receiver.state()[0]) == len(nets), "networks were not sent")


# Numbers of paths


def paths(b, networks_, per_network, options="", order=None, channel="", session=""):
    """Paths of the same networks from one neighbor with ADD-PATH"""
    s, r = [*b.peers(1, capabilities=ADD_PATH), *b.peers(1)]
    b.start(
        options + b.protocol(s, "import all; export none; add paths rx;", session)
        + b.protocol(r, f"import none; export all; {channel}")
    )
    nets = b.nets(networks_) if networks_ > 1 else [nlri(networks(1)[0])]
    ids = list(range(1, b.size(per_network) + 1 if networks_ == 1 else per_network + 1))
    if order:
        order(ids)
    def table(what):
        out = []
        for i in ids:
            attrs = b.some_attributes(s, i * 3 + what)
            for k in range(0, len(nets), 200):
                out.append(b.pack(s, attrs, [struct.pack("!I", i) + n for n in nets[k : k + 200]]))
        return b"".join(out)
    b.step("announced", (s, table(0)))
    b.expect(len(nets) * len(ids))
    b.step("changed", (s, table(1)))
    gone = [struct.pack("!I", i) + n for i in ids for n in nets]
    b.step("withdrawn", (s, b.withdraw(gone, 300)))
    b.expect(0)


def shape_paths_of_one(b):
    """Thousands of paths of a single network"""
    paths(b, 1, 3000)


def shape_paths(b):
    """Many paths of many networks"""
    paths(b, 5000, 40)


def shape_paths_random(b):
    """The same in another order of paths"""
    paths(b, 5000, 40, order=random.Random(1).shuffle)


def shape_paths_med(b):
    """One prefix, two interleaved first ASes. Scale paths with --size."""
    sources = list(zip(b.peers(2, capabilities=ADD_PATH), ("off", "on")))
    b.start("".join(
        b.protocol(i, "import all; export none; add paths rx;", f"deterministic med {mode};")
        for i, mode in sources
    ))
    n = max(6, b.size(6000))
    net = nlri(networks(1)[0])
    paths = [struct.pack("!I", k) + net for k in range(n)]

    def announce(i, meds, indices, penalty=0):
        return b"".join(
            b.pack(i, attributes([70001 + k % 2], med=meds[k] + penalty), [paths[k]])
            for k in indices
        )

    for order, meds in [("equal", [0] * n), ("rising", range(n)), ("falling", range(n - 1, -1, -1))]:
        for i, mode in sources:
            label = f"deterministic {mode}, {order}"
            b.step(label, (i, announce(i, meds, range(n))))
            b.expect(n, "where defined(bgp_med)")
            b.expect(n if order == "equal" else 1, "where bgp_med = 0")
            # Keep the best MED of each AS while replacing all the interior paths.
            b.step(f"{label}, worse", (i, announce(i, meds, range(2, n - 2), n)))
            b.expect(n - 4, f"where bgp_med >= {n}")
            b.step(f"{label}, withdrawn", (i, b.withdraw(paths, 300)))
            b.expect(0)


def shape_paths_sorted(b):
    """All routes of a network are in the order of preference."""
    paths(b, 5000, 40, options="ipv4 table master4 { sorted yes; };", channel="secondary;")


# Neighbors and tables


def shape_refresh(b):
    """The neighbor sends everything again between marks of a refresh, then without a half."""
    s, nets = b.one_to_one(capabilities=REFRESH), b.nets(200_000)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    table = lambda groups: b"".join(b.pack(s, b.some_attributes(s, i), g) for i, g in groups)
    mark = lambda kind: message(5, b"\0\x01" + bytes([kind]) + b"\x01")
    again = lambda groups: mark(1) + table(groups) + mark(2)
    all_groups = list(enumerate(groups))
    b.step("announced", (s, table(all_groups)))
    b.step("the same again", (s, again(all_groups)))
    b.expect(len(nets))
    b.step("a half again", (s, again(all_groups[::2])))


def shape_reload(b):
    """Routes from an import table go through the filter again, without a change and with one."""
    change = "bgp_local_pref = 150; bgp_community.add((65000, 1));"
    s = b.one_to_one(f"import filter {{ {change} accept; }}; import table; export none;")
    nets = b.nets(100_000)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    b.step("announced", (s, b"".join(b.pack(s, b.some_attributes(s, i), g) for i, g in enumerate(groups))))
    b.step("without a change", action=lambda: b.dut.cli("reload in n1"))
    b.step("another filter", action=lambda: b.dut.reconfigure(b.config.replace("= 150", "= 151")))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_flowspec(b):
    """Rules of a flow specification, many of them for the same destination"""
    s, r = [*b.peers(1, capabilities=FLOW4), *b.peers(1, capabilities=FLOW4)]
    b.start("flow4 table f;\n" + b.protocol(s, "table f; import all; export none;", family="flow4")
            + b.protocol(r, "table f; import none; export all;", family="flow4"))
    count = b.size(20_000)
    def rule(i):
        # Destination, protocol and port
        port = struct.pack("!H", i // 200 + 1)
        body = b"\x01\x18" + bytes([20, i % 200, 1]) + b"\x03\x81\x06" + b"\x05\x91" + port
        return bytes([len(body)]) + body
    rules = [rule(i) for i in range(count)]
    def announce(seed):
        out = []
        for i in range(0, count, 100):
            reach = attribute(14, 0x80, b"\0\x01\x85\0\0" + b"".join(rules[i : i + 100]))
            attrs = reach + b.some_attributes(s, seed + i)
            out.append(message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs))
        return b"".join(out)
    gone = (attribute(15, 0x80, b"\0\x01\x85" + b"".join(rules[i : i + 200])) for i in range(0, count, 200))
    b.step("announced", (s, announce(0)))
    b.expect(count, table="f")
    b.step("changed", (s, announce(1)))
    b.step("withdrawn", (s, b"".join(message(UPDATE, struct.pack("!HH", 0, len(g)) + g) for g in gone)))
    b.expect(0, table="f")


def shape_mesh(b):
    """Each of many neighbors has a few networks, which all the others get."""
    n = b.size(150)
    peers = b.peers(n)
    b.start("".join(b.protocol(i, "import all; export all;") for i in peers))
    nets, part = b.nets(6000 / b.args.size), 6000 // n
    for x in b.neighbors:
        x.keeps = False
    tables = [(i, b.pack(i, b.some_attributes(i, i), nets[i * part : (i + 1) * part])) for i in peers]
    b.step("announced", *tables)
    b.step("changed", *((i, b.pack(i, b.some_attributes(i, i + 999), nets[i * part : (i + 1) * part])) for i in peers))
    b.step("export again", action=lambda: b.dut.cli("reload out all"))
    b.step("filter changed", action=lambda: b.dut.reconfigure(b.config.replace("export all", "export where bgp_path.len < 5")))
    b.step("withdrawn", *((i, b.withdraw(nets[i * part : (i + 1) * part])) for i in peers))
    b.step("announced again", *tables)
    b.step("all disabled", action=lambda: b.dut.cli("disable all"))


def shape_tables(b):
    """Every neighbor has a table, connected with the main one by a pipe."""
    n = b.size(200)
    peers = b.peers(n)
    config = "".join(
        f"ipv4 table t{i};\nprotocol pipe p{i} {{ table master4; peer table t{i}; import where proto = \"n{i + 1}\";"
        f" export where proto != \"n{i + 1}\"; }}\n" + b.protocol(i, f"table t{i}; import all; export all;")
        for i in peers
    )
    b.start(config)
    nets, part = b.nets(2000 / b.args.size), 2000 // n
    for x in b.neighbors:
        x.keeps = False
    b.step("announced", *((i, b.pack(i, b.some_attributes(i, i), nets[i * part : (i + 1) * part])) for i in peers))
    b.step("changed", *((i, b.pack(i, b.some_attributes(i, i + 999), nets[i * part : (i + 1) * part])) for i in peers))
    b.step("all disabled", action=lambda: b.dut.cli("disable all"))


def shape_same_networks(b):
    """All of many neighbors have the same networks, no one gets them."""
    n = b.size(100)
    peers = b.peers(n)
    b.start("".join(b.protocol(i, "import all; export none;") for i in peers))
    nets = b.nets(2000 / b.args.size)
    parts = [nets[i : i + 5] for i in range(0, len(nets), 5)]
    tables = [(i, b"".join(b.pack(i, b.some_attributes(i, 1000 * i + k), p) for k, p in enumerate(parts))) for i in peers]
    b.step("announced", *tables)
    b.expect(len(nets) * n)
    b.step("one session lost", action=b.neighbors[n // 2].close)
    others = [i for i in peers if i != n // 2]
    b.step("withdrawn", *((i, b.withdraw(nets)) for i in others))
    b.step("announced again", *(tables[i] for i in others))
    b.step("all disabled", action=lambda: b.dut.cli("disable all"))


def shape_rejected(b):
    """Routes which the import filter refuses, kept or not"""
    s, r = [*b.peers(1), *b.peers(1)]
    b.start(b.protocol(s, "import where net.len < 20; import keep filtered; export none;") + b.protocol(r, "import none; export all;"))
    nets = b.nets(200_000)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    table = lambda k: b"".join(b.pack(s, b.some_attributes(s, i * k), g) for i, g in enumerate(groups))
    b.step("announced", (s, table(1)))
    b.step("changed", (s, table(2)))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_private_export(b):
    """Many neighbors, whose filters refuse nearly everything"""
    s = b.peers(1)[0]
    peers = b.peers(b.size(100))
    b.start(
        b.protocol(s, "import all; export none;")
        + "".join(b.protocol(i, f"import none; export where (65000, {i}) ~ bgp_community;") for i in peers)
    )
    nets = b.nets(20_000 / b.args.size)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    table = lambda k: b"".join(b.pack(s, b.some_attributes(s, i * k), g) for i, g in enumerate(groups))
    b.step("announced", (s, table(1)))
    b.step("changed", (s, table(2)))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_recursive(b):
    """Next hops found in the table of an IGP, which changes"""
    s, r = [*b.peers(1, asn=DUT_AS), *b.peers(1)]
    hops = b.size(500)
    static = lambda name, k: (
        f"protocol static {name} {{ {'disabled; ' if k else ''}ipv4 {{ preference {200 + k}; }};\n"
        + "".join(f"route 172.{16 + (i >> 8)}.{i & 255}.0/24 via 10.0.0.{2 + (i + k) % 2};\n" for i in range(hops)) + "}\n"
    )
    b.start(static("igp", 0) + static("other", 1) + b.protocol(s, "import all; export none;", asn=DUT_AS)
            + b.protocol(r, "import none; export all;"))
    nets = b.nets(100_000)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    out = []
    for i, g in enumerate(groups):
        k = i % hops
        attrs = b.some_attributes(s, i, local_pref=100)
        out.append(b.family.announce(attrs, bytes([172, 16 + (k >> 8), k & 255, 1]), b"".join(g)))
    b.step("announced", (s, b"".join(out)))
    b.expect(len(nets), "protocol n1")
    b.step("IGP changed", action=lambda: b.dut.cli("enable other"))
    b.step("IGP changed back", action=lambda: b.dut.cli("disable other"))
    b.step("withdrawn", (s, b.withdraw(nets)))


def shape_lost_next_hops(b):
    """Routes with a few next hops, which are lost all at once and come back"""
    s, r = [*b.peers(1, asn=DUT_AS), *b.peers(1)]
    igp = "protocol static igp { ipv4; route 172.16.0.0/24 via 10.0.0.2; }\n"
    b.start(igp + b.protocol(s, "import all; export none;", asn=DUT_AS) + b.protocol(r, "import none; export all;"))
    nets = b.nets(100_000)
    groups = [nets[i : i + 7] for i in range(0, len(nets), 7)]
    messages = [
        b.family.announce(b.some_attributes(s, i, local_pref=100), bytes([172, 16, 0, 1 + i % 4]), b"".join(g))
        for i, g in enumerate(groups)
    ]
    b.step("announced", (s, b"".join(messages)))
    b.expect(len(nets), "protocol n1")
    b.step("next hops lost", action=lambda: b.dut.cli("disable igp"))
    b.step("next hops found", action=lambda: b.dut.cli("enable igp"))
    b.step("withdrawn", (s, b.withdraw(nets)))


SHAPES = {name[6:]: f for name, f in list(globals().items()) if name.startswith("shape_")}
TABLE = ("announced", "changed", "withdrawn")
STEPS = {
    "equal": ("announced", "changed", "announced again", "withdrawn", "withdrawn again"),
    "distinct": ("announced", "changed", "announced again", "withdrawn"),
    "scattered": ("announced", "changed", "withdrawn one by one"),
    "long": TABLE,
    "flaps": ("other networks", "changes of attributes", "announced and withdrawn"),
    "slow_receiver": ("ten tables", "one network changes", "the neighbor reads"),
    "paths_of_one": TABLE, "paths": TABLE, "paths_random": TABLE, "paths_sorted": TABLE,
    "paths_med": [f"deterministic {mode}, {order}{suffix}" for order in ("equal", "rising", "falling")
                  for mode in ("off", "on") for suffix in ("", ", worse", ", withdrawn")],
    "refresh": ("announced", "the same again", "a half again"),
    "reload": ("announced", "without a change", "another filter", "withdrawn"),
    "flowspec": TABLE,
    "mesh": ("announced", "changed", "export again", "filter changed", "withdrawn", "announced again", "all disabled"),
    "tables": ("announced", "changed", "all disabled"),
    "same_networks": ("announced", "one session lost", "withdrawn", "announced again", "all disabled"),
    "rejected": TABLE, "private_export": TABLE,
    "recursive": ("announced", "IGP changed", "IGP changed back", "withdrawn"),
    "lost_next_hops": ("announced", "next hops lost", "next hops found", "withdrawn"),
}


def run(args, impl, name):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    b = Bench(args, impl, lab)
    b.name = name.replace("_", " ")
    print(f"{impl}: {name}, size {args.size:g}", flush=True)
    try:
        SHAPES[name](b)
    finally:
        for n in b.neighbors:
            if isinstance(n, Neighbor):
                n.stop()
        remove_link()
        lab.close()


def main():
    p = common_arguments(__doc__)
    p.add_argument("--size", type=scale, default=1)
    args = parse_loads(p, SHAPES)
    if len(args.names) != len(set(args.names)):
        p.error("duplicate shape")
    enter_namespace()
    sh("ip", "link", "set", "lo", "up")
    loads = {name: plan(*(f"{name.replace('_', ' ')}: {step}" for step in STEPS[name])) for name in args.names or SHAPES}
    compare(args, lambda impl, name: run(args, impl, name), loads=loads)


if __name__ == "__main__":
    main()
