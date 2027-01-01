#!/usr/bin/env python3
"""Time and memory needed for large areas of OSPF.

    ospf_area.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--v3] [--side 40] [--external 20000] [--static 20000] [--neighbors 3]
                 [--changes 20]

Neighbors of the tested daemon are parts of this script. The first one announces a
network of side x side routers connected to a grid, each of them with a network of
its own, and external routes of ten of them. Others just receive what is flooded to
them; the last one joins later. The tested daemon exports static routes too. See `bgp_table.py` for
other options.
"""

import errno
import os
import random
import select
import socket
import struct
import threading
import time

from benchmark import count as route_count
from meter import Meter, check, common_arguments, main
from phases import plan

HELLO, DBDES, REQUEST, UPDATE, ACK = 1, 2, 3, 4, 5
MORE, MASTER = 2, 1
TESTED = 0x0AFF0001
MAX_AGE = struct.pack("!H", 3600)
HEADER = 20
RXMT = 5


def ip(s):
    return struct.unpack("!I", socket.inet_aton(s))[0]


def checksum(data):
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s & 0xFFFF) + (s >> 16)
    return ~((s & 0xFFFF) + (s >> 16)) & 0xFFFF


def lsa(kind, ident, router, seq, body, age=1):
    """LSA with a checksum, see RFC 905, annex B."""
    b = bytearray(struct.pack("!HHIIIHH", 0, kind, ident, router, seq & 0xFFFFFFFF, 0, HEADER + len(body)) + body)
    c0 = c1 = 0
    for x in b[2:]:
        c0 += x
        c1 += c0
    x = ((len(b) - 17) * c0 - c1) % 255 or 255
    y = 510 - c0 % 255 - x
    b[16:18] = x, y if y <= 255 else y - 255
    struct.pack_into("!H", b, 0, age)
    return bytes(b)


class V2:
    """Formats of OSPFv2. Types of LSAs include options."""

    ROUTER, EXTERNAL = 0x0201, 0x0205
    group = "224.0.0.5"

    @staticmethod
    def socket(dev):
        sk = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89)
        group = struct.pack("4s4si", socket.inet_aton(V2.group), bytes(4), socket.if_nametoindex(dev))
        sk.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, group)
        return sk, (V2.group, 0)

    @staticmethod
    def packet(kind, rid, body):
        head = struct.pack("!BBHIIHHQ", 2, kind, 24 + len(body), rid, 0, 0, 0, 0)
        return head[:12] + struct.pack("!H", checksum(head + body + bytes(len(body) % 2))) + head[14:] + body

    @staticmethod
    def parse(pkt):
        """Type, sender and content"""
        pkt = pkt[(pkt[0] & 15) * 4 :]
        size = struct.unpack("!H", pkt[2:4])[0]
        return pkt[1], struct.unpack("!I", pkt[4:8])[0], pkt[24:size]

    @staticmethod
    def hello(ifid):
        return struct.pack("!IHBBIIII", 0xFFFFFF00, 1, 2, 1, 30, 0, 0, TESTED)

    @staticmethod
    def dbdes(flags, seq):
        return struct.pack("!HBBI", 1500, 2, flags, seq)

    @staticmethod
    def dbdes_flags(body):
        return body[3], struct.unpack("!I", body[4:8])[0], body[8:]


class V3:
    """Formats of OSPFv3."""

    ROUTER, PREFIX, EXTERNAL = 0x2001, 0x2009, 0x4005
    OPTIONS = 0x13
    group = "ff02::5"

    @staticmethod
    def socket(dev):
        sk = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 89)
        index = socket.if_nametoindex(dev)
        sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 12)
        group = socket.inet_pton(socket.AF_INET6, V3.group) + struct.pack("i", index)
        sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group)
        sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        return sk, (V3.group, 0, 0, index)

    @staticmethod
    def packet(kind, rid, body):
        # The kernel adds the checksum.
        return struct.pack("!BBHIIHH", 3, kind, 16 + len(body), rid, 0, 0, 0) + body

    @staticmethod
    def parse(pkt):
        size = struct.unpack("!H", pkt[2:4])[0]
        return pkt[1], struct.unpack("!I", pkt[4:8])[0], pkt[16:size]

    @staticmethod
    def hello(ifid):
        return struct.pack("!IIHHIII", ifid, 1 << 24 | V3.OPTIONS, 1, 30, 0, 0, TESTED)

    @staticmethod
    def dbdes(flags, seq):
        return struct.pack("!IHBBI", V3.OPTIONS, 1500, 0, flags, seq)

    @staticmethod
    def dbdes_flags(body):
        return body[7], struct.unpack("!I", body[8:12])[0], body[12:]


class Speaker(threading.Thread):
    """Router on a point-to-point link, which is the master in the exchange of
    databases."""

    def __init__(self, fmt, number, tested_ifid):
        super().__init__(daemon=True)
        self.fmt, self.rid, self.ifid = fmt, 0x0AFF0002 + number, 100 + number
        self.address, self.tested_ifid = ip(f"10.0.{number}.2"), tested_ifid
        dev = f"l{number}"
        self.sk, self.to = fmt.socket(dev)
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 26)
        # Own LSAs, received ones and those which were not acknowledged. Keys are the
        # type, ID and router.
        self.db, self.received, self.pending = {}, {}, {}
        self.pending_since = self.last_change = 0
        # Router-LSA of the tested daemon
        self.tested_lsa = b""
        self.to_describe, self.seq = None, 1000
        self.is_described = self.is_full = False
        self.running = True
        self.lock = threading.Lock()
        self.meter = None

    def add(self, kind, ident, router, body):
        key = struct.pack("!HII", kind, ident, router)
        old = self.db.get(key)
        seq = struct.unpack("!i", old[12:16])[0] + 1 if old else -(2**31) + 1
        new = lsa(kind, ident, router, seq, body)
        with self.lock:
            self.db[key] = new
        return new

    def send(self, kind, body):
        self.sk.sendto(self.fmt.packet(kind, self.rid, body), self.to)

    def flood(self, lsas, wait=False):
        """Send LSAs in packets which are not fragmented. With `wait`, they are sent
        again when they are not acknowledged, and not faster than they are read."""
        if wait:
            with self.lock:
                self.pending_since = time.monotonic()
                self.pending.update((x[2:12], x) for x in lsas)
        batch, size, packets = [], 0, 0
        for x in [*lsas, None]:
            if batch and (x is None or size + len(x) > 1400):
                self.send(UPDATE, struct.pack("!I", len(batch)) + b"".join(batch))
                batch, size, packets = [], 0, packets + 1
                if wait and packets % 16 == 0:
                    self.meter.wait_for_reader()
            if x:
                batch.append(x)
                size += len(x)
        # Answers are waited for since the end, which may be late on a busy computer.
        self.pending_since = time.monotonic()

    def has_input(self):
        return bool(select.select([self.sk], [], [], 0)[0])

    def run(self):
        next_hello = 0
        while self.running:
            now = time.monotonic()
            if now >= next_hello:
                next_hello = now + 1
                try:
                    self.send(HELLO, self.fmt.hello(self.ifid))
                except OSError as e:
                    # A busy kernel has not given a link-local address to the interface yet.
                    if e.errno != errno.EADDRNOTAVAIL:
                        raise
                    next_hello = now + 0.1
            if self.pending and now > self.pending_since + RXMT and not self.has_input():
                with self.lock:
                    late = list(self.pending.values())
                print(f"  {len(late)} LSAs sent again", flush=True)
                self.flood(late, True)
            if select.select([self.sk], [], [], max(next_hello - now, 0))[0]:
                kind, sender, body = self.fmt.parse(self.sk.recv(65536))
                if sender == TESTED:
                    self.receive(kind, body)
        self.sk.close()

    def receive(self, kind, body):
        if kind == HELLO and self.to_describe is None and body[20:24] == struct.pack("!I", self.rid):
            with self.lock:
                self.to_describe = [x[:HEADER] for x in self.db.values()]
            self.send(DBDES, self.fmt.dbdes(4 | MORE | MASTER, self.seq))
        elif kind == DBDES:
            flags, seq, headers = self.fmt.dbdes_flags(body)
            if not flags & MASTER and seq == self.seq:
                self.describe(flags & MORE, headers)
        elif kind == REQUEST:
            with self.lock:
                wanted = [self.requested(body[i : i + 12]) for i in range(0, len(body), 12)]
            self.flood(wanted)
        elif kind == UPDATE:
            self.store(body)
        elif kind == ACK:
            with self.lock:
                for i in range(0, len(body), HEADER):
                    x = self.pending.get(body[i + 2 : i + 12])
                    if x and x[12:18] == body[i + 12 : i + 18]:
                        del self.pending[body[i + 2 : i + 12]]

    def requested(self, r):
        # Requests of OSPFv2 have no options.
        if r[2:3] == b"\0":
            return self.db[b"\2" + r[3:12]]
        return self.db[r[2:12]]

    def describe(self, has_more, headers):
        """Continue after an answer of the slave, until nobody has more headers, and
        request everything."""
        if self.to_describe is None or self.is_full:
            return
        wanted = [headers[i : i + HEADER] for i in range(0, len(headers), HEADER)]
        for i in range(0, len(wanted), 100):
            kinds = [x[2:4] if self.fmt is V3 else b"\0" + x[3:4] for x in wanted[i : i + 100]]
            self.send(REQUEST, b"".join(b"\0\0" + k + x[4:12] for k, x in zip(kinds, wanted[i : i + 100])))
        if self.is_described and not has_more:
            self.is_full = True
            return
        part, self.to_describe = self.to_describe[:70], self.to_describe[70:]
        self.is_described = not self.to_describe
        self.seq += 1
        flags = MASTER | (0 if self.is_described else MORE)
        self.send(DBDES, self.fmt.dbdes(flags, self.seq) + b"".join(part))

    def store(self, body):
        pos, acks, is_new = 4, [], False
        for _ in range(struct.unpack("!I", body[:4])[0]):
            head = body[pos : pos + HEADER]
            old = self.received.get(head[2:12])
            # Another instance, or the same one which is being removed
            is_new |= old is None or old[12:18] != head[12:18] or (old[:2] == MAX_AGE) != (head[:2] == MAX_AGE)
            self.received[head[2:12]] = head
            acks.append(head)
            size = head[18] << 8 | head[19]
            if head[3] == 1 and head[8:12] == struct.pack("!I", TESTED):
                self.tested_lsa = body[pos + HEADER : pos + size]
            pos += size
        if is_new:
            self.last_change = time.monotonic()
        self.send(ACK, b"".join(acks))

    def sees_link_to(self, rid):
        return struct.pack("!I", rid) in self.tested_lsa

    def count(self, prefix, max_age=False, router=None):
        """Number of received LSAs with a key starting with `prefix`."""
        end = struct.pack("!I", router) if router else b""
        is_old = lambda x: x[0] << 8 | x[1] >= 3600
        items = list(self.received.items())
        return sum(k.startswith(prefix) and k.endswith(end) and is_old(x) == max_age for k, x in items)


class Grid:
    """Contents of the database: router 0 is the speaker."""

    def __init__(self, speaker, side, external):
        self.speaker, self.side, self.v3 = speaker, side, speaker.fmt is V3
        self.boundary_step = max(1, side * side // 10)
        self.rnd = random.Random(1)
        for i in range(side * side):
            self.router(i)
            if self.v3:
                self.prefix(i)
        for i in range(external):
            self.external(i, 100)

    def id(self, i):
        return self.speaker.rid if i == 0 else 0x0A000000 + i

    def router(self, i):
        side = self.side
        x, y = i % side, i // side
        near = [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)]
        # Neighbor, number of the direction and its opposite, metric
        links = [
            (self.id(a + b * side), n + 1, (n ^ 1) + 1, self.rnd.randrange(1, 100))
            for n, (a, b) in enumerate(near)
            if 0 <= a < side and 0 <= b < side
        ]
        is_boundary = i % self.boundary_step == 0
        s = self.speaker
        if self.v3:
            if i == 0:
                links.append((TESTED, s.ifid, s.tested_ifid, 10))
            body = struct.pack("!I", (2 << 24 if is_boundary else 0) | V3.OPTIONS)
            body += b"".join(struct.pack("!BBHIII", 1, 0, m, a, b, rid) for rid, a, b, m in links)
            return s.add(V3.ROUTER, 0, self.id(i), body)
        links = [(rid, 0x64400000 + i, 1, m) for rid, _, _, m in links]
        links.append((0x0B000000 + (i << 8), 0xFFFFFF00, 3, 10))
        if i == 0:
            links.append((TESTED, s.address, 1, 10))
        body = struct.pack("!BBH", 2 if is_boundary else 0, 0, len(links))
        body += b"".join(struct.pack("!IIBBH", a, b, t, 0, m) for a, b, t, m in links)
        return s.add(V2.ROUTER, self.id(i), self.id(i), body)

    def prefix(self, i):
        body = struct.pack("!HHII", 1, V3.ROUTER, 0, self.id(i))
        body += struct.pack("!BBHII", 64, 0, 10, 0x20010DB8, i)
        return self.speaker.add(V3.PREFIX, 0, self.id(i), body)

    def external(self, i, metric):
        router = self.id(i % min(10, self.side * self.side) * self.boundary_step)
        if self.v3:
            body = struct.pack("!IBBHII", 4 << 24 | metric, 64, 0, 0, 0x20020000 + (i >> 16), i << 16 & 0xFFFFFFFF)
            return self.speaker.add(V3.EXTERNAL, i, router, body)
        body = struct.pack("!IIII", 0xFFFFFF00, 0x80000000 | metric, 0, 0)
        return self.speaker.add(V2.EXTERNAL, 0x14000000 + (i << 8), router, body)


def config(args):
    if args.v3:
        nets = (f"2003::{i >> 16:x}:{i & 0xffff:x}/128" for i in range(args.static))
    else:
        nets = (f"40.{i >> 16}.{i >> 8 & 255}.{i & 255}/32" for i in range(args.static))
    routes = "\n".join(f"route {n} blackhole;" for n in nets)
    af, version = ("ipv6", 3) if args.v3 else ("ipv4", 2)
    return f"""
router id 10.255.0.1;
protocol device {{}}
protocol static s {{ disabled; {af}; {routes} }}
protocol ospf v{version} o {{ {af} {{ import all; export all; }};
  area 0 {{ interface "l*" {{ type ptp; hello 1; dead count 30; }}; }}; }}
"""


def run(args, impl, lab):
    check(args.side >= 1, "a grid needs at least one router")
    check(args.neighbors >= 3, "the test needs a sender, a receiver and a late neighbor")
    dut = lab.node("dut")
    # Speakers run in this namespace.
    os.system("echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad")
    fmt, speakers = V3 if args.v3 else V2, []
    try:
        for i in range(args.neighbors):
            os.system(f"ip link add l{i} type veth peer name l{i} netns {dut.ns}")
            os.system(f"ip addr add 10.0.{i}.2/24 dev l{i}; ip link set l{i} up")
            dut.ip("addr", "add", f"10.0.{i}.1/24", "dev", f"l{i}")
            dut.ip("link", "set", f"l{i}", "up")
            speakers.append(Speaker(fmt, i, int(dut.ip("-o", "link", "show", f"l{i}").split(":")[0])))
        load(args, impl, lab, dut, speakers)
    finally:
        for s in speakers:
            s.running = False
            if s.is_alive():
                s.join()
        for i in range(args.neighbors):
            os.system(f"ip link del l{i} 2> /dev/null")


def load(args, impl, lab, dut, speakers):
    first, *others, late = speakers
    size = args.side * args.side
    grid = Grid(first, args.side, args.external)
    dut.start(impl, config(args))
    lab.wait_up(dut, "o", "Alone")
    for s in others:
        s.start()
    lab.wait(lambda: all(s.is_full for s in others), 60, "neighbors")
    first.meter = m = Meter(lab, dut)
    # The next origination of its router-LSA is not limited by MinLSInterval.
    m.settle(quiet=6)

    m.begin()
    first.start()
    is_flooded = lambda s: len(s.received) >= len(first.db) and s.sees_link_to(first.rid)
    done = m.settle(lambda: all(is_flooded(s) for s in others))
    m.report("database learned and flooded", max(s.last_change for s in others), done)
    table = "master6" if args.v3 else "master4"
    n, expected = route_count(dut, "protocol o", table=table), size + args.external + (0 if args.v3 else len(speakers))
    check(n == expected, f"{n} routes instead of {expected}")

    def one_by_one(count, change):
        for i in range(count):
            first.flood([change(i)])
            time.sleep(1.1)

    def change_link(i):
        return grid.router((size // 2 + i) % size)

    external = min(args.changes, args.external)
    m.measure(f"{args.changes} changes of links", lambda: one_by_one(args.changes, change_link))
    m.measure(f"{external} changes of external routes", lambda: one_by_one(external, lambda i: grid.external(i, 200)))
    changed = [grid.external(i, 300) for i in range(args.external)]
    m.begin()
    first.flood(changed, True)
    done = m.settle(lambda: not first.pending)
    m.report("all external routes changed", max(s.last_change for s in others), done)
    for s in others:
        check(all(s.received.get(x[2:12], b"")[12:18] == x[12:18] for x in changed), "flooding of changes")

    m.begin()
    late.start()
    m.settle(lambda: len(late.received) >= len(first.db))
    m.report("database sent to a new neighbor", late.last_change)

    kind = struct.pack("!H", first.fmt.EXTERNAL)
    m.begin()
    dut.cli("enable s")
    m.settle(lambda: all(s.count(kind, router=TESTED) == args.static for s in speakers))
    m.report("static routes exported", max(s.last_change for s in speakers))
    m.begin()
    dut.cli("disable s")
    m.settle(lambda: all(s.count(kind, True, TESTED) == args.static for s in speakers))
    m.report("static routes withdrawn", max(s.last_change for s in speakers))
    m.measure("nothing for 10 s", lambda: time.sleep(10))
    m.measure("protocol disabled", lambda: dut.cli("disable o"))
    check(route_count(dut, "protocol o", table=table) == 0, "removal of all routes")


if __name__ == "__main__":
    p = common_arguments(__doc__)
    p.add_argument("--v3", action="store_true", help="OSPFv3 instead of OSPFv2")
    p.add_argument("--side", type=int, default=40)
    p.add_argument("--external", type=int, default=20_000)
    p.add_argument("--static", type=int, default=20_000)
    p.add_argument("--neighbors", type=int, default=3)
    p.add_argument("--changes", type=int, default=20)
    main(p, run, lambda a: (
        plan("database learned and flooded", "database sent to a new neighbor", delivery=True)
        + plan(f"{a.changes} changes of links", f"{min(a.changes, a.external)} changes of external routes")
        + plan("all external routes changed", delivery=a.external > 0)
        + plan("static routes exported", "static routes withdrawn", delivery=a.static > 0)
        + plan("nothing for 10 s", "protocol disabled")
    ))
