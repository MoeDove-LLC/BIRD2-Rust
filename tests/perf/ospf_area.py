#!/usr/bin/env python3
"""Time and memory needed for large areas of OSPFv2.

    ospf_area.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--side 40] [--external 20000] [--static 20000] [--changes 20]

The tested daemon has one neighbor, which is a part of this script. It announces a
network of side x side routers connected to a grid, each of them with a network of
its own, and external routes of ten of them. The tested daemon exports static
routes. Every program given is tested, one after another.
"""

import argparse
import os
import random
import select
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../interop"))
from bgp_table import Meter  # noqa: E402
from netlab import Lab, check, enter_namespace  # noqa: E402

ALL_ROUTERS = "224.0.0.5"
HELLO, DBDES, REQUEST, UPDATE, ACK = 1, 2, 3, 4, 5
MORE, MASTER = 2, 1
ME, TESTED = 0x0AFF0002, 0x0AFF0001
HEADER = 20
ROUTER, EXTERNAL = 1, 5


def ip(s):
    return struct.unpack("!I", socket.inet_aton(s))[0]


def checksum(data):
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s & 0xFFFF) + (s >> 16)
    return ~((s & 0xFFFF) + (s >> 16)) & 0xFFFF


def lsa(kind, ident, router, seq, body, age=1):
    """LSA with a checksum, see RFC 905, annex B."""
    b = bytearray(struct.pack("!HBBIIIHH", 0, 2, kind, ident, router, seq & 0xFFFFFFFF, 0, HEADER + len(body)) + body)
    c0 = c1 = 0
    for x in b[2:]:
        c0 += x
        c1 += c0
    x = ((len(b) - 17) * c0 - c1) % 255 or 255
    y = 510 - c0 % 255 - x
    b[16:18] = x, y if y <= 255 else y - 255
    struct.pack_into("!H", b, 0, age)
    return bytes(b)


class Speaker(threading.Thread):
    """Router on a point-to-point link, which is the master in the exchange of
    databases and never repeats its packets."""

    def __init__(self, dev):
        super().__init__(daemon=True)
        self.sk = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89)
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 26)
        group = struct.pack("4s4si", socket.inet_aton(ALL_ROUTERS), bytes(4), socket.if_nametoindex(dev))
        self.sk.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        self.sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, group)
        self.db, self.received = {}, {}
        self.to_describe, self.seq = None, 1000
        self.is_described = self.is_full = False
        self.running = True
        self.lock = threading.Lock()

    def add(self, kind, ident, router, body):
        key = (kind, ident, router)
        with self.lock:
            old = self.db.get(key)
            seq = struct.unpack("!i", old[12:16])[0] + 1 if old else -(2**31) + 1
            self.db[key] = lsa(kind, ident, router, seq, body)
        return self.db[key]

    def send(self, kind, body):
        head = struct.pack("!BBHIIHHQ", 2, kind, 24 + len(body), ME, 0, 0, 0, 0)
        head = head[:12] + struct.pack("!H", checksum(head + body + bytes(len(body) % 2))) + head[14:]
        self.sk.sendto(head + body, (ALL_ROUTERS, 0))

    def flood(self, lsas):
        """Send LSAs in packets which are not fragmented."""
        batch, size = [], 0
        for x in [*lsas, None]:
            if batch and (x is None or size + len(x) > 1400):
                self.send(UPDATE, struct.pack("!I", len(batch)) + b"".join(batch))
                batch, size = [], 0
            if x:
                batch.append(x)
                size += len(x)

    def run(self):
        next_hello = 0
        while self.running:
            now = time.monotonic()
            if now >= next_hello:
                next_hello = now + 1
                self.send(HELLO, struct.pack("!IHBBIIII", 0xFFFFFF00, 1, 2, 1, 30, 0, 0, TESTED))
            if select.select([self.sk], [], [], max(next_hello - now, 0))[0]:
                pkt = self.sk.recv(65536)
                ospf = pkt[(pkt[0] & 15) * 4 :]
                if ospf[4:8] == struct.pack("!I", TESTED):
                    self.receive(ospf[1], ospf[24 : struct.unpack("!H", ospf[2:4])[0]])
        self.sk.close()

    def receive(self, kind, body):
        if kind == HELLO and self.to_describe is None and body[20:24] == struct.pack("!I", ME):
            with self.lock:
                self.to_describe = [x[:HEADER] for x in self.db.values()]
            self.send(DBDES, struct.pack("!HBBI", 1500, 2, 4 | MORE | MASTER, self.seq))
        elif kind == DBDES and not body[3] & MASTER and struct.unpack("!I", body[4:8])[0] == self.seq:
            self.describe(body[3] & MORE)
        elif kind == REQUEST:
            with self.lock:
                wanted = [self.db[struct.unpack_from("!III", body, i)] for i in range(0, len(body), 12)]
            self.flood(wanted)
        elif kind == UPDATE:
            self.store(body)

    def describe(self, has_more):
        """Continue after an answer of the slave, until nobody has more headers."""
        if self.to_describe is None or self.is_full:
            return
        if self.is_described and not has_more:
            self.is_full = True
            return
        part, self.to_describe = self.to_describe[:70], self.to_describe[70:]
        self.is_described = not self.to_describe
        self.seq += 1
        flags = MASTER | (0 if self.is_described else MORE)
        self.send(DBDES, struct.pack("!HBBI", 1500, 2, flags, self.seq) + b"".join(part))

    def store(self, body):
        pos, acks = 4, []
        for _ in range(struct.unpack("!I", body[:4])[0]):
            size = struct.unpack("!H", body[pos + 18 : pos + 20])[0]
            head = body[pos : pos + HEADER]
            age, kind, ident, router = struct.unpack("!HxBII", head[:12])
            if router == TESTED:
                self.received[(kind, ident)] = age & 0x7FFF
            acks.append(head)
            pos += size
        self.send(ACK, b"".join(acks))


class Grid:
    """Contents of the database: router 0 is the speaker."""

    def __init__(self, speaker, side, external):
        self.speaker, self.side = speaker, side
        self.rnd = random.Random(1)
        for i in range(side * side):
            self.router(i)
        for i in range(external):
            self.external(i, 100)

    def id(self, i):
        return ME if i == 0 else 0x0A000000 + i

    def router(self, i):
        side = self.side
        x, y = i % side, i // side
        near = [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)]
        links = [
            (self.id(a + b * side), 0x64400000 + i, 1, self.rnd.randrange(1, 100))
            for a, b in near
            if 0 <= a < side and 0 <= b < side
        ]
        links.append((0x0B000000 + (i << 8), 0xFFFFFF00, 3, 10))
        if i == 0:
            links.append((TESTED, ip("10.0.0.2"), 1, 10))
        flags = 2 if i % (side * side // 10) == 0 else 0
        body = struct.pack("!BBH", flags, 0, len(links))
        body += b"".join(struct.pack("!IIBBH", a, b, t, 0, m) for a, b, t, m in links)
        return self.speaker.add(ROUTER, self.id(i), self.id(i), body)

    def external(self, i, metric):
        n = self.side * self.side // 10
        body = struct.pack("!IIII", 0xFFFFFF00, 0x80000000 | metric, 0, 0)
        return self.speaker.add(EXTERNAL, 0x14000000 + (i << 8), self.id(i % 10 * n), body)


def config(count):
    routes = "\n".join(f"route 40.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 blackhole;" for i in range(count))
    return f"""
router id 10.255.0.1;
protocol device {{}}
protocol static s {{ disabled; ipv4; {routes} }}
protocol ospf v2 o {{ ipv4 {{ import all; export all; }};
  area 0 {{ interface "l0" {{ type ptp; hello 1; dead count 30; }}; }}; }}
"""


def count(node):
    return int(node.show("show route count protocol o").split()[0])


def run(args, impl):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        dut = lab.node("dut")
        # The speaker runs in this namespace.
        os.system("ip link add l0 type veth peer name l0 netns " + dut.ns)
        os.system("ip addr add 10.0.0.2/24 dev l0; ip link set l0 up")
        dut.ip("addr", "add", "10.0.0.1/24", "dev", "l0")
        dut.ip("link", "set", "l0", "up")
        speaker = Speaker("l0")
        grid = Grid(speaker, args.side, args.external)
        dut.start(impl, config(args.static))
        size = args.side * args.side
        print(f"{impl}: {size} routers, {args.external} external routes, {args.static} exported", flush=True)
        lab.wait_up(dut, "o", "Alone")
        m = Meter(lab, dut)
        speaker.start()
        total = size + 1 + args.external
        lab.wait(lambda: count(dut) == total, 300, "all routes")
        m.report("database and routes")
        lab.wait(m.is_idle, 300, "the end of work")
        m.restart()
        for i in range(args.changes):
            speaker.flood([grid.router(size // 2 + i)])
            time.sleep(1.1)
        m.report(f"{args.changes} changes of the area")
        for i in range(args.changes):
            speaker.flood([grid.external(i, 200)])
            time.sleep(1.1)
        m.report(f"{args.changes} changes of external routes")
        dut.cli("enable s")
        exported = lambda gone: sum(k == EXTERNAL and (age == 3600) == gone for (k, _), age in [*speaker.received.items()])
        lab.wait(lambda: exported(False) == args.static, 300, "exported routes")
        m.report("static routes exported")
        dut.cli("disable s")
        lab.wait(lambda: exported(True) == args.static, 300, "withdrawal of exported routes")
        m.report("static routes withdrawn")
        lab.wait(m.is_idle, 300, "the end of work")
        m.restart()
        time.sleep(10)
        m.report("nothing for 10 s")
        dut.cli("disable o")
        lab.wait(lambda: count(dut) == 0, 300, "removal of all routes")
        m.report("protocol disabled")
        speaker.running = False
        speaker.join()
        check(dut.proc.poll() is None, "the tested daemon has died")
    finally:
        os.system("ip link del l0 2> /dev/null")
        lab.close()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", required=True)
    p.add_argument("--ref-libs")
    p.add_argument("--new")
    p.add_argument("--side", type=int, default=40)
    p.add_argument("--external", type=int, default=20_000)
    p.add_argument("--static", type=int, default=20_000)
    p.add_argument("--changes", type=int, default=20)
    args = p.parse_args()
    enter_namespace()
    for impl in ["ref"] + (["new"] if args.new else []):
        run(args, impl)


if __name__ == "__main__":
    main()
