#!/usr/bin/env python3
"""Time and memory needed by RIP and Babel for many routes and neighbors.

    distance_vector.py --ref /path/to/original/bird [--ref-libs DIR]
                 [--new target/release/bird] [--protocol rip|ripng|babel]
                 [--routes 20000] [--static 10000] [--neighbors 4]

Neighbors of the tested daemon are parts of this script. All of them announce the
same networks with different metrics. They do not process what the tested daemon
sends to them, but they acknowledge it when it is wanted. The last change of a route
which has come to the last neighbor is the time of the result. See `bgp_table.py` for
other options.
"""

import os
import select
import socket
import struct
import threading
import time

from benchmark import count as route_count
from meter import Meter, check, common_arguments, main
from phases import plan


class Rip:
    """RIPv2. A metric is the number of hops."""

    port, ng = 520, False
    group = ("224.0.0.9", port)
    name, channel = "rip", "ipv4"
    # Metrics of neighbors, the last ones are equal, and that of a withdrawn route
    metrics, infinity, change = (4, 2, 3, 3), 16, 1
    interface = "timeout time 6000; garbage time 6000; update time {update};"
    keep_alive = answer = None
    # Routes which are not the best ones are forgotten until they are announced again.
    has_alternatives = False

    @staticmethod
    def packets(nets, metric, sender):
        head = struct.pack("!BBH", 2, 2, 0)
        blocks = [struct.pack("!HHIIII", 2, 0, 0x14000000 + (i << 8), 0xFFFFFF00, 0, metric) for i in nets]
        return [head + b"".join(blocks[i : i + 25]) for i in range(0, len(blocks), 25)]

    @staticmethod
    def routes(packet):
        """Networks and metrics in an update of the daemon"""
        if packet[0] == 2:
            for i in range(4, len(packet) - 19, 20):
                yield packet[i + 4 : i + 12], packet[i + 19]


class RipNg(Rip):
    port, ng = 521, True
    group = ("ff02::9", port)
    name, channel = "rip ng", "ipv6"

    @staticmethod
    def packets(nets, metric, sender):
        head = struct.pack("!BBH", 2, 1, 0)
        blocks = [struct.pack("!IIQHBB", 0x20020000, i, 0, 0, 64, metric) for i in nets]
        return [head + b"".join(blocks[i : i + 70]) for i in range(0, len(blocks), 70)]

    @staticmethod
    def routes(packet):
        if packet[0] == 2:
            for i in range(4, len(packet) - 19, 20):
                yield packet[i : i + 16], packet[i + 19]


class Babel:
    port, ng = 6696, True
    group = ("ff02::1:6", port)
    name, channel = "babel", "ipv6"
    metrics, infinity, change = (400, 200, 300, 300), 0xFFFF, 10
    interface = "type wired; hello interval 4 s; update interval {update} s;"
    has_alternatives = True

    @staticmethod
    def packet(tlvs):
        return struct.pack("!BBH", 42, 2, len(tlvs)) + tlvs

    @staticmethod
    def keep_alive(seqno):
        """Hello and IHU for everybody with intervals of 4 and 60 seconds"""
        hello = struct.pack("!BBHHH", 4, 6, 0, seqno & 0xFFFF, 400)
        return Babel.packet(hello + struct.pack("!BBBBHH", 5, 6, 0, 0, 96, 6000))

    @staticmethod
    def answer(packet):
        """Acknowledgment of a packet if it ends with a request for that"""
        if packet[-8:-4] == b"\2\6\0\0":
            return Babel.packet(b"\3\2" + packet[-4:-2])

    @staticmethod
    def packets(nets, metric, sender):
        # Every sender has a router ID of its own, so that all routes are feasible.
        head = struct.pack("!BBHQ", 6, 10, 0, 0x100 + sender)
        updates = [struct.pack("!BBBBBBHHHII", 8, 18, 2, 0, 64, 0, 60000, 1, metric, 0x20020000, i) for i in nets]
        return [Babel.packet(head + b"".join(updates[i : i + 65])) for i in range(0, len(updates), 65)]

    @staticmethod
    def routes(packet):
        pos, end, previous = 4, 4 + int.from_bytes(packet[2:4]), {}
        while pos < end:
            kind = packet[pos]
            if kind == 0:
                pos += 1
                continue
            body = packet[pos + 2 : pos + 2 + packet[pos + 1]]
            pos += 2 + len(body)
            if kind == 8 and body[0]:
                family, flags, length, omitted = body[:4]
                rest = (length + 7) // 8 - omitted
                net = previous.get(family, b"")[:omitted] + body[10 : 10 + rest]
                if flags & 0x80:
                    previous[family] = net.ljust(16, b"\0")
                yield (family, length, net), int.from_bytes(body[8:10])


class Observer(threading.Thread):
    """Neighbors see results on the link `dev`: it finds out when an update of the daemon has
    changed something for the last time. Packets are decoded later, so it does not slow
    anything down."""

    def __init__(self, fmt, dev, running):
        super().__init__(daemon=True)
        self.fmt, self.packets, self.metrics, self.running = fmt, [], {}, running
        kind = 0x86DD if fmt.ng else 0x0800
        self.headers = 48 if fmt.ng else 28
        self.sk = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(kind))
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 26)
        self.sk.settimeout(0.5)
        self.sk.bind((dev, kind))

    def run(self):
        while self.running.is_set():
            try:
                data, address = self.sk.recvfrom(65536)
            except TimeoutError:
                continue
            if address[2] != socket.PACKET_OUTGOING:
                self.packets.append((time.monotonic(), data))

    def last_change(self):
        """Time of the last packet with news since the previous call, `None` without any"""
        packets, self.packets, last = self.packets, [], None
        for when, data in packets:
            port = int.from_bytes(data[self.headers - 8 : self.headers - 6])
            if port != self.fmt.port:
                continue
            for net, metric in self.fmt.routes(data[self.headers :]):
                # An unknown network is the same as an unreachable one.
                if self.metrics.get(net, self.fmt.infinity) != metric:
                    self.metrics[net], last = metric, when
        return last

    def reachable(self):
        return sum(m != self.fmt.infinity for m in self.metrics.values())


class Speaker:
    """Socket on one link"""

    def __init__(self, fmt, number, meter):
        self.fmt, self.number, self.meter = fmt, number, meter
        dev = f"l{number}"
        self.sk = socket.socket(socket.AF_INET6 if fmt.ng else socket.AF_INET, socket.SOCK_DGRAM)
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        if not fmt.answer:
            self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 0)
        self.sk.bind(("", fmt.port))
        self.to = fmt.group
        if fmt.ng:
            index = socket.if_nametoindex(dev)
            self.sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            self.sk.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            self.to = (*fmt.group, 0, index)
        else:
            self.sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(f"10.0.{number}.2"))

    def announce(self, nets, metric):
        for i, p in enumerate(self.fmt.packets(nets, metric, self.number)):
            self.sk.sendto(p, self.to)
            if i % 16 == 15:
                self.meter.wait_for_reader()

    def keep_alive(self, seqno):
        self.sk.sendto(self.fmt.keep_alive(seqno), self.to)

    def read(self):
        answer = self.fmt.answer(self.sk.recv(65536))
        if answer:
            self.sk.sendto(answer, self.to)


def config(args, fmt, update):
    if fmt.ng:
        nets = (f"2003:0:0:{i:x}::/64" for i in range(args.static))
    else:
        nets = (f"40.{i >> 8}.{i & 255}.0/24" for i in range(args.static))
    routes = "\n".join(f"route {n} blackhole;" for n in nets)
    return f"""
router id 10.255.0.1;
protocol device {{}}
protocol static st {{ disabled; {fmt.channel}; {routes} }}
protocol {fmt.name} p {{ {fmt.channel} {{ import all; export all; }};
  interface "l*" {{ {fmt.interface.format(update=update)} }}; }}
"""


def run(args, impl, lab):
    check(args.neighbors >= 2, "the route changes require two competing neighbors")
    fmt = {"rip": Rip, "ripng": RipNg, "babel": Babel}[args.protocol]
    dut = lab.node("dut")
    os.system("echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad")
    running = threading.Event()
    running.set()
    threads = []
    try:
        for i in range(args.neighbors):
            os.system(f"ip link add l{i} type veth peer name l{i} netns {dut.ns}")
            os.system(f"ip addr add 10.0.{i}.2/24 dev l{i}; ip link set l{i} up")
            dut.ip("addr", "add", f"10.0.{i}.1/24", "dev", f"l{i}")
            dut.ip("link", "set", f"l{i}", "up")
        dut.start(impl, config(args, fmt, 600))
        lab.wait_up(dut, "p")
        m = Meter(lab, dut)
        speakers = [Speaker(fmt, i, m) for i in range(args.neighbors)]
        observer = Observer(fmt, f"l{args.neighbors - 1}", running)
        threads.append(observer)
        observer.start()
        if fmt.keep_alive:
            for f in (keep_alive, answer):
                threads.append(threading.Thread(target=f, args=(speakers, running)))
                threads[-1].start()
        load(args, fmt, dut, m, speakers, observer)
    finally:
        running.clear()
        for t in threads:
            t.join()
        for i in range(args.neighbors):
            os.system(f"ip link del l{i} 2> /dev/null")


def keep_alive(speakers, running):
    seqno = 0
    while running.is_set():
        for s in speakers:
            s.keep_alive(seqno)
        seqno += 1
        # The first ones go quickly, so that links are used soon.
        end = time.monotonic() + (0.2 if seqno < 20 else 4)
        while running.is_set() and time.monotonic() < end:
            time.sleep(0.1)


def answer(speakers, running):
    while running.is_set():
        for sk in select.select([s.sk for s in speakers], [], [], 1)[0]:
            next(s for s in speakers if s.sk is sk).read()


def neighbor_phase(i):
    names = {0: "the first neighbor", 1: "a better neighbor", 2: "a worse neighbor"}
    return "routes of " + names.get(i, f"neighbor {i + 1}")


def phases(args):
    # Some updates are silent. Only the static batch requires a change at the observer.
    return plan(
        *(neighbor_phase(i) for i in range(args.neighbors)),
        "the same updates from all", "changed metrics from all", "best routes withdrawn", "announced by all again",
        f"{min(20, args.routes)} changes, one after another", "periodic updates for 30 s", "withdrawn by all",
        "nothing for 30 s", "protocol disabled",
    ) + plan("static routes exported", "static routes withdrawn", delivery=args.static > 0)


def load(args, fmt, dut, m, speakers, observer):
    nets = range(args.routes)
    metrics = [fmt.metrics[min(i, len(fmt.metrics) - 1)] for i in range(args.neighbors)]
    # Triggered updates may be limited to one in a few seconds.
    m.settle(quiet=6)

    def measure(what, action, quiet=6, reachable=None):
        observer.last_change()
        m.begin()
        action()
        busy = m.settle(quiet=quiet)
        m.report(what, observer.last_change(), busy)
        if reachable is not None:
            check(observer.reachable() == reachable, f"{what}: neighbors know {observer.reachable()} routes instead of {reachable}")

    def has(count):
        n = route_count(dut, "protocol p", table="master6" if fmt.channel == "ipv6" else "master4")
        check(n == count, f"{n} routes instead of {count}")

    def all_announce(change=0):
        for s, metric in zip(speakers, metrics):
            s.announce(nets, metric + change)

    for i, s in enumerate(speakers):
        measure(neighbor_phase(i), lambda: s.announce(nets, metrics[i]))
        has(args.routes)
    measure("the same updates from all", all_announce)
    measure("changed metrics from all", lambda: all_announce(fmt.change))
    has(args.routes)
    measure("best routes withdrawn", lambda: speakers[1].announce(nets, fmt.infinity), reachable=args.routes * fmt.has_alternatives)
    measure("announced by all again", all_announce)
    has(args.routes)

    changes = min(20, args.routes)

    def one_by_one():
        for i in range(changes):
            speakers[1].announce(range(i, i + 1), metrics[1] + fmt.change)
            time.sleep(0.5)

    measure(f"{changes} changes, one after another", one_by_one)

    def all_withdraw():
        for s in speakers:
            s.announce(nets, fmt.infinity)

    # The last neighbor observes the updates. With two RIP speakers it also
    # supplies the best paths, so poison reverse makes them unreachable there.
    visible = 0 if fmt in (Rip, RipNg) and args.neighbors == 2 else args.routes
    measure("static routes exported", lambda: dut.cli("enable st"), reachable=visible + args.static)
    has(args.routes)
    dut.reconfigure(config(args, fmt, 5).replace("disabled;", ""))
    m.settle(quiet=6)
    measure("periodic updates for 30 s", lambda: time.sleep(30), 0.1)
    dut.reconfigure(config(args, fmt, 600).replace("disabled;", ""))
    m.settle(quiet=6)
    measure("static routes withdrawn", lambda: dut.cli("disable st"), reachable=visible)
    has(args.routes)
    measure("withdrawn by all", all_withdraw, reachable=0)
    m.measure("nothing for 30 s", lambda: time.sleep(30), quiet=0.1)
    m.measure("protocol disabled", lambda: dut.cli("disable p"))
    has(0)


if __name__ == "__main__":
    p = common_arguments(__doc__)
    p.add_argument("--protocol", choices=["rip", "ripng", "babel"], default="rip")
    p.add_argument("--routes", type=int, default=20_000)
    p.add_argument("--static", type=int, default=10_000)
    p.add_argument("--neighbors", type=int, default=4)
    main(p, run, phases)
