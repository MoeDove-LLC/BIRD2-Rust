#!/usr/bin/env python3
"""Time and memory needed for BGP tables sent in the same messages to both programs.

    bgp_replay.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                  [--routes 200000] [--group 5] [--senders 2] [--receivers 1] [--ipv6]
                  [--filter none|import|clients] [--tables import,export] [--check] [--later]
                 [--repeat 1]

All neighbors are parts of this script. Senders have prepared messages, whose networks
have the same attributes, and receivers just store what they get. Unlike in bgp_table.py,
the daemon never waits for its neighbors, and it always gets the same messages: when
another daemon is the sender, their number depends on the speed of the tested one.

With `--filter`, routes are changed by an import filter, or there is also an export
filter for every receiver, which looks for communities as those of route servers do.
With `--check`, final states of tables of receivers are decoded and compared.
"""

import collections
import contextlib
import random
import socket
import struct
import threading
import time

from bgp_table import Meter, common_arguments, compare, count, networks
from netlab import Lab, check, enter_namespace, sh  # found by bgp_table

MARKER = b"\xff" * 16
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4
DUT_AS = 65000


def message(kind, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def attribute(code, flags, data):
    if len(data) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(data)) + data
    return bytes([flags, code, len(data)]) + data


def nlri(net):
    """Prefix as it is in messages."""
    text, length = net.split("/")
    data = socket.inet_pton(socket.AF_INET6 if ":" in text else socket.AF_INET, text)
    return bytes([int(length)]) + data[: (int(length) + 7) // 8]


class Family:
    """Addresses and parts of messages which depend on the family."""

    def __init__(self, ipv6):
        self.ipv6 = ipv6
        self.name = "ipv6" if ipv6 else "ipv4"
        self.afi = struct.pack("!HB", 2 if ipv6 else 1, 1)

    def address(self, i):
        """Address of a neighbor, zero for the daemon."""
        return f"fd00::{i + 1:x}" if self.ipv6 else f"10.0.{i // 250}.{i % 250 + 1}"

    def next_hop(self, i):
        return socket.inet_pton(socket.AF_INET6 if self.ipv6 else socket.AF_INET, self.address(i))

    def announce(self, attributes, hop, nets):
        if self.ipv6:
            reach = attribute(14, 0x80, self.afi + bytes([len(hop)]) + hop + b"\0" + nets)
            attributes, nets = reach + attributes, b""
        else:
            attributes += attribute(3, 0x40, hop)
        return message(UPDATE, struct.pack("!HH", 0, len(attributes)) + attributes + nets)

    def withdraw(self, nets):
        if self.ipv6:
            attributes = attribute(15, 0x80, self.afi + nets)
            return message(UPDATE, struct.pack("!HH", 0, len(attributes)) + attributes)
        return message(UPDATE, struct.pack("!H", len(nets)) + nets + b"\0\0")


def some_attributes(rnd, asn):
    path = [asn] + [rnd.randrange(70000, 400000) for _ in range(rnd.randrange(1, 5))]
    communities = b"".join(struct.pack("!HH", rnd.randrange(1, 65000), rnd.randrange(65000)) for _ in range(rnd.randrange(6)))
    data = attribute(1, 0x40, b"\0")
    data += attribute(2, 0x40, struct.pack(f"!BB{len(path)}I", 2, len(path), *path))
    return data + (attribute(8, 0xC0, communities) if communities else b"")


def table(family, i, nets, group, seed=0):
    """Messages announcing all networks, about `group` of them in each one."""
    rnd, out, pos = random.Random(100 * seed + i), [], 0
    while pos < len(nets):
        size = min(int(rnd.expovariate(1 / group)) + 1, 500)
        part = b"".join(nets[pos : pos + size])
        out.append(family.announce(some_attributes(rnd, 65000 + i), family.next_hop(i), part))
        pos += size
    # Groups of a real table are not in the order of networks.
    rnd.shuffle(out)
    return b"".join(out)


class Neighbor(threading.Thread):
    """Passive session, which sends just what it is asked for."""

    def __init__(self, family, i, asn=None, capabilities=b""):
        super().__init__(daemon=True)
        self.family, self.i, self.asn = family, i, asn or 65000 + i
        self.capabilities = b"\x01\x04" + family.afi[:2] + b"\0\x01" + struct.pack("!BBI", 65, 4, self.asn) + capabilities
        # Received data are kept, and read as soon as they come.
        self.keeps, self.reads = True, threading.Event()
        self.reads.set()
        self.listener = socket.socket(socket.AF_INET6 if family.ipv6 else socket.AF_INET)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((family.address(i), 179))
        self.listener.listen(1)
        self.sk, self.received, self.last, self.sessions = None, [], 0.0, 0
        self.start()

    def run(self):
        while True:
            try:
                sk, _ = self.listener.accept()
            except OSError:
                return
            self.received = []
            capabilities = self.capabilities
            body = struct.pack("!BHHI", 4, min(self.asn, 65535), 240, 0xC633_0000 + self.i)
            sk.sendall(message(OPEN, body + bytes([len(capabilities) + 2, 2, len(capabilities)]) + capabilities) + message(KEEPALIVE))
            self.sk = sk
            self.sessions += 1
            buffer = bytearray(1 << 20)
            while True:
                self.reads.wait()
                try:
                    size = sk.recv_into(buffer)
                except OSError:
                    size = 0
                if not size:
                    break
                self.last = time.monotonic()
                if self.keeps:
                    self.received.append(bytes(buffer[:size]))
            sk.close()

    def send(self, data):
        self.sk.sendall(data)

    def send_slowly(self, parts):
        """Changes which are not a part of one transfer"""
        for p in parts:
            self.send(p)
            time.sleep(0.2)

    def wait_for_new(self, restart):
        """Wait for another session, whose first messages have come."""
        old = self.sessions
        restart()
        while self.sessions == old or not self.received:
            time.sleep(0.01)

    def close(self):
        """End the session at once."""
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sk.shutdown(socket.SHUT_RDWR)

    def stop(self):
        """Do not wait for sessions any more."""
        with contextlib.suppress(OSError):
            self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()

    def messages(self):
        data, pos = b"".join(self.received), 0
        while pos + 19 <= len(data):
            size, kind = struct.unpack_from("!HB", data, pos + 16)
            yield kind, data[pos + 19 : pos + size]
            pos += size

    def state(self):
        """Attributes of networks after all received messages, and numbers of messages
        and networks in them."""
        routes, counts = {}, collections.Counter()

        def split(data):
            pos = 0
            while pos < len(data):
                size = 1 + (data[pos] + 7) // 8
                yield data[pos : pos + size]
                pos += size

        for kind, body in self.messages():
            check(kind in (OPEN, KEEPALIVE, UPDATE), f"message of type {kind}")
            if kind != UPDATE:
                continue
            (gone,) = struct.unpack_from("!H", body)
            (size,) = struct.unpack_from("!H", body, 2 + gone)
            attributes, nets, removed = body[4 + gone :][:size], body[4 + gone + size :], body[2 : 2 + gone]
            rest, pos = [], 0
            while pos < len(attributes):
                flags, code = attributes[pos], attributes[pos + 1]
                head = 4 if flags & 0x10 else 3
                size = int.from_bytes(attributes[pos + 2 : pos + head], "big")
                data = attributes[pos + head : pos + head + size]
                if code == 14:
                    nets = data[5 + data[3] :]
                elif code == 15:
                    removed = data[3:]
                else:
                    rest.append((code, data))
                pos += head + size
            rest = tuple(rest)
            counts["messages"] += 1
            for n in split(removed):
                counts["withdrawn"] += 1
                routes.pop(n, None)
            for n in split(nets):
                counts["announced"] += 1
                routes[n] = rest
        return routes, counts


def config(args, family):
    longest = 48 if args.ipv6 else 24
    change = f"if net.len > {longest} then reject; bgp_local_pref = 100 + (bgp_path.first - 65000); bgp_community.add((65100, 1));"
    imports = "all" if args.filter == "none" else f"filter {{ {change} accept; }}"
    # As at exchange points: 0:X does not announce to X, X:Y wants prepending.
    exports = """filter { if (0, %d) ~ bgp_community || (0, 65100) ~ bgp_community then reject;
      if (65101, %d) ~ bgp_community then bgp_path.prepend(bgp_path.first);
      bgp_community.delete([(0, *), (65101, *)]); accept; }"""
    kept = "".join(f" {t} table;" for t in args.tables.split(",") if t)
    out = ["router id 192.0.2.100; protocol device {}"]
    for i in range(1, args.senders + args.receivers + 1):
        is_sender = i <= args.senders
        export = "none" if is_sender else "all" if args.filter != "clients" else exports % (65000 + i, 65000 + i)
        out.append(
            f"protocol bgp n{i} {{ local {family.address(0)} as {DUT_AS}; neighbor {family.address(i)} as {65000 + i};"
            f" connect delay time 1; connect retry time 1; error wait time 1, 1;"
            f" {family.name} {{ import {imports if is_sender else 'none'}; export {export};{kept} }}; }}"
        )
    return "\n".join(out)


def run(args, impl, load, results):
    family = Family(args.ipv6)
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    neighbors = []
    try:
        dut = lab.node("dut")
        lab_link(dut, family, args.senders + args.receivers)
        neighbors = [Neighbor(family, i) for i in range(1, args.senders + args.receivers + 1)]
        senders, receivers = neighbors[: args.senders], neighbors[args.senders :]
        dut.start(impl, config(args, family))
        for i in range(len(neighbors)):
            lab.wait_up(dut, f"n{i + 1}", "Established")
        kind = {"none": "", "import": ", import filter", "clients": ", filters of clients"}[args.filter]
        kind += f", tables: {args.tables}" if args.tables else ""
        print(
            f"replay, {impl}: {args.routes} {'IPv6 ' if args.ipv6 else ''}networks, {args.senders} senders,"
            f" {args.receivers} receivers{kind}",
            flush=True,
        )
        m = Meter(lab, dut)

        def step(what, action):
            """Do something and wait until the daemon has nothing to do."""
            m.restart()
            begin = time.monotonic()
            action()
            idle, last = 0, 0
            while idle < 4:
                time.sleep(0.05)
                cpu = m.cpu_time()
                idle, last = (idle + 1 if cpu - last < 0.002 else 0), cpu
            # The time is that of the last message.
            m.t += time.monotonic() - max([n.last for n in receivers] + [begin])
            m.report(what)
            if args.later:
                m.note_later_memory(what)

        for i, s in enumerate(senders):
            step(f"table {i + 1} received and sent", lambda: s.send(load.tables[i]))
        found = count(dut)
        check(found == args.routes * len(senders), f"{found} routes instead of {args.routes * len(senders)}")
        states = [r.state() for r in receivers]
        check(all(len(s[0]) == args.routes for s in states), "networks were not sent to all receivers")
        step("10 changes of 1/20 of the best", lambda: senders[-1].send_slowly(load.changes))
        if len(senders) > 1:
            step("10 changes of 1/20 of others", lambda: senders[0].send_slowly(load.other_changes))
            step("best session lost", senders[-1].close)
        states = [r.state() for r in receivers]
        check(all(len(s[0]) == args.routes for s in states), "networks were lost")
        step("table sent to a new session", lambda: receivers[0].wait_for_new(lambda: dut.cli(f"restart n{args.senders + 1}")))
        if args.check:
            results.setdefault(impl, []).append([r.state()[0] for r in receivers])
            for r in receivers[:2]:
                print("    received by a client:", dict(r.state()[1]), flush=True)
        # One after another: a withdrawal of the best route needs more work than of others.
        rest = senders[: max(1, len(senders) - 1)]
        for i, s in enumerate(rest):
            step("withdrawal of all routes" + f" of sender {i + 1}" * (len(rest) > 1), lambda: s.send(load.withdrawal))
        check(count(dut) == 0, "some routes are left")
        check(all(not r.state()[0] for r in receivers), "networks were not withdrawn from receivers")
        time.sleep(5)
        m.report("5 s later")
        check(dut.proc.poll() is None, "the tested daemon has died")
        m.counters.close()
    finally:
        for n in neighbors:
            n.stop()
        remove_link()
        lab.close()


def lab_link(node, family, neighbors):
    """Neighbors have addresses in the namespace of this script."""
    sh("ip", "link", "add", "clients", "type", "veth", "peer", "name", "server", "netns", node.ns)
    bits, options = ("64", ["nodad"]) if family.ipv6 else ("16", [])
    for i in range(1, neighbors + 1):
        sh("ip", "addr", "add", f"{family.address(i)}/{bits}", "dev", "clients", *options)
    node.ip("addr", "add", f"{family.address(0)}/{bits}", "dev", "server", *options)
    sh("ip", "link", "set", "clients", "up")
    node.ip("link", "set", "server", "up")


def remove_link():
    sh("ip", "link", "del", "clients", check=False)


class Load:
    """Prepared messages."""

    def __init__(self, args):
        family = Family(args.ipv6)
        nets = [nlri(n) for n in networks(args.routes, args.ipv6)]
        self.tables = [table(family, i, nets, args.group) for i in range(1, args.senders + 1)]
        # Ten times a twentieth of the table, at first there and then back
        rnd = random.Random(1)
        parts = [sorted(rnd.sample(nets, len(nets) // 20)) for _ in range(5)]
        self.changes, self.other_changes = (
            [table(family, i, p, args.group, seed) for p in parts for seed in (1, 2)] for i in (args.senders, 1)
        )
        size = 3000 // (17 if args.ipv6 else 5)
        self.withdrawal = b"".join(family.withdraw(b"".join(nets[i : i + size])) for i in range(0, len(nets), size))


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=int, default=200_000)
    p.add_argument("--group", type=float, default=5)
    p.add_argument("--senders", type=int, default=2)
    p.add_argument("--receivers", type=int, default=1)
    p.add_argument("--filter", choices=["none", "import", "clients"], default="import")
    p.add_argument("--tables", default="", help="import, export or both, separated by a comma")
    p.add_argument("--ipv6", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--later", action="store_true", help="show also memory some time after each phase")
    args = p.parse_args()
    enter_namespace()
    sh("ip", "link", "set", "lo", "up")
    load, results = Load(args), {}
    compare(args, lambda impl: run(args, impl, load, results))
    if args.check and len(results) == 2:
        for a, b in zip(results["ref"], results["new"]):
            for i, (x, y) in enumerate(zip(a, b)):
                differences = [n for n in x if x[n] != y.get(n)]
                if differences:
                    n = differences[0]
                    print(f"  receiver {i}: {len(differences)} networks differ, {n.hex()}: {x[n]} {y.get(n)}")
                check(x == y, "receivers have got different attributes")
        print("  Receivers have got the same attributes from both programs.")


if __name__ == "__main__":
    main()
