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
After each phase receivers must have the expected prefixes. `--check` also compares
their attributes between implementations. Socket reads do not identify delivery
of a particular change, so there is no delivery time budget here.
"""

import collections
import contextlib
import hashlib
import random
import socket
import struct
import threading
import time

from bgp_table import CHANGES, Meter, add_tables, changed_routes, check_channels, compare, finish, import_updates, networks
from benchmark import Lab, common_arguments, count, enter_namespace, positive, scale
from netlab import Failure, check, same_binary, sh
from phases import plan
from tools.bgp_wire import KEEPALIVE, OPEN, UPDATE, Wrong, attributes, header, message, messages, nlris, parts

DUT_AS = 65000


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
        self.sk, self.received, self.sessions = None, [], 0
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

    def wait_for_new(self, lab, restart):
        """Wait for another session, whose first messages have come."""
        old = self.sessions
        restart()
        lab.wait(lambda: self.sessions > old and self.received, 60, f"new session for receiver {self.i}")

    def close(self):
        """End the session at once."""
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sk.shutdown(socket.SHUT_RDWR)

    def stop(self):
        """Do not wait for sessions any more."""
        with contextlib.suppress(OSError):
            self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()

    def state(self):
        return decode(self.received, self.family.afi)

    def drain(self, session, complete, deadline):
        """Consume this phase only. A message can span several TCP reads."""
        chunks, cursor, tail = self.received, 0, b""
        while True:
            done = cursor == len(chunks) and not tail and complete()
            check(time.monotonic() < deadline, f"incomplete delivery to receiver {self.i}")
            check(self.sessions == session and chunks is self.received, f"receiver {self.i} restarted")
            check(self.is_alive() and self.sk is not None and self.sk.fileno() >= 0, f"receiver {self.i} disconnected")
            if cursor == len(chunks):
                if done:
                    del chunks[:cursor]
                    return
                time.sleep(0.01)
                continue
            data = tail + chunks[cursor]
            cursor += 1
            pos = 0
            while len(data) - pos >= 19:
                length, kind = header(data[pos : pos + 19], extended=False)
                if pos + length > len(data):
                    break
                yield kind, data[pos + 19 : pos + length]
                pos += length
            tail = data[pos:]


def decode(chunks, family):
    """Final unicast routes and event counts for a single receiver session."""
    return apply_updates(messages(b"".join(chunks)), family, ({}, collections.Counter()))


def apply_updates(stream, family, state, *, allowed=None, pending=None):
    routes, counts = state
    try:
        for kind, body in stream:
            check(kind in (OPEN, KEEPALIVE, UPDATE), f"message of type {kind}")
            if kind != UPDATE:
                continue
            removed, attrs, nets = parts(body)
            if removed or nets:
                check(family == b"\0\1\1", "IPv4 NLRI on a non-IPv4 receiver")
            rest = []
            for flags, code, data, _ in attributes(attrs):
                if code == 14:
                    check(len(data) >= 5 and 5 + data[3] <= len(data), "short MP_REACH")
                    check(not nets and data[:3] == family, "unexpected MP_REACH family")
                    nets = data[5 + data[3] :]
                    data = data[: 5 + data[3]]
                elif code == 15:
                    check(len(data) >= 3, "short MP_UNREACH")
                    check(not removed and data[:3] == family, "unexpected MP_UNREACH family")
                    removed = data[3:]
                    continue
                # Only the width of the length field may differ.
                rest.append((code, flags & ~0x10, data))
            rest = tuple(rest)
            counts["messages"] += 1
            for _, n in nlris(removed):
                if allowed is not None and n not in routes:
                    raise Failure(f"withdrawal of unknown prefix {n.hex()}")
                counts["withdrawn"] += 1
                routes.pop(n, None)
            for _, n in nlris(nets):
                if allowed is not None and n not in allowed:
                    raise Failure(f"unexpected prefix {n.hex()}")
                if pending is not None:
                    pending.discard(n)
                counts["announced"] += 1
                routes[n] = rest
    except Wrong as error:
        raise Failure(str(error)) from error
    return routes, counts


def fingerprint(routes, order):
    """Prefixes were verified already. Stream attributes in the same input order."""
    digest = hashlib.sha256()
    for n in order:
        attrs = routes[n]
        digest.update(n)
        digest.update(struct.pack("!H", len(attrs)))
        for code, flags, data in attrs:
            digest.update(attribute(code, flags, data))
    return digest.digest()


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


def change_phase(args, i, chunks):
    return f"{len(chunks)} changes ({changed_routes(args.routes)} each) from n{i}"


def withdrawal_phase(i, total):
    return "withdrawal of all routes" + f" of sender {i}" * (total > 1)


def phases(args, load):
    rest = max(1, args.senders - 1)
    names = [f"table {i} received and sent" for i in range(1, args.senders + 1)]
    names.append(change_phase(args, args.senders, load.changes))
    if args.senders > 1:
        names += [change_phase(args, 1, load.other_changes), "last sender lost"]
    return plan(*names, "table sent to a new session", *(withdrawal_phase(i, rest) for i in range(1, rest + 1)), "5 s later")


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

        sessions = {r: r.sessions for r in receivers}
        states = {r: ({}, collections.Counter()) for r in receivers}
        imports = {f"n{s.i}": 0 for s in senders}
        # Plain path selection can prefer an earlier sender.
        prefer_last = args.filter != "none" or len(senders) == 1

        def step(what, action, replaced=(), updates=None):
            def verify():
                active = load.networks if any(imports.values()) else {}
                expected = {k: None if v is None else (v, 0) for k, v in imports.items()}
                expected.update({f"n{r.i}": (0, len(active)) for r in receivers})
                check_channels(dut.cli("show protocols all"), expected)
                if updates:
                    peer, target = updates
                    check(import_updates(dut, peer) >= target, f"missing input changes from {peer}")
                delivery = min(deadline, time.monotonic() + 30)
                for r in receivers:
                    routes = states[r][0]
                    pending = set(replaced) if prefer_last else set()
                    stream = r.drain(sessions[r], lambda: not pending and routes.keys() == active.keys(), delivery)
                    apply_updates(stream, family.afi, states[r], allowed=load.networks, pending=pending)
                    check(time.monotonic() < delivery, f"incomplete delivery to receiver {r.i}")
                if args.check:
                    for r in receivers:
                        results[impl].append((what, r.i, fingerprint(states[r][0], active)))

            m.restart()
            deadline = lab.phase_deadline
            action()
            finish([dut], deadline, quiet=0.2)
            m.report(what, verify=verify)
            if args.later:
                m.note_later_memory(what)

        for i, s in enumerate(senders):
            imports[f"n{s.i}"] = args.routes
            step(f"table {i + 1} received and sent", lambda: s.send(load.tables[i]), load.networks if i else ())
        table_name = "master6" if args.ipv6 else "master4"
        found = count(dut, table=table_name)
        check(found == args.routes * len(senders), f"{found} routes instead of {args.routes * len(senders)}")

        def change(s, chunks, replaced=()):
            peer, batch = f"n{s.i}", changed_routes(args.routes)
            target = import_updates(dut, peer) + len(chunks) * batch
            label = change_phase(args, s.i, chunks)
            step(label, lambda: s.send_slowly(chunks), replaced, (peer, target))

        change(senders[-1], load.changes, load.changed)
        if len(senders) > 1:
            change(senders[0], load.other_changes)
            imports[f"n{senders[-1].i}"] = None
            senders[-1].stop()
            step("last sender lost", senders[-1].close, load.networks)
        first = receivers[0]
        sessions[first] += 1
        states[first] = ({}, collections.Counter())
        step("table sent to a new session", lambda: first.wait_for_new(lab, lambda: dut.cli(f"restart n{first.i}")))
        # One after another: a withdrawal of the best route needs more work than of others.
        rest = senders[: max(1, len(senders) - 1)]
        for i, s in enumerate(rest):
            imports[f"n{s.i}"] = 0
            step(withdrawal_phase(i + 1, len(rest)), lambda: s.send(load.withdrawal))
        check(count(dut, table=table_name) == 0, "some routes are left")
        m.restart()
        time.sleep(5)
        m.report("5 s later")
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
        self.networks = dict.fromkeys(nets)
        self.tables = [table(family, i, nets, args.group) for i in range(1, args.senders + 1)]
        rnd = random.Random(1)
        parts = [sorted(rnd.sample(nets, changed_routes(len(nets)))) for _ in range(CHANGES // 2)]
        self.changed = set().union(*parts)
        self.changes, self.other_changes = (
            [table(family, i, p, args.group, seed) for p in parts for seed in (1, 2)] for i in (args.senders, 1)
        )
        size = 3000 // (17 if args.ipv6 else 5)
        self.withdrawal = b"".join(family.withdraw(b"".join(nets[i : i + size])) for i in range(0, len(nets), size))


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=200_000)
    p.add_argument("--group", type=scale, default=5)
    p.add_argument("--senders", type=positive, default=2)
    p.add_argument("--receivers", type=positive, default=1)
    p.add_argument("--filter", choices=["none", "import", "clients"], default="import")
    add_tables(p)
    p.add_argument("--ipv6", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--later", action="store_true", help="show also memory some time after each phase")
    args = p.parse_args()
    if args.check and (not args.new or same_binary(args.new, args.ref)):
        p.error("--check requires distinct --ref and --new daemons")
    enter_namespace()
    sh("ip", "link", "set", "lo", "up")
    load, results = Load(args), collections.defaultdict(list)
    compare(args, lambda impl: run(args, impl, load, results), phases(args, load))
    if args.check:
        for a, b in zip(results["ref"], results["new"], strict=True):
            check(a == b, f"{a[0]}: different attributes on receiver {a[1]}")
        print("  Receivers have got the same attributes from both programs.")


if __name__ == "__main__":
    main()
