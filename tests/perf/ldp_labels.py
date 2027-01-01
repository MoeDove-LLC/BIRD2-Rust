#!/usr/bin/env python3
"""Many labels of LDP in the whole daemon: a router with many neighbors, each of which has a label for every
network. The original has no LDP. With `--ldpd`, that of FRR is measured as well, which has to be in the directory
OTHERS (see `scenarios/others.py`). The numbers of the state machines alone come from
`cargo run --release -p bird-proto-ldp --example ldp_load`.

    ldp_labels.py [--new target/release/bird] [--networks 20000] [--neighbors 20] [--repeat 1] [--ldpd]
"""

import argparse
import selectors
import socket
import struct
import threading
import time

from meter import Meter, check, enter_namespace
from benchmark import Lab, positive
from phases import memory_sample, process_cpu
from scenarios import _ldp_speaker as ldp
from scenarios import others
from scenarios._raw import inside

OURS = "192.0.2.1"
# Next hops of each route
WAYS = 2


class Neighbors(threading.Thread):
    """All neighbors in one thread. What they send was made before, and what they receive is just counted."""

    def __init__(self, node, args):
        super().__init__(daemon=True)
        self.node, self.args, self.running = node, args, True
        self.received, self.conns, self.pending = {}, {}, {}
        self.selector = selectors.DefaultSelector()
        nets = [f"11.{i >> 16}.{i >> 8 & 255}.{i & 255}/32" for i in range(args.networks)]
        messages = [ldp.mapping(net, 1000 + i) for i, net in enumerate(nets)]
        for i, m in enumerate(messages):
            m.id = i + 10
        encoded = [m.encode() for m in messages]
        # About 4000 octets in a PDU
        self.parts = [b"".join(encoded[i : i + 100]) for i in range(0, len(encoded), 100)]
        with inside(node):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.0.0.2"))

    @staticmethod
    def router(k):
        return f"192.0.3.{k + 1}"

    @staticmethod
    def gateway(k):
        return f"10.0.0.{k + 2}"

    def hello(self, k):
        tlvs = [ldp.Tlv(ldp.HELLO_PARAMETERS, struct.pack("!HH", 0xFFFF, 0)), ldp.Tlv(ldp.TRANSPORT, ldp.packed(self.router(k)))]
        self.udp.sendto(ldp.pdu(self.router(k), ldp.Message(ldp.HELLO, tlvs, 1)), (ldp.ALL_ROUTERS, ldp.PORT))

    def connect(self, k):
        with inside(self.node):
            s = socket.create_connection((OURS, ldp.PORT), 10, (self.router(k), 0))
        init = struct.pack("!HHBBH4sH", 1, 600, 0, 0, 4096, ldp.packed(OURS), 0)
        first = [ldp.Message(ldp.INITIALIZATION, [ldp.Tlv(ldp.SESSION_PARAMETERS, init)], 1), ldp.Message(ldp.KEEPALIVE, [], 2), ldp.address(self.gateway(k))]
        self.received[k], self.conns[k] = 0, s
        s.setblocking(False)
        self.pending[k] = ldp.pdu(self.router(k), *first) + b"".join(ldp.pdu(self.router(k), p) for p in self.parts)
        self.selector.register(s, selectors.EVENT_READ | selectors.EVENT_WRITE, k)

    def run(self):
        while self.running:
            for key, events in self.selector.select(0.1) if self.conns else ():
                s, k = key.fileobj, key.data
                if events & selectors.EVENT_READ:
                    self.received[k] += len(s.recv(1 << 20))
                if events & selectors.EVENT_WRITE:
                    self.pending[k] = self.pending[k][s.send(self.pending[k][: 1 << 20]) :]
                    if not self.pending[k]:
                        self.selector.modify(s, selectors.EVENT_READ, k)

    def close(self, k):
        s = self.conns.pop(k)
        self.selector.unregister(s)
        s.close()


def routes(args, first=0):
    """Networks and gateways."""
    ways = lambda i: [Neighbors.gateway((i + w + first) % args.neighbors) for w in range(WAYS)]
    return [(f"11.{i >> 16}.{i >> 8 & 255}.{i & 255}/32", ways(i)) for i in range(args.networks)]


class Bird:
    name = "bird"

    def __init__(self, lab, node, args):
        self.node, self.args = node, args
        node.start("new", self.config([]))
        self.meter = Meter(lab, node)

    @staticmethod
    def config(networks):
        text = "".join(f"route {net} {' '.join(f'via {w}' for w in ways)};\n" for net, ways in networks)
        return f"""
router id {OURS};
ipv4 table lsp4;
mpls domain labels {{ label range dynamic {{ start 1000; length 1000000; }}; }}
mpls table mtab;
protocol device {{ scan time 1000; }}
protocol static {{ ipv4; route 192.0.3.0/24 via 10.0.0.2; {text} }}
protocol kernel {{ ipv4 {{ export where net ~ 192.0.3.0/24; }}; }}
protocol ldp l {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "l0"; keepalive time 600; }}
"""

    def set_routes(self, networks):
        self.node.write("bird.conf", self.config(networks))
        self.node.cli("configure")

    def check(self):
        text = self.node.show("show ldp neighbors")
        check(text.count(" Up ") == self.args.neighbors and text.count(f" {self.args.networks}") >= self.args.neighbors, text)
        check(len(self.node.routes("table lsp4")) == self.args.networks, "paths are missing")

    def show(self):
        self.node.cli("show ldp bindings")


class LdpdMeter(Meter):
    """The three processes of ldpd together"""

    def __init__(self, lab, node):
        main = node.proc.pid
        with open(f"/proc/{main}/task/{main}/children") as f:
            self.pids = [main, *map(int, f.read().split())]
        super().__init__(lab, node)
        # They would be those of one process.
        self.counters.clear()

    def cpu_time(self):
        return sum(process_cpu(pid) for pid in self.pids)

    def memory(self):
        # Individual peaks may occur at different times.
        current, peaks = zip(*(memory_sample(pid) for pid in self.pids))
        return sum(current), sum(peaks)


class Ldpd:
    """ldpd gets its routes from the kernel by zebra, whose work is not measured."""

    name = "ldpd"
    CONFIG = f"""
mpls ldp
 router-id {OURS}
 address-family ipv4
  discovery transport-address {OURS}
  session holdtime 600
  interface l0
  exit
 exit-address-family
"""

    def __init__(self, lab, node, args):
        self.lab, self.node, self.args = lab, node, args
        self.frr = others.Frr(lab, node, ldpd=self.CONFIG)
        node.proc, node.impl = self.frr.procs["ldpd"], self.name
        node.ip("route", "add", "192.0.3.0/24", "via", "10.0.0.2")
        time.sleep(1)
        self.meter, self.present = LdpdMeter(lab, node), {}

    def set_routes(self, networks):
        new = {net: " ".join(f"nexthop via {w}" for w in ways) for net, ways in networks}
        lines = [f"route del {net}" for net in self.present if net not in new] + [f"route replace {net} {ways}" for net, ways in new.items()]
        for i in range(0, len(lines), 500):
            self.node.ip("-batch", self.node.write("routes", "\n".join(lines[i : i + 500]) + "\n"))
            # The kernel drops notifications for zebra when there are too many.
            time.sleep(0.1)
        self.present = new

    def check(self):
        text = self.frr.show("ldpd", "show mpls ldp neighbor")
        check(text.count("OPERATIONAL") == self.args.neighbors, text)

    def show(self):
        self.frr.show("ldpd", "show mpls ldp binding")


def run(args, lab, program):
    dut, peers = lab.node("dut"), lab.node("peers")
    lab.link(dut, peers, ("10.0.0.1/16", "10.0.0.2/16"), names=("l0", "l0"))
    dut.ip("addr", "add", f"{OURS}/32", "dev", "lo")
    peers.ip("route", "add", f"{OURS}/32", "via", "10.0.0.1")
    for k in range(args.neighbors):
        peers.ip("addr", "add", f"{Neighbors.router(k)}/32", "dev", "lo")
        if k:
            peers.ip("addr", "add", f"{Neighbors.gateway(k)}/16", "dev", "l0")
    neighbors = Neighbors(peers, args)
    neighbors.start()
    tested = program(lab, dut, args)
    meter = tested.meter
    meter.measure("routes", lambda: tested.set_routes(routes(args)))

    def everybody():
        for k in range(args.neighbors):
            neighbors.hello(k)
        time.sleep(0.1)
        for k in range(args.neighbors):
            neighbors.connect(k)

    # An announcement of a network has 28 octets.
    has_all = lambda: all(neighbors.received[k] >= 28 * args.networks for k in neighbors.conns)
    meter.measure("all sessions", everybody, has_all)
    tested.check()
    meter.measure("show all labels", tested.show)
    meter.measure("one session ends", lambda: neighbors.close(0))
    meter.measure("it comes back", lambda: (neighbors.hello(0), time.sleep(0.05), neighbors.connect(0)), has_all)
    meter.measure("all next hops change", lambda: tested.set_routes(routes(args, WAYS)))
    meter.measure("no routes", lambda: tested.set_routes([]))
    neighbors.running = False


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new", default="target/release/bird")
    p.add_argument("--networks", type=positive, default=20000)
    p.add_argument("--neighbors", type=positive, default=20)
    p.add_argument("--repeat", type=positive, default=1)
    p.add_argument("--ldpd", action="store_true", help="measure ldpd of FRR, too")
    # Given to all load tests by tools/original.py
    p.add_argument("--ref", help=argparse.SUPPRESS)
    p.add_argument("--ref-libs", help=argparse.SUPPRESS)
    args = p.parse_args()
    enter_namespace()
    for program in [Bird, *([Ldpd] if args.ldpd else [])] * args.repeat:
        print(f"ldp_labels, {program.name}:", flush=True)
        lab = Lab({"new": args.new})
        try:
            run(args, lab, program)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
