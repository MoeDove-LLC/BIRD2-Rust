#!/usr/bin/env python3
"""Many labels of LDP in the whole daemon: a router with many neighbors, each of which has a label for every
network. The original has no LDP, so only the new program is measured. The numbers of the state machines alone
come from `cargo run --release -p bird-proto-ldp --example load`.

    ldp_labels.py [--new target/release/bird] [--networks 20000] [--neighbors 20] [--repeat 1]
"""

import argparse
import selectors
import socket
import struct
import threading
import time

from meter import Meter, check, enter_namespace
from netlab import Lab
from scenarios import _ldp_speaker as ldp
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


def config(args, first=0):
    hops = lambda i: " ".join(f"via {Neighbors.gateway((i + w + first) % args.neighbors)}" for w in range(WAYS))
    routes = "".join(f"route 11.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 {hops(i)};\n" for i in range(args.networks))
    return f"""
router id {OURS};
ipv4 table lsp4;
mpls domain labels {{ label range dynamic {{ start 1000; length 1000000; }}; }}
mpls table mtab;
protocol device {{ scan time 1000; }}
protocol static {{ ipv4; route 192.0.3.0/24 via 10.0.0.2; {routes} }}
protocol kernel {{ ipv4 {{ export where net ~ 192.0.3.0/24; }}; }}
protocol ldp l {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "l0"; keepalive time 600; }}
"""


def run(args, lab):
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
    empty = config(argparse.Namespace(networks=0, neighbors=args.neighbors))
    dut.start("new", empty)
    meter = Meter(lab, dut)
    dut.write("bird.conf", config(args))
    meter.measure("routes", lambda: dut.cli("configure"), lambda: count(dut) >= args.networks)

    def everybody():
        for k in range(args.neighbors):
            neighbors.hello(k)
        time.sleep(0.1)
        for k in range(args.neighbors):
            neighbors.connect(k)

    # An announcement of a network has 28 octets.
    has_all = lambda: all(neighbors.received[k] >= 28 * args.networks for k in neighbors.conns)
    meter.measure("all sessions", everybody, has_all)
    text = dut.show("show ldp neighbors")
    check(text.count(f" Up ") == args.neighbors and text.count(f" {args.networks}") >= args.neighbors, text)
    check(len(dut.routes("table lsp4")) == args.networks, "paths are missing")
    meter.measure("show ldp bindings", lambda: dut.cli("show ldp bindings"))
    meter.measure("one session ends", lambda: neighbors.close(0))
    meter.measure("it comes back", lambda: (neighbors.hello(0), time.sleep(0.05), neighbors.connect(0)), has_all)
    dut.write("bird.conf", config(args, WAYS))
    meter.measure("all next hops change, configure", lambda: dut.cli("configure"))
    dut.write("bird.conf", empty)
    meter.measure("no routes, configure", lambda: dut.cli("configure"))
    neighbors.running = False


def count(node):
    return int(node.show("show ldp bindings 192.0.2.1").split()[1])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new", default="target/release/bird")
    p.add_argument("--networks", type=int, default=20000)
    p.add_argument("--neighbors", type=int, default=20)
    p.add_argument("--repeat", type=int, default=1)
    # Given to all load tests by tools/original.py
    p.add_argument("--ref", help=argparse.SUPPRESS)
    p.add_argument("--ref-libs", help=argparse.SUPPRESS)
    args = p.parse_args()
    enter_namespace()
    for _ in range(args.repeat):
        print("ldp_labels, new:", flush=True)
        lab = Lab({"new": args.new})
        try:
            run(args, lab)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
