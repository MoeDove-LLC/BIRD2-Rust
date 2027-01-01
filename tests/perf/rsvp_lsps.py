#!/usr/bin/env python3
"""Many LSPs of RSVP-TE which go through the whole daemon: half of its neighbors are before it and half of them behind
it. The original has no RSVP. The numbers of the state machine alone come from
`cargo run --release -p bird-proto-rsvp --example rsvp_load`.

    rsvp_lsps.py [--new target/release/bird] [--lsps 10000] [--neighbors 20] [--repeat 1]
"""

import argparse
import select
import selectors
import socket
import struct
import threading
import time

from meter import Meter, check, enter_namespace
from benchmark import Lab
from scenarios import _rsvp_speaker as rsvp
from scenarios._raw import inside

OURS = "192.0.2.1"
# So much is sent before the socket of the daemon is looked at. It has space for some hundreds of messages.
BURST = 50


def config(args):
    return f"""
router id {OURS};
ipv4 table lsp4;
mpls domain labels {{ label range dynamic {{ start 1000; length 1000000; }}; }}
mpls table mtab;
protocol device {{ scan time 1000; }}
protocol rsvp r {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "l*" {{ refresh {args.refresh} s; hello off; }}; }}
"""


class Neighbors(threading.Thread):
    """All neighbors, one on each link. Messages are made before they are sent, and those of the daemon are counted by
    LSP and kind."""

    def __init__(self, node, args):
        super().__init__(daemon=True)
        self.args, self.is_running = args, True
        self.selector = selectors.DefaultSelector()
        self.packets, self.frames, self.seen, self.last = {}, [], {}, {}
        with inside(node):
            for k in range(args.neighbors):
                out = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
                out.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, f"l{k}".encode())
                frames = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
                frames.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
                frames.bind((f"l{k}", 0x0800))
                self.packets[k] = out
                self.frames.append(frames)
                self.selector.register(frames, selectors.EVENT_READ)

    def ends(self, i):
        """The neighbor before LSP i, and that behind it"""
        half = self.args.neighbors // 2
        return i % half, half + i // 7 % half

    def sender(self, i):
        return rsvp.Sender(f"198.18.{i // 100 >> 8}.{i // 100 & 255}", 1)

    def packet(self, message, source, to, has_alert):
        option = rsvp.ALERT_OPTION if has_alert else b""
        head = struct.pack("!BBHHHBBH", 0x45 + len(option) // 4, 0xC0, 0, 0, 0, 255, rsvp.PROTOCOL, 0)
        return head + rsvp.ip4(source) + rsvp.ip4(to) + option + message.encode()

    def common(self, i):
        address, lsp = self.sender(i)
        return rsvp.session(f"198.51.100.{i % 100 + 1}", i, address), rsvp.sender_template(address, lsp)

    def paths(self, kind=rsvp.PATH):
        """A Path for each LSP with its route: us, the next router and three others. Or the end of it"""
        made = []
        for i in range(self.args.lsps):
            k, to = self.ends(i)
            (session, sender), spec = self.common(i), rsvp.traffic(rsvp.SENDER_TSPEC, rsvp.Traffic(1e6, 1e6, float("inf"), 20, 1500))
            hop = rsvp.hop(f"10.{k}.0.2", 7)
            more = [
                rsvp.time_values(self.args.refresh),
                rsvp.explicit_route(f"10.{k}.0.1", f"10.{to}.0.2", "11.0.0.1", "11.0.0.2", "11.0.0.3"),
                rsvp.label_request(),
                rsvp.session_attribute("a tunnel", flags=rsvp.SE_STYLE | rsvp.LABEL_RECORDING),
            ]
            record = [rsvp.record_route(f"10.{k}.0.2", 1000 + i)]
            objects = [session, hop, *more, sender, spec, *record] if kind == rsvp.PATH else [session, hop, sender, spec]
            source, end = self.sender(i).address, f"198.51.100.{i % 100 + 1}"
            made.append((k, self.packet(rsvp.Message(kind, objects, 255), source, end, True)))
        return made

    def reservations(self):
        """A Resv for each LSP, with the number of the interface which the daemon has sent"""
        made = []
        for i in range(self.args.lsps):
            k = self.ends(i)[1]
            session, sender = self.common(i)
            handle = struct.unpack_from("!I", self.last[i, rsvp.PATH], 8 + 16 + 8)[0]
            objects = [
                session,
                rsvp.hop(f"10.{k}.0.2", handle),
                rsvp.time_values(self.args.refresh),
                rsvp.style(rsvp.SE),
                rsvp.traffic(rsvp.FLOWSPEC, rsvp.Traffic(1e6, 1e6, float("inf"), 20, 1500)),
                rsvp.filter_spec(*self.sender(i)),
                rsvp.label(100_000 + i),
                rsvp.record_route(f"10.{k}.0.2", 100_000 + i),
            ]
            made.append((k, self.packet(rsvp.Message(rsvp.RESV, objects, 255), f"10.{k}.0.2", f"10.{k}.0.1", False)))
        return made

    def send(self, packets, meter):
        """As fast as the daemon reads, and we read what it sends"""
        for i, (k, p) in enumerate(packets):
            # The address is the next hop.
            self.packets[k].sendto(p, (f"10.{k}.0.1", 0))
            if i % BURST == 0:
                meter.wait_for_reader()
                while any(select.select([f], [], [], 0)[0] for f in self.frames):
                    time.sleep(0.0005)

    def run(self):
        while self.is_running:
            for key, _ in self.selector.select(0.1):
                try:
                    data, address = key.fileobj.recvfrom(65535)
                except OSError:
                    continue  # the link was cut
                if address[2] == socket.PACKET_OUTGOING or data[9] != rsvp.PROTOCOL:
                    continue
                message = data[(data[0] & 15) * 4 :]
                kind, at = message[1], 8
                # SESSION is the first object: address, two octets, tunnel, sender.
                i = struct.unpack_from("!H", message, at + 4 + 6)[0]
                self.last[i, kind] = message
                self.seen[kind] = self.seen.get(kind, 0) + 1

    def count(self, kind):
        """LSPs for which a message of this kind has come"""
        return sum(k == kind for _, k in list(self.last))


def run(args, lab):
    dut, peers = lab.node("dut"), lab.node("peers")
    dut.ip("addr", "add", f"{OURS}/32", "dev", "lo")
    for k in range(args.neighbors):
        lab.link(dut, peers, (f"10.{k}.0.1/30", f"10.{k}.0.2/30"), names=(f"l{k}", f"l{k}"))
    # Linux needs to know a way for packets which it gives to us instead.
    dut.ip("route", "add", "198.51.100.0/24", "via", f"10.{args.neighbors - 1}.0.2")
    neighbors = Neighbors(peers, args)
    neighbors.start()
    paths, tears = neighbors.paths(), neighbors.paths(rsvp.PATH_TEAR)
    dut.start("new", config(args))
    lab.wait_up(dut, "r")
    time.sleep(1)
    meter, everybody = Meter(lab, dut), args.lsps
    has_all = lambda kind: lambda: neighbors.count(kind) == everybody
    meter.measure("all Path", lambda: neighbors.send(paths, meter), has_all(rsvp.PATH))
    reservations = neighbors.reservations()
    meter.measure("all Resv", lambda: neighbors.send(reservations, meter), has_all(rsvp.RESV))
    text = dut.show("show rsvp sessions")
    check(f"r: {everybody} LSPs" in text, text[:100])
    check(len(dut.routes("table mtab")) == everybody, "entries are missing")
    before = dict(neighbors.seen)
    meter.measure("messages again", lambda: neighbors.send(paths + reservations, meter))
    neighbors.seen.clear()
    meter.measure(f"{args.refresh} seconds with refreshes of ours", lambda: time.sleep(args.refresh))
    print(f"    {neighbors.seen} messages, before {before}", flush=True)
    meter.measure("show all LSPs", lambda: dut.cli("show rsvp sessions"))
    ended = [k for k in neighbors.last if k[1] == rsvp.RESV_TEAR]
    check(not ended, f"{len(ended)} LSPs have ended")
    meter.measure("one neighbor behind us fails", lambda: peers.ip("link", "set", f"l{args.neighbors - 1}", "down"))
    behind = args.neighbors - 1
    meter.measure("all PathTear", lambda: neighbors.send([t for t in tears if t[0] != behind], meter))
    check("r: 0 LSPs" in dut.show("show rsvp sessions"), "LSPs are left")
    neighbors.is_running = False


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new", default="target/release/bird")
    p.add_argument("--lsps", type=int, default=10000)
    p.add_argument("--neighbors", type=int, default=20)
    p.add_argument("--refresh", type=int, default=30, help="seconds between messages about a state")
    p.add_argument("--repeat", type=int, default=1)
    # Given to all load tests by tools/original.py
    p.add_argument("--ref", help=argparse.SUPPRESS)
    p.add_argument("--ref-libs", help=argparse.SUPPRESS)
    args = p.parse_args()
    enter_namespace()
    for _ in range(args.repeat):
        print("rsvp_lsps:", flush=True)
        lab = Lab({"new": args.new})
        try:
            run(args, lab)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
