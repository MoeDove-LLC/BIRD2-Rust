#!/usr/bin/env python3
"""Time needed by many BFD sessions with short intervals, and their precision.

    bfd_sessions.py --ref /path/to/original/bird [--ref-libs DIR]
                 [--new target/release/bird] [--sessions 300] [--interval 10]
                 [--routes 200000] [--strict-bind]

The neighbor of the tested daemon is always the original. Packets of some sessions
are observed on its side: the time between two of them should be from 75 % to 100 %
of the interval in milliseconds. Packets which were dropped because the tested daemon did
not read them in time are counted too. During one phase, the main thread of the tested
daemon is busy with a large table. See `bgp_table.py` for other options.
"""

import ctypes
import os
import socket
import struct
import threading
import time

from meter import Meter, check, common_arguments, main
from phases import plan

SO_ATTACH_FILTER, SO_TIMESTAMPNS = 26, 35


class Observer(threading.Thread):
    """Receives packets sent by the tested daemon in every 16th session."""

    def __init__(self, ns, dev):
        super().__init__(daemon=True)
        self.times, self.running = {}, True
        home, there = os.open("/proc/self/ns/net", os.O_RDONLY), os.open(f"/run/netns/{ns}", os.O_RDONLY)
        os.setns(there, os.CLONE_NEWNET)
        try:
            self.sk = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        finally:
            os.setns(home, os.CLONE_NEWNET)
        # The source address is 10.x.y.1 with y divisible by 16.
        code = [(0x30, 0, 0, 14), (0x54, 0, 0, 15), (0x15, 0, 3, 0), (0x30, 0, 0, 15), (0x15, 0, 1, 1), (6, 0, 0, 64), (6, 0, 0, 0)]
        self.code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *c) for c in code))
        fprog = struct.pack("HL", len(code), ctypes.addressof(self.code))
        self.sk.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
        self.sk.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sk.settimeout(0.5)
        self.sk.bind((dev, 0x0800))

    def run(self):
        while self.running:
            try:
                data, anc, _, _ = self.sk.recvmsg(64, 64)
            except TimeoutError:
                continue
            s, ns = struct.unpack("qq", anc[0][2])
            self.times.setdefault(data[12:16], []).append(s * 1000 + ns / 1e6)

    def restart(self):
        self.times = {}

    def gaps(self):
        """Sorted times between packets of a session"""
        return sorted(b - a for t in list(self.times.values()) for a, b in zip(t, t[1:]))


def address(i, side):
    return f"10.{i >> 8}.{i & 255}.{side}"


def config(args, side):
    neighbors = "".join(f'neighbor {address(i, 3 - side)} dev "l0" local {address(i, side)};\n' for i in range(args.sessions))
    routes = "".join(f"route {40 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 blackhole;\n" for i in range(args.routes))
    return f"""
router id 192.0.2.{side};
ipv4 table t;
protocol device {{ scan time 1000; }}
protocol bfd b {{ disabled; {"strict bind;" if args.strict_bind else ""} interface "l0" {{ interval {args.interval} ms; idle tx interval 200 ms; multiplier 200; }};
{neighbors} }}
protocol static st {{ disabled; ipv4 {{ table t; }};
{routes if side == 1 else ""} }}
"""


def run(args, impl, lab):
    dut, peer = lab.node("dut"), lab.node("peer")
    lab.link(dut, peer, names=("l0", "l0"))
    for side, node in (1, dut), (2, peer):
        # Permanent entries do not count to the limit of the kernel for neighbors, which is
        # shared by the whole computer.
        mac = lambda side: f"02:00:00:00:00:0{side}"
        batch = [f"link set l0 address {mac(side)}\n"]
        for i in range(args.sessions):
            batch.append(f"addr add {address(i, side)}/24 dev l0\n")
            batch.append(f"neigh add {address(i, 3 - side)} lladdr {mac(3 - side)} dev l0 nud permanent\n")
        node.ip("-batch", node.write("addrs", "".join(batch)))
    dut.start(impl, config(args, 1))
    peer.start("ref", config(args, 2))
    m = Meter(lab, dut)

    def count_up(node):
        return sum(" Up " in line for line in node.show("show bfd sessions").splitlines())

    m.begin()
    peer.cli("enable b")
    dut.cli("enable b")
    lab.wait(lambda: count_up(peer) == args.sessions, 60, "sessions")
    m.report("sessions established")
    time.sleep(3)
    observer = Observer(peer.ns, "l0")
    observer.start()

    def wakeups():
        count = 0
        for task in os.listdir(f"/proc/{m.pid}/task"):
            with open(f"/proc/{m.pid}/task/{task}/status") as f:
                count += sum(int(line.split()[1]) for line in f if line.startswith("voluntary"))
        return count

    def datagrams():
        """Numbers of datagrams passed to the daemon and dropped because of a full queue"""
        with open(f"/proc/{m.pid}/net/snmp") as f:
            names, values = [line.split() for line in f if line.startswith("Udp:")]
        return [int(values[names.index(name)]) for name in ("InDatagrams", "RcvbufErrors")]

    def watch(name, seconds, work):
        observer.restart()
        m.begin()
        before, (read, dropped) = wakeups(), datagrams()
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            work()
        read, dropped = (new - old for new, old in zip(datagrams(), (read, dropped)))
        gaps = observer.gaps()
        late = sum(g > args.interval + 0.5 for g in gaps)
        more = {
            "gap_avg_ms": sum(gaps) / len(gaps),
            "gap_99%_ms": gaps[len(gaps) * 99 // 100],
            "gap_max_ms": gaps[-1],
            "late_%": 100 * late / len(gaps),
            "dropped_%": 100 * dropped / (read + dropped),
            "wakeups_per_s": (wakeups() - before) / seconds,
        }
        m.report(name, **more)
        check(count_up(peer) == args.sessions, "a session was lost")

    def busy():
        for cmd in "enable st", "disable st":
            dut.cli(cmd)
            time.sleep(0.5)

    watch("10 s of sessions", 10, lambda: time.sleep(1))
    watch("10 s with a busy main thread", 10, busy)
    observer.running = False
    observer.join()
    m.begin()
    dut.cli("disable b")
    lab.wait(lambda: count_up(peer) == 0, 60, "the end of sessions")
    m.report("protocol disabled")


if __name__ == "__main__":
    p = common_arguments(__doc__)
    p.add_argument("--sessions", type=int, default=300)
    p.add_argument("--interval", type=int, default=10, help="milliseconds")
    p.add_argument("--routes", type=int, default=200_000)
    p.add_argument("--strict-bind", action="store_true", help="a socket for received packets for each session")
    main(p, run, lambda _: plan("sessions established", "10 s of sessions", "10 s with a busy main thread", "protocol disabled"))
