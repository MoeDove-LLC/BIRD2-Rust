"""An unreliable switch between interfaces of a namespace.

    lossy_switch.py <seed> <interface>...

Frames from one interface are sent to all others. Lines of the standard input change
its state: `rates <loss> <duplication> <delay>` with probabilities for UDP datagrams, where
delayed ones are overtaken by those which follow, `cut <interface>` and `join <interface>`.
"""

import heapq
import random
import select
import socket
import struct
import sys
import time

MAX_DELAY = 1.5


def is_udp(f):
    kind = f[12:14]
    return (kind == b"\x08\0" and f[23] == 17) or (kind == b"\x86\xdd" and f[20] == 17)


def with_checksum(f):
    """The kernel leaves the checksum of datagrams to hardware, which is not there."""
    if f[12:14] == b"\x08\0":
        pos = 14 + (f[14] & 15) * 4
        return f[: pos + 6] + bytes(2) + f[pos + 8 :]
    data = f[54:60] + bytes(2) + f[62:]
    pseudo = f[22:54] + struct.pack("!II", len(data), 17) + data + bytes(len(data) % 2)
    total = sum(struct.unpack(f"!{len(pseudo) // 2}H", pseudo))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return f[:60] + struct.pack("!H", ~total & 0xFFFF or 0xFFFF) + f[62:]


rnd = random.Random(int(sys.argv[1]))
ports = {}
for name in sys.argv[2:]:
    s = ports[name] = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind((name, 0))
rates, cut = (0.0, 0.0, 0.0), set()
waiting, count = [], 0


def forward(source, frame):
    if source in cut:
        return
    for name, s in ports.items():
        if name != source and name not in cut:
            try:
                s.send(frame)
            except OSError:
                pass


while True:
    timeout = max(waiting[0][0] - time.monotonic(), 0) if waiting else None
    for r in select.select([sys.stdin, *ports.values()], [], [], timeout)[0]:
        if r is sys.stdin:
            line = sys.stdin.readline()
            if not line:
                sys.exit()
            kind, *args = line.split()
            if kind == "rates":
                rates = tuple(map(float, args))
            else:
                (cut.add if kind == "cut" else cut.discard)(args[0])
            continue
        try:
            frame, addr = r.recvfrom(65535)
        except OSError:
            # The interface went down.
            continue
        if addr[2] == socket.PACKET_OUTGOING:
            continue
        copies = 1
        if is_udp(frame):
            if rnd.random() < rates[0]:
                continue
            copies += rnd.random() < rates[1]
            frame = with_checksum(frame)
        for _ in range(copies):
            if is_udp(frame) and rnd.random() < rates[2]:
                count += 1
                heapq.heappush(waiting, (time.monotonic() + rnd.uniform(0, MAX_DELAY), count, addr[0], frame))
            else:
                forward(addr[0], frame)
    while waiting and waiting[0][0] <= time.monotonic():
        _, _, source, frame = heapq.heappop(waiting)
        forward(source, frame)
