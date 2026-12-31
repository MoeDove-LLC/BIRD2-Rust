#!/usr/bin/env python3
"""Forward frames between two interfaces and lose some of them.

    lossy.py IFACE1 IFACE2 PATTERN

PATTERN such as `..x` says which frames with IP protocol 89 (OSPF) are lost, it
is repeated for each direction and packet type. Other frames always pass.
"""

import select
import socket
import sys
from collections import Counter


def ospf_type(f):
    """Type of an OSPF packet, None for other frames and later fragments."""
    kind = f[12:14]
    if kind == b"\x08\x00" and f[23] == 89 and not (f[20] & 0x1F or f[21]):
        return f[14 + 4 * (f[14] & 15) + 1]
    if kind == b"\x86\xdd" and f[20] == 89:
        return f[55]
    return None


def main():
    names, pattern = sys.argv[1:3], sys.argv[3]
    socks = []
    for n in names:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.bind((n, 0))
        socks.append(s)
    print("ready", flush=True)
    seen = Counter()
    while True:
        for s in select.select(socks, [], [])[0]:
            frame, addr = s.recvfrom(70000)
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            ty = ospf_type(frame)
            if ty is not None:
                pos = seen[s, frame[12], ty]
                seen[s, frame[12], ty] += 1
                if pattern[pos % len(pattern)] == "x":
                    continue
            try:
                socks[s is socks[0]].send(frame)
            except OSError:
                pass


main()
