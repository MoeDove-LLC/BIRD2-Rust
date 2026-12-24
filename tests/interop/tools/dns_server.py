"""Name server for tests: dns_server.py DELAY NAME=ADDRESS... answers every query after
the delay in seconds. Unknown names do not exist."""

import ipaddress
import socket
import struct
import sys
import threading


def answer(query, names):
    labels, pos = [], 12
    while query[pos]:
        labels.append(query[pos + 1 : pos + 1 + query[pos]].decode())
        pos += 1 + query[pos]
    question = query[12 : pos + 5]
    kind = struct.unpack("!H", query[pos + 1 : pos + 3])[0]
    name = ".".join(labels).lower()
    found = [a.packed for n, a in names if n == name and kind == (1 if a.version == 4 else 28)]
    records = b"".join(struct.pack("!HHHIH", 0xC00C, kind, 1, 0, len(a)) + a for a in found)
    status = 0 if any(n == name for n, _ in names) else 3
    return query[:2] + struct.pack("!HHHHH", 0x8580 | status, 1, len(found), 0, 0) + question + records


def main(delay, *args):
    names = [(n.lower(), ipaddress.ip_address(a)) for n, a in (x.split("=") for x in args)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 53))
    while True:
        query, client = s.recvfrom(2048)
        threading.Timer(float(delay), s.sendto, (answer(query, names), client)).start()


main(*sys.argv[1:])
