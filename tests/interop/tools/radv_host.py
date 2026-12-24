"""A host on a link with routers.

    radv_host.py <interface> <output>

Received advertisements are written to the output, each as a line of JSON. Lines
of the standard input are messages to be sent: `rs [<source>]` or
`ra <lifetime> [<source>]`.
"""

import ipaddress
import json
import socket
import struct
import sys
import threading
import time

ICMPV6 = socket.IPPROTO_ICMPV6
iface, output = sys.argv[1:]
index = socket.if_nametoindex(iface)


def address(b):
    return str(ipaddress.ip_address(b.ljust(16, bytes(1))))


def option(o):
    t = o[0]
    if t == 3:
        valid, preferred = struct.unpack("!II", o[4:12])
        return f"prefix {address(o[16:32])}/{o[2]} {o[3]:#x} {valid} {preferred}"
    if t == 5:
        return f"mtu {struct.unpack('!I', o[4:8])[0]}"
    if t == 24:
        return f"route {address(o[8:])}/{o[2]} {o[3]:#x} {struct.unpack('!I', o[4:8])[0]}"
    if t == 25:
        servers = " ".join(address(o[i:i + 16]) for i in range(8, len(o), 16))
        return f"rdnss {struct.unpack('!I', o[4:8])[0]} {servers}"
    return f"option {t} {o[2:].hex()}"


def receive(s):
    out = open(output, "w")
    while True:
        d, anc, _, src = s.recvmsg(9000, 200)
        if d[0] != 134:
            continue
        hop, flags, life, reach, retrans = struct.unpack("!BBHII", d[4:16])
        size, d, options = len(d), d[16:], []
        while d:
            options.append(option(d[:d[1] * 8]))
            d = d[d[1] * 8:]
        ra = {
            "time": time.monotonic(),
            "from": src[0].split("%")[0],
            "to": address(anc[0][2][:16]),
            "size": size,
            "lifetime": life,
            "header": f"hop={hop} flags={flags:#x} reachable={reach} retrans={retrans}",
            "options": options,
        }
        print(json.dumps(ra), file=out, flush=True)


def send(line):
    kind, *args = line.split()
    if kind == "rs":
        data, group = struct.pack("!BBHI", 133, 0, 0, 0), "ff02::2"
    else:
        data, group = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, int(args.pop(0)), 0, 0), "ff02::1"
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, ICMPV6)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    if args:
        s.bind((args[0], 0, 0, index))
    s.sendto(data, (group, 0, 0, index))


s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, ICMPV6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
threading.Thread(target=receive, args=(s,)).start()
for line in sys.stdin:
    send(line)
