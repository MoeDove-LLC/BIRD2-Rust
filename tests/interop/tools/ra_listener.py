"""Print received router advertisements in a comparable form."""

import ipaddress
import socket
import struct
import sys

s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[1].encode())
out = open(sys.argv[2], "w")
while True:
    d, src = s.recvfrom(9000)
    if d[0] != 134:
        continue
    hop, flags, life, reach, retrans = struct.unpack("!BBHII", d[4:16])
    items, d = [f"hop={hop} flags={flags:#x} life={life} reach={reach} retrans={retrans}"], d[16:]
    while d:
        t, n = d[0], d[1] * 8
        o, d = d[:n], d[n:]
        if t == 3:
            items.append(f"prefix {ipaddress.ip_address(o[16:32])}/{o[2]} flags={o[3]:#x} {struct.unpack('!II', o[4:12])}")
        elif t == 24:
            items.append(f"route {ipaddress.ip_address(o[8:].ljust(16, bytes(1)))}/{o[2]} pref={o[3]:#x} {struct.unpack('!I', o[4:8])[0]}")
        else:
            items.append(f"option {t} {o[2:].hex()}")
    print("; ".join(items), file=out, flush=True)
