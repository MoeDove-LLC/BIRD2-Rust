"""BMP monitoring station (RFC 7854) which writes the kinds of messages seen, or
whole messages as hexadecimal numbers with the option --hex. A password for TCP-MD5
may follow."""

import socket
import struct
import sys

from rtr_cache import set_password

TYPES = {0: "route-monitoring", 1: "statistics", 2: "peer-down", 3: "peer-up", 4: "initiation", 5: "termination", 6: "route-mirroring"}


def read(s, n):
    data = b""
    while len(data) < n:
        x = s.recv(n - len(data))
        if not x:
            raise EOFError
        data += x
    return data


def bgp_kind(msg):
    """Kind of the UPDATE message carried by a route monitoring message."""
    if msg[:16] != b"\xff" * 16 or struct.unpack("!H", msg[16:18])[0] != len(msg) or msg[18] != 2:
        return "malformed update"
    wd = struct.unpack("!H", msg[19:21])[0]
    al = struct.unpack("!H", msg[21 + wd : 23 + wd])[0]
    attrs, nlri = msg[23 + wd : 23 + wd + al], msg[23 + wd + al :]
    kinds, seen = set(), {}
    while attrs:
        flags, code = attrs[:2]
        ext = 2 if flags & 0x10 else 1
        n = int.from_bytes(attrs[2 : 2 + ext], "big")
        seen[code] = attrs[2 + ext : 2 + ext + n]
        attrs = attrs[2 + ext + n :]
    if nlri or 14 in seen:
        kinds.add("announce")
    if wd or len(seen.get(15, b"")) > 3:
        kinds.add("withdraw")
    if not kinds:
        kinds.add("eor")
    return " ".join(kinds)


def main(path, mode="", password=None):
    out = open(path, "w")
    srv = socket.create_server(("", 1790))
    if password:
        set_password(srv, password, "198.51.100.0")
    while True:
        s = srv.accept()[0]
        try:
            while True:
                ver, length, typ = struct.unpack("!BIB", read(s, 6))
                body = read(s, length - 6)
                if mode == "--hex":
                    print(bytes([ver, typ]).hex() + body.hex(), file=out, flush=True)
                    continue
                kind = TYPES.get(typ, "malformed type") if ver == 3 else "malformed version"
                if typ == 0:
                    kind += " post" if body[1] & 0x40 else " pre"
                    print(bgp_kind(body[42:]), file=out)
                if typ in (0, 1, 2, 3) and body[0] > 3:
                    kind += " malformed peer type"
                print(kind, file=out, flush=True)
        except (EOFError, ConnectionError):
            pass


main(*sys.argv[1:])
