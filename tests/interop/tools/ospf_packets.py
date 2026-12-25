"""Building and parsing of OSPF packets for tests."""
import hashlib
import hmac
import ipaddress
import socket
import struct

MAXAGE = 3600
INITSN, MAXSN = 0x80000001, 0x7FFFFFFF
NAMES = {1: "HELLO", 2: "DBDES", 3: "LSREQ", 4: "LSUPD", 5: "LSACK"}


def ip4(s):
    return int(ipaddress.IPv4Address(s))


def ip4s(n):
    return str(ipaddress.IPv4Address(n))


def ipsum(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def fletcher(data, at):
    """Checksum of data with zeros at the given place."""
    c0 = c1 = 0
    for x in data:
        c0 = (c0 + x) % 255
        c1 = (c1 + c0) % 255
    x = ((len(data) - at - 1) * c0 - c1) % 255
    y = (c1 - (len(data) - at) * c0) % 255
    return (x or 255) << 8 | (y or 255)


def lsa(ty, id, rt, sn, age, body, opts=2, v3=False, damage=None):
    tyf = ty if v3 else (opts << 8 | ty)
    h = struct.pack("!HHIIIHH", age, tyf, id, rt, sn & 0xFFFFFFFF, 0, 20 + len(body))
    ck = fletcher(h[2:] + body, 14)
    if damage == "checksum":
        ck ^= 0x0101
    if damage == "zero":
        ck = 0
    return h[:16] + struct.pack("!H", ck) + h[18:] + body


def headers(data):
    return [data[i : i + 20] for i in range(0, len(data) - 19, 20)]


def split_lsas(data):
    out = []
    while len(data) >= 20:
        n = struct.unpack("!H", data[18:20])[0]
        out.append(data[:n])
        data = data[max(n, 20) :]
    return out


def hdr(h):
    """(age, type, opts, id, rt, sn, sum, len)"""
    a, t, i, r, s, c, n = struct.unpack("!HHIIIHH", h[:20])
    return a, t, i, r, s, c, n


class Auth:
    """Authentication of packets: none, simple or cryptographic."""

    def __init__(self, kind="none", key=b"", id=1):
        self.kind, self.key, self.id = kind, key, id

    def pack(self, ver, ty, rid, area, body, inst=0, csn=1, src=None, dst=None):
        if ver == 3:
            return self.pack3(ty, rid, area, body, inst, csn, src, dst)
        autype = {"none": 0, "simple": 1}.get(self.kind, 2)
        n = 24 + len(body)
        h = struct.pack("!BBHIIHBB", 2, ty, n, rid, area, 0, inst, autype)
        if autype < 2:
            ck = ipsum(h + body)
            a = self.key[:8].ljust(8, b"\0") if autype else bytes(8)
            return h[:12] + struct.pack("!H", ck) + h[14:] + a + body
        name = {"md5": "md5", "sha256": "sha256", "sha1": "sha1"}[self.kind]
        ln = hashlib.new(name).digest_size
        p = h + struct.pack("!HBBI", 0, self.id, ln, csn) + body
        if name == "md5":
            return p + hashlib.md5(p + self.key[:16].ljust(16, b"\0")).digest()
        k = self.key if len(self.key) <= 64 else hashlib.new(name, self.key).digest()
        return p + hmac.new(k, p + struct.pack("!I", 0x878FE1F3) * (ln // 4), name).digest()

    def pack3(self, ty, rid, area, body, inst, csn, src, dst):
        n = 16 + len(body)
        h = struct.pack("!BBHIIHBB", 3, ty, n, rid, area, 0, inst, 0)
        s, d = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
        if self.kind == "none":
            ck = ipsum(s + d + struct.pack("!II", n, 89) + h + body)
            return h[:12] + struct.pack("!H", ck) + h[14:] + body
        p = h + body
        ln = 32
        p += struct.pack("!HHHHQ", 1, 16 + ln, 0, self.id, csn)
        pad = s + struct.pack("!I", 0x878FE1F3) * ((ln - 16) // 4)
        return p + hmac.new(self.key + b"\0\1", p + pad, "sha256").digest()


def ip4_packet(src, dst, data, ttl=1):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 20 + len(data), 0, 0, ttl, 89, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", ipsum(h)) + h[12:] + data


def ip6_packet(src, dst, data, ttl=1):
    return struct.pack("!IHBB", 0x6C000000, len(data), 89, ttl) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + data


class Parsed:
    def __init__(self, src, dst, d):
        self.src, self.dst, self.raw = src, dst, d
        self.ver, self.ty, self.len, self.rid, self.area = struct.unpack("!BBHII", d[:12])
        self.autype = d[15] if self.ver == 2 else 0
        at = 24 if self.ver == 2 else 16
        b = self.body = d[at : self.len]
        self.auth = d[16:24] if self.ver == 2 else d[self.len :]
        if self.ty == 1:
            if self.ver == 2:
                self.mask, self.hello, self.opts, self.prio, self.dead, self.dr, self.bdr = struct.unpack("!IHBBIII", b[:20])
                self.ifid = 0
            else:
                self.ifid, o, self.hello, self.dead, self.dr, self.bdr = struct.unpack("!IIHHII", b[:20])
                self.opts, self.prio, self.mask = o & 0xFFFFFF, o >> 24, 0
            self.nbrs = [struct.unpack("!I", b[i : i + 4])[0] for i in range(20, len(b), 4)]
        elif self.ty == 2:
            if self.ver == 2:
                self.mtu, self.opts, self.imms, self.dds = struct.unpack("!HBBI", b[:8])
                self.lsas = headers(b[8:])
            else:
                self.opts, self.mtu, _, self.imms, self.dds = struct.unpack("!IHBBI", b[:12])
                self.lsas = headers(b[12:])
        elif self.ty == 3:
            self.reqs = [struct.unpack("!III", b[i : i + 12]) for i in range(0, len(b) - 11, 12)]
        elif self.ty == 4:
            self.lsas = split_lsas(b[4:])
        else:
            self.lsas = headers(b)


def parse(ip):
    """Packet of OSPF in an IP packet, or None."""
    if ip[0] >> 4 == 4:
        if ip[9] != 89:
            return None
        return Parsed(socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), ip[4 * (ip[0] & 15) : struct.unpack("!H", ip[2:4])[0]])
    if ip[6] != 89:
        return None
    return Parsed(socket.inet_ntop(socket.AF_INET6, ip[8:24]), socket.inet_ntop(socket.AF_INET6, ip[24:40]), ip[40 : 40 + struct.unpack("!H", ip[4:6])[0]])


def hello(ver, mask, helloint, dead, opts, prio, dr, bdr, nbrs, ifid=5):
    n = b"".join(struct.pack("!I", x) for x in nbrs)
    if ver == 2:
        return struct.pack("!IHBBIII", mask, helloint, opts, prio, dead, dr, bdr) + n
    return struct.pack("!IIHHII", ifid, prio << 24 | opts, helloint, dead, dr, bdr) + n


def dbdes(ver, mtu, opts, imms, dds, hs):
    if ver == 2:
        return struct.pack("!HBBI", mtu, opts, imms, dds & 0xFFFFFFFF) + b"".join(hs)
    return struct.pack("!IHBBI", opts, mtu, 0, imms, dds & 0xFFFFFFFF) + b"".join(hs)


def lsreq(reqs):
    return b"".join(struct.pack("!III", *r) for r in reqs)


def lsupd(lsas, count=None):
    return struct.pack("!I", len(lsas) if count is None else count) + b"".join(lsas)
