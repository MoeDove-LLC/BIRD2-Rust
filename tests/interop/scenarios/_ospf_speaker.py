"""Hand-made neighbors for OSPFv2 and OSPFv3. They become fully adjacent, send any LSAs and remember
what the tested router originates."""

import ipaddress
import select
import socket
import struct
import threading
import time

from scenarios._raw import inside

RT, NET, SUM_NET, SUM_RT, EXT, NSSA, LINK, PREFIX = 1, 2, 3, 4, 5, 7, 8, 9
MAX_AGE = 3600


def ip(s):
    return int(ipaddress.ip_address(s))


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def fletcher(data, at):
    c0 = c1 = 0
    for b in data:
        c0 = (c0 + b) % 255
        c1 = (c1 + c0) % 255
    x = ((len(data) - at - 1) * c0 - c1) % 255 or 255
    y = 510 - c0 - x
    return x, y - 255 if y > 255 else y


def lsa(ty, id, rt, options, body, seq, age=1):
    """The type of OSPFv3 consists of two bytes, of which the first one is given as options."""
    head = struct.pack("!BBIIiHH", options, ty, id, rt, seq - (1 << 32), 0, 20 + len(body))
    x, y = fletcher(head + body, 14)
    return struct.pack("!H", age) + head[:14] + bytes((x, y)) + head[16:] + body


class Peer:
    """One neighbor. That on a virtual link has the area 0 and shares the link with another
    one; `unicast` is the address of the tested router then."""

    def __init__(self, iface, addr, rid, area, options, dr=False, unicast=None, iface_id=0):
        self.iface, self.addr, self.rid, self.area = iface, addr, ip(rid), area
        # Used in OSPFv3
        self.iface_id = iface_id
        self.options, self.dr, self.unicast = options, dr, unicast
        self.seen = None


class Speaker:
    """Neighbors of one router on interfaces of a namespace."""

    def __init__(self, node, peers):
        self.peers, self.socks = peers, {}
        self.is_v2 = ":" not in peers[0].addr
        self.own = {}
        with inside(node):
            for p in peers:
                if p.iface not in self.socks:
                    self.socks[p.iface] = self.open(p)
        self.lock, self.is_running = threading.Lock(), True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def open(self, p):
        index = socket.if_nametoindex(p.iface)
        if not self.is_v2:
            s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 89)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, p.iface.encode())
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 12)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
            for group in ("ff02::5", "ff02::6"):
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("i", index))
            return s
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, p.iface.encode())
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", b"", socket.inet_aton(p.addr), index))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        for group in ("224.0.0.5", "224.0.0.6"):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4si", socket.inet_aton(group), b"", index))
        return s

    def send(self, p, ty, body):
        if not self.is_v2:
            head = struct.pack("!BBHIIHBB", 3, ty, 16 + len(body), p.rid, p.area, 0, 0, 0)
            self.socks[p.iface].sendto(head + body, (p.unicast or "ff02::5", 0))
            return
        head = struct.pack("!BBHIIHHQ", 2, ty, 24 + len(body), p.rid, p.area, 0, 0, 0)
        head = head[:12] + struct.pack("!H", checksum(head + body)) + head[14:]
        self.socks[p.iface].sendto(head + body, (p.unicast or "224.0.0.5", 0))

    def hello(self, p):
        if self.is_v2:
            mask, dr = 0 if p.unicast else 0xFFFFFF00, ip(p.addr) if p.dr else 0
            body = struct.pack("!IHBBIII", mask, 1, p.options, int(p.dr), 12, dr, 0)
        else:
            dr = p.rid if p.dr else 0
            body = struct.pack("!IIHHII", p.iface_id, int(p.dr) << 24 | p.options, 1, 12, dr, 0)
        self.send(p, 1, body + (struct.pack("!I", p.seen) if p.seen else b""))

    def run(self):
        next_hello = 0
        while self.is_running:
            now = time.monotonic()
            if now >= next_hello:
                next_hello = now + 1
                with self.lock:
                    for p in self.peers:
                        try:
                            self.hello(p)
                        except OSError:
                            pass
            ready = select.select(list(self.socks.values()), [], [], max(0, next_hello - now))[0]
            for iface, s in self.socks.items():
                if s in ready:
                    with self.lock:
                        self.receive(iface, s.recv(65536))

    def receive(self, iface, data):
        data = data[(data[0] & 15) * 4 :] if self.is_v2 else data
        _, ty, length, rid, area = struct.unpack_from("!BBHII", data)
        body = data[24 if self.is_v2 else 16 : length]
        peer = next((p for p in self.peers if (p.iface, p.area) == (iface, area) and p.rid != rid), None)
        if not peer:
            return
        if ty == 1:
            is_new, peer.seen = peer.seen != rid, rid
            if is_new:
                self.hello(peer)
        elif ty == 2:
            # The tested router has a higher ID, so it is the master. There is nothing to be
            # described, but its LSAs are wanted.
            if self.is_v2:
                mtu, _, _, seq = struct.unpack_from("!HBBI", body)
                self.send(peer, 2, struct.pack("!HBBI", mtu, peer.options, 0, seq))
            else:
                _, mtu, _, seq = struct.unpack_from("!IHHI", body)
                self.send(peer, 2, struct.pack("!IHHI", peer.options, mtu, 0, seq))
            first = 8 if self.is_v2 else 12
            heads = [struct.unpack_from("!BBII", body, at + 2) for at in range(first, len(body), 20)]
            kind = lambda options, ty: ty if self.is_v2 else options << 8 | ty
            if own := [struct.pack("!III", kind(*h[:2]), *h[2:]) for h in heads if h[3] == rid]:
                self.send(peer, 3, b"".join(own))
        elif ty == 4:
            heads, at = b"", 4
            while at < len(body):
                size = struct.unpack_from("!H", body, at + 18)[0]
                self.remember(peer, rid, body[at : at + size])
                heads += body[at : at + 20]
                at += size
            self.send(peer, 5, heads)

    def remember(self, peer, router, data):
        age, options, ty, id, rt = struct.unpack_from("!HBBII", data)
        if rt != router:
            return
        key = (0 if ty == EXT else peer.iface if ty == LINK and not self.is_v2 else peer.area, ty, id)
        if age == MAX_AGE:
            self.own.pop(key, None)
        else:
            self.own[key] = (options, data[20:])

    def update(self, peer, lsas):
        """Send LSAs in several packets."""
        with self.lock:
            part = []
            for x in lsas + [None]:
                if x is None or sum(map(len, part)) + len(x) > 1400:
                    self.send(peer, 4, struct.pack("!I", len(part)) + b"".join(part))
                    part = []
                part.append(x)

    def stop(self):
        self.is_running = False
        self.thread.join(5)
