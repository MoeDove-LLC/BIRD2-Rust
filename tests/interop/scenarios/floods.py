"""Hostile neighbors, caches, stations and clients of connections: whatever they send, and
even if they never read, the daemon needs little memory and answers others."""

import os
import resource
import select
import socket
import struct
import time

from netlab import check
from ._raw import inside
from .robustness import memory

SECONDS = float(os.environ.get("BIRD_SECONDS", 2))

# Messages of BGP


def message(ty, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), ty) + body


def attr(flags, code, value):
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(value)) + value
    return bytes([flags, code, len(value)]) + value


def update(attrs=b"", nets=b"", withdrawn=b""):
    return message(2, struct.pack("!H", len(withdrawn)) + withdrawn + struct.pack("!H", len(attrs)) + attrs + nets)


ORIGIN, PATH = attr(0x40, 1, b"\0"), attr(0x40, 2, struct.pack("!BBI", 2, 1, 65002))
BASE = ORIGIN + PATH + attr(0x40, 3, socket.inet_aton("10.0.0.2"))
BEGIN, END = message(5, bytes([0, 1, 1, 1])), message(5, bytes([0, 1, 2, 1]))


def net4(i, length=32, path_id=None):
    net = bytes([length]) + struct.pack("!I", i)[: (length + 7) // 8]
    return net if path_id is None else struct.pack("!I", path_id) + net


def address6(net, i):
    return socket.inet_pton(socket.AF_INET6, net)[:8] + struct.pack("!Q", i)


def routes(count, per_message=800):
    nets = [net4(0x0C000000 + (i << 8), 24) for i in range(count)]
    return b"".join(update(BASE, b"".join(nets[i : i + per_message])) for i in range(0, count, per_message))


def next_hops(count):
    """Few networks with ever new next hops."""

    def one(i):
        reach = bytes([0, 2, 1, 16]) + address6("2001:db8::", 0x1000 + i) + b"\0\x80" + address6("2001:db8:1::", i % 64)
        return update(ORIGIN + PATH + attr(0x80, 14, reach))

    return b"".join(one(i) for i in range(count))


def path_identifiers(count):
    """Withdrawals of paths which were never announced."""
    return b"".join(update(withdrawn=b"".join(net4(0x0B000000, 32, i * 100 + k + 1) for k in range(100))) for i in range(count))


def paths(count, first=0, withdraw=False):
    """Many paths of one network."""
    out = []
    for i in range(first, first + count, 100):
        nets = b"".join(net4(0x0C000000, 24, k) for k in range(i, i + 100))
        out.append(update(withdrawn=nets) if withdraw else update(BASE, nets))
    return b"".join(out)


def attributes(count):
    """Every route has large attributes of its own and is withdrawn by the next message."""
    noise = os.urandom(3000)
    big = lambda i: BASE + attr(0xC0, 8, struct.pack("!I", i) + noise)  # noqa: E731
    list = [update(big(i), net4(0x0B000000 + i), net4(0x0B000000 + i - 1)) for i in range(count)]
    return b"".join(list) + update(withdrawn=net4(0x0B000000 + count - 1))


class Neighbor:
    """An established session with the daemon at 10.0.0.1."""

    def __init__(self, node, addr, asn, add_path=False):
        # The daemon listens a moment after its start.
        for left in reversed(range(100)):
            with inside(node):
                self.sock = socket.socket()
            # A neighbor which does not read should block the daemon soon.
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            self.sock.bind((addr, 0))
            self.sock.settimeout(10)
            try:
                self.sock.connect(("10.0.0.1", 179))
                break
            except ConnectionRefusedError:
                check(left, "the daemon does not listen")
                time.sleep(0.05)
        caps = bytes([1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1, 2, 0, 70, 0, 65, 4]) + struct.pack("!I", asn)
        caps += bytes([69, 4, 0, 1, 1, 3]) if add_path else b""
        opts = bytes([2, len(caps)]) + caps
        self.sock.sendall(message(1, struct.pack("!BHH4sB", 4, asn, 0, socket.inet_aton(addr), len(opts)) + opts))
        data = b""
        while b"\xff" * 16 + b"\0\x13\x04" not in data:
            data += self.sock.recv(4096)
            check(b"\xff" * 16 + b"\0\x15\x03" not in data, "the session was refused")
        self.sock.sendall(message(4, b""))


def flood(node, sock, data, seconds=SECONDS):
    """Send data again and again, and ask the daemon something meanwhile. Returns how much
    it has read and the slowest answer."""
    sock.setblocking(False)
    start, pos, sent, slowest, asked = time.monotonic(), 0, 0, 0, 0
    while (now := time.monotonic()) < start + seconds:
        r, w, _ = select.select([sock], [sock], [], 0.05)
        if r:
            check(sock.recv(1 << 20), "the connection was closed")
        if w:
            n = sock.send(memoryview(data)[pos : pos + (1 << 18)])
            pos, sent = (pos + n) % len(data), sent + n
        if now > asked + 0.3:
            try:
                node.cli("show status")
            except BlockingIOError:
                # Too many clients wait for the original.
                check(node.impl == "ref", "no connection with the daemon")
            asked = time.monotonic()
            slowest = max(slowest, asked - now)
    return sent, slowest


def limited(node):
    """A failure should not take the whole memory of the computer."""
    resource.prlimit(node.proc.pid, resource.RLIMIT_AS, (2 << 30, 2 << 30))


def bgp(channel4="", channel6="", extra=""):
    def one(name, addr, asn):
        return f"""protocol bgp {name} {{ local 10.0.0.1 as 65001; neighbor {addr} as {asn}; passive; hold time 240;
            ipv4 {{ import all; export all; {channel4} }}; ipv6 {{ import all; export all; {channel6} }}; }}
            """

    return f"router id 1.1.1.1; protocol device {{ }} {extra} {one('b1', '10.0.0.2', 65002)} {one('b2', '10.0.0.3', 65003)}"


def pair(lab):
    n1, bad = lab.node("n1"), lab.node("bad")
    lab.link(n1, bad, ("10.0.0.1/24", "10.0.0.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    bad.ip("addr", "add", "10.0.0.3/24", "dev", "to-n1")
    return n1, bad


# Name, configuration, messages before the flood and the number of their routes, messages of the
# flood, and the limit for more memory in MB. The other neighbor never reads.
BGP_FLOODS = [
    ("recursive next hops", bgp(channel6="gateway recursive;"), (b"", 0), lambda: next_hops(100_000), 12),
    ("direct next hops", bgp(channel6="gateway direct;"), (b"", 0), lambda: next_hops(100_000), 12),
    ("path identifiers", bgp(channel4="add paths;"), (b"", 0), lambda: path_identifiers(20_000), 12),
    (
        "paths of a network",
        bgp(channel4="add paths;"),
        (paths(40_000), 40_000),
        lambda: paths(4000, 40_000) + paths(4000, 40_000, withdraw=True),
        5,
    ),
    ("attributes", bgp(), (b"", 0), lambda: attributes(4000), 40),
    ("import and export tables", bgp(channel4="import table; export table;"), (b"", 0), lambda: attributes(4000), 45),
    ("marks of refresh", bgp(), (routes(60_000), 60_000), lambda: BEGIN * 2000, 5),
    ("empty refreshes", bgp(), (routes(60_000), 60_000), lambda: (BEGIN + END) * 2000, 10),
]


def test_bgp(lab, a, b):
    n1, bad = pair(lab)
    results = []
    for name, conf, (before, count), data, limit in BGP_FLOODS:
        n1.start(a, conf)
        limited(n1)
        s1 = Neighbor(bad, "10.0.0.2", 65002, add_path="add paths" in conf)
        s2 = Neighbor(bad, "10.0.0.3", 65003)
        s1.sock.sendall(before)
        lab.wait_up(n1, "b1", "Established")
        lab.wait_up(n1, "b2", "Established")
        lab.wait(lambda: count == int(n1.show("show route count").split()[0]), 10, "routes")
        used = memory(n1)
        sent, slowest = flood(n1, s1.sock, data())
        more = (memory(n1) - used) / 1024
        results.append(f"{name}: {sent >> 20} MB, {more:.0f} MB of memory, command {slowest:.2f} s")
        for p in ("b1", "b2"):
            check(n1.proto_state(p) == ("up", "Established"), f"{name}: {n1.proto_state(p)}")
        if a == "new":
            check(more < limit, results[-1])
            check(slowest < 0.8, results[-1])
        s1.sock.close()
        s2.sock.close()
        n1.stop()
        os.unlink(n1.path("ctl")) if os.path.exists(n1.path("ctl")) else None
    return "; ".join(results)


test_bgp.new_only = True


def test_bmp(lab, a, b):
    """A station which does not read, while everything changes."""
    n1, bad = pair(lab)
    with inside(bad):
        station = socket.create_server(("10.0.0.2", 5000))
    more = "monitoring rib local; monitoring rib out post_policy; route mirroring;" if a == "new" else ""
    bmp = f"""protocol bmp {{ station address ip 10.0.0.2 port 5000; tx buffer limit 20;
        monitoring rib in pre_policy; monitoring rib in post_policy; {more} }}"""
    n1.start(a, bgp(channel4="import table; export table;", extra=bmp))
    limited(n1)
    silent, _ = station.accept()
    s1 = Neighbor(bad, "10.0.0.2", 65002)
    used = memory(n1)
    sent, slowest = flood(n1, s1.sock, routes(100_000) + attributes(4000))
    grown = (memory(n1) - used) / 1024
    silent.close()
    result = f"{sent >> 20} MB, {grown:.0f} MB of memory, command {slowest:.2f} s"
    check(grown < 70 or a == "ref", result)
    return result


test_bmp.new_only = True


def rtr(ty, field, body=b""):
    return struct.pack("!BBHI", 1, ty, field, 8 + len(body)) + body


def record(i):
    return rtr(4, 0, struct.pack("!BBBBII", 1, 24, 24, 0, 0x0B000000 + (i % 50_000 << 8), 1 + i // 50_000))


def test_rpki(lab, a, b):
    """Records without end which are refused, and endless new versions of all data. The former wait
    for End of Data in 32 MB of memory at most."""
    n1, bad = pair(lab)
    with inside(bad):
        cache = socket.create_server(("10.0.0.2", 3323))
    conf = """router id 1.1.1.1; roa4 table r4; protocol device { }
        protocol rpki { roa4 { table r4; OPTIONS }; remote 10.0.0.2 port 3323; ignore max length; }"""
    response = rtr(3, 7)
    everything = response + b"".join(record(i) for i in range(50_000)) + rtr(7, 7, struct.pack("!IIII", 1, 3600, 600, 7200))
    again = rtr(8, 0) + response + rtr(7, 7, struct.pack("!IIII", 1, 3600, 600, 7200))
    kinds = [
        ("refused records", "import limit 1000 action block;", response, lambda: b"".join(record(i) for i in range(1_000_000)), 60),
        ("new versions", "", everything, lambda: again * 2000, 20),
    ]
    results = []
    for name, options, before, data, limit in kinds:
        n1.start(a, conf.replace("OPTIONS", options))
        limited(n1)
        s, _ = cache.accept()
        s.sendall(before)
        time.sleep(0.3)
        used = memory(n1)
        sent, slowest = flood(n1, s, data())
        more = (memory(n1) - used) / 1024
        results.append(f"{name}: {sent >> 20} MB, {more:.0f} MB of memory, command {slowest:.2f} s")
        if a == "new":
            check(more < limit and slowest < 0.8, results[-1])
        s.close()
        n1.stop()
        os.unlink(n1.path("ctl")) if os.path.exists(n1.path("ctl")) else None
    return "; ".join(results)


test_rpki.new_only = True


def test_clients(lab, a, b):
    """Clients which do not read what they have asked for, while routes and the log change."""
    n1, bad = pair(lab)
    n1.start(a, bgp())
    limited(n1)
    s1 = Neighbor(bad, "10.0.0.2", 65002)
    s1.sock.sendall(routes(40_000))
    lab.wait(lambda: n1.show("show route count").startswith("40000 "), 10, "routes")
    used, clients = memory(n1), []
    for command in (b"show route all\n", b"echo all 65536\n", b"show status\n" * 1000, b"\n" * 5000, b"x" * 100_000, b""):
        for _ in range(100):
            c = socket.socket(socket.AF_UNIX)
            c.connect(n1.path("ctl"))
            c.setblocking(False)
            c.send(command)
            clients.append(c)
    # Refreshes of an unknown family are logged.
    sent, slowest = flood(n1, s1.sock, message(5, bytes([0, 7, 0, 7])) * 200 + attributes(200))
    grown = (memory(n1) - used) / 1024
    for c in clients:
        c.close()
    result = f"{len(clients)} clients, {sent >> 20} MB, {grown:.0f} MB of memory, command {slowest:.2f} s"
    check(grown < 40 or a == "ref", result)
    return result


test_clients.new_only = True
