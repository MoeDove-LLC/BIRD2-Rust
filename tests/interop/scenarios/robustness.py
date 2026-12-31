"""Hostile neighbors: damaged packets and floods must not end the daemon, stop its
other work or fill its memory."""

import ipaddress
import os
import random
import re
import select
import socket
import struct
import time

from netlab import Failure, check
from . import babel, rip
from ._raw import inside, no_generated_address, wait_ready

IP4, IP6 = 0x0800, 0x86DD
ICMP6, UDP, OSPF = 58, 17, 89


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def fletcher(lsa):
    """Fill the checksum of an LSA."""
    d = bytearray(lsa[2:])
    d[14:16] = b"\0\0"
    c0 = c1 = 0
    for x in d:
        c0 += x
        c1 += c0
    x = ((len(d) - 14 - 1) * c0 - c1) % 255
    y = (510 - c0 - x) % 255 or 255
    return lsa[:16] + bytes([x or 255, y]) + lsa[18:]


class Frame:
    """Ethernet frame split to parts; lengths and checksums are computed when it is
    written."""

    def __init__(self, data):
        self.ether, (self.kind,) = data[:14], struct.unpack("!H", data[12:14])
        self.proto = None
        if self.kind == IP4 and data[14] == 0x45:
            size = struct.unpack("!H", data[16:18])[0]
            self.head, self.data, self.proto = bytearray(data[14:34]), data[34 : 14 + size], data[23]
        elif self.kind == IP6:
            size = struct.unpack("!H", data[18:20])[0]
            self.head, self.data, self.proto = bytearray(data[14:54]), data[54 : 54 + size], data[20]
        else:
            self.data = data[14:]

    def pseudo(self, size):
        if self.kind == IP4:
            return bytes(self.head[12:20]) + struct.pack("!HH", self.proto, size)
        return bytes(self.head[8:40]) + struct.pack("!II", size, self.proto)

    def bytes(self):
        if self.proto is None:
            return self.ether + self.data
        d = bytearray(self.data)
        if self.kind == IP4:
            self.head[2:4] = struct.pack("!H", 20 + len(d))
            self.head[10:12] = b"\0\0"
            self.head[10:12] = struct.pack("!H", checksum(bytes(self.head)))
        else:
            self.head[4:6] = struct.pack("!H", len(d))
        if self.proto == UDP and len(d) >= 8:
            d[4:8] = struct.pack("!HH", len(d), 0)
            d[6:8] = struct.pack("!H", checksum(self.pseudo(len(d)) + bytes(d)) or 0xFFFF)
        elif self.proto == ICMP6 and len(d) >= 4:
            d[2:4] = b"\0\0"
            d[2:4] = struct.pack("!H", checksum(self.pseudo(len(d)) + bytes(d)))
        elif self.proto == OSPF and len(d) >= 14 and (self.kind == IP6 or d[15:16] == b"\0"):
            d[12:14] = b"\0\0"
            text = self.pseudo(len(d)) + bytes(d) if self.kind == IP6 else bytes(d[:16] + d[24:])
            d[12:14] = struct.pack("!H", checksum(text))
        return bytes(self.ether + self.head) + bytes(d)

    def content(self):
        """Offset of what a protocol sends."""
        if self.proto == OSPF:
            return 24 if self.kind == IP4 else 16
        return {UDP: 8, ICMP6: 4}.get(self.proto)


def octet(rnd):
    return rnd.choice([0, 1, 2, 4, 0x1F, 0x20, 0x21, 0x7F, 0x80, 0x81, 0xFE, 0xFF, rnd.randrange(256)])


def damaged(rnd, frame):
    """The frame with changed content but usually valid lengths and checksums, `None`
    when it is not one of a routing protocol."""
    f = Frame(frame)
    start = f.content()
    if start is None or len(f.data) <= start:
        return None
    if f.proto == ICMP6 and f.data[0] not in (133, 134):
        return None
    d = bytearray(f.data)
    if f.proto == OSPF and rnd.random() < 0.1:
        d[1] = rnd.randint(1, 5)
    for _ in range(rnd.choice([1, 1, 1, 2, 3, 8])):
        pos, what = rnd.randint(start, len(d)), rnd.randrange(10)
        if what == 0:
            d[pos:pos] = bytes(octet(rnd) for _ in range(rnd.randint(1, 8)))
        elif what == 1:
            del d[pos : pos + rnd.randint(1, 8)]
        elif what == 2:
            d[pos:pos] = d[pos : pos + rnd.choice([4, 12, 20, 40])]
        elif what == 3:
            del d[pos:]
        elif pos < len(d):
            d[pos] = octet(rnd) if what < 8 else d[pos] ^ 1 << rnd.randrange(8)
    if f.proto == OSPF and rnd.random() < 0.95:
        while len(d) % 4:
            d.append(0)
        d[2:4] = struct.pack("!H", len(d))
        pos = start + 4
        while d[1] == 4 and pos + 20 <= len(d):
            size = struct.unpack("!H", d[pos + 18 : pos + 20])[0]
            if size <= 20 or pos + size > len(d):
                break
            d[pos : pos + size] = fletcher(bytes(d[pos : pos + size]))
            pos += size
    f.data = bytes(d[:1400])
    return f.bytes()


class Middle:
    """Two nodes connected by a third one, which passes frames and may change them."""

    def __init__(self, lab, a, b, addrs):
        self.node = lab.node("middle")
        self.socks = []
        for n, own in zip((a, b), addrs):
            no_generated_address(n)
            lab.link(n, self.node, names=("lan", f"p-{n.name}"))
            for x in own:
                n.ip("addr", "add", x, "dev", "lan")
            with inside(self.node):
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.bind((f"p-{n.name}", 0))
            s.setblocking(False)
            self.socks.append(s)
        for n in (a, b):
            wait_ready(lab, n, "lan")

    def run(self, seconds, change=lambda side, frame: [frame]):
        """Pass frames for some time. Those sent through the socket come back as
        outgoing ones."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            for s in select.select(self.socks, [], [], left)[0]:
                side = self.socks.index(s)
                try:
                    frame, addr = s.recvfrom(65535)
                except OSError:
                    continue
                if addr[2] == socket.PACKET_OUTGOING or len(frame) < 34:
                    continue
                for f in change(side, Frame(frame).bytes()):
                    try:
                        self.socks[1 - side].send(f)
                    except OSError:
                        pass


def everything(i, auth4="", auth6=""):
    """Protocols which listen to packets of neighbors."""
    return f"""
    router id {i}.{i}.{i}.{i};
    ipv4 table rip4; ipv6 table rip6; ipv4 table bab4; ipv6 table bab6; ipv4 table osp4; ipv6 table osp6;
    protocol device {{ scan time 5; }}
    protocol direct {{ ipv4; ipv6; }}
    protocol bfd {{ interface "lan" {{ min rx interval 100 ms; min tx interval 100 ms; }}; neighbor 192.0.2.{3 - i} dev "lan"; }}
    protocol static s4 {{ ipv4 {{ table rip4; }}; route 10.{i}.1.0/24 blackhole; route 10.{i}.2.0/25 blackhole; }}
    protocol static s6 {{ ipv6 {{ table rip6; }}; route 2001:db8:{i}1::/48 blackhole; route 2001:db8:{i}2::1/128 blackhole; }}
    protocol pipe {{ table rip4; peer table osp4; import none; export where source = RTS_STATIC; }}
    protocol pipe {{ table rip4; peer table bab4; import none; export where source = RTS_STATIC; }}
    protocol pipe {{ table rip6; peer table osp6; import none; export where source = RTS_STATIC; }}
    protocol pipe {{ table rip6; peer table bab6; import none; export where source = RTS_STATIC; }}
    protocol rip r4 {{ ipv4 {{ table rip4; import all; export all; }}; interface "lan" {{ update time 2; {auth4} }}; }}
    protocol rip ng r6 {{ ipv6 {{ table rip6; import all; export all; }}; interface "lan" {{ update time 2; }}; }}
    protocol babel b1 {{ ipv4 {{ table bab4; import all; export all; }}; ipv6 {{ table bab6; import all; export all; }};
        interface "lan" {{ type wired; hello interval 1 s; update interval 2 s; {auth6} }}; }}
    protocol ospf v2 o4 {{ ipv4 {{ table osp4; import all; export all; }};
        area 0 {{ interface "lan" {{ hello 1; dead 20; wait 2; retransmit 2; bfd; }}; }}; area 1 {{ stubnet 10.{i}.77.0/24; }}; }}
    protocol ospf v3 o6 {{ ipv6 {{ table osp6; import all; export all; }};
        area 0 {{ interface "lan" {{ hello 1; dead 20; wait 2; retransmit 2; }}; }}; }}
    protocol radv adv1 {{ interface "lan" {{ min ra interval 3; max ra interval 5; }}; }}
    """


SHOWS = [
    "show route table all all",
    "show protocols all",
    "show interfaces",
    "show ospf o4",
    "show ospf state all o4",
    "show ospf state all o6",
    "show ospf topology all o4",
    "show ospf topology all o6",
    "show ospf lsadb o4",
    "show ospf lsadb o6",
    "show ospf neighbors o4",
    "show ospf interface o4",
    "show ospf interface o6",
    "show rip neighbors",
    "show rip interfaces",
    "show babel neighbors",
    "show babel entries",
    "show babel routes",
    "show babel interfaces",
    "show bfd sessions all",
    "show memory",
]


def memory(node):
    """Resident memory of the daemon in kB."""
    pid = daemon(node)
    return int(next(l for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS")).split()[1])


def daemon(node):
    """`ip netns exec` replaces itself by the program."""
    return node.proc.pid


def test_damaged_packets(lab, a, b):
    """Every packet of a neighbor comes also with random changes, but with valid
    checksums, in all states of protocols."""
    seed, seconds = int(os.environ.get("BIRD_SEED", 1)), float(os.environ.get("BIRD_SECONDS", 10))
    rnd = random.Random(seed)
    n1, n2 = lab.node("n1"), lab.node("n2")
    middle = Middle(lab, n1, n2, [["192.0.2.1/24", "fe80::1/64", "2001:db8::1/64"], ["192.0.2.2/24", "fe80::2/64", "2001:db8::2/64"]])
    n1.start(a, everything(1))
    n2.start(b, everything(2))
    count = 0

    def change(side, frame):
        """Only the first node is under test."""
        nonlocal count
        if side == 0:
            return [frame]
        list = [d for _ in range(rnd.randint(0, 12)) if (d := damaged(rnd, frame))]
        count += len(list)
        return [*list, frame] if rnd.random() < 0.5 else [frame, *list]

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        middle.run(2.5, change)
        for n in (n1, n2):
            if n.proc.poll() is not None:
                raise Failure(f"{n.name} ({n.impl}) died with {n.proc.returncode}, seed {seed}:\n" + open(n.path("stderr")).read()[-3000:])
        for c in SHOWS if a == "new" else SHOWS[:3]:
            reply = n1.cli(c)
            check(reply[-1][0] < 9000, f"{c}: {reply[-1]}")
        n = rnd.choice((n1, n2))
        n.cli("restart " + rnd.choice(["r4", "r6", "b1", "o4", "o6", "bfd1", "adv1"]))
    check(count > 100 * seconds / 5, f"only {count} damaged packets")

    # Everything is right again when the damage ends.
    for n in (n1, n2):
        n.cli("restart all")

    def is_right():
        middle.run(0.5)
        for t in ("rip4", "bab4", "osp4"):
            check("10.2.1.0/24" in n1.routes(f"table {t}"), f"{t} has no 10.2.1.0/24")
        for t in ("rip6", "bab6", "osp6"):
            check("2001:db8:21::/48" in n1.routes(f"table {t}"), f"{t} has no 2001:db8:21::/48")
        return True

    start = time.monotonic()
    try:
        lab.wait(is_right, 40, "routes of the neighbor")
    except Failure:
        for n in (n1, n2):
            for c in SHOWS if n.impl == "new" else []:
                n.write(c.replace(" ", "-"), n.show(c))
            n.write("kernel", n.run("sh", "-c", "cat /proc/net/igmp /proc/net/snmp /proc/net/netstat /proc/net/raw /proc/net/udp; ip -s -d addr"))
        raise
    took = time.monotonic() - start
    check(memory(n1) < 100_000 or a == "ref", f"{memory(n1)} kB of memory")
    return f"{count} packets, right after {took:.0f} s"


test_damaged_packets.new_only = True


def udp4(src, dst, port, data, ttl=1):
    """Frame from an address of a hand-made neighbor."""
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 0, 0, 0, ttl, UDP, 0, socket.inet_aton(src), socket.inet_aton(dst))
    udp = struct.pack("!HHHH", port, port, 0, 0) + data
    return Frame(ether("01:00:5e:00:00:09", IP4) + head[:2] + struct.pack("!H", 28 + len(data)) + head[4:] + udp).bytes()


def packet6(src, dst, proto, data, hops=255):
    head = struct.pack("!IHBB16s16s", 0x6C000000, len(data), proto, hops, socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
    return Frame(ether("33:33:00:00:00:01", IP6) + head + data).bytes()


def ether(to, kind):
    return bytes.fromhex(to.replace(":", "")) + b"\x02\0\0\0\0\x99" + struct.pack("!H", kind)


def ospf4(src, rid, ty, body):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 44 + len(body), 0, 0, 1, OSPF, 0, socket.inet_aton(src), socket.inet_aton("224.0.0.5"))
    p = struct.pack("!BBHIIHHQ", 2, ty, 24 + len(body), rid, 0, 0, 0, 0) + body
    return Frame(ether("01:00:5e:00:00:05", IP4) + ip + p).bytes()


def babel_frame(src, *tlvs):
    body = b"".join(tlvs)
    udp = struct.pack("!HHHH", 6696, 6696, 0, 0) + b"\x2a\2" + struct.pack("!H", len(body)) + body
    return packet6(src, "ff02::1:6", UDP, udp, 1)


def bfd_frame(mac, state, your_disc):
    """Packet of the neighbor 198.51.100.2 with the discriminator 77."""
    data = struct.pack("!BBBBIIIII", 0x20, state << 6, 3, 24, 77, your_disc, 1000000, 1000000, 0)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 0, 0, 0, 255, UDP, 0, socket.inet_aton("198.51.100.2"), socket.inet_aton("198.51.100.1"))
    return Frame(ether(mac, IP4) + head[:2] + struct.pack("!H", 28 + len(data)) + head[4:] + struct.pack("!HHHH", 50000, 3784, 0, 0) + data).bytes()


def lost_routes():
    """300 neighbors of Babel which do not acknowledge anything, and one more whose 900 routes come
    and go."""
    alive = lambda n: babel.hello(n, 6000) + babel.ihu(96, 6000)  # noqa: E731
    frames = [babel_frame(f"fe80::99:{i:x}", alive(1)) for i in range(300)]
    for n in range(40):
        nets = [babel.update(f"2001:db8:{i:x}::/48", 65535 if n % 2 else 100, n, 60000) for i in range(900)]
        frames += [babel_frame("fe80::99:1", alive(n), babel.router_id(), *nets[i : i + 45]) for i in range(0, 900, 45)]
    return frames


def flood_frames(kind):
    """Packets which cost the most: they ask for whole tables, or everyone comes from
    another neighbor. Tables of neighbors in the kernel, for IPv4 and for IPv6, have 1024
    places for all namespaces of the computer together. When they are full, nobody can send
    to a new address, so more addresses would break other scenarios and programs."""
    if kind == "rip requests":
        return [udp4("198.51.100.2", "224.0.0.9", 520, b"\1\2\0\0" + bytes(16) + b"\0\0\0\x10")]
    if kind == "rip neighbors":
        entry = struct.pack("!HH4s4sII", 2, 0, socket.inet_aton("10.99.0.0"), b"\xff\xff\0\0", 0, 3)
        return [udp4(f"198.51.{100 + i // 250}.{3 + i % 250}", "224.0.0.9", 520, b"\2\2\0\0" + entry) for i in range(200)]
    if kind == "babel requests":
        hello = b"\4\6\0\0\0\1\1\x90"
        frames = []
        for i in range(150):
            body = hello + b"\5\x0e\0\0\0\x60\1\x90\0\0\0\0\0\0\0\0" + b"\x09\2\0\0"
            udp = struct.pack("!HHHH", 6696, 6696, 0, 0) + b"\x2a\2" + struct.pack("!H", len(body)) + body
            frames.append(packet6(f"fe80::99:{i:x}", "ff02::1:6", UDP, udp, 1))
        return frames
    if kind == "ospf hellos":
        body = struct.pack("!4sHBBI4s4s", b"\xff\xff\0\0", 1, 2, 1, 20, bytes(4), bytes(4)) + b"\1\1\1\1"
        return [ospf4(f"198.51.{101 + i // 250}.{1 + i % 250}", 0x63000000 + i, 1, body) for i in range(200)]
    if kind == "router solicitations":
        return [packet6(f"fe80::98:{i:x}", "ff02::2", ICMP6, b"\x85\0\0\0\0\0\0\0") for i in range(150)]
    raise ValueError(kind)


def flood(node, iface, kind, seconds):
    """Send packets, given or of some kind, as quickly as possible from a process of its own."""
    pid = os.fork()
    if pid:
        return pid
    with inside(node):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.bind((iface, 0))
    frames, count, end = flood_frames(kind) if isinstance(kind, str) else kind, 0, time.monotonic() + seconds
    while time.monotonic() < end:
        for f in frames * (1 + 200 // len(frames)):
            try:
                s.send(f)
                count += 1
            except OSError:
                pass
    os._exit(0)


def test_floods(lab, a, b):
    """A neighbor which sends as many packets as it can does not break sessions with
    others, and the daemon still answers."""
    n1, n2, bad = lab.node("n1"), lab.node("n2"), lab.node("bad")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    lab.link(n1, bad, ("198.51.100.1/16", "198.51.100.2/16"), names=("lan", "to-n1"))
    wait_ready(lab, n1, "lan")
    bgp = "protocol bfd {{ interface \"to-n*\" {{ min rx interval 200 ms; min tx interval 200 ms; multiplier 10; }}; }} protocol bgp b1 {{ local 10.0.0.{} as 65001; neighbor 10.0.0.{} as 65001; bfd; hold time 9; ipv4 {{ import all; export where source = RTS_STATIC; next hop self; }}; }}"
    many = "".join(f"route 10.{128 + i // 256}.{i % 256}.0/24 blackhole;" for i in range(4000))
    n1.start(
        a,
        f"""router id 1.1.1.1; protocol device {{ }} protocol static {{ ipv4; {many} }} {bgp.format(1, 2)}
        protocol rip {{ ipv4 {{ import all; export all; }}; interface "lan"; }}
        protocol babel {{ ipv4 {{ import all; export all; }}; interface "lan" {{ type wired; }}; }}
        protocol ospf {{ ipv4 {{ import all; export all; }}; area 0 {{ interface "lan" {{ hello 1; dead 20; }}; }}; }}
        protocol radv {{ interface "lan" {{ min ra interval 3; max ra interval 5; }}; }}
        """,
    )
    conf2 = f"router id 2.2.2.2; protocol device {{ }} {bgp.format(2, 1)} protocol static {{ ipv4; ROUTES }}"
    n2.start(b, conf2.replace("ROUTES", ""))
    lab.wait_up(n1, "b1", "Established")
    lab.wait_up(n2, "b1", "Established")
    lab.wait(lambda: len(n2.routes()) >= 4000, 30, "routes")
    seconds, results, before = float(os.environ.get("BIRD_SECONDS", 4)), [], memory(n1)
    for i, kind in enumerate(["rip requests", "rip neighbors", "babel requests", "ospf hellos", "router solicitations"]):
        pid = flood(bad, "to-n1", kind, seconds)
        try:
            time.sleep(1)
            n2.reconfigure(conf2.replace("ROUTES", f"route 10.77.{i}.0/24 blackhole;"))
            start, slowest = time.monotonic(), 0
            lab.wait(lambda: f"10.77.{i}.0/24" in n1.routes(f"10.77.{i}.0/24"), 10, f"a new route during {kind}")
            took = time.monotonic() - start
            while os.waitpid(pid, os.WNOHANG) == (0, 0):
                begin = time.monotonic()
                n1.cli("show status")
                slowest = max(slowest, time.monotonic() - begin)
                time.sleep(0.02)
        finally:
            state = n1.proto_state("b1"), n2.proto_state("b1")
        used = memory(n1)
        results.append(f"{kind}: route {took:.2f} s, command {slowest:.2f} s, {used // 1024} MB")
        check(used < before + 40 * 1024, f"{kind}: memory grew from {before} to {used} kB")
        check(state == (("up", "Established"),) * 2, f"{kind}: {state}")
    changes = [l for n in (n1, n2) for l in n.log().splitlines() if "b1: " in l and ("Error" in l or "Received" in l)]
    check(not changes, "\n".join(changes))
    return "; ".join(results)


test_floods.new_only = True


def test_flapping_neighbors(lab, a, b):
    """A session of BFD which changes with every packet, and routes of Babel which come and go
    among many neighbors which do not acknowledge that. Work and memory do not grow with the flood,
    and the daemon answers commands all the time."""
    n1, bad = lab.node("n1"), lab.node("bad")
    lab.link(n1, bad, ("198.51.100.1/16", "198.51.100.2/16"), names=("lan", "to-n1"))
    wait_ready(lab, n1, "lan")
    lab.wait(lambda: "fe80" in (x := n1.ip("-6", "addr", "show", "dev", "lan")) and "tentative" not in x, 20, "the address")
    many = "".join(f"route 10.{128 + i // 256}.{i % 256}.0/24 via 198.51.100.2 bfd;" for i in range(3000))
    n1.start(
        a,
        f"""router id 1.1.1.1; protocol device {{ }} ipv4 table t4; protocol static {{ ipv4 {{ table t4; }}; {many} }}
        protocol bfd {{ interface "lan" {{ min rx interval 1 s; min tx interval 1 s; }}; }}
        protocol babel {{ ipv6 {{ import all; export all; }}; interface "lan" {{ type wired; }}; }}
        """,
    )
    with inside(bad):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.51.100.2", 3784))
    s.settimeout(10)
    disc, mac = struct.unpack("!I", s.recv(100)[4:8])[0], n1.run("cat", "/sys/class/net/lan/address").strip()
    lab.wait(lambda: "lan" in "".join(n1.show("show babel interfaces")), 10, "the interface")
    down, init, up = 1, 2, 3
    seconds, before, results = float(os.environ.get("BIRD_SECONDS", 3)), memory(n1), []
    kinds = {"flaps of BFD": [bfd_frame(mac, down, 0), bfd_frame(mac, init, disc), bfd_frame(mac, up, disc)], "lost routes": lost_routes()}
    for kind, frames in kinds.items():
        pid, slowest, used = flood(bad, "to-n1", frames, seconds), 0, 0
        end = time.monotonic() + seconds + 3
        while time.monotonic() < end:
            begin = time.monotonic()
            n1.cli("show status")
            slowest, used = max(slowest, time.monotonic() - begin), max(used, memory(n1))
            time.sleep(0.02)
        os.waitpid(pid, 0)
        results.append(f"{kind}: command {slowest:.2f} s, {used // 1024} MB")
        check(slowest < 4, f"{kind}: a command took {slowest:.2f} s")
        check(used < before + 12 * 1024, f"{kind}: memory grew from {before} to {used} kB")
    # The last change of the session is its end, as nothing comes any more.
    lab.wait(lambda: not n1.routes("table t4"), 5, "the end of routes with BFD")
    return "; ".join(results)


test_flapping_neighbors.new_only = True


def routes_text(node, proto):
    """Routes of a protocol without times and the source, which the original shows only with
    one path. A lost route of Babel is unreachable for a while, which is not the same one, and
    the original does not take router IDs from prefixes of IPv4."""
    texts = {net: "\n".join(x for x in r if x and not x.startswith("Table ")) for net, r in node.routes(f"table all protocol {proto} all").items()}
    different = r"\d\d:\d\d:\d\d\.\d+( from [\da-f:.]+)?|([\da-f]{2}:){7}[\da-f]{2}"
    return {net: re.sub(different, "", t) for net, t in texts.items() if "unreachable" not in t}


def same_reactions(lab, a, b, start, protos, make, batches=40, count=15):
    """Both implementations get the same packets, most of them damaged, and have the
    same routes after each batch of them."""
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    nodes = [start(lab, impl, i) for i, impl in enumerate((a, b), 1)]
    for _, *socks in nodes:
        for sock in socks:
            sock.expect(lambda d, _: d, "the first packet")
    most = 0
    for batch in range(batches):
        packets = [make(rnd, batch * count + k) for k in range(count)]
        for n, *socks in nodes:
            sock = socks[batch % len(socks)]
            for p in packets:
                sock.send(p[:1400], "fe80::1" if sock.ipv6 else "192.0.2.1")
        for proto in protos:
            found = [None, None]

            def is_same():
                found[:] = [routes_text(n, proto) for n, *_ in nodes]
                # Host bits are ignored here, but the original refuses such networks.
                refused = [x for n, *_ in nodes for x in re.findall(r"Ignoring bogus prefix (\S+) ", n.log())]
                for x in refused:
                    [f.pop(str(ipaddress.ip_network(x, strict=False)), None) for f in found]
                return found[0] == found[1]

            time.sleep(0.05)
            try:
                lab.wait(is_same, 3, "the same routes")
            except Failure:
                nets = [f"{x}:\n{found[0].get(x)}\n{found[1].get(x)}" for x in sorted({*found[0], *found[1]}) if found[0].get(x) != found[1].get(x)]
                raise Failure(f"{proto}, batch {batch}:\n" + "\n".join(nets[:6])) from None
            most = max(most, len(found[0]))
    check(most > 5, f"only {most} routes")
    return f"up to {most} routes"


def tlv_types(packet):
    """Types of all complete TLVs of Babel."""
    pos, types = 4, []
    while pos < len(packet):
        types.append(packet[pos])
        pos += 1 if packet[pos] == 0 else 2 + int.from_bytes(packet[pos + 1 : pos + 2])
    return types


def maybe_changed(rnd, data, start=0):
    """The first octets up to `start` stay as they are."""
    if rnd.random() < 0.3:
        return data
    d = bytearray(data)
    for _ in range(rnd.choice([1, 1, 2, 3])):
        pos, what = rnd.randint(start, len(d)), rnd.randrange(12)
        if what == 0:
            d[pos:pos] = bytes(octet(rnd) for _ in range(rnd.randint(1, 4)))
        elif what == 1:
            del d[pos : pos + rnd.randint(1, 4)]
        elif what == 2:
            del d[pos:]
        elif pos < len(d):
            d[pos] = octet(rnd) if what < 8 else d[pos] ^ 1 << rnd.randrange(8)
    return bytes(d)


NETS4 = [f"10.{i}.0.0/{16 + i % 9}" for i in range(40)] + ["0.0.0.0/0", "198.51.100.7/32", "10.0.0.0/8"]
NETS6 = [f"2001:db8:{i:x}::/{48 + i % 17}" for i in range(40)] + ["::/0", "2001:db8:ffff::1/128", "2001:db8::/32"]


def has_invalid_rip_entry(data, is_ng):
    """Is there an entry which the branch `bird5` does not understand as the original: with the
    metric zero, for a part of the network zero, or without a mask? The unit test `validation`
    has them."""
    for pos in range(4, len(data) - 19, 20):
        e = data[pos : pos + 20]
        net, mask, metric = (e[:16], e[18:19], e[19:]) if is_ng else (e[4:8], e[8:12], e[16:])
        is_zero = any(mask) and not any(net[: 16 if is_ng else 1])
        if not any(metric) or is_zero or not is_ng and any(net) and not any(mask):
            return True
    return False


def test_same_rip_routes(lab, a, b):
    def make(rnd, i):
        if i // 15 % 2 == 0:
            entries = [rip.block4(rnd.choice(NETS4), rnd.choice([1, 2, 5, 15, 16, 17]), rnd.choice([0, 7]), rnd.choice(["0.0.0.0", "192.0.2.3", "192.0.2.2"])) for _ in range(rnd.randint(1, 25))]
            return rip.header(2) + b"".join(entries)
        entries = [rnd.choice([rip.hop6("fe80::3"), rip.hop6("::"), b""]) + rip.block6(rnd.choice(NETS6), rnd.choice([1, 2, 5, 15, 16]), rnd.choice([0, 7])) for _ in range(rnd.randint(1, 25))]
        return rip.header(2, 1) + b"".join(entries)

    def damage(rnd, i):
        data = make(rnd, i)
        while has_invalid_rip_entry(d := maybe_changed(rnd, data), i // 15 % 2 == 1):
            pass
        return d

    start = lambda lab, impl, i: rip.alone(lab, impl, i, iface="update time 60; timeout time 600; garbage time 600;")  # noqa: E731
    return same_reactions(lab, a, b, start, ("r4", "r6"), damage)


def test_same_babel_routes(lab, a, b):
    # Changed octets do not get host bits then, which are refused by the original only.
    nets = [n for n in NETS4 + NETS6 if int(n.split("/")[1]) % 8 == 0]

    def make(rnd, i):
        tlvs = [babel.hello(i, 6000), babel.ihu(96, 6000)]
        for _ in range(rnd.randint(1, 20)):
            if rnd.random() < 0.3:
                tlvs.append(babel.router_id(bytes([0] * 7 + [rnd.randint(1, 4)])))
            if rnd.random() < 0.3:
                tlvs.append(babel.next_hop(rnd.choice(["192.0.2.2", "192.0.2.3", "fe80::3", "fe80::2"])))
            tlvs.append(babel.update(rnd.choice(nets), rnd.choice([0, 96, 200, 65534, 65535]), rnd.choice([i & 0xFFFF, 1, 2]), 60000))
        return babel.packet(babel.router_id(), babel.next_hop("192.0.2.2"), *tlvs)

    def start(lab, impl, i):
        """Nothing is exported: which routes are feasible depends on the time when they were sent. The
        number of necessary hellos is the default one of the original."""
        n, u = babel.alone(lab, impl, i, iface=babel.SLOW + "limit 12;")
        n.reconfigure(re.sub("export where source ~ .*?;", "export none;", babel.config(1, iface=babel.SLOW + "limit 12;")))
        return n, u

    # Hellos decide whether the link works, by rules which differ on purpose.
    head = len(babel.packet(babel.router_id(), babel.next_hop("192.0.2.2"), babel.hello(1), babel.ihu()))

    def make_other(rnd, i):
        """The original does not look into acknowledgements, so it does not find errors there. An
        octet can become the type of another hello with a number far from the previous ones, which
        means a new start of the neighbor: the original keeps its old routes even then."""
        p = make(rnd, i)
        q = maybe_changed(rnd, p, head)
        types = tlv_types(q)
        return p if 3 in types or types.count(4) > 1 else babel.common_part(q)

    return same_reactions(lab, a, b, start, ("bb",), make_other)
