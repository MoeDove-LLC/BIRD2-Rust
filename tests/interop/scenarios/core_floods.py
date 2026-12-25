"""Neighbors and other programs which make tables, VPNs and the exchange with the kernel work
without end: memory returns to what it was, and the time does not grow faster than the
input."""

import os
import random
import socket
import struct
import subprocess
import threading
import time

from netlab import Failure, check
from ._raw import inside
from .floods import ORIGIN, attr, limited, message, net4, update
from .robustness import memory
from .vpn import BRIDGE_CMD

IPV4, IPV6, EVPN = (1, 1), (2, 1), (25, 70)
ME, PEER = "10.0.0.1", "10.0.0.2"


def path(*asns):
    return attr(0x40, 2, bytes([2, len(asns)]) + struct.pack(f"!{len(asns)}I", *asns))


class Neighbor:
    """A session which only sends. Its AS number is 65002."""

    def __init__(self, lab, node, family, add_path=False):
        lab.wait(lambda: self.connect(node), 10, "a connection")
        afi, safi = family
        caps = struct.pack("!BBHBB", 1, 4, afi, 0, safi) + struct.pack("!BBI", 65, 4, 65002)
        if add_path:
            caps += struct.pack("!BBHBB", 69, 4, afi, safi, 3)
        hello = struct.pack("!BHH", 4, 65002, 0) + socket.inet_aton(PEER)
        self.sock.sendall(message(1, hello + bytes([len(caps) + 2, 2, len(caps)]) + caps) + message(4, b""))
        threading.Thread(target=self.drain, daemon=True).start()

    def connect(self, node):
        try:
            with inside(node):
                self.sock = socket.create_connection((ME, 179), source_address=(PEER, 0))
        except ConnectionRefusedError:
            return False
        return True

    def drain(self):
        try:
            while self.sock.recv(1 << 16):
                pass
        except OSError:
            pass

    def send(self, messages):
        self.sock.sendall(b"".join(messages))


def used_time(node):
    """Processor time of the daemon in seconds"""
    fields = open(f"/proc/{node.proc.pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def count(node, table):
    return int(node.show(f"show route table {table} count").split()[0])


def settled(lab, node, want, what):
    """Wait until the condition holds and the daemon has nothing to do."""
    lab.wait(want, 60, what)
    last = -1.0
    while (now := used_time(node)) > last + 0.02:
        last = now
        time.sleep(0.25)


def with_neighbor(lab, impl, config, family):
    """The daemon with a neighbor which may send many paths to a network"""
    n, p = lab.node("n1"), lab.node("p1")
    lab.link(n, p, (f"{ME}/24", f"{PEER}/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    n.start(impl, "router id 10.0.0.1; protocol device { } " + config)
    limited(n)
    # Such addresses are not used before the kernel has checked them.
    lab.wait(lambda: "2001:db8::1" in n.show("show interfaces"), 10, "the IPv6 address")
    peer = Neighbor(lab, p, family, add_path=True)
    lab.wait_up(n, "b1", "Established")
    return n, peer


def bgp(channel, more=""):
    return f"protocol bgp b1 {{ local {ME} as 65001; neighbor {PEER} as 65002; passive; {more} {channel}; }}"


def rounds(lab, n, attack, times=3):
    """Repeat an attack, which ends in the state before it. Returns the largest growth of memory in
    MB and the processor time of the longest one."""
    before, growth, longest = memory(n), 0, 0.0
    for _ in range(times):
        start = used_time(n)
        attack()
        longest = max(longest, used_time(n) - start)
        growth = max(growth, memory(n) - before)
    check(n.proc.poll() is None, "the daemon died")
    return growth / 1024, longest


def verdict(growth, max_growth, took, max_time):
    text = f"{growth:.0f} MB more, {took:.2f} s"
    check(growth <= max_growth and took <= max_time, f"{text}, allowed are {max_growth} MB and {max_time} s")
    return text


def test_many_paths(lab, a, b):
    """Very many paths to one network, in tables where all of them matter."""
    config = """ipv4 table t1; ipv4 table t2 { sorted; }; ipv4 table t3;
        protocol pipe { table t1; peer table t2; import none; export all; }
        protocol aggregator { table t1; peer table t3; export all; aggregate on net; merge by { bgp_path = +empty+; accept; }; } """
    n, peer = with_neighbor(lab, a, config + bgp("ipv4 { table t1; import all; export none; add paths; }"), IPV4)
    rnd, ids = random.Random(1), list(range(1, 8001))
    next_hop = attr(0x40, 3, socket.inet_aton(PEER))

    def attack():
        rnd.shuffle(ids)
        peer.send([update(ORIGIN + path(65002, *[1] * rnd.randrange(30)) + next_hop, net4(0x14000000, 24, i)) for i in ids])
        settled(lab, n, lambda: count(n, "t2") == len(ids) and count(n, "t3") == 1, "all paths")
        rnd.shuffle(ids)
        peer.send([update(withdrawn=net4(0x14000000, 24, i)) for i in ids])
        settled(lab, n, lambda: count(n, "t2") == count(n, "t3") == 0, "the end of all paths")

    return verdict(*(x for pair in zip(rounds(lab, n, attack), (12, 6)) for x in pair))


test_many_paths.new_only = True


def test_merged_paths(lab, a, b):
    """Every path to a network has another next hop, and the kernel uses 16 of them. The original
    needs 1.5 s."""
    kernel = "protocol kernel { ipv6 { export all; }; merge paths limit 16; } "
    n, peer = with_neighbor(lab, a, kernel + bgp("ipv6 { import all; export none; add paths; gateway direct; }"), IPV6)
    net, ids = bytes([48]) + socket.inet_aton("32.1.13.185") + b"\0\1", range(1, 3001)

    def hops(i):
        hop = socket.inet_pton(socket.AF_INET6, f"2001:db8::1:{i:x}")
        return update(ORIGIN + path(65002) + attr(0x80, 14, struct.pack("!HBB", *IPV6, 16) + hop + b"\0" + struct.pack("!I", i) + net))

    def attack():
        peer.send([hops(i) for i in ids])
        settled(lab, n, lambda: count(n, "master6") == len(ids), "all paths")
        check(n.ip("-6", "route", "show", "2001:db9:1::/48").count("via") == 16, "next hops in the kernel")
        peer.send([update(attr(0x80, 15, struct.pack("!HB", *IPV6) + struct.pack("!I", i) + net)) for i in ids])
        settled(lab, n, lambda: count(n, "master6") == 0, "the end of all paths")

    return verdict(*(x for pair in zip(rounds(lab, n, attack), (8, 10)) for x in pair))


test_merged_paths.new_only = True


def mac_route(rd, mac, ip=b""):
    body = struct.pack("!HHI10xIB", 0, 65002, rd, 0, 48) + mac.to_bytes(6, "big") + bytes([len(ip) * 8]) + ip + b"\0\x13\x88"
    return bytes([2, len(body)]) + body


def test_evpn_address(lab, a, b):
    """Another router announces one ethernet address with ever new IP addresses, and then with
    ever new route distinguishers, while it is seen here too."""
    n = lab.node("n1")
    n.ip("link", "add", "br0", "type", "bridge")
    n.ip("link", "add", "vx0", "type", "vxlan", "id", "100", "local", ME, "dstport", "4789", "nolearning")
    n.ip("link", "add", "port0", "type", "dummy")
    for i in ("vx0", "port0"):
        n.ip("link", "set", i, "master", "br0")
    for i in ("vx0", "port0", "br0"):
        n.ip("link", "set", i, "up")
    p = lab.node("p1")
    lab.link(n, p, (f"{ME}/24", f"{PEER}/24"))
    n.start(
        a,
        f"""router id {ME}; eth table e; evpn table v; protocol device {{ }}
        protocol bridge {{ eth {{ table e; import all; export all; }}; bridge device "br0"; }}
        protocol evpn e1 {{ eth {{ table e; }}; evpn {{ table v; }}; rd 65001:1; route target (rt, 65000, 10); vni 100;
            encapsulation vxlan {{ tunnel device "vx0"; router address {ME}; }}; }}
        {bgp("evpn { table v; import all; export none; gateway direct; }", "direct;")}""",
    )
    limited(n)
    peer = Neighbor(lab, p, EVPN)
    lab.wait_up(n, "b1", "Established")
    lab.wait_up(n, "e1")
    n.run(BRIDGE_CMD, "fdb", "add", "02:00:00:01:00:01", "dev", "port0", "master", "static")
    mac = 0x020000010001
    target = attr(0xC0, 16, struct.pack("!BBHI", 0, 2, 65000, 10) + bytes.fromhex("030c000000000008"))
    local = count(n, "v")

    def exchange(nets, best):
        parts = [b"".join(nets[k : k + 60]) for k in range(0, len(nets), 60)]
        hop = struct.pack("!HBB", *EVPN, 4) + socket.inet_aton(PEER) + b"\0"
        peer.send([update(ORIGIN + path(65002) + target + attr(0x80, 14, hop + x)) for x in parts])
        settled(lab, n, lambda: count(n, "v") == local + len(nets) and count(n, "e") >= best, "all routes")
        peer.send([update(attr(0x80, 15, struct.pack("!HB", *EVPN) + x)) for x in parts])
        settled(lab, n, lambda: count(n, "v") == local and count(n, "e") <= 3, "the end of all routes")

    def attack():
        exchange([mac_route(2, mac, struct.pack("!QQ", 0x20010DB8 << 32, i)) for i in range(8000)], 3)
        exchange([mac_route(2 + i, mac) for i in range(4000)], 4000)

    return verdict(*(x for pair in zip(rounds(lab, n, attack), (12, 5)) for x in pair))


test_evpn_address.new_only = True


def test_kernel_objects(lab, a, b):
    """Another program gives a new number to every next hop in the kernel, and routes tell just
    these numbers. The kernel does not tell when next hops end with their interface."""
    n = lab.node("n1")
    n.run("sh", "-c", "echo 0 > /proc/sys/net/ipv4/nexthop_compat_mode")
    n.ip("link", "add", "d0", "type", "dummy")
    n.ip("addr", "add", "10.255.0.1/16", "dev", "d0")
    n.ip("link", "set", "d0", "up")
    n.start(a, "router id 1.1.1.1; protocol device { } protocol kernel { learn; scan time 1; ipv4 { import all; export none; }; }")
    limited(n)
    first = 1

    def batch(lines):
        r = subprocess.run(["ip", "-n", n.ns, "-force", "-batch", n.write("batch", "\n".join(lines) + "\n")], capture_output=True, text=True)
        if r.stderr:
            raise Failure(r.stderr[:300])

    def attack():
        nonlocal first
        ids = range(first, first + 3000)
        first += len(ids)
        batch([f"nexthop add id {i} via 10.255.0.{2 + i % 200} dev d0" for i in ids])
        batch([f"route add 11.{k >> 8}.{k & 255}.0/24 nhid {i}" for k, i in enumerate(ids)])
        settled(lab, n, lambda: count(n, "master4") == len(ids), "learned routes")
        if ids[0] == 1:
            # It is interrupted by its own changes.
            lab.wait(lambda: n.ip("nexthop", "flush", check=False) is not None and not n.ip("nexthop", "show"), 20, "the end of next hops")
        else:
            n.ip("link", "set", "d0", "down")
        settled(lab, n, lambda: count(n, "master4") == 0, "the end of routes")
        n.ip("link", "set", "d0", "up")

    return verdict(*(x for pair in zip(rounds(lab, n, attack), (8, 5)) for x in pair))


test_kernel_objects.new_only = True
