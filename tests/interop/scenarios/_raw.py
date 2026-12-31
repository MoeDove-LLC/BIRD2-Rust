"""Hand-made neighbors: datagram sockets in the namespace of a node, and links
between more than two nodes."""

import contextlib
import ctypes
import socket
import struct
import time

from netlab import Failure

LIBC = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000


def enter(namespace):
    """Move this thread to the namespace of an open file. Python 3.11 has no function for it."""
    if LIBC.setns(namespace.fileno(), CLONE_NEWNET):
        raise OSError(ctypes.get_errno(), "setns")


@contextlib.contextmanager
def inside(node):
    """Sockets created in the block belong to the namespace of the node."""
    home, there = open("/proc/self/ns/net"), open(f"/run/netns/{node.ns}")
    enter(there)
    try:
        yield
    finally:
        enter(home)
        home.close()
        there.close()


def no_generated_address(node):
    """New interfaces have just link-local addresses given explicitly."""
    node.run("sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/default/addr_gen_mode")


def wait_ready(lab, node, iface):
    """Wait until the kernel notices the carrier. Multicast is lost before."""
    lab.wait(lambda: "state UP" in node.ip("link", "show", "dev", iface), 10, f"{iface} of {node.name} to be ready")


def lan(lab, nodes, addrs, name="lan"):
    """Connect more nodes by a bridge. `addrs` has a list of addresses of each
    node, whose interface is called `eth-<name>`."""
    switch = lab.node(name)
    switch.ip("link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
    switch.ip("link", "set", "br0", "up")
    for n, own in zip(nodes, addrs):
        no_generated_address(n)
        lab.link(n, switch, names=(f"eth-{name}", f"p-{n.name}"))
        for a in own:
            n.ip("addr", "add", a, "dev", f"eth-{name}")
        switch.ip("link", "set", f"p-{n.name}", "master", "br0")
    for n in nodes:
        wait_ready(lab, n, f"eth-{name}")
    lab.wait(lambda: switch.run("cat", *(f"/sys/class/net/p-{n.name}/brport/state" for n in nodes)).split() == ["3"] * len(nodes), 10, "the bridge")
    return switch


class Udp:
    """Socket of a hand-made neighbor on one interface."""

    def __init__(self, node, iface, port, group=None, bind_port=None, ttl=1, bind_addr=""):
        self.ipv6 = group is not None and ":" in group
        self.port, self.iface = port, iface
        with inside(node):
            self.index = socket.if_nametoindex(iface)
            s = self.sock = socket.socket(socket.AF_INET6 if self.ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        if self.ipv6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, ttl)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        else:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        own = (bind_addr, port if bind_port is None else bind_port)
        s.bind((*own, 0, self.index) if self.ipv6 else own)
        if group and self.ipv6:
            s.setsockopt(
                socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", self.index)
            )
        elif group:
            s.setsockopt(
                socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + struct.pack("=4si", b"\0" * 4, self.index)
            )

    def send(self, data, to, port=None):
        addr = (to, port or self.port)
        self.sock.sendto(data, (*addr, 0, self.index) if self.ipv6 else addr)

    def receive(self, timeout):
        """The next datagram and its source address, `None` after the timeout."""
        self.sock.settimeout(max(timeout, 0.001))
        try:
            data, addr = self.sock.recvfrom(65535)
        except (TimeoutError, BlockingIOError):
            return None
        return data, addr[0].split("%")[0]

    def drain(self):
        while self.receive(0.001):
            pass

    def expect(self, cond, what, timeout=10):
        """Wait for a datagram satisfying a condition and return the result of
        the condition. Others are thrown away."""
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            r = self.receive(left)
            if r and (v := cond(*r)):
                return v
        raise Failure(f"timeout waiting for {what}")


def link_local(node, iface):
    for w in node.ip("-6", "addr", "show", "dev", iface, "scope", "link").split():
        if w.startswith("fe80"):
            return w.split("/")[0]
    raise Failure(f"no link-local address of {iface}")
