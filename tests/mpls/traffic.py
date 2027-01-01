"""Routers which forward labelled packets, and counting of packets on their links."""

import array
import errno
import fcntl
import re
import select
import socket
import struct
import threading
import time
from collections import Counter

from netlab import check
from scenarios._raw import inside

ETH_ALL, ETH_IP, ETH_IP6, ETH_MPLS = 0x0003, 0x0800, 0x86DD, 0x8847
PORT = 5000
# Above the limit for others. Python has no name for it.
SO_RCVBUFFORCE = 33


def router(lab, name, *addresses):
    """A node which accepts labels from all interfaces made later, with addresses on `lo`."""
    n = lab.node(name)
    # The last address of a stack is found on `lo` when more labels follow.
    settings = {"platform_labels": 1048575, "conf/lo/input": 1}
    n.run("sh", "-c", "; ".join(f"echo {v} > /proc/sys/net/mpls/{k}" for k, v in settings.items()))
    for a in addresses:
        n.ip("addr", "add", a, "dev", "lo")
    return n


def link(lab, a, b, *addresses):
    """Connect two routers, which accept labels from each other."""
    names = lab.link(a, b, *addresses)
    for n, i in zip((a, b), names):
        n.run("sh", "-c", f"echo 1 > /proc/sys/net/mpls/conf/{i}/input")
        # Multicast and neighbor discovery are lost before.
        lab.wait(lambda n=n, i=i: "state UP" in n.ip("link", "show", "dev", i), 10, f"{i} of {n.name}")
    return names


def fill_in_checksums(node, iface):
    """The kernel does it for packets which are sent there, and does not leave it to the driver."""
    value = array.array("I", [0x17, 0])  # ETHTOOL_STXCSUM
    with inside(node), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8946, struct.pack("16sP16x", iface.encode(), value.buffer_info()[0]))  # SIOCETHTOOL


def labels_of(packet):
    """Labels of a packet from its first octet behind the Ethernet header, and the rest of it."""
    stack = []
    while True:
        entry = struct.unpack_from("!I", packet, 4 * len(stack))[0]
        stack.append(entry >> 12)
        if entry & 0x100:
            return tuple(stack), packet[4 * len(stack) :]


def is_counted(packet):
    """Is it UDP over IPv4 or IPv6 to our port?"""
    if packet[0] >> 4 == 4:
        return packet[9] == 17 and packet[(packet[0] & 15) * 4 + 2 :][:2] == struct.pack("!H", PORT)
    return packet[6] == 17 and packet[42:44] == struct.pack("!H", PORT)


class Capture:
    """Counts packets of `send` received by interfaces, by the interface and their labels."""

    def __init__(self, *places):
        """Places are pairs of a node and its interface."""
        self.socks = {}
        for node, iface in places:
            with inside(node):
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_ALL))
                s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 22)
                s.bind((iface, ETH_ALL))
            self.socks[s] = (node.name, iface)
        self.counts = Counter()

    def read(self):
        """Counts by `(node, interface, labels)` of everything since the last call."""
        while ready := select.select(list(self.socks), [], [], 0)[0]:
            for s in ready:
                try:
                    data, (_, protocol, kind, *_) = s.recvfrom(65535)
                except OSError as e:
                    if e.errno != errno.ENETDOWN:
                        raise
                    continue  # said once when an interface goes down
                if kind == socket.PACKET_OUTGOING or protocol not in (ETH_IP, ETH_IP6, ETH_MPLS):
                    continue
                labels, packet = labels_of(data[14:]) if protocol == ETH_MPLS else ((), data[14:])
                if is_counted(packet):
                    self.counts[(*self.socks[s], labels)] += 1
        counts, self.counts = self.counts, Counter()
        return dict(counts)


def send(a, b, source, target, count, patience=2, vrf=None, size=4):
    """Send numbered datagrams of some octets from one node to another, perhaps in a VRF. Returns numbers of those which
    came."""
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    with inside(b):
        receiver = socket.socket(family, socket.SOCK_DGRAM)
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        bind_to_vrf(receiver, vrf)
        receiver.bind((target, PORT))
    with inside(a):
        sender = socket.socket(family, socket.SOCK_DGRAM)
        bind_to_vrf(sender, vrf)
    came = []
    with sender, receiver:
        sender.bind((source, 0))
        for i in range(count):
            sender.sendto(struct.pack("!I", i).ljust(size, b"."), (target, PORT))
            # Queues of interfaces are not a part of the test.
            if i % 20 == 19:
                time.sleep(0.002)
        end = time.monotonic() + patience
        while len(came) < count and select.select([receiver], [], [], max(0, end - time.monotonic()))[0]:
            came.append(struct.unpack_from("!I", receiver.recv(100))[0])
    check(len(set(came)) == len(came), "packets came more than once")
    return came


def bind_to_vrf(sock, vrf):
    if vrf:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, vrf.encode())


def label_routes(node):
    """Label routes in the kernel by their labels, with the rest of the line of `ip` and next hops of others."""
    lines = node.ip("-f", "mpls", "route", "show").replace("\n\t", " ").splitlines()
    return {int(label): rest.strip() for label, _, rest in (line.partition(" ") for line in lines)}


def refused(node):
    """Messages about requests which the kernel has refused. That a link was turned off just when something was to be sent is no
    mistake."""
    is_late = re.compile(r"Socket error on \S+: Network is (unreachable|down)$")
    return [line for line in node.log().splitlines() if "Netlink" in line or "<ERR>" in line and not is_late.search(line)]


def send_flows(node, sources, targets):
    """Send one datagram from each source to each target. The kernel divides label switched packets by
    addresses, not by ports."""
    with inside(node):
        for source in sources:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((source, 0))
                for target in targets:
                    s.sendto(b"flow", (target, PORT))
            # Queues of interfaces are not a part of the test.
            time.sleep(0.002)


class Changes:
    """Changes of label routes, or of routes of another family, which the kernel tells everybody."""

    def __init__(self, node, family="mpls"):
        path = node.path("changes-" + family)
        with open(path, "w") as f:
            node.popen("ip", "-f", family, "monitor", "route", stdout=f)
        # The monitor has another position in the file.
        self.file = open(path)
        time.sleep(0.3)

    def read(self):
        """Lines since the last call, each with all next hops."""
        return self.file.read().replace("\n\t", " ").splitlines()


class Stream(threading.Thread):
    """Datagrams of some flows all the time, to see whether any of them gets lost."""

    def __init__(self, *flows):
        """A flow is `(from, to, source, target, vrf)`, nodes and addresses. Both ends may be in different VRFs."""
        super().__init__(daemon=True)
        self.is_running, self.sent, self.pairs, self.errors = True, 0, [], Counter()
        self.astray = 0  # Datagrams of a flow which came to the end of another one
        self.came = [set() for _ in flows]
        for a, b, source, target, vrf in flows:
            pair = []
            vrfs = vrf if isinstance(vrf, tuple) else (vrf, vrf)
            for node, address, vrf in ((a, (source, 0), vrfs[0]), (b, (target, PORT), vrfs[1])):
                with inside(node):
                    s = socket.socket(socket.AF_INET6 if ":" in source else socket.AF_INET, socket.SOCK_DGRAM)
                bind_to_vrf(s, vrf)
                s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 22)
                s.bind(address)
                pair.append(s)
            self.pairs.append((*pair, target))
        self.start()

    def run(self):
        while self.is_running:
            for i, (sender, _, target) in enumerate(self.pairs):
                try:
                    sender.sendto(struct.pack("!II", i, self.sent), (target, PORT))
                except OSError as e:
                    self.errors[f"flow {i}: {e}"] += 1  # and the datagram is lost
            self.sent += 1
            self.receive()
            time.sleep(0.004)

    def receive(self):
        for i, (_, receiver, _) in enumerate(self.pairs):
            while select.select([receiver], [], [], 0)[0]:
                flow, number = struct.unpack("!II", receiver.recv(100))
                # Another VRF may have the same addresses.
                if flow == i:
                    self.came[i].add(number)
                else:
                    self.astray += 1

    def finish(self):
        """Send no more, and wait for the last ones. Returns numbers of lost ones for each flow."""
        self.is_running = False
        self.join()
        time.sleep(0.2)
        self.receive()
        for sender, receiver, _ in self.pairs:
            sender.close()
            receiver.close()
        return [sorted(set(range(self.sent)) - came) for came in self.came]

    def end(self):
        """How many datagrams were sent, and how many of them were lost."""
        lost = sum(map(len, self.finish()))
        return self.sent * len(self.pairs), lost

    def stop(self, allowed=0):
        """All datagrams must have come, but for so many of each flow. Returns their number."""
        lost = self.finish()
        text = "; ".join(f"flow {i}: {len(x)} from {x[0]} to {x[-1]}" for i, x in enumerate(lost) if len(x) > allowed)
        check(not text, f"lost of {self.sent}: {text} {dict(self.errors)}")
        return self.sent * len(self.pairs)
