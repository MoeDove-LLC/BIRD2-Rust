"""Routers which forward labelled packets, and counting of packets on their links."""

import array
import errno
import fcntl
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
                # Request the full burst without privileged options when possible.
                # Linux reports twice the requested receive buffer size.
                size = 1 << 22
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < 2 * size:
                    s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, size)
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
    check(count > 0, "no datagrams requested")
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
        # Drain copies already queued even after the expected number arrived.
        while select.select([receiver], [], [], max(0, end - time.monotonic()) if len(came) < count else 0)[0]:
            data, peer = receiver.recvfrom(100)
            number = struct.unpack_from("!I", data)[0]
            check(peer[:2] == sender.getsockname()[:2] and number < count, f"unexpected packet {number} from {peer}")
            came.append(number)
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
    """Messages about requests which the kernel has refused."""
    return [line for line in node.log().splitlines() if "Netlink" in line or "<ERR>" in line]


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


def delivery_report(rounds, received, unreachable=None):
    """Check per-receiver (flow, sequence) records. Reordering alone is legal."""
    check(rounds > 0 and received, "no forwarding samples")
    missing = []
    problems, reordered, sent = Counter(), 0, 0
    for endpoint, packets in enumerate(received):
        blocked = unreachable[endpoint] if unreachable else set()
        expected = rounds - len(blocked)
        check(expected > 0, f"no forwarding samples on flow {endpoint}")
        sent += expected
        seen, highest = set(), -1
        for flow, number in packets:
            if flow != endpoint:
                problems[f"flow {flow} at wrong receiver {endpoint}"] += 1
            elif not 0 <= number < rounds or number in blocked:
                problems[f"flow {flow} unexpected sequence"] += 1
            elif number in seen:
                problems[f"flow {flow} duplicate"] += 1
            else:
                reordered += number < highest
                seen.add(number)
                highest = max(number, highest)
        missing.append([n for n in range(rounds) if n not in seen and n not in blocked] if len(seen) < expected else [])
    check(not problems, f"{rounds} rounds, {reordered} reordered: {dict(problems)}")
    return sent, missing


def check_deliveries(rounds, received, unreachable=None, *, allowed=0):
    sent, missing = delivery_report(rounds, received, unreachable)
    text = "; ".join(f"flow {i} missing {len(x)} from {x[0]} to {x[-1]}" for i, x in enumerate(missing) if len(x) > allowed)
    check(not text, f"{rounds} rounds: {text}")
    return sent


class Stream(threading.Thread):
    """Datagrams of some flows all the time, to see whether any of them gets lost."""

    def __init__(self, *flows, port=PORT):
        """A flow is `(from, to, source, target, vrf)`, nodes and addresses. Both ends may be in different VRFs."""
        super().__init__(daemon=True)
        self.is_running, self.sent, self.pairs, self.errors = True, 0, [], Counter()
        self.came = [[] for _ in flows]
        self.unreachable = [set() for _ in flows]
        self.withdrawing = {}  # expected sendto errno by flow during peer recovery
        for a, b, source, target, vrf in flows:
            pair = []
            vrfs = vrf if isinstance(vrf, tuple) else (vrf, vrf)
            for node, address, vrf in ((a, (source, 0), vrfs[0]), (b, (target, port), vrfs[1])):
                with inside(node):
                    s = socket.socket(socket.AF_INET6 if ":" in source else socket.AF_INET, socket.SOCK_DGRAM)
                bind_to_vrf(s, vrf)
                # The stream drains its sockets every round. Unlike a packet
                # capture it does not need to exceed the namespace limit.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
                s.bind(address)
                pair.append(s)
            self.pairs.append((*pair, (target, port)))
        self.start()

    def run(self):
        while self.is_running:
            for i, (sender, _, target) in enumerate(self.pairs):
                try:
                    sender.sendto(struct.pack("!II", i, self.sent), target)
                except OSError as e:
                    if e.errno and e.errno == self.withdrawing.get(i):
                        self.unreachable[i].add(self.sent)
                    else:
                        self.errors[f"flow {i}: {e}"] += 1
            self.sent += 1
            self.receive()
            time.sleep(0.004)

    def receive(self):
        for i, (_, receiver, _) in enumerate(self.pairs):
            while select.select([receiver], [], [], 0)[0]:
                self.came[i].append(struct.unpack("!II", receiver.recv(100)))

    def checkpoint(self, lab, withdrawn=False):
        """Hold the current restart phase until it has carried a fresh round."""
        number = self.sent + 1  # the current round might already be in flight
        if withdrawn:
            lab.wait(lambda: all(number in blocked for blocked in self.unreachable), 5, "ENETUNREACH on every flow")
            return
        lab.wait(lambda: all((i, number) in packets for i, packets in enumerate(self.came)),
                 5, "a new forwarding sample on every flow")

    def _close(self):
        running = self.is_alive()
        self.is_running = False
        self.join(timeout=5)
        try:
            check(running and not self.is_alive(), "forwarding probe stopped or stalled")
            time.sleep(0.2)
            self.receive()
            check(not self.errors, f"send failures: {dict(self.errors)}")
        finally:
            for sender, receiver, _ in self.pairs:
                sender.close()
                receiver.close()

    def finish(self):
        """Return the missing sequence numbers of each flow."""
        self._close()
        return delivery_report(self.sent, self.came, self.unreachable)[1]

    def end(self):
        """Return how many datagrams were sent and how many were lost."""
        self._close()
        sent, lost = delivery_report(self.sent, self.came, self.unreachable)
        return sent, sum(map(len, lost))

    def stop(self, allowed=0):
        """Require exactly one copy at the correct endpoint, within the per-flow loss budget."""
        self._close()
        return check_deliveries(self.sent, self.came, self.unreachable, allowed=allowed)
