"""Datagrams of many customers all the time, with the way which each of them takes through the routers."""

import errno
import os
import pickle
import select
import signal
import socket
import struct
import time
from collections import Counter, defaultdict

from scenarios._raw import inside
from traffic import ETH_IP, ETH_IP6, ETH_MPLS, PORT, SO_RCVBUFFORCE, bind_to_vrf, labels_of

PAYLOAD = struct.Struct("!4sII")
MARK = b"flow"


class Flow:
    def __init__(self, name, source, target):
        """Ends are `(node, address, VRF or None)`."""
        self.name, self.source, self.target = name, source, target


class Flows:
    """A process which sends one datagram of each flow in every interval. Each end of `ends` listens, also those which no flow
    has, to hear what comes to a wrong one. All packets on links are seen, too."""

    def __init__(self, flows, ends, nodes, interval=0.01):
        self.flows, self.ends, self.interval = flows, list(ends), interval
        self.receivers = [self.socket(e, PORT, True) for e in self.ends]
        self.senders = [self.socket(f.source, 0) for f in flows]
        self.taps = {}
        for n in nodes:
            for kind in (ETH_IP, ETH_IP6, ETH_MPLS):
                with inside(n):
                    # One for a protocol hears just what comes in.
                    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(kind))
                s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 22)
                s.setblocking(False)
                self.taps[s] = n.name
        read, self.out = os.pipe()
        self.result, write = os.pipe()
        self.answer = write
        self.pid = os.fork()
        if self.pid:
            os.close(read)
            os.close(write)
            for s in (*self.receivers, *self.senders, *self.taps):
                s.close()
            return
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            data = self.work(read)
            with os.fdopen(write, "wb") as f:
                pickle.dump(data, f)
        finally:
            os._exit(0)

    @staticmethod
    def socket(end, port, listens=False):
        node, address, vrf = end
        with inside(node):
            s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)
        bind_to_vrf(s, vrf)
        if listens:
            s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 22)
        s.bind((address, port))
        s.setblocking(False)
        return s

    def work(self, control):
        sent, came, ways = [], [{} for _ in self.flows], [defaultdict(list) for _ in self.flows]
        astray, errors, number, late = [], [Counter() for _ in self.flows], 0, 0
        targets = [(f.target[1], PORT) for f in self.flows]
        expected = [self.ends.index(f.target) for f in self.flows]
        poll = select.poll()
        by_fd = {}
        for i, s in enumerate(self.receivers):
            by_fd[s.fileno()] = s, i, None
        for s, name in self.taps.items():
            by_fd[s.fileno()] = s, None, name
        for fd in by_fd:
            poll.register(fd, select.POLLIN)

        def receive():
            for fd, _ in poll.poll(0):
                s, end, tap = by_fd[fd]
                for _ in range(1000):
                    try:
                        data, address = s.recvfrom(2048)
                    except BlockingIOError:
                        break
                    except OSError as e:
                        if e.errno in (errno.ENETDOWN, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH):
                            continue
                        raise
                    if tap is None:
                        mark, flow, k = PAYLOAD.unpack_from(data)
                        if mark != MARK:
                            continue
                        if expected[flow] != end:
                            astray.append((flow, k, end))
                        else:
                            came[flow][k] = came[flow].get(k, 0) + 1
                        continue
                    at = data.rfind(MARK)
                    if at < 0 or len(data) - at != PAYLOAD.size or address[0] == "lo" or not address[0].startswith(("to-", "ext")):
                        continue
                    _, flow, k = PAYLOAD.unpack_from(data, at)
                    stack = labels_of(data)[0] if address[1] == ETH_MPLS else ()
                    ways[flow][k].append((tap, address[0], stack))

        following = time.monotonic()
        while True:
            if select.select([control], [], [], 0)[0]:
                if os.read(control, 1) != b"?":
                    break
                # Who has got everything of the last second, but for the newest ones
                last = range(max(0, number - int(1 / self.interval)), number - 3)
                bad = [i for i, c in enumerate(came) if not last or any(k not in c for k in last)]
                data = pickle.dumps((bad, len(astray)))
                os.write(self.answer, struct.pack("!I", len(data)) + data)
            sent.append(time.monotonic())
            for i, s in enumerate(self.senders):
                try:
                    s.sendto(PAYLOAD.pack(MARK, i, number), targets[i])
                except OSError as e:
                    errors[i][errno.errorcode.get(e.errno, e.errno)] += 1
            number += 1
            receive()
            following += self.interval
            pause = following - time.monotonic()
            if pause > 0:
                time.sleep(pause)
            else:
                late += 1
                following = time.monotonic()
        for _ in range(10):
            time.sleep(0.05)
            receive()
        drops = sum(struct.unpack("II", s.getsockopt(263, 6, 8))[1] for s in self.taps)  # PACKET_STATISTICS
        return sent, came, [dict(w) for w in ways], astray, errors, late, drops

    def ask(self):
        """Names of flows which have lost something within the last second, and how many datagrams went astray until now"""
        os.write(self.out, b"?")
        size = struct.unpack("!I", os.read(self.result, 4))[0]
        bad, astray = pickle.loads(os.read(self.result, size))
        return [self.flows[i].name for i in bad], astray

    def finish(self):
        os.write(self.out, b"x")
        with os.fdopen(self.result, "rb") as f:
            self.sent, self.came, self.ways, self.astray, self.errors, self.late, self.drops = pickle.load(f)
        os.waitpid(self.pid, 0)
        os.close(self.out)
        return self

    # What has become of them

    def pauses(self, i):
        """Lost datagrams of a flow as `(first, last, count)`. Losses with less than 20 good ones in between are one pause."""
        found = []
        for k in range(len(self.sent)):
            if k not in self.came[i]:
                if found and k - found[-1][1] <= 20:
                    found[-1] = (found[-1][0], k, found[-1][2] + 1)
                else:
                    found.append((k, k, 1))
        return found

    def lost(self, i, begin, end):
        """Seconds without packets of a flow between two times"""
        return sum(1 for k, t in enumerate(self.sent) if begin <= t < end and k not in self.came[i]) * self.step()

    def step(self):
        return (self.sent[-1] - self.sent[0]) / max(1, len(self.sent) - 1)

    def loops(self, most=2):
        """Datagrams which came to a router more than so many times, by flows and the router: the count and the worst one."""
        found = {}
        for i, ways in enumerate(self.ways):
            for k, way in ways.items():
                name, times = Counter(w[0] for w in way).most_common(1)[0]
                if times > most:
                    count, worst, *_ = found.get((i, name), (0, 0))
                    found[i, name] = (count + 1, times, k) if times > worst else (count + 1, *found[i, name][1:])
        return found

    def doubled(self):
        return {self.flows[i].name: sum(n > 1 for n in c.values()) for i, c in enumerate(self.came) if any(n > 1 for n in c.values())}
