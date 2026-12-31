#!/usr/bin/env python3
"""Many routes over few egress routers, one of which gets another path: `gateway indirect` against
`gateway recursive`, and against the original.

The kernel needs MPLS, so this runs in a test kernel, in which everything takes longer than on a real computer:

    MEM=4G LIMIT=3000 tools/testkernel/run.sh linux-stock python3 tests/perf/indirect.py [--routes 500000]
        [--routers 100] [--own-labels] [--metric] [--moves 5] [--ref BIRD --ref-libs DIR] [--only indirect]
    tools/testkernel/run.sh linux-stock python3 tests/perf/indirect.py --packets 50000

`--own-labels` gives each route a label of its own, as VPNs have it with a label for each network. With `--metric`, the other
path has another metric, so all routes over it change in the daemon, too. `--packets` measures how long the kernel needs to
forward packets. There is one processor for everything, so only the differences say something.

With `--here`, the kernel of this computer is used, in namespaces and without root. Its times are those which users will see.
Without the modules mpls_router and mpls_iptunnel, it can do so for plain routes only, and not for `gateway indirect`.
"""

import argparse
import ctypes
import os
import socket
import statistics
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../interop")]
import netlab  # noqa: E402
from netlab import check  # noqa: E402
from scenarios._raw import inside  # noqa: E402

SOL_NETLINK, ADD_MEMBERSHIP, NO_ENOBUFS = 270, 1, 5
RTNLGRP_IPV4_ROUTE, RTNLGRP_MPLS_ROUTE = 7, 27
SO_RCVBUFFORCE = 33
# No more changes come after that time.
QUIET = 1.0


class Changes:
    """Numbers and times of changes of routes in the kernel"""

    def __init__(self, node):
        with inside(node):
            self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 28)
        except PermissionError:
            # Some may get lost, which is no error at the start.
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 28)
            self.sock.setsockopt(SOL_NETLINK, NO_ENOBUFS, 1)
        self.sock.bind((0, 0))
        for group in (RTNLGRP_IPV4_ROUTE, RTNLGRP_MPLS_ROUTE):
            self.sock.setsockopt(SOL_NETLINK, ADD_MEMBERSHIP, group)

    def collect(self, expected=1):
        """Seconds from the first to the last change, and the number of changes. After those which are expected, no more
        come for a while."""
        self.sock.settimeout(None)
        times, count = [], 0
        while True:
            try:
                data = self.sock.recv(1 << 16)
            except TimeoutError:
                return times[-1] - times[0], count
            times.append(time.monotonic())
            while len(data) >= 16:
                length = struct.unpack_from("I", data)[0]
                data = data[(length + 3) & ~3 :]
                count += 1
            if count >= expected:
                self.sock.settimeout(QUIET)


def config(args, mode):
    router_of = lambda i: f"192.0.{2 + i // 250}.{i % 250 + 1}"
    label = lambda i: f" mpls {16 + i}" if args.own_labels else ""
    net = lambda i: f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24" if args.routes <= 1 << 22 else ""
    # Neighboring networks have different routers, as in a table of BGP.
    routes = "\n".join(f"route {net(i)} recursive {router_of(i % args.routers)}{label(i)};" for i in range(args.routes))
    labels = """
        mpls domain labels; mpls table mtab;
        protocol kernel klabels { mpls { table mtab; export all; }; mpls setup; }
        protocol indirect { mpls { table mtab; }; }"""
    metric = "filter { igp_metric = krt_mtu; accept; }" if args.metric else "all"
    return f"""
        router id 192.0.2.250;
        ipv4 table igp4;
        protocol device {{ }}
        protocol kernel k4 {{ ipv4 {{ export all; }}; scan time 10000; }}
        protocol kernel kigp {{ ipv4 {{ table igp4; import {metric}; }}; kernel table 50; learn; scan time 10000; }}
        {labels if mode == "indirect" else ""}
        protocol static {{ ipv4; igp table igp4; {"gateway indirect;" if mode == "indirect" else ""} {routes} }}""", router_of


def memory(pid):
    """Memory of the daemon and of the kernel in kB"""
    fields = lambda path: {k: int(v.split()[0]) for k, v in (line.split(":") for line in open(path)) if v.split() and v.split()[0].isdigit()}
    kernel = fields("/proc/meminfo")
    return fields(f"/proc/{pid}/status")["VmRSS"], kernel["Slab"] + kernel["VmallocUsed"] + kernel["Percpu"]


def run(args, name, mode):
    lab = netlab.Lab({"new": args.new, "ref": args.ref}, args.ref_libs)
    a, b = lab.node("a"), lab.node("b")
    lab.link(a, b, ("10.0.1.1/16", "10.0.1.2/16"))
    text, router_of = config(args, mode)
    # Any number of the kernel will do for the metric.
    number = lambda gw: ("mtu", 1400 + gw) if args.metric else ()
    path = lambda op, i, gw: a.ip("route", op, f"{router_of(i)}/32", "via", f"10.0.1.{gw}", *number(gw), "table", "50", "proto", "99")
    for i in range(args.routers):
        path("add", i, 2)
    before = memory(os.getpid())[1]
    changes = Changes(a)
    a.start("ref" if name == "original" else "new", text)
    del text
    pid = a.proc.pid
    cpu = lambda: time.clock_gettime((~pid << 3) | 2)
    took, count = changes.collect(1 if args.here else args.routes)
    rss, kernel = memory(pid)
    each = 1024 / args.routes
    print(f"{name}: {count} changes at the start in {took:.1f} s, {cpu():.1f} s of CPU with the configuration, ", end="")
    print(f"for each route {rss * each:.0f} octets of the daemon and {(kernel - before) * each:.0f} of the kernel", flush=True)
    results = []
    for i in range(args.moves):
        used = cpu()
        path("replace", 7, 3 - i % 2)
        took, count = changes.collect()
        results.append((took * 1000, (cpu() - used) * 1000, count - 1))
    times, used, counts = zip(*results)
    print(f"{name}: a moved path is {counts[0]} changes, the last one after {statistics.median(times):.1f} ms, ", end="")
    print(f"{statistics.median(used):.1f} ms of CPU", flush=True)
    check(len(set(counts)) == 1, f"numbers of changes are {counts}")
    lab.close()


class Sender:
    """Sends small datagrams by one call of the system for many of them."""

    TOGETHER = 512

    def __init__(self, node, source, target):
        self.libc = ctypes.CDLL(None, use_errno=True)
        with inside(node):
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((source, 0))
        self.sock.connect((target, 5000))
        self.data = ctypes.create_string_buffer(18)
        self.part = (ctypes.c_uint64 * 2)(ctypes.addressof(self.data), 18)
        # struct mmsghdr: name, its length, parts, their number, control data, its length, flags, result
        header = struct.pack("QQQQQQQQ", 0, 0, ctypes.addressof(self.part), 1, 0, 0, 0, 0)
        self.headers = ctypes.create_string_buffer(header * self.TOGETHER, len(header) * self.TOGETHER)

    def send(self, count):
        while count > 0:
            sent = self.libc.sendmmsg(self.sock.fileno(), self.headers, min(count, self.TOGETHER), 0)
            check(sent > 0, os.strerror(ctypes.get_errno()))
            count -= sent


def forward(args):
    """Time for each packet which c sends to b through a: dropped by a, with a plain next hop, with a label for the next
    router, and through `lo`"""
    lab = netlab.Lab({"new": args.new, "ref": args.ref}, args.ref_libs)
    c, a, b = (lab.node(n) for n in "cab")
    lab.link(c, a, ("10.0.1.1/24", "10.0.1.2/24"))
    lab.link(a, b, ("10.0.2.1/24", "10.0.2.2/24"))
    for n in (a, b):
        n.run("sh", "-c", "echo 1000 > /proc/sys/net/mpls/platform_labels; echo 1 > /proc/sys/net/mpls/conf/lo/input")
        n.run("sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
        n.ip("route", "add", "192.0.2.0/24", "dev", "lo")
    c.ip("route", "add", "198.51.100.0/24", "via", "10.0.1.2")
    b.run("sh", "-c", "echo 1 > /proc/sys/net/mpls/conf/to-a/input")
    b.ip("route", "add", "blackhole", "198.51.100.0/24")
    a.ip("nexthop", "add", "id", "1", "encap", "mpls", "100", "dev", "lo")
    sender = Sender(c, "10.0.1.1", "198.51.100.1")
    via, inet = ("via", "10.0.2.2"), ("via", "inet", "10.0.2.2")
    cases = {
        "dropped by the router": (("blackhole", "198.51.100.0/24"), None, 0),
        "plain next hop": (("198.51.100.0/24", *via), None, 1),
        "next hop with a label": (("198.51.100.0/24", "encap", "mpls", "200", *via), None, 1),
        "through lo to a plain next hop": (("198.51.100.0/24", "nhid", "1"), ("100", *inet), 1),
        "through lo to a next hop with a label": (("198.51.100.0/24", "nhid", "1"), ("100", "as", "200", *inet), 1),
    }

    def received():
        lines = b.run("cat", "/proc/net/dev").splitlines()
        return next(int(line.split()[2]) for line in lines if "to-a:" in line)

    results = {name: [] for name in cases}
    for _ in range(10):
        for name, (route, label_route, share) in cases.items():
            a.ip("route", "replace", *route)
            if label_route:
                a.ip("-f", "mpls", "route", "replace", *label_route)
            sender.send(2000)
            time.sleep(0.2)
            before, began = received(), time.monotonic()
            sender.send(args.packets)
            took = time.monotonic() - began
            time.sleep(0.2)
            count = received() - before
            check(abs(count - share * args.packets) < 20, f"{name}: {count} packets of {args.packets} came")
            results[name].append(took * 1e6 / args.packets)
            a.ip("route", "del", *route[-2:] if route[0] == "blackhole" else route[:1])
    # Others use the same computer.
    for name, best in ((name, min(times)) for name, times in results.items()):
        print(f"{name}: {best:.2f} us for each packet, {1000 / best:.0f} thousand in a second", flush=True)
    lab.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new", default="target/release/bird")
    ap.add_argument("--ref", help="the original")
    ap.add_argument("--ref-libs", default="")
    ap.add_argument("--routes", type=int, default=500_000)
    ap.add_argument("--routers", type=int, default=100)
    ap.add_argument("--own-labels", action="store_true")
    ap.add_argument("--metric", action="store_true")
    ap.add_argument("--moves", type=int, default=5)
    ap.add_argument("--packets", type=int, help="measure forwarding instead")
    ap.add_argument("--here", action="store_true", help="use the kernel of this computer")
    ap.add_argument("--only", choices=["original", "recursive", "indirect"])
    args = ap.parse_args()
    args.new = os.path.abspath(args.new)
    if not args.here:
        # The test kernel has no other networks.
        os.environ["NETLAB_INSIDE"] = "1"
    netlab.enter_namespace()
    has_mpls = os.path.isdir("/proc/sys/net/mpls")
    if args.packets:
        check(has_mpls, "this kernel has no MPLS: modprobe -a mpls_router mpls_iptunnel")
        return forward(args)
    for name, mode in (("original", "recursive"), ("recursive", "recursive"), ("indirect", "indirect")):
        if args.only not in (None, name) or name == "original" and not args.ref:
            continue
        if mode == "indirect" and not has_mpls:
            print("indirect: this kernel has no MPLS: modprobe -a mpls_router mpls_iptunnel")
            continue
        run(args, name, mode)


if __name__ == "__main__":
    main()
