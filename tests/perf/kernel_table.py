#!/usr/bin/env python3
"""Load tests of the protocol kernel: learning, installing, scanning and removing routes.

    kernel_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                    [--routes 200000] [--scan-time SECONDS] [learned|installed]

The kernel table belongs to a network namespace. The times of scans are measured from one
scan to the next one, so the interval must be longer than everything else done between.
"""

import random
import subprocess
import time

from benchmark import count
from bgp_table import networks
from phases import check, parse_arguments, plan, run_loads, start_measured

GATEWAYS = 16
HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def prepare(node):
    """An interface with neighbors for next hops."""
    node.ip("link", "add", "eth0", "type", "dummy")
    node.ip("addr", "add", "10.0.0.1/24", "dev", "eth0")
    node.ip("link", "set", "eth0", "up")


def gateways(count):
    """A few routes in a row have the same next hop."""
    rnd = random.Random(2)
    gateway = 2
    for _ in range(count):
        if rnd.random() < 1 / 4:
            gateway = 2 + rnd.randrange(GATEWAYS)
        yield f"10.0.0.{gateway}"


def batch(node, action, routes):
    """Another program changes routes, but not so quickly that notifications get lost."""
    ip = subprocess.Popen(["ip", "-n", node.ns, "-batch", "-"], stdin=subprocess.PIPE, text=True)
    for i in range(0, len(routes), 50):
        ip.stdin.write("".join(f"route {action} {r}\n" for r in routes[i : i + 50]))
        ip.stdin.flush()
        time.sleep(0.001)
    ip.stdin.close()
    check(ip.wait() == 0, "ip has failed")


def in_kernel(node, *what):
    return len(node.ip("route", "show", *what).splitlines())


def scan_time(args):
    return args.scan_time or max(12, args.routes // 25_000)


def after_scan(meter):
    """The next phase starts just after a scan, so that it is not disturbed by another one."""
    meter.wait_activity()
    meter.wait_idle()


def scan(meter, what):
    after_scan(meter)
    meter.report(what)


def drops(meter):
    """How many times the kernel had no room for a notification to the daemon"""
    with open(f"/proc/{meter.pid}/net/netlink") as f:
        return sum(int(line.split()[8]) for line in f.readlines()[1:])


def react(node, meter, action, routes, rest, what):
    """Another program changes routes, and `rest` of them have to be known then. When some
    notifications are lost, a scan repairs it: the next regular one in the original, an
    additional one here. Phases with and without losses are not comparable, so their number is
    printed."""
    before = drops(meter)
    batch(node, action, routes)
    meter.wait_idle()
    # This is a part of the phase. What looks like a scan may be cleaning of the table.
    for _ in range(5):
        if count(node) == rest:
            break
        meter.wait_activity(restart=False)
        meter.wait_idle()
    check(count(node) == rest, "routes of the kernel and of the daemon differ")
    print(f"  ({drops(meter) - before} times no room for a notification)")
    meter.report(what)


def learned(args, node, impl):
    """Routes of other programs"""
    prepare(node)
    routes = [f"{n} via {g} proto static" for n, g in zip(networks(args.routes), gateways(args.routes))]
    batch(node, "add", routes)
    config = HEAD + f"protocol kernel {{ learn; scan time {scan_time(args)}; ipv4 {{ import all; export none; }}; }}\n"
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    check(count(node) == args.routes, "some routes were not learned")
    meter.report("start and learning")
    scan(meter, "scan without changes")
    half = routes[::2]
    react(node, meter, "del", half, args.routes - len(half), "half of routes deleted by their owner")
    scan(meter, "scan of the remaining half")
    react(node, meter, "add", half, args.routes, "they are added again")
    react(node, meter, "del", routes, 0, "all routes deleted by their owner")
    return [meter]


def installed(args, node, impl):
    """Routes of the daemon"""
    prepare(node)
    nets = networks(args.routes)
    routes = "\n".join(f"route {n} via {g};" for n, g in zip(nets, gateways(args.routes)))
    config = HEAD + (
        f"protocol kernel k {{ persist; scan time {scan_time(args)}; ipv4 {{ import none; export filter {{ krt_mtu = 1400; accept; }}; }}; }}\n"
        "protocol static routes { disabled; ipv4;\n" + routes + "}\n"
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    meter.restart()
    node.cli("enable routes")
    meter.wait_idle()
    check(in_kernel(node, "proto", "bird") == args.routes, "some routes were not installed")
    meter.report("routes are installed")
    scan(meter, "scan without changes")
    node.ip("route", "flush", "proto", "bird")
    meter.wait_idle()
    meter.report("all routes flushed by another program")
    after_scan(meter)
    # A scan during a slow flush has not seen everything.
    for _ in range(3):
        if in_kernel(node, "proto", "bird") == args.routes:
            break
        after_scan(meter)
    check(in_kernel(node, "proto", "bird") == args.routes, "some routes were not repaired")
    meter.report("scan which installs them again")
    after_scan(meter)
    meter.restart()
    node.cli("disable routes")
    meter.wait_idle()
    check(in_kernel(node, "proto", "bird") == 0, "some routes were not removed")
    meter.report("routes are removed")
    node.cli("enable routes")
    meter.wait_idle()
    after_scan(meter)
    # Routes stay in the kernel; the new daemon finds that they are not wanted.
    node.stop()
    again = start_measured(node, impl, HEAD + f"protocol kernel k {{ scan time {scan_time(args)}; ipv4 {{ export all; }}; }}\n")
    again.wait_idle(1.5)
    check(in_kernel(node, "proto", "bird") == 0, "some old routes were not removed")
    again.report("start with old routes, which are removed")
    return [meter, again]


LOADS = {
    learned: plan("start and learning", "scan without changes", "half of routes deleted by their owner",
                  "scan of the remaining half", "they are added again", "all routes deleted by their owner"),
    installed: plan("routes are installed", "scan without changes", "all routes flushed by another program",
                    "scan which installs them again", "routes are removed", "start with old routes, which are removed"),
}

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, routes=200_000, scan_time=0), LOADS)
