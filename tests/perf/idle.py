#!/usr/bin/env python3
"""Memory and CPU time of a daemon with a usual configuration, which has nothing to do.

    idle.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
            [--seconds 60]
"""

import time

from phases import parse_arguments, plan, run_loads, start_measured

ROUTER = """
router id 192.0.2.%(id)d;
protocol device { }
protocol direct { ipv4; ipv6; }
protocol kernel { ipv4 { export where source != RTS_DEVICE; }; }
protocol kernel { ipv6 { export where source != RTS_DEVICE; }; }
protocol static { ipv4; route 198.51.100.%(id)d/32 blackhole; route 203.0.113.0/24 unreachable; }
protocol static { ipv6; route 2001:db8:%(id)d::/48 unreachable; }
protocol bfd { interface "*" { interval 300 ms; }; }
protocol ospf v2 { ipv4 { export where source = RTS_STATIC; }; area 0 { interface "to-*" { bfd; }; interface "lo" { stub; }; }; }
protocol ospf v3 { ipv6 { export where source = RTS_STATIC; }; area 0 { interface "to-*"; }; }
template bgp usual { local as %(asn)d; hold time 90; ipv4 { import all; export all; }; ipv6 { import all; export all; }; }
"""


def usual(args, node, impl):
    """A router with OSPF, BFD and sessions of BGP to two neighbors"""
    meter = None
    for i in (2, 3):
        neighbor = node.lab.node(f"n{i}")
        node.lab.link(node, neighbor, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"), (f"fd00:{i}::1/64", f"fd00:{i}::2/64"))
        config = ROUTER % {"id": i, "asn": 65000 + i} + "".join(
            f"protocol bgp b{f} from usual {{ neighbor {a} as 65001; }}\n" for f, a in ((4, f"10.0.{i}.1"), (6, f"fd00:{i}::1"))
        )
        neighbor.start("ref" if args.ref else "new", config)
    config = ROUTER % {"id": 1, "asn": 65001} + "".join(
        f"protocol bgp b{i}{f} from usual {{ neighbor {a} as {65000 + i}; }}\n"
        for i in (2, 3)
        for f, a in ((4, f"10.0.{i}.2"), (6, f"fd00:{i}::2"))
    )
    meter = start_measured(node, impl, config)
    for p in ("b24", "b26", "b34", "b36"):
        node.lab.wait_up(node, p, "Established")
    for p in ("ospf1", "ospf2"):
        node.lab.wait_up(node, p, "Running", 60)
    time.sleep(10)
    meter.report("start")
    time.sleep(args.seconds)
    meter.report(f"{args.seconds} s without changes")
    return [meter]


def minimal(args, node, impl):
    """Only an interface and static routes"""
    config = "protocol device { } protocol kernel { ipv4 { export all; }; } protocol static { ipv4; route 198.51.100.0/24 blackhole; }\n"
    node.ip("addr", "add", "192.0.2.1/32", "dev", "lo")
    meter = start_measured(node, impl, config)
    time.sleep(5)
    meter.report("start")
    time.sleep(args.seconds)
    meter.report(f"{args.seconds} s without changes")
    return [meter]


LOADS = (usual, minimal)

if __name__ == "__main__":
    args = parse_arguments(__doc__, LOADS, seconds=60)
    run_loads(args, dict.fromkeys(LOADS, plan("start", f"{args.seconds} s without changes")))
