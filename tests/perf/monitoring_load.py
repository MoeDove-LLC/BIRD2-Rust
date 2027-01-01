#!/usr/bin/env python3
"""Load tests of monitoring: table dumps of MRT, copies of updates sent by BMP.

    monitoring_load.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                       [--routes 200000] [mrt|bmp]
"""

import os
import random

from benchmark import count, drain
from bgp_table import address, link, networks, sender, static_routes
from phases import Sink, check, parse_arguments, plan, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def mrt(args, node, impl):
    """Dumps of a table by a command and by the protocol"""
    dumps = node.path("dumps")
    os.mkdir(dumps)
    routes = [*static_routes(random.Random(5), networks(args.routes))]
    protocol = f'protocol mrt m {{ disabled; table "master4"; filename "{dumps}/periodic"; period 3600; }}\n'
    config = HEAD + protocol + "\n".join(["protocol static { ipv4;", *routes, "}\n"])
    meter = start_measured(node, impl, config)
    meter.wait_idle(1)
    meter.restart()
    drain(node, f'mrt dump table "master4" to "{dumps}/first"')
    meter.wait_idle()
    size = os.path.getsize(f"{dumps}/first")
    check(size > 40 * args.routes, f"the dump is too short: {size}")
    meter.report("mrt dump")
    drain(node, f'mrt dump table "master4" to "{dumps}/filtered" where net.len = 24')
    meter.wait_idle()
    check(0 < os.path.getsize(f"{dumps}/filtered") < size, "wrong size of the filtered dump")
    meter.report("mrt dump with a filter")
    return [meter]


def bmp(args, node, impl):
    """A session whose routes are monitored before and after the import filter"""
    nets = networks(args.routes)
    neighbor = node.lab.node("neighbor")
    link(node.lab, neighbor, node, 1)
    neighbor.start("ref" if args.ref else "new", sender(1, nets))
    station = Sink(node, 1790)
    config = HEAD + (
        f"protocol bgp b {{ local {address(1, 2)} as 65100; neighbor {address(1, 1)} as 65001;"
        " ipv4 { import table; import filter { bgp_local_pref = 200; accept; }; export none; }; }\n"
        "protocol bmp m { disabled; station address ip 127.0.0.1 port 1790;"
        " monitoring rib in pre_policy; monitoring rib in post_policy; }\n"
    )
    meter = start_measured(node, impl, config)
    node.lab.wait_up(node, "b", "Established")
    neighbor.cli("enable s")
    node.lab.wait(lambda: count(node) == len(nets), 300, "routes")
    meter.wait_idle(1)
    meter.restart()
    node.cli("enable m")
    meter.wait_idle(3)
    check(station.received > 100 * len(nets), "too few messages")
    meter.report("both tables are sent to a station")
    neighbor.cli("disable s")
    meter.wait_idle(1)
    check(count(node) == 0, "routes are left")
    meter.report("routes are withdrawn")
    neighbor.cli("enable s")
    node.lab.wait(lambda: count(node) == len(nets), 300, "routes")
    meter.wait_idle(1)
    meter.report("routes are received")
    return [meter]


LOADS = {
    mrt: plan("mrt dump", "mrt dump with a filter"),
    bmp: plan("both tables are sent to a station", "routes are withdrawn", "routes are received"),
}

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, routes=200_000), LOADS)
