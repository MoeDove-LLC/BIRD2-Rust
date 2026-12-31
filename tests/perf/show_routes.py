#!/usr/bin/env python3
"""Load tests of commands: output of large tables, searches, and the client.

    show_routes.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                   [--routes 200000] [--lookups 20000] [commands|client]

The client is `birdcl` from the directory of the daemon. It is measured with the output
of its own daemon.
"""

import os
import random
import time

from bgp_table import attributes, networks
from benchmark import drain
from phases import measure_program, parse_arguments, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def table(nets):
    """Routes with attributes of BGP. Seven in a row share them on average."""
    rnd = random.Random(5)
    routes, attrs = [], attributes(rnd)
    for n in nets:
        if rnd.random() < 1 / 7:
            attrs = attributes(rnd)
        routes.append(f"route {n} blackhole {attrs};")
    others = "ipv4 table t2; protocol pipe p { table master4; peer table t2; export where net.len > 20; import none; }\n"
    return HEAD + others + "\n".join(["protocol static { ipv4;", *routes, "}\n"])


def start(args, node, impl):
    nets = networks(args.routes)
    meter = start_measured(node, impl, table(nets))
    meter.wait_idle(1)
    meter.restart()
    return nets, meter


def commands(args, node, impl):
    """Output of the daemon"""
    nets, meter = start(args, node, impl)
    rnd = random.Random(6)
    sample = [n.split("/")[0] for n in rnd.choices(nets, k=args.lookups)]
    for name, cmds in {
        "show route": ["show route"],
        "show route all": ["show route all"],
        "show route count, 10 times": ["show route count"] * 10,
        "show route where, few match": ["show route where bgp_path ~ [= * 100000..100100 * =]"],
        "show route filter, half matches": ["show route filter { if net.len = 24 then accept; reject; }"],
        "show route export p": ["show route export p count"],
        "show route in 32.0.0.0/3": ["show route in 32.0.0.0/3"],
        "show route for": [f"show route for {a}" for a in sample],
        "show route of a network, all": [f"show route {n} all" for n in rnd.choices(nets, k=args.lookups)],
        "show status, protocols, symbols": ["show status", "show protocols all", "show symbols"] * 500,
        "show memory": ["show memory"] * 50,
    }.items():
        meter.restart()
        tables = {
            "show route count": ("master4", "master6"),
            "show route export p count": ("master4", "t2"),
        }.get(cmds[0])
        drain(node, *cmds, tables=tables)
        now = time.monotonic()
        meter.wait_idle(0.1)
        meter.last_activity = now
        meter.report(name)
    return [meter]


def client(args, node, impl):
    """The command line client"""
    start(args, node, impl)
    program = os.path.join(os.path.dirname(node.lab.binaries[impl]), "birdcl")
    results = []
    for what in ("show route", "show route all", "show status"):
        results.append(measure_program(node, impl, f"birdcl {what}", program, "-s", node.path("ctl"), *what.split()))
    return results


LOADS = (commands, client)

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, routes=200_000, lookups=20_000), LOADS)
