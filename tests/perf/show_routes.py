#!/usr/bin/env python3
"""Load tests of commands: output of large tables, searches, and the client.

    show_routes.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                   [--routes 200000] [--lookups 20000] [commands|client]

The client is `birdcl` from the directory of the daemon. The client test times successful
execution with stdout redirected to /dev/null. Only the commands test checks route keys.
Its wall time includes reading and checking each listing as it arrives. Expected keys
are indexed before timing and count replies are compared after sampling.
"""

import os
import random
from functools import partial

from bgp_table import networks, static_routes
from phases import measure_program, parse_arguments, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def table(nets):
    """Routes with attributes of BGP. Seven in a row share them on average."""
    matching = set()

    def observe(net, prepends, pairs):
        if any(100000 <= asn <= 100100 for asn in prepends):
            matching.add(net)

    routes = static_routes(random.Random(5), nets, observe=observe)
    others = "ipv4 table t2; protocol pipe p { table master4; peer table t2; export where net.len > 20; import none; }\n"
    return HEAD + others + "\n".join(["protocol static { ipv4;", *routes, "}\n"]), matching


def start(args, node, impl):
    nets = networks(args.routes)
    config, matching = table(nets)
    meter = start_measured(node, impl, config)
    meter.wait_idle(1)
    meter.restart()
    return nets, matching, meter


def commands(args, node, impl):
    """Output of the daemon"""
    nets, matching, meter = start(args, node, impl)

    measure = partial(meter.commands, quiet=0.1, until_reply=True)
    n = len(nets)
    for cmd in ("show route", "show route all"):
        measure(cmd, cmd, networks=nets)
    measure("show route count, 10 times", *["show route count"] * 10, tables={"master4": (n, n, n), "master6": (0, 0, 0)})
    measure("show route where, few match", "show route where bgp_path ~ [= * 100000..100100 * =]", networks=matching)
    measure("show route filter, half matches", "show route filter { if net.len = 24 then accept; reject; }",
            networks={net for net in nets if net.endswith("/24")})
    sent = sum(int(net.split("/")[1]) > 20 for net in nets)
    measure("show route export p", "show route export p count", tables={"master4": (sent, n, n), "t2": (0, sent, sent)})
    measure("show route in 32.0.0.0/3", "show route in 32.0.0.0/3",
            networks={net for net in nets if 32 <= int(net.split(".")[0]) < 64})
    rnd = random.Random(6)
    sample = [net.split("/")[0] for net in rnd.choices(nets, k=args.lookups)]
    # A more specific match for a network's first address must start there too.
    # networks() sorts equal addresses by increasing length.
    longest = dict.fromkeys(sample)
    for net in nets:
        address = net.split("/")[0]
        if address in longest:
            longest[address] = net
    measure("show route for", *(f"show route for {a}" for a in sample), lookups=[longest[a] for a in sample])
    exact = rnd.choices(nets, k=args.lookups)
    measure("show route of a network, all", *(f"show route {net} all" for net in exact), lookups=exact)
    measure("show status, protocols, symbols", *["show status", "show protocols all", "show symbols"] * 500)
    measure("show memory", *["show memory"] * 50)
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
